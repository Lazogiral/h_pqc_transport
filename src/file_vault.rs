use crate::shield::AeadEngine;
use crate::transport::{CovertTransport, DecapsulatedItem, StealthProfile, MAX_CHUNK_CAPACITY, WIRE_MTU};
use ring::digest::{Context, SHA384};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const SHA384_LEN: usize = 48;
const MAGIC_EOF_TAG: &[u8; 8] = b"EOF_SHA3";

pub struct FileVault;

impl FileVault {
    pub fn seal_file_to_stream<P: AsRef<Path>>(
        engine: &mut AeadEngine,
        input_path: P,
        output_path: P,
        _profile: StealthProfile,
    ) -> Result<u64, &'static str> {
        let input_file = File::open(&input_path).map_err(|_| "ERR_IO_OPEN_INPUT")?;
        let output_file = File::create(&output_path).map_err(|_| "ERR_IO_CREATE_OUTPUT")?;
        let mut reader = BufReader::new(input_file);
        let mut writer = BufWriter::new(output_file);
        let mut hasher = Context::new(&SHA384);
        let mut read_buffer = Zeroizing::new(vec![0u8; MAX_CHUNK_CAPACITY - 8]);
        let mut total_wire_packets: u64 = 0;
        let mut chunk_id: u64 = 0;

        loop {
            let bytes_read = reader.read(&mut read_buffer).map_err(|_| "ERR_IO_READ_STREAM")?;
            if bytes_read == 0 {
                break;
            }
            let chunk = &read_buffer[..bytes_read];
            hasher.update(chunk);

            let mut framed = Zeroizing::new(Vec::with_capacity(8 + bytes_read));
            framed.extend_from_slice(&chunk_id.to_be_bytes());
            framed.extend_from_slice(chunk);
            chunk_id += 1;

            let pkts = CovertTransport::encapsulate_stream(engine, &framed)?;
            for pkt in pkts {
                writer.write_all(&pkt).map_err(|_| "ERR_IO_WRITE_WIRE")?;
                total_wire_packets += 1;
            }
        }

        let final_digest = hasher.finish();
        let mut eof_payload = Zeroizing::new(Vec::with_capacity(MAGIC_EOF_TAG.len() + SHA384_LEN));
        eof_payload.extend_from_slice(MAGIC_EOF_TAG);
        eof_payload.extend_from_slice(final_digest.as_ref());

        let eof_pkts = CovertTransport::encapsulate_stream(engine, &eof_payload)?;
        for pkt in eof_pkts {
            writer.write_all(&pkt).map_err(|_| "ERR_IO_WRITE_EOF")?;
            total_wire_packets += 1;
        }
        writer.flush().map_err(|_| "ERR_IO_FLUSH_OUTPUT")?;
        Ok(total_wire_packets)
    }

    pub fn open_stream_to_file<P: AsRef<Path>>(
        engine: &mut AeadEngine,
        stream_path: P,
        restored_path: P,
    ) -> Result<u64, &'static str> {
        let stream_file = File::open(&stream_path).map_err(|_| "ERR_IO_OPEN_STREAM")?;
        let metadata = stream_file.metadata().map_err(|_| "ERR_IO_METADATA")?;
        if metadata.len() == 0 || metadata.len() % (WIRE_MTU as u64) != 0 {
            return Err("ERR_STREAM_ALIGNMENT_CORRUPTED");
        }

        let mut reader = BufReader::new(stream_file);
        let mut wire_buffer = [0u8; WIRE_MTU];
        let mut fragment_pool: BTreeMap<u32, Zeroizing<Vec<u8>>> = BTreeMap::new();
        let mut ordered_chunks: BTreeMap<u64, Zeroizing<Vec<u8>>> = BTreeMap::new();
        let mut expected_sha384: Option<[u8; SHA384_LEN]> = None;

        loop {
            match reader.read_exact(&mut wire_buffer) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(_) => return Err("ERR_IO_READ_WIRE_PACKET"),
            }

            let item = CovertTransport::decapsulate_single_packet(engine, &wire_buffer)?;
            let plain_chunk = match item {
                DecapsulatedItem::Chaff => continue,
                DecapsulatedItem::DataFragment { seq_idx, total_frags, payload } => {
                    fragment_pool.insert(seq_idx, payload);
                    if (fragment_pool.len() as u32) < total_frags {
                        continue;
                    }
                    let mut assembled = Zeroizing::new(Vec::new());
                    for idx in 0..total_frags {
                        let part = fragment_pool.remove(&idx).ok_or("ERR_MISSING_FRAGMENT")?;
                        assembled.extend_from_slice(&part);
                    }
                    assembled
                }
            };

            if plain_chunk.len() == MAGIC_EOF_TAG.len() + SHA384_LEN
                && &plain_chunk[..MAGIC_EOF_TAG.len()] == MAGIC_EOF_TAG
            {
                let mut digest = [0u8; SHA384_LEN];
                digest.copy_from_slice(&plain_chunk[MAGIC_EOF_TAG.len()..]);
                expected_sha384 = Some(digest);
            } else if plain_chunk.len() >= 8 {
                let mut id_bytes = [0u8; 8];
                id_bytes.copy_from_slice(&plain_chunk[..8]);
                let cid = u64::from_be_bytes(id_bytes);
                ordered_chunks.insert(cid, Zeroizing::new(plain_chunk[8..].to_vec()));
            } else {
                return Err("ERR_CORRUPTED_CHUNK_HEADER");
            }
        }

        let expected = expected_sha384.ok_or("ERR_MISSING_EOF_INTEGRITY_TAG")?;
        let mut hasher = Context::new(&SHA384);
        let mut total_bytes_restored: u64 = 0;

        for (expected_idx, (cid, chunk)) in ordered_chunks.iter().enumerate() {
            if *cid != expected_idx as u64 {
                return Err("ERR_MISSING_INTERMEDIATE_CHUNK");
            }
            hasher.update(chunk);
            total_bytes_restored += chunk.len() as u64;
        }

        let computed = hasher.finish();
        if computed.as_ref().ct_eq(&expected).unwrap_u8() != 1 {
            return Err("ERR_INTEGRITY_SHA384_MISMATCH");
        }

        if restored_path.as_ref().exists() {
            return Err("ERR_DESTINATION_EXISTS_OVERWRITE_BLOCKED");
        }
        let mut tmp_os = restored_path.as_ref().as_os_str().to_os_string();
        tmp_os.push(".hpqc_tmp");
        let tmp_path = std::path::PathBuf::from(tmp_os);
        let write_res: Result<(), &'static str> = (|| {
            let temp_output = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|_| "ERR_IO_CREATE_ATOMIC_TMP")?;
            let mut writer = BufWriter::new(temp_output);
            for (_, chunk) in ordered_chunks.iter() {
                writer.write_all(chunk).map_err(|_| "ERR_IO_WRITE_RESTORED")?;
            }
            writer.flush().map_err(|_| "ERR_IO_FLUSH_RESTORED")?;
            writer.get_ref().sync_all().map_err(|_| "ERR_IO_FSYNC_FAILED")?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        std::fs::rename(&tmp_path, &restored_path).map_err(|_| {
            let _ = std::fs::remove_file(&tmp_path);
            "ERR_IO_ATOMIC_RENAME_FAILED"
        })?;
        wire_buffer.zeroize();
        Ok(total_bytes_restored)
    }
}
