use crate::shield::AeadEngine;
use crate::transport::{CovertTransport, DecapsulatedItem, StealthProfile, MAX_CHUNK_CAPACITY, WIRE_MTU};
use ring::digest::{Context, SHA384};
use std::collections::BTreeMap;
use std::fs::{self, File};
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
        profile: StealthProfile,
    ) -> Result<u64, &'static str> {
        let input_file = File::open(&input_path).map_err(|_| "ERR_IO_OPEN_INPUT")?;
        let output_file = File::create(&output_path).map_err(|_| "ERR_IO_CREATE_OUTPUT")?;

        let mut reader = BufReader::new(input_file);
        let mut writer = BufWriter::new(output_file);

        let mut hasher = Context::new(&SHA384);
        let mut read_buffer = Zeroizing::new(vec![0u8; MAX_CHUNK_CAPACITY]);
        let mut total_wire_packets: u64 = 0;

        loop {
            let bytes_read = reader.read(&mut read_buffer).map_err(|_| "ERR_IO_READ_STREAM")?;
            if bytes_read == 0 {
                break;
            }

            let active_slice = &read_buffer[..bytes_read];
            hasher.update(active_slice);

            let packets = CovertTransport::encapsulate_stream(engine, active_slice)?;
            for pkt in packets {
                writer.write_all(&pkt).map_err(|_| "ERR_IO_WRITE_STREAM")?;
                total_wire_packets += 1;

                // Inyección estocástica de Chaff Jitter en almacenamiento/archivo
                let roll = CovertTransport::csprng_range(1, 100)? as u8;
                if roll <= profile.chaff_probability_pct {
                    let chaff = CovertTransport::generate_chaff_packet(engine)?;
                    writer.write_all(&chaff).map_err(|_| "ERR_IO_WRITE_CHAFF")?;
                    total_wire_packets += 1;
                }
            }

            read_buffer[..bytes_read].zeroize();
        }

        let final_digest = hasher.finish();
        let mut eof_payload = Zeroizing::new(Vec::with_capacity(MAGIC_EOF_TAG.len() + SHA384_LEN));
        eof_payload.extend_from_slice(MAGIC_EOF_TAG);
        eof_payload.extend_from_slice(final_digest.as_ref());

        let eof_packets = CovertTransport::encapsulate_stream(engine, &eof_payload)?;
        for pkt in eof_packets {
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
        let temp_output = File::create(&restored_path).map_err(|_| "ERR_IO_CREATE_RESTORED")?;
        let mut writer = BufWriter::new(temp_output);

        let mut hasher = Context::new(&SHA384);
        let mut wire_buffer = [0u8; WIRE_MTU];
        let mut total_bytes_restored: u64 = 0;
        let mut eof_verified = false;
        let mut fragment_pool: BTreeMap<u32, Zeroizing<Vec<u8>>> = BTreeMap::new();

        loop {
            match reader.read_exact(&mut wire_buffer) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(_) => {
                    let _ = fs::remove_file(&restored_path);
                    return Err("ERR_IO_READ_WIRE_PACKET");
                }
            }

            let item = match CovertTransport::decapsulate_single_packet(engine, &wire_buffer) {
                Ok(i) => i,
                Err(err) => {
                    let _ = fs::remove_file(&restored_path);
                    return Err(err);
                }
            };

            let plain_chunk = match item {
                DecapsulatedItem::Chaff => continue,
                DecapsulatedItem::DataFragment { seq_idx, total_frags, payload } => {
                    fragment_pool.insert(seq_idx, payload);
                    if (fragment_pool.len() as u32) < total_frags {
                        continue; // Esperar el resto de fragmentos del mensaje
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
                let expected_hash = &plain_chunk[MAGIC_EOF_TAG.len()..];
                let computed_digest = hasher.finish();

                // Comparación en tiempo constante (resistente a Timing Attacks)
                if computed_digest.as_ref().ct_eq(expected_hash).unwrap_u8() != 1 {
                    let _ = fs::remove_file(&restored_path);
                    return Err("ERR_INTEGRITY_SHA384_MISMATCH");
                }

                eof_verified = true;
                break;
            }

            hasher.update(&plain_chunk);
            if writer.write_all(&plain_chunk).is_err() {
                let _ = fs::remove_file(&restored_path);
                return Err("ERR_IO_WRITE_RESTORED");
            }

            total_bytes_restored += plain_chunk.len() as u64;
        }

        writer.flush().map_err(|_| "ERR_IO_FLUSH_RESTORED")?;

        if !eof_verified {
            let _ = fs::remove_file(&restored_path);
            return Err("ERR_TRUNCATED_STREAM_MISSING_EOF");
        }

        Ok(total_bytes_restored)
    }
}
