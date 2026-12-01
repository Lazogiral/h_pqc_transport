use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::rand::{SecureRandom, SystemRandom};
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

pub fn secure_shred_file<P: AsRef<Path>>(path: P) -> Result<(), &'static str> {
    let p = path.as_ref();
    if !p.exists() { return Ok(()); }
    let len = fs::metadata(p).map_err(|_| "ERR_SHRED_META")?.len() as usize;
    if len > 0 {
        let mut f = OpenOptions::new().write(true).open(p).map_err(|_| "ERR_SHRED_OPEN")?;
        let mut buf = vec![0x00u8; len];
        for pass in 0..3u8 {
            match pass {
                0 => buf.fill(0x00),
                1 => buf.fill(0xFF),
                _ => { SystemRandom::new().fill(&mut buf).map_err(|_| "ERR_SHRED_RNG")?; }
            }
            f.seek(SeekFrom::Start(0)).map_err(|_| "ERR_SHRED_SEEK")?;
            f.write_all(&buf).map_err(|_| "ERR_SHRED_WRITE")?;
            f.sync_all().map_err(|_| "ERR_SHRED_FSYNC")?;
        }
        buf.zeroize();
    }
    fs::remove_file(p).map_err(|_| "ERR_SHRED_UNLINK")
}

pub struct BurnAfterReadingVault;

impl BurnAfterReadingVault {
    fn now_secs() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
    }
    pub fn seal_ephemeral<P: AsRef<Path>>(path: P, key: &[u8; 32], ttl_secs: u64, secret: &[u8]) -> Result<(), &'static str> {
        let exp = Self::now_secs().saturating_add(ttl_secs);
        let mut nonce = [0u8; 12];
        SystemRandom::new().fill(&mut nonce).map_err(|_| "ERR_RNG")?;
        let mut plain = Zeroizing::new(Vec::with_capacity(8 + secret.len()));
        plain.extend_from_slice(&exp.to_be_bytes());
        plain.extend_from_slice(secret);
        let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| "ERR_KEY")?;
        LessSafeKey::new(unbound).seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut *plain).map_err(|_| "ERR_SEAL")?;
        let mut blob = Vec::with_capacity(12 + plain.len());
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&plain);
        fs::write(path, &blob).map_err(|_| "ERR_WRITE")
    }
    pub fn open_and_burn<P: AsRef<Path>>(path: P, key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let data = fs::read(&path).map_err(|_| "ERR_FILE_ALREADY_BURNED_OR_MISSING")?;
        // Autodestruccion fisica de 3 pasadas inmediata (incluso si falla la descifrado o expiro)
        let _ = secure_shred_file(&path);
        if data.len() < 36 { return Err("ERR_CORRUPT_CAPSULE"); }
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&data[..12]);
        let mut buf = Zeroizing::new(data[12..].to_vec());
        let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| "ERR_KEY")?;
        let pt = LessSafeKey::new(unbound).open_in_place(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut buf).map_err(|_| "ERR_AUTH_TAG")?;
        let exp = u64::from_be_bytes(pt[..8].try_into().map_err(|_| "ERR_CAPSULE_HDR")?);
        if Self::now_secs() > exp {
            return Err("ERR_EPHEMERAL_FILE_EXPIRED_AND_SHREDDED");
        }
        Ok(Zeroizing::new(pt[8..].to_vec()))
    }
}
