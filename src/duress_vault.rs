use argon2::{Algorithm, Argon2, Params, Version};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::num::NonZeroU32;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

const SLOT_CAPACITY: usize = 4096;
const DURESS_PBKDF2_ITERATIONS: u32 = 65_000;

pub enum DuressUnlockOutcome {
    OperationalSecret(Zeroizing<Vec<u8>>),
    DuressDecoyTriggered(Zeroizing<Vec<u8>>),
}

pub struct DualSlotDuressVault;

impl DualSlotDuressVault {
    /// Cascada Hibrida por ranura: Argon2id (32 MiB) -> PBKDF2-HMAC-SHA384 (NIST SP 800-132)
    fn derive_slot_key(password: &[u8], salt: &[u8; 16], domain: &[u8]) -> Result<Zeroizing<[u8; 32]>, &'static str> {
        let params = Params::new(32_768, 3, 2, Some(32)).map_err(|_| "ERR_ARGON2_PARAMS")?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut full_salt = [0u8; 32];
        full_salt[..16].copy_from_slice(salt);
        full_salt[16..].copy_from_slice(&domain[..16]);

        let mut argon_out = Zeroizing::new([0u8; 32]);
        argon2
            .hash_password_into(password, &full_salt, &mut *argon_out)
            .map_err(|_| "ERR_ARGON2_HASH")?;

        let mut key = Zeroizing::new([0u8; 32]);
        let iters = NonZeroU32::new(DURESS_PBKDF2_ITERATIONS).ok_or("ERR_PBKDF2_ITERS")?;
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA384,
            iters,
            &full_salt,
            &*argon_out,
            &mut *key,
        );
        Ok(key)
    }

    fn seal_fixed_slot(key: &[u8; 32], nonce_bytes: &[u8; 12], secret: &[u8]) -> Result<Vec<u8>, &'static str> {
        if secret.len() > SLOT_CAPACITY - 32 { return Err("ERR_SECRET_TOO_LARGE"); }
        let mut plain = Zeroizing::new(vec![0u8; SLOT_CAPACITY - 16]);
        plain[..4].copy_from_slice(&(secret.len() as u32).to_be_bytes());
        plain[4..4 + secret.len()].copy_from_slice(secret);
        let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| "ERR_AES_KEY")?;
        let cipher = LessSafeKey::new(unbound);
        cipher.seal_in_place_append_tag(Nonce::assume_unique_for_key(*nonce_bytes), Aad::empty(), &mut *plain).map_err(|_| "ERR_AES_SEAL")?;
        Ok(plain.to_vec())
    }

    fn open_fixed_slot(key: &[u8; 32], nonce_bytes: &[u8; 12], slot_ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let mut buf = Zeroizing::new(slot_ct.to_vec());
        let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| "ERR_AES_KEY")?;
        let cipher = LessSafeKey::new(unbound);
        let pt = cipher.open_in_place(Nonce::assume_unique_for_key(*nonce_bytes), Aad::empty(), &mut buf).map_err(|_| "ERR_INVALID_PASSWORD")?;
        let len = u32::from_be_bytes(pt[..4].try_into().map_err(|_| "ERR_SLOT_HDR")?) as usize;
        if len > pt.len() - 4 { return Err("ERR_CORRUPT_SLOT_LEN"); }
        Ok(Zeroizing::new(pt[4..4 + len].to_vec()))
    }

    pub fn create_vault<P: AsRef<Path>>(path: P, real_pw: &[u8], real_secret: &[u8], duress_pw: &[u8], decoy_secret: &[u8]) -> Result<(), &'static str> {
        let rng = SystemRandom::new();
        let mut salt = [0u8; 16];
        let mut n1 = [0u8; 12];
        let mut n2 = [0u8; 12];
        rng.fill(&mut salt).map_err(|_| "ERR_RNG")?;
        rng.fill(&mut n1).map_err(|_| "ERR_RNG")?;
        rng.fill(&mut n2).map_err(|_| "ERR_RNG")?;
        let k_real = Self::derive_slot_key(real_pw, &salt, b"HPQC-REAL-SLOT01")?;
        let k_duress = Self::derive_slot_key(duress_pw, &salt, b"HPQC-DURESS-SL02")?;
        let s1 = Self::seal_fixed_slot(&k_real, &n1, real_secret)?;
        let s2 = Self::seal_fixed_slot(&k_duress, &n2, decoy_secret)?;
        let mut file_blob = Vec::with_capacity(40 + SLOT_CAPACITY * 2);
        file_blob.extend_from_slice(&salt);
        file_blob.extend_from_slice(&n1);
        file_blob.extend_from_slice(&n2);
        file_blob.extend_from_slice(&s1);
        file_blob.extend_from_slice(&s2);
        fs::write(path, &file_blob).map_err(|_| "ERR_VAULT_WRITE")
    }

    pub fn unlock_vault<P: AsRef<Path>>(path: P, candidate_pw: &[u8]) -> Result<DuressUnlockOutcome, &'static str> {
        let data = fs::read(&path).map_err(|_| "ERR_VAULT_READ")?;
        if data.len() != 40 + SLOT_CAPACITY * 2 { return Err("ERR_VAULT_FORMAT"); }
        let mut salt = [0u8; 16]; salt.copy_from_slice(&data[0..16]);
        let mut n1 = [0u8; 12]; n1.copy_from_slice(&data[16..28]);
        let mut n2 = [0u8; 12]; n2.copy_from_slice(&data[28..40]);
        let s1 = &data[40..40 + SLOT_CAPACITY];
        let s2 = &data[40 + SLOT_CAPACITY..];

        let k_real = Self::derive_slot_key(candidate_pw, &salt, b"HPQC-REAL-SLOT01")?;
        if let Ok(secret) = Self::open_fixed_slot(&k_real, &n1, s1) {
            return Ok(DuressUnlockOutcome::OperationalSecret(secret));
        }

        let k_duress = Self::derive_slot_key(candidate_pw, &salt, b"HPQC-DURESS-SL02")?;
        if let Ok(decoy) = Self::open_fixed_slot(&k_duress, &n2, s2) {
            if let Ok(mut f) = OpenOptions::new().write(true).open(&path) {
                let mut wipe_buf = vec![0x00u8; SLOT_CAPACITY];
                let _ = f.seek(SeekFrom::Start(40));
                let _ = f.write_all(&wipe_buf);
                let _ = f.sync_all();
                let _ = SystemRandom::new().fill(&mut wipe_buf);
                let _ = f.seek(SeekFrom::Start(40));
                let _ = f.write_all(&wipe_buf);
                let _ = f.sync_all();
                wipe_buf.zeroize();
            }
            return Ok(DuressUnlockOutcome::DuressDecoyTriggered(decoy));
        }
        Err("ERR_ACCESS_DENIED")
    }
}
