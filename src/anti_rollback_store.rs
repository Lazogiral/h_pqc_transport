//! Almacén Persistente Atómico Anti-Rollback (HMAC-SHA384 + fsync)
//! Impide la reproducción de órdenes tácticas o listas CRL tras el reinicio de un nodo.

use ring::hmac;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

pub struct AntiRollbackStore {
    file_path: String,
    mac_key: hmac::Key,
    pub last_crl_version: u64,
    pub last_command_seq: u64,
}

impl AntiRollbackStore {
    pub fn open_or_create(path: &str, sealing_seed: &[u8; 32]) -> Result<Self, &'static str> {
        let mac_key = hmac::Key::new(hmac::HMAC_SHA384, sealing_seed);
        if Path::new(path).exists() {
            let data = fs::read(path).map_err(|_| "ERR_ROLLBACK_STORE_READ")?;
            if data.len() != 64 {
                return Err("ERR_ROLLBACK_STORE_CORRUPT_SIZE");
            }
            let (body, tag) = data.split_at(16);
            hmac::verify(&mac_key, body, tag).map_err(|_| "ERR_ROLLBACK_STORE_TAMPERED")?;
            let last_crl_version = u64::from_be_bytes(body[0..8].try_into().unwrap());
            let last_command_seq = u64::from_be_bytes(body[8..16].try_into().unwrap());
            Ok(Self {
                file_path: path.to_string(),
                mac_key,
                last_crl_version,
                last_command_seq,
            })
        } else {
            let store = Self {
                file_path: path.to_string(),
                mac_key,
                last_crl_version: 0,
                last_command_seq: 0,
            };
            store.commit_to_disk()?;
            Ok(store)
        }
    }

    fn commit_to_disk(&self) -> Result<(), &'static str> {
        let mut body = [0u8; 16];
        body[0..8].copy_from_slice(&self.last_crl_version.to_be_bytes());
        body[8..16].copy_from_slice(&self.last_command_seq.to_be_bytes());
        let tag = hmac::sign(&self.mac_key, &body);

        let mut blob = Vec::with_capacity(64);
        blob.extend_from_slice(&body);
        blob.extend_from_slice(tag.as_ref());

        let tmp_path = format!("{}.tmp", self.file_path);
        let mut f = File::create(&tmp_path).map_err(|_| "ERR_ROLLBACK_TMP_CREATE")?;
        f.write_all(&blob).map_err(|_| "ERR_ROLLBACK_TMP_WRITE")?;
        f.sync_all().map_err(|_| "ERR_ROLLBACK_FSYNC")?;
        fs::rename(&tmp_path, &self.file_path).map_err(|_| "ERR_ROLLBACK_RENAME")?;
        Ok(())
    }

    pub fn advance_command_seq(&mut self, new_seq: u64) -> Result<(), &'static str> {
        if new_seq <= self.last_command_seq {
            return Err("ERR_PERSISTENT_COMMAND_REPLAY_BLOCKED");
        }
        self.last_command_seq = new_seq;
        self.commit_to_disk()
    }

    pub fn advance_crl_version(&mut self, new_ver: u64) -> Result<(), &'static str> {
        if new_ver <= self.last_crl_version {
            return Err("ERR_PERSISTENT_CRL_ROLLBACK_BLOCKED");
        }
        self.last_crl_version = new_ver;
        self.commit_to_disk()
    }
}
