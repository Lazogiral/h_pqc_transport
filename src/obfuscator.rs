use crate::transport::WIRE_MTU;
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    hkdf::{Salt, HKDF_SHA384},
    rand::{SecureRandom, SystemRandom},
};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub const WIRE_SALT_LEN: usize = 16;
pub const OBFUSCATION_TAG_LEN: usize = 16;
pub const OBFUSCATED_INNER_MTU: usize = WIRE_MTU - WIRE_SALT_LEN - OBFUSCATION_TAG_LEN; // 992 bytes
const SECS_PER_DAY: u64 = 86_400;

struct KeyLen32;
impl ring::hkdf::KeyType for KeyLen32 {
    fn len(&self) -> usize { 32 }
}

/// Capa Anti-DPI con rotación criptográfica automática cada 24 horas (UTC Epoch Day)
pub struct WireObfuscator {
    master_cloak_seed: Zeroizing<[u8; 32]>,
}

impl WireObfuscator {
    pub fn new(master_cloak_seed: [u8; 32]) -> Self {
        Self {
            master_cloak_seed: Zeroizing::new(master_cloak_seed),
        }
    }

    fn current_utc_day() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            / SECS_PER_DAY
    }

    fn derive_ephemeral_cloak(
        &self,
        wire_salt: &[u8; WIRE_SALT_LEN],
        epoch_day: u64,
    ) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let mut salt_material = Vec::with_capacity(WIRE_SALT_LEN + 8);
        salt_material.extend_from_slice(wire_salt);
        salt_material.extend_from_slice(&epoch_day.to_be_bytes());

        let salt = Salt::new(HKDF_SHA384, &salt_material);
        let prk = salt.extract(&*self.master_cloak_seed);
        let okm = prk
            .expand(&[b"HPQC-ANTI-DPI-DAILY-CLOAK-V5".as_slice()], KeyLen32)
            .map_err(|_| "ERR_CLOAK_HKDF")?;

        let mut key = Zeroizing::new(vec![0u8; 32]);
        okm.fill(&mut key).map_err(|_| "ERR_CLOAK_FILL")?;
        Ok(key)
    }

    fn try_decrypt_with_day(
        &self,
        wire_pkt: &[u8; WIRE_MTU],
        wire_salt: &[u8; WIRE_SALT_LEN],
        epoch_day: u64,
    ) -> Result<Zeroizing<[u8; OBFUSCATED_INNER_MTU]>, &'static str> {
        let subkey = self.derive_ephemeral_cloak(wire_salt, epoch_day)?;
        let unbound = UnboundKey::new(&AES_256_GCM, &subkey).map_err(|_| "ERR_CLOAK_KEY")?;
        let cipher = LessSafeKey::new(unbound);

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&wire_salt[..12]);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let mut buffer = Zeroizing::new(wire_pkt[WIRE_SALT_LEN..].to_vec());
        let plain = cipher
            .open_in_place(nonce, Aad::from(wire_salt), &mut buffer)
            .map_err(|_| "ERR_DPI_CLOAK_REJECTED")?;

        if plain.len() != OBFUSCATED_INNER_MTU {
            return Err("ERR_CLOAK_SIZE_MISMATCH");
        }

        let mut inner = Zeroizing::new([0u8; OBFUSCATED_INNER_MTU]);
        inner.copy_from_slice(plain);
        Ok(inner)
    }

    pub fn cloak_packet(&self, plain_992: &[u8; OBFUSCATED_INNER_MTU]) -> Result<[u8; WIRE_MTU], &'static str> {
        let rng = SystemRandom::new();
        let mut wire_salt = [0u8; WIRE_SALT_LEN];
        rng.fill(&mut wire_salt).map_err(|_| "ERR_CLOAK_RNG")?;

        let today = Self::current_utc_day();
        let subkey = self.derive_ephemeral_cloak(&wire_salt, today)?;
        let unbound = UnboundKey::new(&AES_256_GCM, &subkey).map_err(|_| "ERR_CLOAK_KEY")?;
        let cipher = LessSafeKey::new(unbound);

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&wire_salt[..12]);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let mut buffer = Zeroizing::new(plain_992.to_vec());
        cipher
            .seal_in_place_append_tag(nonce, Aad::from(&wire_salt), &mut buffer)
            .map_err(|_| "ERR_CLOAK_SEAL")?;

        let mut out = [0u8; WIRE_MTU];
        out[..WIRE_SALT_LEN].copy_from_slice(&wire_salt);
        out[WIRE_SALT_LEN..].copy_from_slice(&buffer);
        Ok(out)
    }

    /// Desenmascara probando el día UTC actual y ventana de gracia de ±1 día (cruce de medianoche)
    pub fn uncloak_packet(&self, wire_pkt: &[u8; WIRE_MTU]) -> Result<Zeroizing<[u8; OBFUSCATED_INNER_MTU]>, &'static str> {
        let mut wire_salt = [0u8; WIRE_SALT_LEN];
        wire_salt.copy_from_slice(&wire_pkt[..WIRE_SALT_LEN]);

        let today = Self::current_utc_day();
        for candidate_day in [today, today.saturating_sub(1), today + 1] {
            if let Ok(inner) = self.try_decrypt_with_day(wire_pkt, &wire_salt, candidate_day) {
                return Ok(inner);
            }
        }
        Err("ERR_DPI_CLOAK_REJECTED")
    }
}