use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::hkdf::{Salt, HKDF_SHA384};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

struct Out64;
impl ring::hkdf::KeyType for Out64 { fn len(&self) -> usize { 64 } }

struct Out32;
impl ring::hkdf::KeyType for Out32 { fn len(&self) -> usize { 32 } }

const MAX_SKIP_AHEAD: u64 = 64;
const SKIPPED_SLOTS: usize = 64;
const SKIPPED_KEY_TTL: Duration = Duration::from_secs(5);

#[derive(Clone, Copy)]
struct RatchetSkippedSlot {
    active: bool,
    seq: u64,
    key: [u8; 32],
    created_at: Instant,
}

impl Zeroize for RatchetSkippedSlot {
    fn zeroize(&mut self) {
        self.active = false;
        self.seq = 0;
        self.key.zeroize();
    }
}

pub struct DestructivePacketRatchet {
    chain_key: Zeroizing<[u8; 32]>,
    step_counter: u64,
    skipped_slots: [RatchetSkippedSlot; SKIPPED_SLOTS],
}

impl Drop for DestructivePacketRatchet {
    fn drop(&mut self) {
        for slot in self.skipped_slots.iter_mut() {
            slot.zeroize();
        }
    }
}

impl DestructivePacketRatchet {
    pub fn new(initial_chain_key: [u8; 32]) -> Self {
        let now = Instant::now();
        Self {
            chain_key: Zeroizing::new(initial_chain_key),
            step_counter: 0,
            skipped_slots: [RatchetSkippedSlot {
                active: false,
                seq: 0,
                key: [0u8; 32],
                created_at: now,
            }; SKIPPED_SLOTS],
        }
    }

    /// Inicializa una sesión aislada mezclando una sal efímera de arranque (128 bits)
    /// para garantizar independencia total incluso si la semilla base se reutiliza tras un reinicio.
    pub fn new_with_boot_salt(
        initial_chain_key: [u8; 32],
        boot_nonce_16: &[u8; 16],
    ) -> Result<Self, &'static str> {
        let salt = Salt::new(HKDF_SHA384, boot_nonce_16);
        let prk = salt.extract(&initial_chain_key);
        let info = [b"HPQC-V112-RATCHET-BOOT-SALT".as_slice()];
        let okm = prk.expand(&info, Out32).map_err(|_| "ERR_RATCHET_BOOT_EXPAND")?;
        let mut derived = Zeroizing::new([0u8; 32]);
        okm.fill(&mut *derived).map_err(|_| "ERR_RATCHET_BOOT_FILL")?;
        Ok(Self::new(*derived))
    }

    pub fn purge_expired_skipped_keys(&mut self) {
        let now = Instant::now();
        for slot in self.skipped_slots.iter_mut() {
            if slot.active && now.duration_since(slot.created_at) > SKIPPED_KEY_TTL {
                slot.zeroize();
            }
        }
    }

    fn advance_and_destroy_previous(&mut self) -> Result<Zeroizing<[u8; 32]>, &'static str> {
        let salt = Salt::new(HKDF_SHA384, &self.step_counter.to_be_bytes());
        let prk = salt.extract(&*self.chain_key);
        let info = [b"HPQC-V7-DESTRUCTIVE-RATCHET".as_slice()];
        let okm = prk.expand(&info, Out64).map_err(|_| "ERR_RATCHET_EXPAND")?;
        let mut raw = Zeroizing::new([0u8; 64]);
        okm.fill(&mut *raw).map_err(|_| "ERR_RATCHET_FILL")?;
        let mut msg_key = Zeroizing::new([0u8; 32]);
        msg_key.copy_from_slice(&raw[..32]);
        self.chain_key.zeroize();
        self.chain_key.copy_from_slice(&raw[32..64]);
        self.step_counter = self.step_counter.checked_add(1).ok_or("ERR_RATCHET_OVERFLOW")?;
        Ok(msg_key)
    }

    pub fn seal_ratcheted(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, &'static str> {
        let seq = self.step_counter;
        let mk = self.advance_and_destroy_previous()?;
        let unbound = UnboundKey::new(&AES_256_GCM, &*mk).map_err(|_| "ERR_AES_KEY")?;
        let mut nonce_b = [0u8; 12];
        nonce_b[4..12].copy_from_slice(&seq.to_be_bytes());
        let mut buf = Zeroizing::new(plaintext.to_vec());
        LessSafeKey::new(unbound)
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce_b), Aad::from(&seq.to_be_bytes()), &mut *buf)
            .map_err(|_| "ERR_SEAL")?;
        let mut frame = Vec::with_capacity(8 + buf.len());
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(&buf);
        Ok(frame)
    }

    pub fn open_ratcheted(&mut self, frame: &[u8]) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        if frame.len() < 24 { return Err("ERR_FRAME_SHORT"); }
        self.purge_expired_skipped_keys();
        let seq = u64::from_be_bytes(frame[..8].try_into().map_err(|_| "ERR_RATCHET_SEQ")?);
        let mk = if seq < self.step_counter {
            let idx = self
                .skipped_slots
                .iter()
                .position(|s| s.active && s.seq == seq)
                .ok_or("ERR_RATCHET_REPLAY_OR_EXPIRED_PACKET")?;
            let out = Zeroizing::new(self.skipped_slots[idx].key);
            self.skipped_slots[idx].zeroize();
            out
        } else {
            if seq - self.step_counter > MAX_SKIP_AHEAD { return Err("ERR_RATCHET_MAX_SKIP_EXCEEDED"); }
            while self.step_counter < seq {
                let s_seq = self.step_counter;
                let mut s_mk = self.advance_and_destroy_previous()?;
                let slot_idx = (s_seq as usize) % SKIPPED_SLOTS;
                self.skipped_slots[slot_idx].zeroize();
                self.skipped_slots[slot_idx] = RatchetSkippedSlot {
                    active: true,
                    seq: s_seq,
                    key: *s_mk,
                    created_at: Instant::now(),
                };
                s_mk.zeroize();
            }
            self.advance_and_destroy_previous()?
        };
        let unbound = UnboundKey::new(&AES_256_GCM, &*mk).map_err(|_| "ERR_AES_KEY")?;
        let mut nonce_b = [0u8; 12];
        nonce_b[4..12].copy_from_slice(&seq.to_be_bytes());
        let mut buf = Zeroizing::new(frame[8..].to_vec());
        let pt = LessSafeKey::new(unbound)
            .open_in_place(Nonce::assume_unique_for_key(nonce_b), Aad::from(&seq.to_be_bytes()), &mut buf)
            .map_err(|_| "ERR_TAG_MISMATCH")?;
        Ok(Zeroizing::new(pt.to_vec()))
    }

    pub fn export_current_chain_state_for_audit(&self) -> [u8; 32] { *self.chain_key }
}
