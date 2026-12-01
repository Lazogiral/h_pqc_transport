use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::hkdf::{Salt, HKDF_SHA384};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

struct Out64;
impl ring::hkdf::KeyType for Out64 { fn len(&self) -> usize { 64 } }

const MAX_SKIP_AHEAD: u64 = 64;
const SKIPPED_KEY_TTL: Duration = Duration::from_secs(5);

pub struct DestructivePacketRatchet {
    chain_key: Zeroizing<[u8; 32]>,
    step_counter: u64,
    skipped_keys: BTreeMap<u64, (Zeroizing<[u8; 32]>, Instant)>,
}

impl DestructivePacketRatchet {
    pub fn new(initial_chain_key: [u8; 32]) -> Self {
        Self { chain_key: Zeroizing::new(initial_chain_key), step_counter: 0, skipped_keys: BTreeMap::new() }
    }
    pub fn purge_expired_skipped_keys(&mut self) {
        let now = Instant::now();
        self.skipped_keys.retain(|_, (_, ts)| now.duration_since(*ts) <= SKIPPED_KEY_TTL);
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
        LessSafeKey::new(unbound).seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce_b), Aad::from(&seq.to_be_bytes()), &mut *buf).map_err(|_| "ERR_SEAL")?;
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
            self.skipped_keys.remove(&seq).ok_or("ERR_RATCHET_REPLAY_OR_EXPIRED_PACKET")?.0
        } else {
            if seq - self.step_counter > MAX_SKIP_AHEAD { return Err("ERR_RATCHET_MAX_SKIP_EXCEEDED"); }
            while self.step_counter < seq {
                let s_seq = self.step_counter;
                let s_mk = self.advance_and_destroy_previous()?;
                if self.skipped_keys.len() >= MAX_SKIP_AHEAD as usize {
                    if let Some((&oldest, _)) = self.skipped_keys.first_key_value() { self.skipped_keys.remove(&oldest); }
                }
                self.skipped_keys.insert(s_seq, (s_mk, Instant::now()));
            }
            self.advance_and_destroy_previous()?
        };
        let unbound = UnboundKey::new(&AES_256_GCM, &*mk).map_err(|_| "ERR_AES_KEY")?;
        let mut nonce_b = [0u8; 12];
        nonce_b[4..12].copy_from_slice(&seq.to_be_bytes());
        let mut buf = Zeroizing::new(frame[8..].to_vec());
        let pt = LessSafeKey::new(unbound).open_in_place(Nonce::assume_unique_for_key(nonce_b), Aad::from(&seq.to_be_bytes()), &mut buf).map_err(|_| "ERR_TAG_MISMATCH")?;
        Ok(Zeroizing::new(pt.to_vec()))
    }
    pub fn export_current_chain_state_for_audit(&self) -> [u8; 32] { *self.chain_key }
}
