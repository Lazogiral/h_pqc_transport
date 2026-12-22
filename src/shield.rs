use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    hkdf::{Salt, HKDF_SHA384},
};
use zeroize::{Zeroize, Zeroizing};

struct Out64;
impl ring::hkdf::KeyType for Out64 {
    fn len(&self) -> usize { 64 }
}

struct KeyLen32;
impl ring::hkdf::KeyType for KeyLen32 {
    fn len(&self) -> usize { 32 }
}

const REPLAY_WINDOW_SIZE: u64 = 128;
const SKIPPED_SLOTS_CAP: usize = 128;
pub const DEFAULT_HARD_PACKET_LIMIT: u64 = 1_048_576;

#[derive(Clone, Copy)]
struct FixedSkippedSlot {
    active: bool,
    seq: u64,
    key: [u8; 32],
}

impl Default for FixedSkippedSlot {
    fn default() -> Self {
        Self { active: false, seq: 0, key: [0u8; 32] }
    }
}

impl Zeroize for FixedSkippedSlot {
    fn zeroize(&mut self) {
        self.active = false;
        self.seq = 0;
        self.key.zeroize();
    }
}

pub struct AeadEngine {
    tx_chain_key: Zeroizing<[u8; 32]>,
    rx_chain_key: Zeroizing<[u8; 32]>,
    tx_sequence: u64,
    rx_next_seq: u64,
    rx_skipped_slots: [FixedSkippedSlot; SKIPPED_SLOTS_CAP],
    hard_packet_limit: u64,
}

impl Drop for AeadEngine {
    fn drop(&mut self) {
        for slot in self.rx_skipped_slots.iter_mut() {
            slot.zeroize();
        }
    }
}

impl AeadEngine {
    pub fn initialize(tx_key: Zeroizing<Vec<u8>>, rx_key: Zeroizing<Vec<u8>>) -> Self {
        let mut tx_arr = [0u8; 32];
        let mut rx_arr = [0u8; 32];
        tx_arr.copy_from_slice(&tx_key[..32]);
        rx_arr.copy_from_slice(&rx_key[..32]);
        Self {
            tx_chain_key: Zeroizing::new(tx_arr),
            rx_chain_key: Zeroizing::new(rx_arr),
            tx_sequence: 0,
            rx_next_seq: 0,
            rx_skipped_slots: [FixedSkippedSlot::default(); SKIPPED_SLOTS_CAP],
            hard_packet_limit: DEFAULT_HARD_PACKET_LIMIT,
        }
    }

    fn ratchet_step(chain_key: &[u8; 32], sequence: u64) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), &'static str> {
        let salt = Salt::new(HKDF_SHA384, &sequence.to_be_bytes());
        let prk = salt.extract(chain_key);
        let info = [b"AEAD-DESTRUCTIVE-RATCHET-V9".as_slice()];
        let okm = prk.expand(&info, Out64).map_err(|_| "ERR_HKDF_EXPAND")?;
        let mut raw = Zeroizing::new([0u8; 64]);
        okm.fill(&mut *raw).map_err(|_| "ERR_HKDF_FILL")?;
        let mut mk = Zeroizing::new([0u8; 32]);
        let mut next_ck = Zeroizing::new([0u8; 32]);
        mk.copy_from_slice(&raw[..32]);
        next_ck.copy_from_slice(&raw[32..64]);
        Ok((mk, next_ck))
    }

    fn construct_nonce(sequence: u64) -> Nonce {
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..12].copy_from_slice(&sequence.to_be_bytes());
        Nonce::assume_unique_for_key(nonce_bytes)
    }

    pub fn set_hard_packet_limit(&mut self, limit: u64) {
        self.hard_packet_limit = limit;
    }

    pub fn seal_frame(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, &'static str> {
        if self.tx_sequence >= self.hard_packet_limit {
            return Err("ERR_KEY_EPOCH_EXPIRED_REKEY_REQUIRED");
        }
        let seq = self.tx_sequence;
        let (subkey, next_ck) = Self::ratchet_step(&self.tx_chain_key, seq)?;

        self.tx_chain_key.zeroize();
        *self.tx_chain_key = *next_ck;
        self.tx_sequence = self.tx_sequence.checked_add(1).ok_or("ERR_SEQUENCE_OVERFLOW")?;

        let unbound = UnboundKey::new(&AES_256_GCM, &*subkey).map_err(|_| "ERR_KEY_INIT")?;
        let cipher = LessSafeKey::new(unbound);
        let nonce = Self::construct_nonce(seq);

        let seq_bytes = seq.to_be_bytes();
        let mut buffer = Zeroizing::new(plaintext.to_vec());
        cipher
            .seal_in_place_append_tag(nonce, Aad::from(&seq_bytes), &mut *buffer)
            .map_err(|_| "ERR_AEAD_SEAL")?;

        let mut frame = Vec::with_capacity(8 + buffer.len());
        frame.extend_from_slice(&seq_bytes);
        frame.extend_from_slice(&buffer);
        Ok(frame)
    }

    pub fn open_frame(&mut self, frame: &[u8]) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        if frame.len() < 24 {
            return Err("ERR_INVALID_FRAME_LENGTH");
        }
        let (seq_bytes, ciphertext) = frame.split_at(8);
        let seq = u64::from_be_bytes(seq_bytes.try_into().map_err(|_| "ERR_SEQ_BYTES")?);

        if seq < self.rx_next_seq {
            let slot_idx = self
                .rx_skipped_slots
                .iter()
                .position(|s| s.active && s.seq == seq)
                .ok_or("ERR_REPLAY_OR_WINDOW_EXCEEDED")?;

            let mut subkey = Zeroizing::new(self.rx_skipped_slots[slot_idx].key);
            let unbound = UnboundKey::new(&AES_256_GCM, &*subkey).map_err(|_| "ERR_KEY_INIT")?;
            let cipher = LessSafeKey::new(unbound);
            let mut buffer = Zeroizing::new(ciphertext.to_vec());
            let pt_len = cipher
                .open_in_place(Self::construct_nonce(seq), Aad::from(seq_bytes), &mut buffer)
                .map_err(|_| "ERR_AUTHENTICATION_TAG_MISMATCH")?
                .len();

            // Destruccion in-situ en el slot fijo sin mover nodos en heap
            self.rx_skipped_slots[slot_idx].zeroize();
            subkey.zeroize();
            buffer.truncate(pt_len);
            return Ok(buffer);
        }

        let delta = seq - self.rx_next_seq;
        if delta >= REPLAY_WINDOW_SIZE {
            return Err("ERR_REPLAY_OR_WINDOW_EXCEEDED");
        }

        let mut temp_ck = Zeroizing::new(*self.rx_chain_key);
        let mut new_skipped: Vec<(u64, Zeroizing<[u8; 32]>)> = Vec::with_capacity(delta as usize);
        for s in self.rx_next_seq..seq {
            let (sk, next_c) = Self::ratchet_step(&temp_ck, s)?;
            new_skipped.push((s, sk));
            *temp_ck = *next_c;
        }
        let (target_mk, final_ck) = Self::ratchet_step(&temp_ck, seq)?;

        let unbound = UnboundKey::new(&AES_256_GCM, &*target_mk).map_err(|_| "ERR_KEY_INIT")?;
        let cipher = LessSafeKey::new(unbound);
        let mut buffer = Zeroizing::new(ciphertext.to_vec());
        let pt_len = cipher
            .open_in_place(Self::construct_nonce(seq), Aad::from(seq_bytes), &mut buffer)
            .map_err(|_| "ERR_AUTHENTICATION_TAG_MISMATCH")?
            .len();

        self.rx_chain_key.zeroize();
        *self.rx_chain_key = *final_ck;
        self.rx_next_seq = seq + 1;

        for (s, mut sk) in new_skipped {
            let slot_idx = (s as usize) % SKIPPED_SLOTS_CAP;
            self.rx_skipped_slots[slot_idx].zeroize();
            self.rx_skipped_slots[slot_idx] = FixedSkippedSlot {
                active: true,
                seq: s,
                key: *sk,
            };
            sk.zeroize();
        }

        buffer.truncate(pt_len);
        Ok(buffer)
    }

    pub fn rotate_keys(&mut self, new_tx_key: Zeroizing<Vec<u8>>, new_rx_key: Zeroizing<Vec<u8>>) {
        self.tx_chain_key.zeroize();
        self.rx_chain_key.zeroize();
        self.tx_chain_key.copy_from_slice(&new_tx_key[..32]);
        self.rx_chain_key.copy_from_slice(&new_rx_key[..32]);
        self.tx_sequence = 0;
        self.rx_next_seq = 0;
        for slot in self.rx_skipped_slots.iter_mut() {
            slot.zeroize();
        }
    }

    pub fn current_tx_sequence(&self) -> u64 {
        self.tx_sequence
    }

    pub fn derive_chaining_secret(&self) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let salt = Salt::new(HKDF_SHA384, b"HPQC-EPOCH-CHAINING-SALT-V9");
        let mut combined = Zeroizing::new([0u8; 32]);
        for i in 0..32 {
            combined[i] = self.tx_chain_key[i] ^ self.rx_chain_key[i];
        }
        let prk = salt.extract(&*combined);
        let info2 = [b"EPOCH-CHAINING-SECRET".as_slice()];
        let okm = prk.expand(&info2, KeyLen32).map_err(|_| "ERR_HKDF_CHAIN")?;
        let mut secret = Zeroizing::new(vec![0u8; 32]);
        okm.fill(&mut secret).map_err(|_| "ERR_HKDF_FILL")?;
        Ok(secret)
    }

    pub fn export_tx_chain_state_for_audit(&self) -> [u8; 32] {
        *self.tx_chain_key
    }
}
