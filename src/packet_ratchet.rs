use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::hkdf::{Salt, HKDF_SHA384};
use zeroize::{Zeroize, Zeroizing};

struct Out64;
impl ring::hkdf::KeyType for Out64 { fn len(&self) -> usize { 64 } }

pub struct DestructivePacketRatchet {
    chain_key: Zeroizing<[u8; 32]>,
    step_counter: u64,
}

impl DestructivePacketRatchet {
    pub fn new(initial_chain_key: [u8; 32]) -> Self {
        Self { chain_key: Zeroizing::new(initial_chain_key), step_counter: 0 }
    }
    fn advance_and_destroy_previous(&mut self) -> Result<Zeroizing<[u8; 32]>, &'static str> {
        let salt = Salt::new(HKDF_SHA384, &self.step_counter.to_be_bytes());
        let prk = salt.extract(&*self.chain_key);
        let info = [b"HPQC-V7-DESTRUCTIVE-RATCHET".as_slice()]; let okm = prk.expand(&info, Out64).map_err(|_| "ERR_RATCHET_EXPAND")?;
        let mut raw = Zeroizing::new([0u8; 64]);
        okm.fill(&mut *raw).map_err(|_| "ERR_RATCHET_FILL")?;
        let mut msg_key = Zeroizing::new([0u8; 32]);
        msg_key.copy_from_slice(&raw[..32]);
        // Destruir chain_key anterior sobrescribiendo con el nuevo estado irreversible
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
        let seq = u64::from_be_bytes(frame[..8].try_into().map_err(|_| "ERR_RATCHET_SEQ")?);
        if seq != self.step_counter { return Err("ERR_RATCHET_OUT_OF_SYNC"); }
        let mk = self.advance_and_destroy_previous()?;
        let unbound = UnboundKey::new(&AES_256_GCM, &*mk).map_err(|_| "ERR_AES_KEY")?;
        let mut nonce_b = [0u8; 12];
        nonce_b[4..12].copy_from_slice(&seq.to_be_bytes());
        let mut buf = Zeroizing::new(frame[8..].to_vec());
        let pt = LessSafeKey::new(unbound).open_in_place(Nonce::assume_unique_for_key(nonce_b), Aad::from(&seq.to_be_bytes()), &mut buf).map_err(|_| "ERR_TAG_MISMATCH")?;
        Ok(Zeroizing::new(pt.to_vec()))
    }
    pub fn export_current_chain_state_for_audit(&self) -> [u8; 32] {
        *self.chain_key
    }
}
