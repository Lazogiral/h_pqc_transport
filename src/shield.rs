use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    hkdf::{Salt, HKDF_SHA384},
};
use zeroize::Zeroizing;

struct KeyLen32;
impl ring::hkdf::KeyType for KeyLen32 {
    fn len(&self) -> usize { 32 }
}

const REPLAY_WINDOW_SIZE: u64 = 128;
pub const DEFAULT_HARD_PACKET_LIMIT: u64 = 1_048_576;

pub struct AeadEngine {
    tx_root_key: Zeroizing<Vec<u8>>,
    rx_root_key: Zeroizing<Vec<u8>>,
    tx_sequence: u64,
    rx_max_seq: u64,
    rx_bitmap: u128,
    rx_initialized: bool,
    hard_packet_limit: u64,
}

impl AeadEngine {
    pub fn initialize(tx_key: Zeroizing<Vec<u8>>, rx_key: Zeroizing<Vec<u8>>) -> Self {
        Self {
            tx_root_key: tx_key,
            rx_root_key: rx_key,
            tx_sequence: 0,
            rx_max_seq: 0,
            rx_bitmap: 0,
            rx_initialized: false,
            hard_packet_limit: DEFAULT_HARD_PACKET_LIMIT,
        }
}

    fn derive_packet_key(root: &[u8], sequence: u64) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let salt = Salt::new(HKDF_SHA384, &sequence.to_be_bytes());
        let prk = salt.extract(root);
let info = [b"AEAD-SUBKEY-DERIVATION-V4".as_slice()];
        let okm = prk
            .expand(&info, KeyLen32)
            .map_err(|_| "ERR_HKDF_EXPAND")?;

        let mut packet_key = Zeroizing::new(vec![0u8; 32]);
        okm.fill(&mut packet_key).map_err(|_| "ERR_HKDF_FILL")?;
        Ok(packet_key)
    }

    fn construct_nonce(sequence: u64) -> Nonce {
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..12].copy_from_slice(&sequence.to_be_bytes());
        Nonce::assume_unique_for_key(nonce_bytes)
    }

    /// Verifica si el número de secuencia es válido dentro de la ventana deslizante de 128 paquetes
    fn check_replay_window(&self, seq: u64) -> bool {
        if !self.rx_initialized {
            return true;
        }
        if seq > self.rx_max_seq {
            return true;
        }
        let diff = self.rx_max_seq - seq;
        if diff >= REPLAY_WINDOW_SIZE {
            return false; // Demasiado antiguo (fuera de ventana)
        }
        (self.rx_bitmap & (1u128 << diff)) == 0 // Verifica si el bit ya está marcado
    }

    /// Actualiza la ventana deslizante solo DESPUÉS de validar la etiqueta GCM
    fn commit_replay_window(&mut self, seq: u64) {
        if !self.rx_initialized {
            self.rx_max_seq = seq;
            self.rx_bitmap = 1;
            self.rx_initialized = true;
            return;
        }
        if seq > self.rx_max_seq {
            let shift = seq - self.rx_max_seq;
            if shift >= REPLAY_WINDOW_SIZE {
                self.rx_bitmap = 1;
            } else {
                self.rx_bitmap = (self.rx_bitmap << shift) | 1;
            }
            self.rx_max_seq = seq;
        } else {
            let diff = self.rx_max_seq - seq;
            self.rx_bitmap |= 1u128 << diff;
        }
    }

    pub fn set_hard_packet_limit(&mut self, limit: u64) {
        self.hard_packet_limit = limit;
    }

    pub fn seal_frame(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, &'static str> {
        if self.tx_sequence >= self.hard_packet_limit {
            return Err("ERR_KEY_EPOCH_EXPIRED_REKEY_REQUIRED");
        }
        let seq = self.tx_sequence;
        self.tx_sequence = self.tx_sequence.checked_add(1).ok_or("ERR_SEQUENCE_OVERFLOW")?;

        let subkey = Self::derive_packet_key(&self.tx_root_key, seq)?;
        let unbound = UnboundKey::new(&AES_256_GCM, &subkey).map_err(|_| "ERR_KEY_INIT")?;
        let cipher = LessSafeKey::new(unbound);
        let nonce = Self::construct_nonce(seq);

        let seq_bytes = seq.to_be_bytes();
        // Zeroizing protege el plaintext en memoria heap antes de sobrescribirlo in-place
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

        if !self.check_replay_window(seq) {
            return Err("ERR_REPLAY_OR_WINDOW_EXCEEDED");
        }

        let subkey = Self::derive_packet_key(&self.rx_root_key, seq)?;
        let unbound = UnboundKey::new(&AES_256_GCM, &subkey).map_err(|_| "ERR_KEY_INIT")?;
        let cipher = LessSafeKey::new(unbound);
        let nonce = Self::construct_nonce(seq);

        let mut buffer = Zeroizing::new(ciphertext.to_vec());
        let plaintext_len = cipher
            .open_in_place(nonce, Aad::from(seq_bytes), &mut buffer)
            .map_err(|_| "ERR_AUTHENTICATION_TAG_MISMATCH")?
            .len();

        // Confirmamos en la ventana deslizante únicamente tras superar la autenticación criptográfica
        self.commit_replay_window(seq);
        buffer.truncate(plaintext_len);

        Ok(buffer)
    }
    /// Rota las llaves raíz TX/RX en caliente, reinicia contadores y purga las llaves anteriores
    pub fn rotate_keys(
        &mut self,
        new_tx_key: Zeroizing<Vec<u8>>,
        new_rx_key: Zeroizing<Vec<u8>>,
    ) {
        self.tx_root_key = new_tx_key;
        self.rx_root_key = new_rx_key;
        self.tx_sequence = 0;
        self.rx_max_seq = 0;
        self.rx_bitmap = 0;
        self.rx_initialized = false;
    }

    /// Devuelve el contador actual de paquetes transmitidos en la época vigente
    pub fn current_tx_sequence(&self) -> u64 {
        self.tx_sequence
    }

    /// Expone una huella derivada (no la llave cruda) para encadenar la siguiente época (Chaining)
    pub fn derive_chaining_secret(&self) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let salt = Salt::new(HKDF_SHA384, b"HPQC-EPOCH-CHAINING-SALT-V4");
        let mut combined = Zeroizing::new(vec![0u8; 32]);
        for i in 0..32 { combined[i] = self.tx_root_key[i] ^ self.rx_root_key[i]; }

        let prk = salt.extract(&combined);
let info2 = [b"EPOCH-CHAINING-SECRET".as_slice()];
        let okm = prk
            .expand(&info2, KeyLen32)
            .map_err(|_| "ERR_HKDF_CHAIN")?;

        let mut secret = Zeroizing::new(vec![0u8; 32]);
        okm.fill(&mut secret).map_err(|_| "ERR_HKDF_FILL")?;
        Ok(secret)
    }
}
