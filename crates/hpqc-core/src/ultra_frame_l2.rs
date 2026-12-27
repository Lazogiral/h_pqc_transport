//! Nexus-L2-UltraFrame: Trama Determinista de Capa 2 para Tiempo Real (#![no_std], #![deny(unsafe_code)])
//! Estructura:
//! [Dynamic Sync: 4B] [Random Salt: 8B] [Seq: 8B] [Nonce: 4B]
//! [EncLen(2B) + Ciphertext + RandomPad: 34..482B] [GCM Tag: 16B] [CRC-16: 2B] [Dynamic EOF: 4B]

use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes256Gcm, Nonce, Tag,
};
use hkdf::{
    hmac::{Hmac, Mac},
    Hkdf,
};
use sha2::Sha384;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha384 = Hmac<Sha384>;

pub const ULTRA_SYNC_LEN: usize = 4;
pub const ULTRA_SALT_LEN: usize = 8;
pub const ULTRA_SEQ_LEN: usize = 8;
pub const ULTRA_NONCE_LEN: usize = 4;
pub const ULTRA_HEADER_LEN: usize = ULTRA_SYNC_LEN + ULTRA_SALT_LEN + ULTRA_SEQ_LEN + ULTRA_NONCE_LEN; // 24B
pub const ULTRA_TAG_LEN: usize = 16;
pub const ULTRA_CRC_LEN: usize = 2;
pub const ULTRA_EOF_LEN: usize = 4;
pub const ULTRA_TRAILER_LEN: usize = ULTRA_TAG_LEN + ULTRA_CRC_LEN + ULTRA_EOF_LEN; // 22B

pub const ULTRA_MIN_INNER_BLOCK: usize = 34; // 2B EncLen + 32B min padded body
pub const ULTRA_MAX_INNER_BLOCK: usize = 482; // 2B EncLen + 480B max padded body
pub const ULTRA_MAX_PAYLOAD: usize = 480;
pub const ULTRA_MIN_WIRE_LEN: usize = ULTRA_HEADER_LEN + ULTRA_MIN_INNER_BLOCK + ULTRA_TRAILER_LEN; // 80B
pub const ULTRA_MAX_WIRE_LEN: usize = ULTRA_HEADER_LEN + ULTRA_MAX_INNER_BLOCK + ULTRA_TRAILER_LEN; // 528B

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UltraFrameError {
    InvalidFrameBounds,
    DynamicSyncMismatch,
    DynamicEofMismatch,
    HardwareCrc16Corrupted,
    ReplayWindowViolation,
    AuthenticationTagFailed,
    DecryptedLengthOutOfBounds,
    SequenceOverflowWiped,
    HkdfError,
}

/// Calcula CRC-16-CCITT (polinomio 0x1021, init 0xFFFF) idéntico a registro de desplazamiento en FPGA
pub fn compute_hw_crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Deriva el Preámbulo Dinámico (4B) y el Marcador EOF Dinámico (4B) para la época TRANSEC actual
pub fn derive_dynamic_sync_and_eof(transec_key: &[u8; 32], epoch_slot: u64) -> ([u8; 4], [u8; 4]) {
    let mut mac_sync = <HmacSha384 as Mac>::new_from_slice(transec_key).unwrap();
    mac_sync.update(b"HPQC-L2-DYNAMIC-SYNC-V114");
    mac_sync.update(&epoch_slot.to_be_bytes());
    let d_sync = mac_sync.finalize().into_bytes();

    let mut mac_eof = <HmacSha384 as Mac>::new_from_slice(transec_key).unwrap();
    mac_eof.update(b"HPQC-L2-DYNAMIC-EOF-V114");
    mac_eof.update(&epoch_slot.to_be_bytes());
    let d_eof = mac_eof.finalize().into_bytes();

    let mut sync = [0u8; 4];
    let mut eof = [0u8; 4];
    sync.copy_from_slice(&d_sync[..4]);
    eof.copy_from_slice(&d_eof[..4]);
    (sync, eof)
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct UltraFrameL2Transceiver {
    transec_key: [u8; 32],
    tx_root_key: [u8; 32],
    rx_root_key: [u8; 32],
    tx_seq: u64,
    rx_max_seq: u64,
    rx_window_bitmap: u128,
}

impl UltraFrameL2Transceiver {
    pub fn new(transec_key: [u8; 32], tx_root_key: [u8; 32], rx_root_key: [u8; 32]) -> Self {
        Self {
            transec_key,
            tx_root_key,
            rx_root_key,
            tx_seq: 1,
            rx_max_seq: 0,
            rx_window_bitmap: 0,
        }
    }

    fn derive_frame_key(
        root_key: &[u8; 32],
        salt_8: &[u8; 8],
        seq: u64,
    ) -> Result<[u8; 32], UltraFrameError> {
        let mut info_salt = [0u8; 16];
        info_salt[..8].copy_from_slice(salt_8);
        info_salt[8..16].copy_from_slice(&seq.to_be_bytes());
        let hk = Hkdf::<Sha384>::new(Some(&info_salt), root_key);
        let mut subkey = [0u8; 32];
        hk.expand(b"HPQC-ULTRA-L2-FRAME-KEY", &mut subkey)
            .map_err(|_| UltraFrameError::HkdfError)?;
        Ok(subkey)
    }

    /// Empaqueta una trama de Capa 2 con longitud variable oculta y relleno aleatorio.
    /// `random_entropy_32` aporta 8B de sal, 4B de nonce, tamaño de padding variable y ruido de relleno.
    pub fn seal_ultra_frame(
        &mut self,
        epoch_slot: u64,
        plaintext: &[u8],
        random_entropy_32: &[u8; 32],
        out_buf: &mut [u8; ULTRA_MAX_WIRE_LEN],
    ) -> Result<usize, UltraFrameError> {
        if plaintext.len() > ULTRA_MAX_PAYLOAD {
            return Err(UltraFrameError::InvalidFrameBounds);
        }

        let seq = self.tx_seq;
        self.tx_seq = self.tx_seq.checked_add(1).ok_or_else(|| {
            self.transec_key.zeroize();
            self.tx_root_key.zeroize();
            self.rx_root_key.zeroize();
            UltraFrameError::SequenceOverflowWiped
        })?;

        let (sync_4, eof_4) = derive_dynamic_sync_and_eof(&self.transec_key, epoch_slot);
        let mut salt_8 = [0u8; 8];
        salt_8.copy_from_slice(&random_entropy_32[0..8]);
        let mut nonce_tail_4 = [0u8; 4];
        nonce_tail_4.copy_from_slice(&random_entropy_32[8..12]);

        let min_needed = (2 + plaintext.len()).max(ULTRA_MIN_INNER_BLOCK);
        let max_slack = ULTRA_MAX_INNER_BLOCK - min_needed;
        let extra_pad = if max_slack > 0 {
            let r16 = u16::from_be_bytes([random_entropy_32[12], random_entropy_32[13]]) as usize;
            r16 % (max_slack + 1)
        } else {
            0
        };
        let inner_len = min_needed + extra_pad;
        let total_wire_len = ULTRA_HEADER_LEN + inner_len + ULTRA_TRAILER_LEN;

        out_buf.fill(0);
        out_buf[0..4].copy_from_slice(&sync_4);
        out_buf[4..12].copy_from_slice(&salt_8);
        out_buf[12..20].copy_from_slice(&seq.to_be_bytes());
        out_buf[20..24].copy_from_slice(&nonce_tail_4);

        for i in 0..inner_len {
            let mask_b = random_entropy_32[14 + (i % 18)].wrapping_add((i as u8).wrapping_mul(31));
            out_buf[ULTRA_HEADER_LEN + i] = mask_b;
        }
        out_buf[ULTRA_HEADER_LEN..ULTRA_HEADER_LEN + 2]
            .copy_from_slice(&(plaintext.len() as u16).to_be_bytes());
        out_buf[ULTRA_HEADER_LEN + 2..ULTRA_HEADER_LEN + 2 + plaintext.len()]
            .copy_from_slice(plaintext);

        let mut subkey = Self::derive_frame_key(&self.tx_root_key, &salt_8, seq)?;
        let cipher = Aes256Gcm::new_from_slice(&subkey).map_err(|_| UltraFrameError::HkdfError)?;
        subkey.zeroize();

        let mut gcm_nonce = [0u8; 12];
        gcm_nonce[0..8].copy_from_slice(&seq.to_be_bytes());
        gcm_nonce[8..12].copy_from_slice(&nonce_tail_4);

        let (aad_slice, body_and_tail) = out_buf.split_at_mut(ULTRA_HEADER_LEN);
        let tag = cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&gcm_nonce),
                aad_slice,
                &mut body_and_tail[..inner_len],
            )
            .map_err(|_| UltraFrameError::AuthenticationTagFailed)?;

        let tag_offset = ULTRA_HEADER_LEN + inner_len;
        out_buf[tag_offset..tag_offset + ULTRA_TAG_LEN].copy_from_slice(tag.as_slice());

        let crc_offset = tag_offset + ULTRA_TAG_LEN;
        let crc = compute_hw_crc16_ccitt(&out_buf[0..crc_offset]);
        out_buf[crc_offset..crc_offset + ULTRA_CRC_LEN].copy_from_slice(&crc.to_be_bytes());

        let eof_offset = crc_offset + ULTRA_CRC_LEN;
        out_buf[eof_offset..eof_offset + ULTRA_EOF_LEN].copy_from_slice(&eof_4);

        Ok(total_wire_len)
    }
    /// Verifica en orden estricto de hardware: Longitud -> Dynamic Sync/EOF -> CRC-16 -> Ventana Anti-Replay -> Tag GCM
    pub fn open_ultra_frame<'a>(
        &mut self,
        epoch_slot: u64,
        wire_buf: &'a mut [u8],
    ) -> Result<&'a [u8], UltraFrameError> {
        let len = wire_buf.len();
        if !(ULTRA_MIN_WIRE_LEN..=ULTRA_MAX_WIRE_LEN).contains(&len) {
            wire_buf.zeroize();
            return Err(UltraFrameError::InvalidFrameBounds);
        }

        let (exp_sync, exp_eof) = derive_dynamic_sync_and_eof(&self.transec_key, epoch_slot);
        if wire_buf[0..4].ct_eq(&exp_sync).unwrap_u8() != 1 {
            wire_buf.zeroize();
            return Err(UltraFrameError::DynamicSyncMismatch);
        }
        if wire_buf[len - ULTRA_EOF_LEN..len].ct_eq(&exp_eof).unwrap_u8() != 1 {
            wire_buf.zeroize();
            return Err(UltraFrameError::DynamicEofMismatch);
        }

        let crc_offset = len - ULTRA_EOF_LEN - ULTRA_CRC_LEN;
        let expected_crc = compute_hw_crc16_ccitt(&wire_buf[0..crc_offset]);
        let recv_crc = u16::from_be_bytes([wire_buf[crc_offset], wire_buf[crc_offset + 1]]);
        if expected_crc != recv_crc {
            wire_buf.zeroize();
            return Err(UltraFrameError::HardwareCrc16Corrupted);
        }

        let mut seq_bytes = [0u8; 8];
        seq_bytes.copy_from_slice(&wire_buf[12..20]);
        let seq = u64::from_be_bytes(seq_bytes);
        if seq == 0 || !self.check_replay_window(seq) {
            wire_buf.zeroize();
            return Err(UltraFrameError::ReplayWindowViolation);
        }

        let mut salt_8 = [0u8; 8];
        salt_8.copy_from_slice(&wire_buf[4..12]);
        let mut subkey = Self::derive_frame_key(&self.rx_root_key, &salt_8, seq)?;
        let cipher = Aes256Gcm::new_from_slice(&subkey).map_err(|_| UltraFrameError::HkdfError)?;
        subkey.zeroize();

        let mut gcm_nonce = [0u8; 12];
        gcm_nonce[0..8].copy_from_slice(&seq_bytes);
        gcm_nonce[8..12].copy_from_slice(&wire_buf[20..24]);

        let tag_offset = crc_offset - ULTRA_TAG_LEN;
        let mut tag_bytes = [0u8; ULTRA_TAG_LEN];
        tag_bytes.copy_from_slice(&wire_buf[tag_offset..tag_offset + ULTRA_TAG_LEN]);

        let mut aad = [0u8; ULTRA_HEADER_LEN];
        aad.copy_from_slice(&wire_buf[0..ULTRA_HEADER_LEN]);

        if cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&gcm_nonce),
                &aad,
                &mut wire_buf[ULTRA_HEADER_LEN..tag_offset],
                Tag::from_slice(&tag_bytes),
            )
            .is_err()
        {
            wire_buf.zeroize();
            return Err(UltraFrameError::AuthenticationTagFailed);
        }

        let inner_len = tag_offset - ULTRA_HEADER_LEN;
        let plain_len =
            u16::from_be_bytes([wire_buf[ULTRA_HEADER_LEN], wire_buf[ULTRA_HEADER_LEN + 1]]) as usize;
        if plain_len > ULTRA_MAX_PAYLOAD || 2 + plain_len > inner_len {
            wire_buf.zeroize();
            return Err(UltraFrameError::DecryptedLengthOutOfBounds);
        }

        self.commit_replay_window(seq);
        Ok(&wire_buf[ULTRA_HEADER_LEN + 2..ULTRA_HEADER_LEN + 2 + plain_len])
    }

    fn check_replay_window(&self, seq: u64) -> bool {
        if seq > self.rx_max_seq {
            return true;
        }
        let diff = self.rx_max_seq - seq;
        if diff >= 128 {
            return false;
        }
        ((self.rx_window_bitmap >> diff) & 1) == 0
    }

    fn commit_replay_window(&mut self, seq: u64) {
        if seq > self.rx_max_seq {
            let shift = seq - self.rx_max_seq;
            self.rx_window_bitmap = if shift >= 128 {
                1
            } else {
                (self.rx_window_bitmap << shift) | 1
            };
            self.rx_max_seq = seq;
        } else {
            let diff = self.rx_max_seq - seq;
            if diff < 128 {
                self.rx_window_bitmap |= 1u128 << diff;
            }
        }
    }
}
