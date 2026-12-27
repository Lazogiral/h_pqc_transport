#![no_std]
#![deny(unsafe_code)]
pub mod entropy_health;
pub mod ffi_hsm;

use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes256Gcm, Nonce, Tag,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const CORE_MTU: usize = 1024;
pub const CORE_HEADER_LEN: usize = 12; // 4B epoch + 8B seq
pub const CORE_TAG_LEN: usize = 16;
pub const CORE_MAX_PAYLOAD: usize = CORE_MTU - CORE_HEADER_LEN - CORE_TAG_LEN; // 996B

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreSecurityError {
    BufferOverflowPrevented,
    SequenceOverflowWiped,
    ReplayWindowViolation,
    AuthenticationTagMismatch,
    FaultInjectionDetectedWiped,
    HkdfDerivationError,
    EnclaveLockedByTamper,
    EpochRollbackRejected,
}

/// Estado criptográfico aislado en memoria estática (cero Heap, cero Stack Overflow)
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct IsolatedEnclaveCore {
    epoch: u32,
    tx_root_key: [u8; 32],
    rx_root_key: [u8; 32],
    tx_seq: u64,
    rx_max_seq: u64,
    rx_window_bitmap: u128,
    tamper_lock: bool,
}

impl IsolatedEnclaveCore {
    pub fn new(epoch: u32, tx_root_key: [u8; 32], rx_root_key: [u8; 32]) -> Self {
        Self {
            epoch,
            tx_root_key,
            rx_root_key,
            tx_seq: 0,
            rx_max_seq: 0,
            rx_window_bitmap: 0,
            tamper_lock: false,
        }
    }

    /// Rotación atómica a una época estrictamente superior con borrado de llaves anteriores
    pub fn rotate_epoch(
        &mut self,
        new_epoch: u32,
        new_tx_key: [u8; 32],
        new_rx_key: [u8; 32],
    ) -> Result<(), CoreSecurityError> {
        if self.tamper_lock {
            return Err(CoreSecurityError::EnclaveLockedByTamper);
        }
        if new_epoch <= self.epoch {
            return Err(CoreSecurityError::EpochRollbackRejected);
        }
        self.tx_root_key.zeroize();
        self.rx_root_key.zeroize();
        self.epoch = new_epoch;
        self.tx_root_key = new_tx_key;
        self.rx_root_key = new_rx_key;
        self.tx_seq = 0;
        self.rx_max_seq = 0;
        self.rx_window_bitmap = 0;
        Ok(())
    }

    /// Borrado de emergencia ante detección de fallo físico, pico energético o intrusión
    pub fn emergency_wipe(&mut self) {
        self.tx_root_key.zeroize();
        self.rx_root_key.zeroize();
        self.tx_seq = u64::MAX;
        self.rx_max_seq = u64::MAX;
        self.rx_window_bitmap = 0;
        self.tamper_lock = true;
    }

    pub fn is_locked(&self) -> bool {
        self.tamper_lock
    }

    fn derive_packet_subkey(
        root_key: &[u8; 32],
        epoch: u32,
        seq: u64,
    ) -> Result<[u8; 32], CoreSecurityError> {
        let mut salt = [0u8; 12];
        salt[..4].copy_from_slice(&epoch.to_be_bytes());
        salt[4..12].copy_from_slice(&seq.to_be_bytes());

        let hk = Hkdf::<Sha384>::new(Some(&salt), root_key);
        let mut subkey = [0u8; 32];
        hk.expand(b"HPQC-NOSTD-RATCHET-V6", &mut subkey)
            .map_err(|_| CoreSecurityError::HkdfDerivationError)?;
        Ok(subkey)
    }

    /// Sellado en sitio sobre buffer estático de 1024B con protección contra desbordamiento
    pub fn seal_static_frame(
        &mut self,
        plaintext: &[u8],
        out_wire: &mut [u8; CORE_MTU],
    ) -> Result<(), CoreSecurityError> {
        if self.tamper_lock {
            return Err(CoreSecurityError::EnclaveLockedByTamper);
        }
        if plaintext.len() > CORE_MAX_PAYLOAD {
            return Err(CoreSecurityError::BufferOverflowPrevented);
        }

        let seq = self.tx_seq;
        self.tx_seq = self.tx_seq.checked_add(1).ok_or_else(|| {
            self.emergency_wipe();
            CoreSecurityError::SequenceOverflowWiped
        })?;

        let mut subkey = Self::derive_packet_subkey(&self.tx_root_key, self.epoch, seq)?;
        let cipher = Aes256Gcm::new_from_slice(&subkey)
            .map_err(|_| CoreSecurityError::HkdfDerivationError)?;
        subkey.zeroize();

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..4].copy_from_slice(&self.epoch.to_be_bytes());
        nonce_bytes[4..12].copy_from_slice(&seq.to_be_bytes());

        out_wire.fill(0);
        out_wire[..CORE_HEADER_LEN].copy_from_slice(&nonce_bytes);
        out_wire[CORE_HEADER_LEN..CORE_HEADER_LEN + plaintext.len()].copy_from_slice(plaintext);

        let tag = cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&nonce_bytes),
                &nonce_bytes,
                &mut out_wire[CORE_HEADER_LEN..CORE_HEADER_LEN + CORE_MAX_PAYLOAD],
            )
            .map_err(|_| {
                self.emergency_wipe();
                CoreSecurityError::FaultInjectionDetectedWiped
            })?;

        out_wire[CORE_MTU - CORE_TAG_LEN..].copy_from_slice(tag.as_slice());
        Ok(())
    }
    /// Apertura y verificación en tiempo constante con ventana deslizante de 128 bits
    pub fn open_static_frame<'a>(
        &mut self,
        wire_buf: &'a mut [u8; CORE_MTU],
        plain_len: usize,
    ) -> Result<&'a [u8], CoreSecurityError> {
        if self.tamper_lock {
            return Err(CoreSecurityError::EnclaveLockedByTamper);
        }
        if plain_len > CORE_MAX_PAYLOAD {
            return Err(CoreSecurityError::BufferOverflowPrevented);
        }

        let mut hdr_epoch = [0u8; 4];
        hdr_epoch.copy_from_slice(&wire_buf[..4]);
        let pkt_epoch = u32::from_be_bytes(hdr_epoch);
        if self.epoch.to_be_bytes().ct_eq(&pkt_epoch.to_be_bytes()).unwrap_u8() != 1 {
            wire_buf.zeroize();
            return Err(CoreSecurityError::AuthenticationTagMismatch);
        }

        let mut hdr_seq = [0u8; 8];
        hdr_seq.copy_from_slice(&wire_buf[4..12]);
        let seq = u64::from_be_bytes(hdr_seq);

        if !self.check_replay_window(seq) {
            wire_buf.zeroize();
            return Err(CoreSecurityError::ReplayWindowViolation);
        }

        let mut subkey = Self::derive_packet_subkey(&self.rx_root_key, self.epoch, seq)?;
        let cipher = Aes256Gcm::new_from_slice(&subkey)
            .map_err(|_| CoreSecurityError::HkdfDerivationError)?;
        subkey.zeroize();

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&wire_buf[..12]);

        let mut tag_bytes = [0u8; CORE_TAG_LEN];
        tag_bytes.copy_from_slice(&wire_buf[CORE_MTU - CORE_TAG_LEN..]);

        if cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce_bytes),
                &nonce_bytes,
                &mut wire_buf[CORE_HEADER_LEN..CORE_HEADER_LEN + CORE_MAX_PAYLOAD],
                Tag::from_slice(&tag_bytes),
            )
            .is_err()
        {
            wire_buf[CORE_HEADER_LEN..CORE_HEADER_LEN + CORE_MAX_PAYLOAD].zeroize();
            return Err(CoreSecurityError::AuthenticationTagMismatch);
        }

        self.commit_replay_window(seq);
        Ok(&wire_buf[CORE_HEADER_LEN..CORE_HEADER_LEN + plain_len])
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

pub fn sign_with_fault_shield(
    signing_key: &mut SigningKey,
    transcript: &[u8],
) -> Result<[u8; 64], CoreSecurityError> {
    let verifying_key: VerifyingKey = signing_key.verifying_key();
    let sig: Signature = signing_key.sign(transcript);
    let sig_bytes = sig.to_bytes();

    let sig_recheck = Signature::from_bytes(&sig_bytes);
    let pk_match: bool = verifying_key
        .to_bytes()
        .ct_eq(&signing_key.verifying_key().to_bytes())
        .into();

    if !pk_match || verifying_key.verify(transcript, &sig_recheck).is_err() {
        let mut zero_seed = [0u8; 32];
        *signing_key = SigningKey::from_bytes(&zero_seed);
        zero_seed.zeroize();
        return Err(CoreSecurityError::FaultInjectionDetectedWiped);
    }

    Ok(sig_bytes)
}

pub fn hash_sha384_static(data: &[u8]) -> [u8; 48] {
    let mut hasher = Sha384::new();
    hasher.update(data);
    let result = hasher.finalize();
    let mut out = [0u8; 48];
    out.copy_from_slice(&result);
    out
}

#[cfg(kani)]
mod kani_formal_proofs {
    use super::*;

    #[kani::proof]
    fn proof_no_buffer_overflow_and_tamper_lock() {
        let mut enclave = IsolatedEnclaveCore::new(kani::any(), kani::any(), kani::any());
        let mut wire = [0u8; CORE_MTU];
        let invalid_len: usize = kani::any();
        kani::assume(invalid_len > CORE_MAX_PAYLOAD);

        assert_eq!(
            enclave.open_static_frame(&mut wire, invalid_len),
            Err(CoreSecurityError::BufferOverflowPrevented)
        );

        enclave.emergency_wipe();
        assert!(enclave.is_locked());
        assert_eq!(
            enclave.seal_static_frame(&[0xAAu8; 16], &mut wire),
            Err(CoreSecurityError::EnclaveLockedByTamper)
        );
    }

    #[kani::proof]
    fn proof_replay_window_no_overflow() {
        let mut enclave = IsolatedEnclaveCore::new(1, [0x11u8; 32], [0x22u8; 32]);
        enclave.rx_max_seq = kani::any();
        enclave.rx_window_bitmap = kani::any();
        let incoming_seq: u64 = kani::any();
        let _ = enclave.check_replay_window(incoming_seq);
    }
}

#[cfg(feature = "c-abi")]
#[panic_handler]
fn enclave_panic_abort(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

pub mod pqc_kem_core;
pub mod power_masking;
pub mod ffi_guard;
pub mod hedged_entropy;
pub mod hardware_interlock;
pub mod dma_mailbox;
pub mod dual_enclave_voter;
pub mod hil_trigger;
pub mod cycle_pacer;
pub mod async_rekey_pool;
pub mod asm_constant_time;
pub mod crypto_blinding;
pub mod data_diode;
pub mod tme_ram_encryption;
pub mod photonic_canary;
pub mod dual_rail_sca_mask;
pub mod sca_black_stone;
pub mod voltage_drop_cold_boot;
pub mod silicon_subjugation;
pub mod silicon_torture_v49;
pub mod quantum_anti_oracle;
pub mod active_countermeasure;
pub mod runtime_code_integrity;
pub mod anti_suicide_governor;
pub mod ultra_frame_l2;
pub mod sram_puf_rot;
pub mod sovereign_clock_governor;
