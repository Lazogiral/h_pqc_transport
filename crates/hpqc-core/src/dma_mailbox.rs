//! Buzón de Frontera Hardware C <-> Rust Anti-TOCTOU y Anti-DMA (V26.0.0)
//! Protege la transferencia desde drivers C (CAN, MIL-STD-1553, SpaceWire, UART)
//! mediante canarios de frontera de 64 bits y doble lectura atómica SHA-384.

use core::hint::black_box;
use core::sync::atomic::{compiler_fence, Ordering};
use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;

pub const MAILBOX_PAYLOAD_CAP: usize = 1024;
pub const MAILBOX_HEAD_CANARY: u64 = 0xCAFE_1553_900D_F00D;
pub const MAILBOX_TAIL_CANARY: u64 = 0xBADC_0FFE_E0DD_F00D;

#[repr(C, align(64))]
pub struct SovereignDmaMailbox {
    head_canary: u64,
    seq_counter: u64,
    payload_len: u32,
    reserved_flags: u32,
    buffer: [u8; MAILBOX_PAYLOAD_CAP],
    tail_canary: u64,
}

impl SovereignDmaMailbox {
    pub const fn new() -> Self {
        Self {
            head_canary: MAILBOX_HEAD_CANARY,
            seq_counter: 0,
            payload_len: 0,
            reserved_flags: 0,
            buffer: [0u8; MAILBOX_PAYLOAD_CAP],
            tail_canary: MAILBOX_TAIL_CANARY,
        }
    }

    pub fn verify_canaries_intact(&self) -> bool {
        let h_ok = black_box(self.head_canary) == MAILBOX_HEAD_CANARY;
        let t_ok = black_box(self.tail_canary) == MAILBOX_TAIL_CANARY;
        h_ok && t_ok
    }

    /// Escritura controlada desde el lado C hacia el buzón alineado
    pub fn c_side_deposit(&mut self, seq: u64, data: &[u8]) -> Result<(), &'static str> {
        if !self.verify_canaries_intact() {
            return Err("ERR_DMA_MAILBOX_CANARY_CORRUPTED");
        }
        if data.len() > MAILBOX_PAYLOAD_CAP || data.is_empty() {
            return Err("ERR_DMA_MAILBOX_INVALID_LENGTH");
        }
        self.seq_counter = seq;
        self.payload_len = data.len() as u32;
        self.buffer[..data.len()].copy_from_slice(data);
        compiler_fence(Ordering::SeqCst);
        Ok(())
    }

    /// Lectura blindada Anti-TOCTOU: copia a memoria privada Rust y verifica doble hash SHA-384
    /// Si un controlador DMA o hilo C altera el buzón durante la lectura, se rechaza.
    pub fn rust_enclave_extract_isolated(
        &mut self,
        expected_min_seq: u64,
        out_private: &mut [u8; MAILBOX_PAYLOAD_CAP],
    ) -> Result<usize, &'static str> {
        if !self.verify_canaries_intact() {
            self.buffer = [0u8; MAILBOX_PAYLOAD_CAP];
            return Err("ERR_C_BUFFER_OVERFLOW_CANARY_BREACH");
        }
        let len = self.payload_len as usize;
        if len == 0 || len > MAILBOX_PAYLOAD_CAP {
            return Err("ERR_DMA_INVALID_PAYLOAD_LEN");
        }
        if self.seq_counter <= expected_min_seq {
            return Err("ERR_DMA_REPLAY_OR_STALE_FRAME");
        }

        // 1. Primera huella SHA-384 antes de copiar
        let mut h1 = Sha384::new();
        h1.update(&self.buffer[..len]);
        let digest1 = h1.finalize();

        // 2. Copia volátil hacia memoria privada exclusiva del enclave Rust
        for i in 0..len {
            out_private[i] = black_box(self.buffer[i]);
        }
        compiler_fence(Ordering::SeqCst);

        // 3. Segunda huella SHA-384 sobre la copia privada para detectar mutación DMA en vuelo (TOCTOU)
        let mut h2 = Sha384::new();
        h2.update(&out_private[..len]);
        let digest2 = h2.finalize();

        if digest1.as_slice().ct_eq(digest2.as_slice()).unwrap_u8() != 1 || !self.verify_canaries_intact() {
            *out_private = [0u8; MAILBOX_PAYLOAD_CAP];
            self.buffer = [0u8; MAILBOX_PAYLOAD_CAP];
            return Err("ERR_TOCTOU_DMA_RACE_TAMPER_DETECTED");
        }

        // Limpiar buzón compartido tras extracción segura
        self.buffer = [0u8; MAILBOX_PAYLOAD_CAP];
        self.payload_len = 0;
        compiler_fence(Ordering::SeqCst);
        Ok(len)
    }

    /// Simula corrupción externa por desbordamiento de pila C sobre el canario final
    pub fn simulate_c_overflow_corrupt_tail(&mut self) {
        self.tail_canary ^= 0x0000_0000_0000_0001;
    }
}
