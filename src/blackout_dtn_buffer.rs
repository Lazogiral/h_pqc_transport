//! Buffer Tactico Store-and-Forward Tolerante a Apagones RF (DTN, HPQC-NEXUS V91.0.0)
//! Autentica prioridad, dominio de origen y secuencia monotona en el AAD de AES-256-GCM.

use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    rand::{SecureRandom, SystemRandom},
};
use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Eq, PartialEq)]
pub struct SealedDtnCell {
    pub priority: u8,
    pub source_domain_id: u16,
    pub cell_seq: u64,
    pub expires_at: Instant,
    pub nonce: [u8; 12],
    pub ciphertext_with_tag: Vec<u8>,
}

impl Ord for SealedDtnCell {
    fn cmp(&self, other: &Self) -> Ordering {
        self.priority
            .cmp(&other.priority)
            .then_with(|| other.cell_seq.cmp(&self.cell_seq))
    }
}

impl PartialOrd for SealedDtnCell {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub struct BlackoutDtnVault {
    vault_key: [u8; 32],
    max_cells: usize,
    next_cell_seq: u64,
    queue: BinaryHeap<SealedDtnCell>,
}

impl Drop for BlackoutDtnVault {
    fn drop(&mut self) {
        self.vault_key.zeroize();
        self.queue.clear();
    }
}

impl BlackoutDtnVault {
    pub fn new() -> Result<Self, &'static str> {
        let rng = SystemRandom::new();
        let mut key = [0u8; 32];
        rng.fill(&mut key).map_err(|_| "ERR_DTN_KEYGEN_RNG")?;
        Ok(Self::new_with_key(key, 1024))
    }

    pub fn new_with_key(vault_key: [u8; 32], max_cells: usize) -> Self {
        Self {
            vault_key,
            max_cells,
            next_cell_seq: 1,
            queue: BinaryHeap::with_capacity(max_cells),
        }
    }

    fn build_cell_aad(priority: u8, source_domain_id: u16, cell_seq: u64) -> [u8; 11] {
        let mut aad = [0u8; 11];
        aad[0] = priority;
        aad[1..3].copy_from_slice(&source_domain_id.to_be_bytes());
        aad[3..11].copy_from_slice(&cell_seq.to_be_bytes());
        aad
    }

    pub fn enqueue_during_blackout(&mut self, priority: u8, mission_order: &[u8]) -> Result<(), &'static str> {
        self.enqueue_from_domain(priority, 0x0001, Duration::from_secs(3600), mission_order)
    }

    pub fn enqueue_during_jamming(
        &mut self,
        priority: u8,
        ttl: Duration,
        mission_order: &[u8],
    ) -> Result<(), &'static str> {
        self.enqueue_from_domain(priority, 0x0001, ttl, mission_order)
    }

    pub fn enqueue_from_domain(
        &mut self,
        priority: u8,
        source_domain_id: u16,
        ttl: Duration,
        mission_order: &[u8],
    ) -> Result<(), &'static str> {
        if self.queue.len() >= self.max_cells {
            return Err("ERR_DTN_BLACKOUT_VAULT_FULL");
        }
        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; 12];
        rng.fill(&mut nonce_bytes).map_err(|_| "ERR_DTN_RNG")?;

        let cell_seq = self.next_cell_seq;
        self.next_cell_seq += 1;

        let unbound = UnboundKey::new(&AES_256_GCM, &self.vault_key).map_err(|_| "ERR_DTN_KEY")?;
        let cipher = LessSafeKey::new(unbound);
        let aad_bytes = Self::build_cell_aad(priority, source_domain_id, cell_seq);
        let mut buf = mission_order.to_vec();
        cipher
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce_bytes), Aad::from(&aad_bytes), &mut buf)
            .map_err(|_| "ERR_DTN_SEAL")?;

        self.queue.push(SealedDtnCell {
            priority,
            source_domain_id,
            cell_seq,
            expires_at: Instant::now() + ttl,
            nonce: nonce_bytes,
            ciphertext_with_tag: buf,
        });
        Ok(())
    }

    pub fn drain_highest_priority_on_reconnect(&mut self) -> Result<Option<(u8, Vec<u8>)>, &'static str> {
        let now = Instant::now();
        while let Some(cell) = self.queue.pop() {
            if now >= cell.expires_at {
                continue;
            }
            let unbound = UnboundKey::new(&AES_256_GCM, &self.vault_key).map_err(|_| "ERR_DTN_KEY")?;
            let cipher = LessSafeKey::new(unbound);
            let aad_bytes = Self::build_cell_aad(cell.priority, cell.source_domain_id, cell.cell_seq);
            let mut buf = cell.ciphertext_with_tag;
            let plain = cipher
                .open_in_place(Nonce::assume_unique_for_key(cell.nonce), Aad::from(&aad_bytes), &mut buf)
                .map_err(|_| "ERR_DTN_TAMPER_DETECTED")?;
            return Ok(Some((cell.priority, plain.to_vec())));
        }
        Ok(None)
    }

    pub fn drain_when_rf_window_opens(&mut self) -> Result<Vec<Zeroizing<Vec<u8>>>, &'static str> {
        let mut out = Vec::with_capacity(self.queue.len());
        while let Some((_, payload)) = self.drain_highest_priority_on_reconnect()? {
            out.push(Zeroizing::new(payload));
        }
        Ok(out)
    }

    pub fn pending_count(&self) -> usize {
        self.queue.len()
    }
}
