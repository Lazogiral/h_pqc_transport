//! Boveda DTN Cifrada en RAM Volatil ante Saturacion Total del Espectro RF (V27.0.0 - Punto Ciego 3)
//! Almacena ordenes tacticas cifradas con TTL estricto durante apagones de guerra electronica
//! y las transmite en rafaga al abrirse una ventana limpia, purgando la RAM al instante.

use ring::{aead, rand::{SecureRandom, SystemRandom}};
use std::collections::VecDeque;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

pub const MAX_DTN_CELLS: usize = 64;

struct SealedDtnCell {
    priority: u8,
    expires_at: Instant,
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
}

pub struct BlackoutDtnVault {
    vault_key: Zeroizing<[u8; 32]>,
    queue: VecDeque<SealedDtnCell>,
}

impl Drop for BlackoutDtnVault {
    fn drop(&mut self) {
        self.emergency_wipe_all();
    }
}

impl BlackoutDtnVault {
    pub fn new() -> Result<Self, &'static str> {
        let mut key = Zeroizing::new([0u8; 32]);
        SystemRandom::new().fill(&mut *key).map_err(|_| "ERR_RNG_DTN")?;
        Ok(Self { vault_key: key, queue: VecDeque::with_capacity(MAX_DTN_CELLS) })
    }

    pub fn enqueue_during_jamming(
        &mut self,
        priority: u8,
        ttl: Duration,
        plaintext: &[u8],
    ) -> Result<(), &'static str> {
        self.purge_expired();
        if self.queue.len() >= MAX_DTN_CELLS {
            // Desaloja la celda de menor prioridad si la cola esta llena (anti-OOM)
            if let Some(min_pos) = self.queue.iter().enumerate().min_by_key(|(_, c)| c.priority).map(|(i, _)| i) {
                if self.queue[min_pos].priority < priority {
                    if let Some(mut victim) = self.queue.remove(min_pos) {
                        victim.ciphertext.zeroize();
                    }
                } else {
                    return Err("ERR_DTN_QUEUE_FULL_LOWER_PRIORITY");
                }
            }
        }

        let mut nonce = [0u8; 12];
        SystemRandom::new().fill(&mut nonce).map_err(|_| "ERR_RNG_DTN")?;
        let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, &*self.vault_key).map_err(|_| "ERR_KEY")?;
        let key = aead::LessSafeKey::new(unbound);
        let mut buf = plaintext.to_vec();
        key.seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::from(&[priority]), &mut buf)
            .map_err(|_| "ERR_DTN_SEAL")?;

        self.queue.push_back(SealedDtnCell {
            priority,
            expires_at: Instant::now() + ttl,
            nonce,
            ciphertext: buf,
        });
        Ok(())
    }

    pub fn purge_expired(&mut self) {
        let now = Instant::now();
        self.queue.retain_mut(|cell| {
            if now >= cell.expires_at {
                cell.ciphertext.zeroize();
                false
            } else {
                true
            }
        });
    }

    /// Libera y destruye de RAM las ordenes vigentes cuando se recupera el enlace RF
    pub fn drain_when_rf_window_opens(&mut self) -> Result<Vec<Zeroizing<Vec<u8>>>, &'static str> {
        self.purge_expired();
        let mut items: Vec<SealedDtnCell> = self.queue.drain(..).collect();
        items.sort_by(|a, b| b.priority.cmp(&a.priority));

        let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, &*self.vault_key).map_err(|_| "ERR_KEY")?;
        let key = aead::LessSafeKey::new(unbound);
        let mut out = Vec::with_capacity(items.len());

        for mut cell in items {
            let pt = key
                .open_in_place(aead::Nonce::assume_unique_for_key(cell.nonce), aead::Aad::from(&[cell.priority]), &mut cell.ciphertext)
                .map_err(|_| "ERR_DTN_AUTH")?;
            out.push(Zeroizing::new(pt.to_vec()));
            cell.ciphertext.zeroize();
        }
        Ok(out)
    }

    pub fn emergency_wipe_all(&mut self) {
        while let Some(mut c) = self.queue.pop_front() {
            c.ciphertext.zeroize();
        }
        self.vault_key.zeroize();
    }
}
