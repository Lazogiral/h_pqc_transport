//! Guardia Anti-DoS y Filtro de Admision de Enlace para DTN y Quórum TSS (V96.0.0)
//! - Filtra paquetes corruptos por ruido de canal o spam externo antes de ejecutar
//!   operaciones costosas de curva eliptica o disparar purgas criticas de RAM.
//! - Token Bucket continuo de memoria fija (cero asignaciones en heap) que elimina
//!   el ataque de rafaga en frontera de ventana (boundary burst).

use ring::hmac;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const MAX_TRACKED_PEERS: usize = 16;

pub struct LinkAdmissionFilter {
    link_auth_key: Zeroizing<[u8; 32]>,
}

impl LinkAdmissionFilter {
    pub fn new(link_auth_key: [u8; 32]) -> Self {
        Self {
            link_auth_key: Zeroizing::new(link_auth_key),
        }
    }

    /// Calcula etiqueta de admision de enlace de 16 bytes sobre (sender_id || epoch || payload)
    pub fn compute_admission_tag(&self, sender_id: u32, epoch: u64, payload: &[u8]) -> [u8; 16] {
        let key = hmac::Key::new(hmac::HMAC_SHA384, &*self.link_auth_key);
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(b"HPQC-LINK-ADMISSION-V96\x00");
        ctx.update(&sender_id.to_be_bytes());
        ctx.update(&epoch.to_be_bytes());
        ctx.update(&(payload.len() as u32).to_be_bytes());
        ctx.update(payload);
        let tag = ctx.sign();
        let mut out = [0u8; 16];
        out.copy_from_slice(&tag.as_ref()[..16]);
        out
    }

    /// Verifica en tiempo constante si un paquete pertenece autenticamente a la red tactica.
    pub fn should_admit_packet(
        &self,
        sender_id: u32,
        epoch: u64,
        payload: &[u8],
        received_tag: &[u8; 16],
    ) -> bool {
        if payload.is_empty() {
            return false;
        }
        let expected = self.compute_admission_tag(sender_id, epoch, payload);
        expected.ct_eq(received_tag).unwrap_u8() == 1
    }
}

#[derive(Clone, Copy, Default)]
struct TokenBucketSlot {
    active: bool,
    peer_id: u32,
    last_tick: u64,
    /// Tokens escalados por 1000 (mili-tokens) para aritmetica entera exacta sin flotantes
    milli_tokens: u64,
}

/// Limitador Token Bucket continuo de memoria fija (cero heap, inmune a boundary bursts)
pub struct TokenBucketPeerLimiter {
    buckets: [TokenBucketSlot; MAX_TRACKED_PEERS],
    capacity_tokens: u32,
    refill_tokens_per_tick: u32,
}

impl TokenBucketPeerLimiter {
    pub const fn new(capacity_tokens: u32, refill_tokens_per_tick: u32) -> Self {
        Self {
            buckets: [TokenBucketSlot {
                active: false,
                peer_id: 0,
                last_tick: 0,
                milli_tokens: 0,
            }; MAX_TRACKED_PEERS],
            capacity_tokens,
            refill_tokens_per_tick,
        }
    }

    /// Consume 1 token para `peer_id` en el instante monotono `now_tick`, reponiendo
    /// tokens de forma continua segun `(now_tick - last_tick) * refill_tokens_per_tick`.
    pub fn try_consume(&mut self, peer_id: u32, now_tick: u64) -> Result<(), &'static str> {
        if self.capacity_tokens == 0 {
            return Err("ERR_RATE_LIMIT_ZERO_QUOTA");
        }
        let max_milli = (self.capacity_tokens as u64) * 1000;

        // 1. Buscar cubeta activa del emisor
        for slot in self.buckets.iter_mut() {
            if slot.active && slot.peer_id == peer_id {
                let elapsed = now_tick.saturating_sub(slot.last_tick);
                let added = elapsed
                    .saturating_mul(self.refill_tokens_per_tick as u64)
                    .saturating_mul(1000);
                slot.milli_tokens = slot.milli_tokens.saturating_add(added).min(max_milli);
                slot.last_tick = now_tick;

                if slot.milli_tokens < 1000 {
                    return Err("ERR_DOS_PEER_RATE_LIMIT_EXCEEDED");
                }
                slot.milli_tokens -= 1000;
                return Ok(());
            }
        }

        // 2. Asignar cubeta libre o reciclar la cubeta mas inactiva
        let mut target_idx: Option<usize> = None;
        let mut oldest_tick = u64::MAX;
        for (idx, slot) in self.buckets.iter().enumerate() {
            if !slot.active {
                target_idx = Some(idx);
                break;
            }
            if slot.last_tick < oldest_tick {
                oldest_tick = slot.last_tick;
                target_idx = Some(idx);
            }
        }

        if let Some(idx) = target_idx {
            self.buckets[idx] = TokenBucketSlot {
                active: true,
                peer_id,
                last_tick: now_tick,
                milli_tokens: max_milli.saturating_sub(1000),
            };
            return Ok(());
        }

        Err("ERR_DOS_PEER_TABLE_SATURATED")
    }
}

/// Wrapper de compatibilidad 100% con V93/V95 usando Token Bucket continuo bajo el capo
pub struct BoundedPeerRateLimiter {
    inner: TokenBucketPeerLimiter,
}

impl BoundedPeerRateLimiter {
    pub const fn new(max_packets_per_window: u32) -> Self {
        Self {
            inner: TokenBucketPeerLimiter::new(max_packets_per_window, max_packets_per_window),
        }
    }

    pub fn check_and_record(&mut self, peer_id: u32, current_window_id: u64) -> Result<(), &'static str> {
        self.inner.try_consume(peer_id, current_window_id)
    }
}

    /// Variante estricta que rechaza retrocesos de reloj (anti-time-warp) antes de evaluar cuota
    pub fn try_consume_strict_monotonic(
        &mut self,
        peer_id: u32,
        now_tick: u64,
    ) -> Result<(), &'static str> {
        for slot in self.buckets.iter() {
            if slot.active && slot.peer_id == peer_id && now_tick < slot.last_tick {
                return Err("ERR_DOS_NON_MONOTONIC_TICK_REPLAY");
            }
        }
        self.try_consume(peer_id, now_tick)
    }
