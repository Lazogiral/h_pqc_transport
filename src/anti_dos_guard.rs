//! Guardia Anti-DoS y Filtro de Admision de Enlace para DTN y Quórum TSS (V93.0.0)
//! - Filtra paquetes corruptos por ruido de canal o spam externo antes de ejecutar
//!   operaciones costosas de curva eliptica o disparar purgas criticas de RAM.
//! - Aplica limitacion de tasa (rate-limiting) acotada por emisor para evitar inundacion DTN.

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
        ctx.update(b"HPQC-LINK-ADMISSION-V93\x00");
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
    /// Si retorna `false`, debe descartarse como ruido/spam SIN purgar el ColdBootRamSentinel.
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
struct PeerBucket {
    active: bool,
    peer_id: u32,
    window_id: u64,
    packet_count: u32,
}

/// Limitador de tasa con memoria fija (cero asignaciones en heap) para proteger colas DTN y TSS.
pub struct BoundedPeerRateLimiter {
    buckets: [PeerBucket; MAX_TRACKED_PEERS],
    max_packets_per_window: u32,
}

impl BoundedPeerRateLimiter {
    pub const fn new(max_packets_per_window: u32) -> Self {
        Self {
            buckets: [PeerBucket {
                active: false,
                peer_id: 0,
                window_id: 0,
                packet_count: 0,
            }; MAX_TRACKED_PEERS],
            max_packets_per_window,
        }
    }

    /// Evalua si `peer_id` tiene cuota disponible en `current_window_id`.
    pub fn check_and_record(&mut self, peer_id: u32, current_window_id: u64) -> Result<(), &'static str> {
        if self.max_packets_per_window == 0 {
            return Err("ERR_RATE_LIMIT_ZERO_QUOTA");
        }

        // 1. Buscar si el emisor ya tiene una cubeta activa
        for bucket in self.buckets.iter_mut() {
            if bucket.active && bucket.peer_id == peer_id {
                if bucket.window_id != current_window_id {
                    bucket.window_id = current_window_id;
                    bucket.packet_count = 1;
                    return Ok(());
                }
                if bucket.packet_count >= self.max_packets_per_window {
                    return Err("ERR_DOS_PEER_RATE_LIMIT_EXCEEDED");
                }
                bucket.packet_count += 1;
                return Ok(());
            }
        }

        // 2. Asignar una cubeta libre o reciclar una de una ventana antigua
        for bucket in self.buckets.iter_mut() {
            if !bucket.active || bucket.window_id < current_window_id {
                *bucket = PeerBucket {
                    active: true,
                    peer_id,
                    window_id: current_window_id,
                    packet_count: 1,
                };
                return Ok(());
            }
        }

        Err("ERR_DOS_PEER_TABLE_SATURATED")
    }
}
