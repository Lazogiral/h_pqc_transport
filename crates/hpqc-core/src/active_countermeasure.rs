//! Contraofensiva Activa Interna y Blindaje V51.0.0 (#![no_std], #![deny(unsafe_code)]):
//! 1. Anti-Entropy Starvation + Bloqueo de Bucle de Reinicio (Boot-Loop Quarantine).
//! 2. Evaluacion Dual-Share Permutada contra EM Side-Channel de campo cercano.
//! 3. Quorum Algebraico Triple Anti-Clock-Glitching con emision de Honeytoken envenenado.
//! 4. Blindaje de Descriptores Air-Gap contra Rowhammer en tablas de control.

use core::hint::black_box;
use core::sync::atomic::{fence, Ordering};
use hkdf::hmac::{Hmac, Mac};
use sha2::Sha384;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

type HmacSha384 = Hmac<Sha384>;

/// 1. Escudo contra Agotamiento de Entropia y Bucles de Reinicio
#[derive(Zeroize)]
#[zeroize(drop)]
pub struct EntropyStarvationShield {
    fallback_pool: [u8; 32],
    pub consecutive_reboots: u8,
    pub max_allowed_reboots: u8,
    pub quarantined_bootloop: bool,
}

impl EntropyStarvationShield {
    pub const fn new(root_seed: [u8; 32], max_allowed_reboots: u8) -> Self {
        Self {
            fallback_pool: root_seed,
            consecutive_reboots: 0,
            max_allowed_reboots,
            quarantined_bootloop: false,
        }
    }

    pub fn register_boot_cycle(&mut self) -> Result<(), &'static str> {
        self.consecutive_reboots = self.consecutive_reboots.saturating_add(1);
        if self.consecutive_reboots > self.max_allowed_reboots || self.quarantined_bootloop {
            self.fallback_pool.zeroize();
            self.quarantined_bootloop = true;
            return Err("ERR_BOOTLOOP_INJECTION_ATTEMPT_LOCKED_AND_ZEROIZED");
        }
        Ok(())
    }

    /// Si el TRNG externo entrega ceros/repeticiones (agotamiento), mezcla con esponja interna sin panic
    pub fn harvest_resilient_entropy(
        &mut self,
        trng_sample: &[u8; 32],
        cycle_counter: u64,
    ) -> Result<[u8; 32], &'static str> {
        if self.quarantined_bootloop {
            return Err("ERR_NODE_IN_BOOTLOOP_QUARANTINE");
        }
        let mut mac = <HmacSha384 as Mac>::new_from_slice(&self.fallback_pool).unwrap();
        mac.update(trng_sample);
        mac.update(&cycle_counter.to_be_bytes());
        let digest = mac.finalize().into_bytes();

        let mut out = [0u8; 32];
        out.copy_from_slice(&digest[..32]);
        self.fallback_pool.copy_from_slice(&digest[16..48]);
        fence(Ordering::SeqCst);
        Ok(out)
    }
}

/// 2. Evaluador Dual-Share Permutado contra EM Side-Channel (s = share_a ^ share_b)
#[inline(never)]
pub fn evaluate_permuted_dual_share_em_shield(
    secret_key: &[u8; 32],
    ephemeral_mask: &[u8; 32],
    message: &[u8; 32],
    permute_order: bool,
) -> [u8; 32] {
    let mut share_a = [0u8; 32];
    let mut share_b = [0u8; 32];
    for i in 0..32 {
        share_a[i] = black_box(secret_key[i] ^ ephemeral_mask[i]);
        share_b[i] = black_box(ephemeral_mask[i]);
    }

    let mut out = [0u8; 32];
    if permute_order {
        for i in (0..32).rev() {
            let p1 = black_box(share_a[i] ^ message[i]);
            fence(Ordering::SeqCst);
            out[i] = black_box(p1 ^ share_b[i]);
        }
    } else {
        for i in 0..32 {
            let p2 = black_box(share_b[i] ^ message[i]);
            fence(Ordering::SeqCst);
            out[i] = black_box(p2 ^ share_a[i]);
        }
    }
    share_a.zeroize();
    share_b.zeroize();
    out
}

/// 3. Quorum Algebraico Triple Anti-Clock-Glitching + Contraofensiva Honeytoken
/// Discriminantes con distancia de Hamming maxima (32 bits invertidos) contra bit-flips
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlitchCountermeasureVerdict {
    AuthenticKeyReleased([u8; 32]) = 0x5A5A_A5A5,
    GlitchDetectedHoneytokenDeployed([u8; 32]) = 0xA5A5_5A5A,
}

#[inline(never)]
pub fn verify_triple_algebraic_quorum_or_poison(
    real_key: &mut [u8; 32],
    check_a_ok: bool,
    check_b_ok: bool,
    check_c_ok: bool,
    glitch_skip_simulated: bool,
) -> GlitchCountermeasureVerdict {
    const W1: u32 = 0x1357_2468;
    const W2: u32 = 0x2468_1357;
    const W3: u32 = 0x0101_0101;
    const EXPECTED_SUM: u32 = W1.wrapping_add(W2).wrapping_add(W3);

    let mut acc: u32 = 0;
    if check_a_ok && !glitch_skip_simulated {
        acc = black_box(acc.wrapping_add(W1));
    }
    fence(Ordering::SeqCst);
    if check_b_ok {
        acc = black_box(acc.wrapping_add(W2));
    }
    fence(Ordering::SeqCst);
    if check_c_ok {
        acc = black_box(acc.wrapping_add(W3));
    }
    fence(Ordering::SeqCst);

    // Doble verificacion redundante (directa e inversa) para bloquear saltos de instruccion
    let sum_forward_ok = black_box(acc) == EXPECTED_SUM;
    fence(Ordering::SeqCst);
    let sum_inverse_ok = black_box(!acc) == !EXPECTED_SUM;

    if sum_forward_ok && sum_inverse_ok {
        GlitchCountermeasureVerdict::AuthenticKeyReleased(*real_key)
    } else {
        // Contraofensiva activa: purgar la clave real y entregar un Honeytoken rastreable envenenado
        let mut honeytoken = [0u8; 32];
        for i in 0..32 {
            honeytoken[i] = real_key[i].wrapping_add(0xDE).rotate_left(3) ^ 0xAD;
        }
        real_key.zeroize();
        GlitchCountermeasureVerdict::GlitchDetectedHoneytokenDeployed(honeytoken)
    }
}

/// 4. Descriptor Air-Gap Blindado contra Rowhammer en Tablas de Control
pub struct ArmoredAirGapDescriptor {
    pub domain_id: u32,
    pub domain_id_inv: u32,
    pub page_base: u64,
    pub integrity_tag: [u8; 48],
}

impl ArmoredAirGapDescriptor {
    pub fn seal(auth_key: &[u8; 32], domain_id: u32, page_base: u64) -> Self {
        let mut mac = <HmacSha384 as Mac>::new_from_slice(auth_key).unwrap();
        mac.update(&domain_id.to_be_bytes());
        mac.update(&page_base.to_be_bytes());
        let mut tag = [0u8; 48];
        tag.copy_from_slice(&mac.finalize().into_bytes());
        Self {
            domain_id,
            domain_id_inv: !domain_id,
            page_base,
            integrity_tag: tag,
        }
    }

    pub fn verify_or_poison_chaff(&self, auth_key: &[u8; 32]) -> Result<(), [u8; 32]> {
        if (self.domain_id ^ self.domain_id_inv) != 0xFFFF_FFFF {
            return Err([0xFFu8; 32]); // Chaff de aislamiento ante Rowhammer
        }
        let expected = Self::seal(auth_key, self.domain_id, self.page_base);
        if expected.integrity_tag.ct_eq(&self.integrity_tag).unwrap_u8() != 1 {
            return Err([0xEEu8; 32]);
        }
        Ok(())
    }
}
