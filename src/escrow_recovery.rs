//! Custodia Dividida de Recuperación Soberana K-de-N (V17.0.0)
//! Resuelve el dilema coacción vs. pérdida de misión: el nodo purga sus claves en terreno,
//! pero el Mando Central puede reconstruir la clave de recuperación reuniendo K fragmentos.

use ring::{hkdf, hmac};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct SovereignEscrowShare {
    pub officer_id: u8,
    pub share_bytes: Zeroizing<[u8; 32]>,
    pub integrity_tag: [u8; 48],
}

/// Divide una llave maestra de recuperación de 32 bytes en N fragmentos autenticados (K-de-N sobre GF(256))
pub fn split_recovery_key_k_of_n(
    master_key: &[u8; 32],
    threshold_k: u8,
    total_n: u8,
    escrow_auth_seed: &[u8; 32],
) -> Result<Vec<SovereignEscrowShare>, &'static str> {
    if threshold_k < 2 || threshold_k > total_n || total_n > 16 {
        return Err("ERR_INVALID_ESCROW_THRESHOLD");
    }
    let mac_key = hmac::Key::new(hmac::HMAC_SHA384, escrow_auth_seed);
    let mut coeffs = vec![[0u8; 32]; threshold_k as usize];
    coeffs[0] = *master_key;

    // Coeficientes deterministas derivados de HKDF para cada grado del polinomio
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA384, b"HPQC-ESCROW-POLY-V17");
    let prk = salt.extract(master_key);
    for deg in 1..(threshold_k as usize) {
        let info: [&[u8]; 2] = [b"COEFF", &[deg as u8]];
        let okm = prk.expand(&info, hkdf::HKDF_SHA256).map_err(|_| "ERR_HKDF")?;
        okm.fill(&mut coeffs[deg]).map_err(|_| "ERR_HKDF_FILL")?;
    }

    let mut shares = Vec::with_capacity(total_n as usize);
    for x in 1..=total_n {
        let mut y = [0u8; 32];
        for byte_idx in 0..32 {
            let mut acc = 0u8;
            for deg in (0..(threshold_k as usize)).rev() {
                acc = gf256_mul(acc, x) ^ coeffs[deg][byte_idx];
            }
            y[byte_idx] = acc;
        }
        let mut auth_msg = Vec::with_capacity(33);
        auth_msg.push(x);
        auth_msg.extend_from_slice(&y);
        let tag = hmac::sign(&mac_key, &auth_msg);
        let mut tag_arr = [0u8; 48];
        tag_arr.copy_from_slice(tag.as_ref());

        shares.push(SovereignEscrowShare {
            officer_id: x,
            share_bytes: Zeroizing::new(y),
            integrity_tag: tag_arr,
        });
    }
    Ok(shares)
}

/// Reconstruye la llave maestra mediante interpolación de Lagrange en GF(256) con K fragmentos
pub fn reconstruct_recovery_key(
    shares: &[SovereignEscrowShare],
    threshold_k: u8,
    escrow_auth_seed: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    if shares.len() < threshold_k as usize {
        return Err("ERR_INSUFFICIENT_ESCROW_SHARES");
    }
    let mac_key = hmac::Key::new(hmac::HMAC_SHA384, escrow_auth_seed);
    let active = &shares[..(threshold_k as usize)];

    for s in active {
        let mut auth_msg = Vec::with_capacity(33);
        auth_msg.push(s.officer_id);
        auth_msg.extend_from_slice(&*s.share_bytes);
        hmac::verify(&mac_key, &auth_msg, &s.integrity_tag).map_err(|_| "ERR_FORGED_ESCROW_SHARE")?;
    }

    let mut recovered = Zeroizing::new([0u8; 32]);
    for i in 0..active.len() {
        let xi = active[i].officer_id;
        let mut num = 1u8;
        let mut den = 1u8;
        for j in 0..active.len() {
            if i == j { continue; }
            let xj = active[j].officer_id;
            if xi == xj { return Err("ERR_DUPLICATE_ESCROW_OFFICER"); }
            num = gf256_mul(num, xj);
            den = gf256_mul(den, xi ^ xj);
        }
        let lagrange = gf256_mul(num, gf256_inv(den));
        for b in 0..32 {
            recovered[b] ^= gf256_mul(active[i].share_bytes[b], lagrange);
        }
    }
    Ok(recovered)
}

fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 { p ^= a; }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 { a ^= 0x1B; }
        b >>= 1;
    }
    p
}

fn gf256_inv(a: u8) -> u8 {
    let mut res = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp > 0 {
        if (exp & 1) != 0 { res = gf256_mul(res, base); }
        base = gf256_mul(base, base);
        exp >>= 1;
    }
    res
}
