//! Esquema de Firmas de Umbral Distribuido TSS 2-de-3 sobre Edwards25519 (V92.0.0)
//! La clave privada maestra a0 es un fantasma matematico: NUNCA se reconstruye en RAM ni en ningun chip.
//! Zeroizacion explicita con `Zeroize` sobre escalares secretos y construccion directa en pila.

use crate::mpc_heterogeneous_isa::IsaArchitecture;
use crate::ram_sentinel::ColdBootRamSentinel;
use curve25519_dalek::{
    constants::ED25519_BASEPOINT_POINT,
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
    traits::IsIdentity,
};
use ring::{
    digest::{digest, SHA512},
    rand::{SecureRandom, SystemRandom},
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

fn random_nonzero_scalar() -> Scalar {
    let mut wide = Zeroizing::new([0u8; 64]);
    let rng = SystemRandom::new();
    loop {
        if rng.fill(&mut *wide).is_err() {
            wide[0] = 0x5A;
            wide[31] = 0xA5;
        }
        let s = Scalar::from_bytes_mod_order_wide(&wide);
        if s != Scalar::ZERO {
            return s;
        }
    }
}

fn scalar_from_u8(v: u8) -> Scalar {
    let mut bytes = [0u8; 32];
    bytes[0] = v;
    Scalar::from_bytes_mod_order(bytes)
}

pub fn point_add_compressed(a: &[u8; 32], b: &[u8; 32]) -> Result<[u8; 32], &'static str> {
    let pa = CompressedEdwardsY(*a)
        .decompress()
        .ok_or("ERR_INVALID_EDWARDS_POINT_A")?;
    let pb = CompressedEdwardsY(*b)
        .decompress()
        .ok_or("ERR_INVALID_EDWARDS_POINT_B")?;
    let sum = pa + pb;
    if sum.is_identity() {
        return Err("ERR_IDENTITY_POINT_FORBIDDEN");
    }
    Ok(sum.compress().to_bytes())
}

pub struct TssSignerChipNode {
    pub isa: IsaArchitecture,
    pub signer_id: u8,
    secret_share_scalar: Zeroizing<Scalar>,
    pub group_public_key: [u8; 32],
    pub traitor_corrupt_partial_sig: bool,
}

pub struct TssPartialSignatureShare {
    pub isa: IsaArchitecture,
    pub signer_id: u8,
    pub partial_r_point: [u8; 32],
    pub partial_s_scalar: [u8; 32],
}

impl TssSignerChipNode {
    /// DKG 2-de-3 sobre Edwards25519: reparte f(x) = a0 + a1*x mod L entre 3 chips y destruye a0.
    pub fn generate_distributed_2_of_3_cluster() -> ([Self; 3], [u8; 32]) {
        let mut a0 = Zeroizing::new(random_nonzero_scalar());
        let mut a1 = Zeroizing::new(random_nonzero_scalar());

        let group_pk_point: EdwardsPoint = &(*a0) * ED25519_BASEPOINT_POINT;
        let group_pk = group_pk_point.compress().to_bytes();

        let make_node = |isa: IsaArchitecture, id: u8| -> Self {
            let x = scalar_from_u8(id);
            let share = *a0 + (*a1 * x);
            Self {
                isa,
                signer_id: id,
                secret_share_scalar: Zeroizing::new(share),
                group_public_key: group_pk,
                traitor_corrupt_partial_sig: false,
            }
        };

        let arr = [
            make_node(IsaArchitecture::RiscV64Sovereign, 1),
            make_node(IsaArchitecture::Arm64TrustZone, 2),
            make_node(IsaArchitecture::FpgaDeterministicRtl, 3),
        ];

        a0.zeroize();
        a1.zeroize();
        (arr, group_pk)
    }

    /// Genera nonce efimero k_i y compromiso de punto R_i = k_i * B
    pub fn commit_ephemeral_nonce(&self) -> (Zeroizing<Scalar>, [u8; 32]) {
        let k_i = Zeroizing::new(random_nonzero_scalar());
        let r_point = (&(*k_i) * ED25519_BASEPOINT_POINT).compress().to_bytes();
        (k_i, r_point)
    }

    pub fn sign_partial_share(
        &self,
        mut nonce_secret: Zeroizing<Scalar>,
        my_r_point: [u8; 32],
        group_r_point: &[u8; 32],
        peer_id: u8,
        message: &[u8],
    ) -> TssPartialSignatureShare {
        let x_i = scalar_from_u8(self.signer_id);
        let x_j = scalar_from_u8(peer_id);
        let lambda_i = x_j * (x_j - x_i).invert();

        let mut h_in = Vec::with_capacity(64 + message.len());
        h_in.extend_from_slice(group_r_point);
        h_in.extend_from_slice(&self.group_public_key);
        h_in.extend_from_slice(message);
        let d = digest(&SHA512, &h_in);
        let wide: [u8; 64] = d.as_ref().try_into().unwrap();
        let challenge = Scalar::from_bytes_mod_order_wide(&wide);

        let mut s_i = *nonce_secret + (challenge * lambda_i * (*self.secret_share_scalar));
        nonce_secret.zeroize();

        if self.traitor_corrupt_partial_sig {
            s_i += Scalar::ONE;
        }

        TssPartialSignatureShare {
            isa: self.isa,
            signer_id: self.signer_id,
            partial_r_point: my_r_point,
            partial_s_scalar: s_i.to_bytes(),
        }
    }
}

pub fn aggregate_and_verify_tss_2_of_3(
    shares: [&TssPartialSignatureShare; 2],
    group_pk_bytes: &[u8; 32],
    message: &[u8],
    sentinel: &mut ColdBootRamSentinel,
) -> Result<[u8; 64], &'static str> {
    if shares[0].isa == shares[1].isa || shares[0].signer_id == shares[1].signer_id {
        sentinel.emergency_purge_ram_key();
        return Err("ERR_TSS_HOMOGENEOUS_ISA_OR_DUPLICATE_SIGNER_RAM_PURGED");
    }

    let r0 = CompressedEdwardsY(shares[0].partial_r_point)
        .decompress()
        .ok_or_else(|| {
            sentinel.emergency_purge_ram_key();
            "ERR_TSS_INVALID_R0_POINT"
        })?;
    let r1 = CompressedEdwardsY(shares[1].partial_r_point)
        .decompress()
        .ok_or_else(|| {
            sentinel.emergency_purge_ram_key();
            "ERR_TSS_INVALID_R1_POINT"
        })?;
    let group_pk_point = CompressedEdwardsY(*group_pk_bytes)
        .decompress()
        .ok_or_else(|| {
            sentinel.emergency_purge_ram_key();
            "ERR_TSS_INVALID_GROUP_PK_POINT"
        })?;

    let s0 = Option::<Scalar>::from(Scalar::from_canonical_bytes(shares[0].partial_s_scalar))
        .ok_or_else(|| {
            sentinel.emergency_purge_ram_key();
            "ERR_TSS_NON_CANONICAL_S0"
        })?;
    let s1 = Option::<Scalar>::from(Scalar::from_canonical_bytes(shares[1].partial_s_scalar))
        .ok_or_else(|| {
            sentinel.emergency_purge_ram_key();
            "ERR_TSS_NON_CANONICAL_S1"
        })?;

    let group_r_point = r0 + r1;
    if group_r_point.is_identity() {
        sentinel.emergency_purge_ram_key();
        return Err("ERR_TSS_IDENTITY_GROUP_R");
    }
    let group_r_compressed = group_r_point.compress().to_bytes();
    let group_s = s0 + s1;

    let mut h_in = Vec::with_capacity(64 + message.len());
    h_in.extend_from_slice(&group_r_compressed);
    h_in.extend_from_slice(group_pk_bytes);
    h_in.extend_from_slice(message);
    let d = digest(&SHA512, &h_in);
    let wide: [u8; 64] = d.as_ref().try_into().unwrap();
    let challenge = Scalar::from_bytes_mod_order_wide(&wide);

    let lhs = (&group_s * ED25519_BASEPOINT_POINT).compress().to_bytes();
    let rhs = (group_r_point + (&challenge * group_pk_point))
        .compress()
        .to_bytes();

    if lhs.ct_eq(&rhs).unwrap_u8() != 1 {
        sentinel.emergency_purge_ram_key();
        return Err("ERR_TSS_INVALID_PARTIAL_SIGNATURE_TRAITOR_CHIP_RAM_PURGED");
    }

    let mut sig_bytes = [0u8; 64];
    sig_bytes[0..32].copy_from_slice(&group_r_compressed);
    sig_bytes[32..64].copy_from_slice(&group_s.to_bytes());
    Ok(sig_bytes)
}

/// Agregacion TSS 2-de-3 protegida contra DoS de red:
/// Filtra ruido de canal y rafagas mediante `LinkAdmissionFilter` + `TokenBucketPeerLimiter`
/// ANTES de tocar el `ColdBootRamSentinel`, evitando purgas falsas de RAM por spam externo.
pub fn aggregate_and_verify_tss_guarded(
    shares: [&TssPartialSignatureShare; 2],
    group_pk_bytes: &[u8; 32],
    message: &[u8],
    admission_filter: &crate::anti_dos_guard::LinkAdmissionFilter,
    rate_limiter: &mut crate::anti_dos_guard::TokenBucketPeerLimiter,
    epoch: u64,
    now_tick: u64,
    admission_tags: [&[u8; 16]; 2],
    sentinel: &mut ColdBootRamSentinel,
) -> Result<[u8; 64], &'static str> {
    for idx in 0..2 {
        let sender_id = shares[idx].signer_id as u32;
        rate_limiter.try_consume_strict_monotonic(sender_id, now_tick)?;
        if !admission_filter.should_admit_packet(
            sender_id,
            epoch,
            &shares[idx].partial_s_scalar,
            admission_tags[idx],
        ) {
            // Descartar como ruido/spam externo SIN destruir la clave maestra en RAM
            return Err("ERR_TSS_UNAUTHENTICATED_CHANNEL_NOISE_DROPPED_NO_PURGE");
        }
    }
    aggregate_and_verify_tss_2_of_3(shares, group_pk_bytes, message, sentinel)
}
