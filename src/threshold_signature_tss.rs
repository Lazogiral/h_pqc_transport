//! Firmas Distribuidas de Umbral M-de-N sobre Curva Eliptica Edwards25519 (HPQC-NEXUS V91.0.0)
//! Construccion directa en stack/array fijo [Self; 3] sin Vec en heap y borrado volatil zeroize().

use curve25519_dalek::{
    constants::ED25519_BASEPOINT_POINT,
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
};
use ring::{
    digest::{digest, SHA512},
    rand::{SecureRandom, SystemRandom},
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Zeroize)]
pub struct TssSignerChipNode {
    #[zeroize(skip)]
    pub node_id: u8,
    secret_share_scalar: Zeroizing<Scalar>,
    #[zeroize(skip)]
    pub group_public_key: [u8; 32],
}

pub struct TssPartialSignature {
    pub node_id: u8,
    pub partial_r: [u8; 32],
    pub partial_s: [u8; 32],
}

fn random_scalar() -> Zeroizing<Scalar> {
    let rng = SystemRandom::new();
    let mut wide = Zeroizing::new([0u8; 64]);
    rng.fill(&mut *wide).expect("ERR_TSS_RNG_SCALAR");
    Zeroizing::new(Scalar::from_bytes_mod_order_wide(&wide))
}

fn sha512_scalar(parts: &[&[u8]]) -> Scalar {
    let mut buf = Vec::new();
    for p in parts {
        buf.extend_from_slice(p);
    }
    let d = digest(&SHA512, &buf);
    let mut wide = [0u8; 64];
    wide.copy_from_slice(d.as_ref());
    Scalar::from_bytes_mod_order_wide(&wide)
}

pub fn point_add_compressed(p1: &[u8; 32], p2: &[u8; 32]) -> Result<[u8; 32], &'static str> {
    let pt1 = CompressedEdwardsY(*p1).decompress().ok_or("ERR_TSS_INVALID_POINT_1")?;
    let pt2 = CompressedEdwardsY(*p2).decompress().ok_or("ERR_TSS_INVALID_POINT_2")?;
    if !pt1.is_torsion_free() || !pt2.is_torsion_free() {
        return Err("ERR_TSS_TORSION_POINT");
    }
    Ok((pt1 + pt2).compress().to_bytes())
}

impl TssSignerChipNode {
    /// Genera un cluster 2-de-3 directamente en array fijo [Self; 3] sin asignaciones Vec en heap
    pub fn generate_distributed_2_of_3_cluster() -> ([Self; 3], [u8; 32]) {
        let mut a0 = random_scalar();
        let mut a1 = random_scalar();

        let group_pub_point: EdwardsPoint = ED25519_BASEPOINT_POINT * (&*a0);
        let group_pk = group_pub_point.compress().to_bytes();

        let s1 = Zeroizing::new(*a0 + *a1 * Scalar::from(1u64));
        let s2 = Zeroizing::new(*a0 + *a1 * Scalar::from(2u64));
        let s3 = Zeroizing::new(*a0 + *a1 * Scalar::from(3u64));

        a0.zeroize();
        a1.zeroize();

        (
            [
                Self { node_id: 1, secret_share_scalar: s1, group_public_key: group_pk },
                Self { node_id: 2, secret_share_scalar: s2, group_public_key: group_pk },
                Self { node_id: 3, secret_share_scalar: s3, group_public_key: group_pk },
            ],
            group_pk,
        )
    }

    pub fn generate_ephemeral_nonce_commitment(&self) -> (Zeroizing<[u8; 32]>, [u8; 32]) {
        let k_i = random_scalar();
        let r_i_point: EdwardsPoint = ED25519_BASEPOINT_POINT * (&*k_i);
        let r_bytes = r_i_point.compress().to_bytes();
        let k_bytes = Zeroizing::new(k_i.to_bytes());
        (k_bytes, r_bytes)
    }

    pub fn sign_partial_share(
        &self,
        k_i_bytes: &Zeroizing<[u8; 32]>,
        group_r: &[u8; 32],
        message: &[u8],
        signer_ids: &[u8],
    ) -> Result<TssPartialSignature, &'static str> {
        if !signer_ids.contains(&self.node_id) || signer_ids.len() < 2 {
            return Err("ERR_TSS_INVALID_QUORUM_PARTICIPANT");
        }
        let mut num = Scalar::ONE;
        let mut den = Scalar::ONE;
        let x_i = Scalar::from(self.node_id as u64);
        for &j in signer_ids {
            if j != self.node_id {
                let x_j = Scalar::from(j as u64);
                num *= x_j;
                den *= x_j - x_i;
            }
        }
        if den == Scalar::ZERO {
            return Err("ERR_TSS_DUPLICATE_SIGNER_INDEX");
        }
        let lambda_i = num * den.invert();
        let opt_k: Option<Scalar> = Scalar::from_canonical_bytes(**k_i_bytes).into();
        let k_i = opt_k.ok_or("ERR_TSS_NON_CANONICAL_NONCE")?;

        let r_i_point: EdwardsPoint = ED25519_BASEPOINT_POINT * k_i;
        let c = sha512_scalar(&[b"HPQC-TSS-ED25519-CHALLENGE-V71", group_r, &self.group_public_key, message]);
        let s_i = k_i + c * lambda_i * (*self.secret_share_scalar);

        Ok(TssPartialSignature {
            node_id: self.node_id,
            partial_r: r_i_point.compress().to_bytes(),
            partial_s: s_i.to_bytes(),
        })
    }
}

pub fn aggregate_and_verify_tss_2_of_3(
    p1: &TssPartialSignature,
    p2: &TssPartialSignature,
    group_pk: &[u8; 32],
    message: &[u8],
) -> Result<[u8; 64], &'static str> {
    if p1.node_id == p2.node_id {
        return Err("ERR_TSS_DUPLICATE_SIGNER_NODE");
    }
    let r_group = point_add_compressed(&p1.partial_r, &p2.partial_r)?;
    let opt_s1: Option<Scalar> = Scalar::from_canonical_bytes(p1.partial_s).into();
    let opt_s2: Option<Scalar> = Scalar::from_canonical_bytes(p2.partial_s).into();
    let s1 = opt_s1.ok_or("ERR_TSS_NON_CANONICAL_S1")?;
    let s2 = opt_s2.ok_or("ERR_TSS_NON_CANONICAL_S2")?;
    let s_group = (s1 + s2).to_bytes();

    let mut sig = [0u8; 64];
    sig[0..32].copy_from_slice(&r_group);
    sig[32..64].copy_from_slice(&s_group);

    if !verify_tss_group_signature(group_pk, message, &sig) {
        return Err("ERR_TSS_AGGREGATED_SIGNATURE_INVALID");
    }
    Ok(sig)
}

pub fn verify_tss_group_signature(
    group_pk: &[u8; 32],
    message: &[u8],
    sig: &[u8; 64],
) -> bool {
    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig[0..32]);
    s_bytes.copy_from_slice(&sig[32..64]);

    let Some(pt_a) = CompressedEdwardsY(*group_pk).decompress() else { return false; };
    let Some(pt_r) = CompressedEdwardsY(r_bytes).decompress() else { return false; };
    if !pt_a.is_torsion_free() || !pt_r.is_torsion_free() {
        return false;
    }
    let opt_s: Option<Scalar> = Scalar::from_canonical_bytes(s_bytes).into();
    let Some(sc_s) = opt_s else { return false; };

    let c = sha512_scalar(&[b"HPQC-TSS-ED25519-CHALLENGE-V71", &r_bytes, group_pk, message]);
    let lhs = ED25519_BASEPOINT_POINT * sc_s;
    let rhs = pt_r + (pt_a * c);
    lhs.compress().to_bytes().ct_eq(&rhs.compress().to_bytes()).unwrap_u8() == 1
}
