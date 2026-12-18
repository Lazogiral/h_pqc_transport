//! Firmas Distribuidas de Umbral M-de-N sobre Curva Eliptica Edwards25519 (HPQC-NEXUS V91.0.0)
//! Construccion directa en stack/array fijo [Self; 3] sin Vec en heap y borrado volátil zeroize().

use curve25519_dalek::{
    constants::ED25519_BASEPOINT_POINT,
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
};
use ring::{
    digest::{digest, SHA384, SHA512},
    rand::{SecureRandom, SystemRandom},
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Zeroize)]
pub struct TssKeyShareNode {
    #[zeroize(skip)]
    pub node_index: u8,
    secret_share_scalar: Zeroizing<Scalar>,
    #[zeroize(skip)]
    pub group_public_key: [u8; 32],
}

pub struct TssPartialSignature {
    pub node_index: u8,
    pub partial_r_point: [u8; 32],
    pub partial_s_scalar: [u8; 32],
}

pub struct ThresholdSignature {
    pub combined_r: [u8; 32],
    pub combined_s: [u8; 32],
}

fn random_scalar() -> Result<Zeroizing<Scalar>, &'static str> {
    let rng = SystemRandom::new();
    let mut wide = Zeroizing::new([0u8; 64]);
    rng.fill(&mut *wide).map_err(|_| "ERR_TSS_RNG_SCALAR")?;
    Ok(Zeroizing::new(Scalar::from_bytes_mod_order_wide(&wide)))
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

impl TssKeyShareNode {
    /// Genera un cluster 2-de-3 directamente en array fijo [Self; 3] sin asignaciones Vec en heap
    pub fn generate_distributed_2_of_3_cluster() -> Result<[Self; 3], &'static str> {
        let mut a0 = random_scalar()?;
        let mut a1 = random_scalar()?;

        let group_pub_point: EdwardsPoint = ED25519_BASEPOINT_POINT * (&*a0);
        let group_pk = group_pub_point.compress().to_bytes();

        let s1 = Zeroizing::new(*a0 + *a1 * Scalar::from(1u64));
        let s2 = Zeroizing::new(*a0 + *a1 * Scalar::from(2u64));
        let s3 = Zeroizing::new(*a0 + *a1 * Scalar::from(3u64));

        // Borrado explicito con barrera zeroize sobre los coeficientes del polinomio
        a0.zeroize();
        a1.zeroize();

        Ok([
            Self { node_index: 1, secret_share_scalar: s1, group_public_key: group_pk },
            Self { node_index: 2, secret_share_scalar: s2, group_public_key: group_pk },
            Self { node_index: 3, secret_share_scalar: s3, group_public_key: group_pk },
        ])
    }

    pub fn produce_partial_signature(
        &self,
        mission_order: &[u8],
        signer_indices: &[u8],
    ) -> Result<(TssPartialSignature, Zeroizing<Scalar>), &'static str> {
        if !signer_indices.contains(&self.node_index) || signer_indices.len() < 2 {
            return Err("ERR_TSS_INVALID_QUORUM_PARTICIPANT");
        }
        let k_i = random_scalar()?;
        let r_i_point: EdwardsPoint = ED25519_BASEPOINT_POINT * (&*k_i);
        let partial_r = r_i_point.compress().to_bytes();
        Ok((
            TssPartialSignature {
                node_index: self.node_index,
                partial_r_point: partial_r,
                partial_s_scalar: [0u8; 32],
            },
            k_i,
        ))
    }

    pub fn finalize_partial_s(
        &self,
        partial: &mut TssPartialSignature,
        k_i: Zeroizing<Scalar>,
        group_r_point: &[u8; 32],
        mission_order: &[u8],
        signer_indices: &[u8],
    ) -> Result<(), &'static str> {
        let mut num = Scalar::ONE;
        let mut den = Scalar::ONE;
        let x_i = Scalar::from(self.node_index as u64);
        for &j in signer_indices {
            if j != self.node_index {
                let x_j = Scalar::from(j as u64);
                num *= x_j;
                den *= x_j - x_i;
            }
        }
        if den == Scalar::ZERO {
            return Err("ERR_TSS_DUPLICATE_SIGNER_INDEX");
        }
        let lambda_i = num * den.invert();
        let c = sha512_scalar(&[b"HPQC-TSS-ED25519-CHALLENGE-V71", group_r_point, &self.group_public_key, mission_order]);

        let s_i = *k_i + c * lambda_i * (*self.secret_share_scalar);
        partial.partial_s_scalar = s_i.to_bytes();
        Ok(())
    }

    pub fn aggregate_quorum_signatures(
        partials: &[TssPartialSignature],
        group_pk: &[u8; 32],
        mission_order: &[u8],
    ) -> Result<ThresholdSignature, &'static str> {
        if partials.len() < 2 {
            return Err("ERR_TSS_QUORUM_INSUFFICIENT");
        }
        let mut r_sum = EdwardsPoint::default();
        let mut s_sum = Scalar::ZERO;
        let mut seen = Vec::with_capacity(partials.len());

        for p in partials {
            if seen.contains(&p.node_index) {
                return Err("ERR_TSS_REPLAYED_PARTIAL_SHARE");
            }
            seen.push(p.node_index);

            let comp_r = CompressedEdwardsY(p.partial_r_point);
            let pt_r = comp_r.decompress().ok_or("ERR_TSS_INVALID_R_POINT")?;
            if !pt_r.is_torsion_free() {
                return Err("ERR_TSS_NON_PRIME_ORDER_R_POINT");
            }
            r_sum += pt_r;

            let opt_s: Option<Scalar> = Scalar::from_canonical_bytes(p.partial_s_scalar).into();
            let sc_s = opt_s.ok_or("ERR_TSS_NON_CANONICAL_SCALAR")?;
            s_sum += sc_s;
        }

        let sig = ThresholdSignature {
            combined_r: r_sum.compress().to_bytes(),
            combined_s: s_sum.to_bytes(),
        };
        if !Self::verify_threshold_signature(group_pk, mission_order, &sig) {
            return Err("ERR_TSS_AGGREGATED_SIGNATURE_INVALID");
        }
        Ok(sig)
    }

    pub fn verify_threshold_signature(
        group_pk: &[u8; 32],
        mission_order: &[u8],
        sig: &ThresholdSignature,
    ) -> bool {
        let Some(pt_a) = CompressedEdwardsY(*group_pk).decompress() else { return false; };
        let Some(pt_r) = CompressedEdwardsY(sig.combined_r).decompress() else { return false; };
        if !pt_a.is_torsion_free() || !pt_r.is_torsion_free() {
            return false;
        }
        let opt_s: Option<Scalar> = Scalar::from_canonical_bytes(sig.combined_s).into();
        let Some(sc_s) = opt_s else { return false; };

        let c = sha512_scalar(&[b"HPQC-TSS-ED25519-CHALLENGE-V71", &sig.combined_r, group_pk, mission_order]);
        let lhs = ED25519_BASEPOINT_POINT * sc_s;
        let rhs = pt_r + (pt_a * c);
        lhs.compress().to_bytes().ct_eq(&rhs.compress().to_bytes()).unwrap_u8() == 1
    }

    pub fn sign_mission_order_2_of_3(
        node_a: &Self,
        node_b: &Self,
        mission_order: &[u8],
    ) -> Result<ThresholdSignature, &'static str> {
        let signers = [node_a.node_index, node_b.node_index];
        let (mut p_a, k_a) = node_a.produce_partial_signature(mission_order, &signers)?;
        let (mut p_b, k_b) = node_b.produce_partial_signature(mission_order, &signers)?;

        let r_a = CompressedEdwardsY(p_a.partial_r_point).decompress().ok_or("ERR_TSS_R_A")?;
        let r_b = CompressedEdwardsY(p_b.partial_r_point).decompress().ok_or("ERR_TSS_R_B")?;
        let group_r = (r_a + r_b).compress().to_bytes();

        node_a.finalize_partial_s(&mut p_a, k_a, &group_r, mission_order, &signers)?;
        node_b.finalize_partial_s(&mut p_b, k_b, &group_r, mission_order, &signers)?;

        let mut proof_tag = digest(&SHA384, &[b"HPQC-TSS-AUDIT".as_slice(), &group_r, &p_a.partial_s_scalar, &p_b.partial_s_scalar].concat());
        let _ = &mut proof_tag;

        Self::aggregate_quorum_signatures(&[p_a, p_b], &node_a.group_public_key, mission_order)
    }
}
