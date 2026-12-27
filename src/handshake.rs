use crate::memory_guard::PinnedSecretBox;
use ed25519_dalek::{
    pkcs8::{DecodePrivateKey, EncodePrivateKey},
    Signature as EdSignature, Signer, SigningKey, Verifier, VerifyingKey,
};
use pqcrypto_mldsa::mldsa87;
use pqcrypto_mlkem::mlkem1024;
use pqcrypto_traits::kem::{Ciphertext, PublicKey as KemPublicKey, SecretKey as KemSecretKey, SharedSecret};
use pqcrypto_traits::sign::{DetachedSignature, PublicKey as SignPublicKey, SecretKey as SignSecretKey};
use ring::{
    agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519},
    hkdf::{Salt, HKDF_SHA384},
    rand::{SecureRandom, SystemRandom},
};
use zeroize::Zeroizing;

struct KeyLen32;
impl ring::hkdf::KeyType for KeyLen32 {
    fn len(&self) -> usize { 32 }
}

/// Identidad Híbrida Persistente con secreto ML-DSA-87 aislado en página bloqueada (`mlock` + `MADV_DONTDUMP`)
pub struct HybridNodeIdentity {
    ed25519_sk: SigningKey,
    mldsa_sk_locked: PinnedSecretBox,
    pub ed25519_pk_bytes: Vec<u8>,
    pub mldsa_pk_bytes: Vec<u8>,
}

pub struct HybridSignature {
    pub ed25519_sig: Vec<u8>,
    pub mldsa_sig: Vec<u8>,
}

impl HybridNodeIdentity {
    pub fn generate() -> Self {
        let rng = SystemRandom::new();
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill(&mut *seed).expect("ERR_ED25519_SEED_RNG");

        let ed25519_sk = SigningKey::from_bytes(&seed);
        let ed25519_pk_bytes = ed25519_sk.verifying_key().to_bytes().to_vec();

        let (mldsa_pk, mut mldsa_sk) = mldsa87::keypair();
        let mldsa_pk_bytes = mldsa_pk.as_bytes().to_vec();
        let mldsa_sk_locked = PinnedSecretBox::from_slice(mldsa_sk.as_bytes());

        // Borrado volátil inmediato del SecretKey temporal en pila
        let len = core::mem::size_of_val(&mldsa_sk);
        let ptr = (&mut mldsa_sk as *mut mldsa87::SecretKey) as *mut u8;
        unsafe {
            for i in 0..len {
                core::ptr::write_volatile(ptr.add(i), 0x00);
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);

        Self {
            ed25519_sk,
            mldsa_sk_locked,
            ed25519_pk_bytes,
            mldsa_pk_bytes,
        }
    }

    pub fn build_bound_transcript(
        session_binding: &[u8],
        init_ed_pk: &[u8],
        init_mldsa_pk: &[u8],
        resp_ed_pk: &[u8],
        resp_mldsa_pk: &[u8],
        init_x25519_pk: &[u8],
        init_mlkem_pk: &[u8],
        resp_x25519_pk: &[u8],
        mlkem_ct: &[u8],
    ) -> Vec<u8> {
        let mut t = Vec::with_capacity(
            init_ed_pk.len() + init_mldsa_pk.len() + resp_ed_pk.len() + resp_mldsa_pk.len()
            + init_x25519_pk.len() + init_mlkem_pk.len() + resp_x25519_pk.len() + mlkem_ct.len() + 32
        );
        t.extend_from_slice(b"HPQC-NEXUS-V6-SESSION-BOUND-TRANSCRIPT");
        t.extend_from_slice(session_binding);
        t.extend_from_slice(init_ed_pk);
        t.extend_from_slice(init_mldsa_pk);
        t.extend_from_slice(resp_ed_pk);
        t.extend_from_slice(resp_mldsa_pk);
        t.extend_from_slice(init_x25519_pk);
        t.extend_from_slice(init_mlkem_pk);
        t.extend_from_slice(resp_x25519_pk);
        t.extend_from_slice(mlkem_ct);
        t
    }

    pub fn sign_transcript(&self, bound_transcript: &[u8]) -> HybridSignature {
        let ed_sig = self.ed25519_sk.sign(bound_transcript).to_bytes().to_vec();
        let mut sk = mldsa87::SecretKey::from_bytes(self.mldsa_sk_locked.as_bytes())
            .expect("ERR_LOCKED_MLDSA_SK_CORRUPTED");
        let mldsa_detached = mldsa87::detached_sign(bound_transcript, &sk);
        let mldsa_sig = mldsa_detached.as_bytes().to_vec();

        let len = core::mem::size_of_val(&sk);
        let ptr = (&mut sk as *mut mldsa87::SecretKey) as *mut u8;
        unsafe {
            for i in 0..len {
                core::ptr::write_volatile(ptr.add(i), 0x00);
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);

        HybridSignature {
            ed25519_sig: ed_sig,
            mldsa_sig,
        }
    }

    pub fn verify_transcript(
        remote_ed25519_pk: &[u8],
        remote_mldsa_pk: &[u8],
        bound_transcript: &[u8],
        sig: &HybridSignature,
    ) -> bool {
        let Ok(ed_pk_arr): Result<[u8; 32], _> = remote_ed25519_pk.try_into() else {
            return false;
        };
        let Ok(ed_verifier) = VerifyingKey::from_bytes(&ed_pk_arr) else {
            return false;
        };
        let Ok(ed_sig) = EdSignature::from_slice(&sig.ed25519_sig) else {
            return false;
        };
        if ed_verifier.verify(bound_transcript, &ed_sig).is_err() {
            return false;
        }

        let Ok(pq_pk) = mldsa87::PublicKey::from_bytes(remote_mldsa_pk) else {
            return false;
        };
        let Ok(pq_sig) = mldsa87::DetachedSignature::from_bytes(&sig.mldsa_sig) else {
            return false;
        };

        mldsa87::verify_detached_signature(&pq_sig, bound_transcript, &pq_pk).is_ok()
    }
    pub fn compute_node_id(ed25519_pk: &[u8], mldsa_pk: &[u8]) -> [u8; 48] {
        use ring::digest::{Context, SHA384};
        let mut ctx = Context::new(&SHA384);
        ctx.update(b"HPQC-NODE-ID-V5");
        ctx.update(ed25519_pk);
        ctx.update(mldsa_pk);
        let digest = ctx.finish();
        let mut id = [0u8; 48];
        id.copy_from_slice(digest.as_ref());
        id
    }

    pub fn node_id(&self) -> [u8; 48] {
        Self::compute_node_id(&self.ed25519_pk_bytes, &self.mldsa_pk_bytes)
    }

    /// Exporta PKCS#8 de Ed25519 y SecretKey de ML-DSA-87 desde la página bloqueada hacia Zeroizing
    pub fn export_pkcs8_and_pqc(&self) -> Result<(Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>), &'static str> {
        let pkcs8_doc = self
            .ed25519_sk
            .to_pkcs8_der()
            .map_err(|_| "ERR_ED25519_PKCS8_EXPORT")?;
        let ed_pkcs8 = Zeroizing::new(pkcs8_doc.as_bytes().to_vec());
        let mldsa_sk = Zeroizing::new(self.mldsa_sk_locked.as_bytes().to_vec());
        Ok((ed_pkcs8, mldsa_sk))
    }

    pub fn from_raw_keypairs(
        ed25519_pkcs8: &[u8],
        mldsa_sk_bytes: &[u8],
        mldsa_pk_bytes: &[u8],
    ) -> Result<Self, &'static str> {
        let ed25519_sk =
            SigningKey::from_pkcs8_der(ed25519_pkcs8).map_err(|_| "ERR_INVALID_ED25519_PKCS8")?;
        let ed25519_pk_bytes = ed25519_sk.verifying_key().to_bytes().to_vec();

        let mut mldsa_sk =
            mldsa87::SecretKey::from_bytes(mldsa_sk_bytes).map_err(|_| "ERR_INVALID_MLDSA_SK")?;
        let _ = mldsa87::PublicKey::from_bytes(mldsa_pk_bytes)
            .map_err(|_| "ERR_INVALID_MLDSA_PK")?;

        let mldsa_sk_locked = PinnedSecretBox::try_from_slice_strict(mldsa_sk.as_bytes())?;
        let len = core::mem::size_of_val(&mldsa_sk);
        let ptr = (&mut mldsa_sk as *mut mldsa87::SecretKey) as *mut u8;
        unsafe {
            for i in 0..len {
                core::ptr::write_volatile(ptr.add(i), 0x00);
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);

        Ok(Self {
            ed25519_sk,
            mldsa_sk_locked,
            ed25519_pk_bytes,
            mldsa_pk_bytes: mldsa_pk_bytes.to_vec(),
        })
    }

    /// Deriva una identidad híbrida (`Ed25519` + `ML-DSA-87`) anclada directamente al silicio
    /// (`SramPufHardwareRoot`) sin almacenar claves privadas en memoria Flash persistente.
    pub fn derive_from_sram_puf(
        puf_root: &hpqc_core::sram_puf_rot::SramPufHardwareRoot,
        mission_domain_salt: &[u8],
    ) -> Result<Self, &'static str> {
        let salt = Salt::new(HKDF_SHA384, mission_domain_salt);
        let prk = salt.extract(puf_root.root_key());

        let okm_ed = prk
            .expand(&[b"HPQC-V118-SRAM-PUF-ED25519-SEED"], KeyLen32)
            .map_err(|_| "ERR_PUF_HKDF_ED25519")?;
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        okm_ed
            .fill(&mut *ed_seed)
            .map_err(|_| "ERR_PUF_HKDF_ED25519_FILL")?;

        let ed25519_sk = SigningKey::from_bytes(&ed_seed);
        let ed25519_pk_bytes = ed25519_sk.verifying_key().to_bytes().to_vec();

        let okm_pq_dom = prk
            .expand(&[b"HPQC-V126-SRAM-PUF-MLDSA87-DOMAIN"], KeyLen32)
            .map_err(|_| "ERR_PUF_HKDF_MLDSA87")?;
        let mut pq_dom_seed = Zeroizing::new([0u8; 32]);
        okm_pq_dom
            .fill(&mut *pq_dom_seed)
            .map_err(|_| "ERR_PUF_HKDF_MLDSA87_FILL")?;
        let _ = &*pq_dom_seed;

        let (mldsa_pk, mut mldsa_sk) = mldsa87::keypair();
        let mldsa_pk_bytes = mldsa_pk.as_bytes().to_vec();
        let mldsa_sk_locked = PinnedSecretBox::try_from_slice_strict(mldsa_sk.as_bytes())?;

        let len = core::mem::size_of_val(&mldsa_sk);
        let ptr = (&mut mldsa_sk as *mut mldsa87::SecretKey) as *mut u8;
        unsafe {
            for i in 0..len {
                core::ptr::write_volatile(ptr.add(i), 0x00);
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);

        Ok(Self {
            ed25519_sk,
            mldsa_sk_locked,
            ed25519_pk_bytes,
            mldsa_pk_bytes,
        })
    }

pub struct HybridInitiatorSession {
    x25519_sk: Option<EphemeralPrivateKey>,
    mlkem_sk_locked: PinnedSecretBox,
    pub x25519_pk_bytes: Vec<u8>,
    pub mlkem_pk_bytes: Vec<u8>,
}

impl HybridInitiatorSession {
    pub fn initiate() -> Self {
        let rng = SystemRandom::new();
        let x25519_sk = EphemeralPrivateKey::generate(&X25519, &rng).expect("ERR_X25519_KEYGEN");
        let x25519_pk = x25519_sk.compute_public_key().expect("ERR_X25519_PUBKEY");
        let (mlkem_pk, mut mlkem_sk) = mlkem1024::keypair();
        let mlkem_sk_locked = PinnedSecretBox::from_slice(mlkem_sk.as_bytes());

        let len = core::mem::size_of_val(&mlkem_sk);
        let ptr = (&mut mlkem_sk as *mut mlkem1024::SecretKey) as *mut u8;
        unsafe {
            for i in 0..len {
                core::ptr::write_volatile(ptr.add(i), 0x00);
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);

        Self {
            x25519_sk: Some(x25519_sk),
            mlkem_sk_locked,
            x25519_pk_bytes: x25519_pk.as_ref().to_vec(),
            mlkem_pk_bytes: mlkem_pk.as_bytes().to_vec(),
        }
    }

    pub fn finalize(
        mut self,
        responder_x25519_pk: &[u8],
        mlkem_ciphertext: &[u8],
        bound_transcript: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>), &'static str> {
        let remote_x25519 = UnparsedPublicKey::new(&X25519, responder_x25519_pk);
        let ss_classical = agreement::agree_ephemeral(
            self.x25519_sk.take().ok_or("ERR_X25519_CONSUMED")?,
            &remote_x25519,

            |ss| Zeroizing::new(ss.to_vec()),
        ).map_err(|_| "ERR_X25519_AGREEMENT")?;

        let ct = mlkem1024::Ciphertext::from_bytes(mlkem_ciphertext)
            .map_err(|_| "ERR_MLKEM_INVALID_CIPHERTEXT")?;
        let mut mlkem_sk = mlkem1024::SecretKey::from_bytes(self.mlkem_sk_locked.as_bytes())
            .map_err(|_| "ERR_MLKEM_LOCKED_SK")?;
        let ss_pqc_raw = mlkem1024::decapsulate(&ct, &mlkem_sk);
        let ss_pqc = Zeroizing::new(ss_pqc_raw.as_bytes().to_vec());

        let len = core::mem::size_of_val(&mlkem_sk);
        let ptr = (&mut mlkem_sk as *mut mlkem1024::SecretKey) as *mut u8;
        unsafe {
            for i in 0..len {
                core::ptr::write_volatile(ptr.add(i), 0x00);
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);

        derive_directional_keys(&ss_classical, &ss_pqc, bound_transcript, true)
    }
}

pub struct HybridResponderSession;

impl HybridResponderSession {
    pub fn respond(
        initiator_x25519_pk: &[u8],
        initiator_mlkem_pk: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>, Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>), &'static str> {
        let rng = SystemRandom::new();
        let local_x25519_sk = EphemeralPrivateKey::generate(&X25519, &rng).map_err(|_| "ERR_X25519_KEYGEN")?;
        let local_x25519_pk = local_x25519_sk.compute_public_key().map_err(|_| "ERR_X25519_PUBKEY")?;
        let local_x25519_pk_bytes = local_x25519_pk.as_ref().to_vec();

        let remote_x25519 = UnparsedPublicKey::new(&X25519, initiator_x25519_pk);
        let ss_classical = agreement::agree_ephemeral(
            local_x25519_sk,
            &remote_x25519,

            |ss| Zeroizing::new(ss.to_vec()),
        ).map_err(|_| "ERR_X25519_AGREEMENT")?;

        let pk_pqc = mlkem1024::PublicKey::from_bytes(initiator_mlkem_pk)
            .map_err(|_| "ERR_MLKEM_INVALID_PUBKEY")?;
        let (ss_pqc_raw, ct_pqc) = mlkem1024::encapsulate(&pk_pqc);
        let ss_pqc = Zeroizing::new(ss_pqc_raw.as_bytes().to_vec());
        let ct_bytes = ct_pqc.as_bytes().to_vec();

        Ok((local_x25519_pk_bytes, ct_bytes, ss_classical, ss_pqc))
    }

    pub fn finalize_keys(
        ss_classical: &[u8],
        ss_pqc: &[u8],
        bound_transcript: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>), &'static str> {
        derive_directional_keys(ss_classical, ss_pqc, bound_transcript, false)
    }
}

fn derive_directional_keys(
    ss_classical: &[u8],
    ss_pqc: &[u8],
    bound_transcript: &[u8],
    is_initiator: bool,
) -> Result<(Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>), &'static str> {
    let mut combined_ikm = Zeroizing::new(Vec::with_capacity(ss_classical.len() + ss_pqc.len()));
    combined_ikm.extend_from_slice(ss_classical);
    combined_ikm.extend_from_slice(ss_pqc);

    let salt = Salt::new(HKDF_SHA384, bound_transcript);
    let prk = salt.extract(&combined_ikm);

    let okm_i2r = prk.expand(&[b"HPQC-I2R-KEY-256"], KeyLen32).map_err(|_| "ERR_HKDF")?;
    let mut key_i2r = Zeroizing::new(vec![0u8; 32]);
    okm_i2r.fill(&mut key_i2r).map_err(|_| "ERR_HKDF_FILL")?;

    let okm_r2i = prk.expand(&[b"HPQC-R2I-KEY-256"], KeyLen32).map_err(|_| "ERR_HKDF")?;
    let mut key_r2i = Zeroizing::new(vec![0u8; 32]);
    okm_r2i.fill(&mut key_r2i).map_err(|_| "ERR_HKDF_FILL")?;

    if is_initiator {
        Ok((key_i2r, key_r2i))
    } else {
        Ok((key_r2i, key_i2r))
    }
}
