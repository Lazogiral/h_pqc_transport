use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{EncodedSizeUser, KemCore, MlKem1024};
use rand_chacha::rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha384};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroize;

pub const MLKEM1024_PK_LEN: usize = 1568;
pub const MLKEM1024_CT_LEN: usize = 1568;
pub const HYBRID_KEM_PUB_LEN: usize = 32 + MLKEM1024_PK_LEN;
pub const HYBRID_KEM_CT_LEN: usize = 32 + MLKEM1024_CT_LEN;

pub struct SiliconHybridKemInitiator {
    x25519_sk: [u8; 32],
    mlkem_dk: <MlKem1024 as KemCore>::DecapsulationKey,
    pub public_bundle: [u8; HYBRID_KEM_PUB_LEN],
}

impl Drop for SiliconHybridKemInitiator {
    fn drop(&mut self) { self.x25519_sk.zeroize(); }
}

impl SiliconHybridKemInitiator {
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut x_sk_bytes = [0u8; 32];
        rng.fill_bytes(&mut x_sk_bytes);
        let x_sk = X25519Secret::from(x_sk_bytes);
        let x_pk = X25519Public::from(&x_sk);
        let (dk, ek) = MlKem1024::generate(rng);
        let ek_bytes = ek.as_bytes();
        let mut public_bundle = [0u8; HYBRID_KEM_PUB_LEN];
        public_bundle[0..32].copy_from_slice(x_pk.as_bytes());
        public_bundle[32..HYBRID_KEM_PUB_LEN].copy_from_slice(ek_bytes.as_slice());
        Self { x25519_sk: x_sk_bytes, mlkem_dk: dk, public_bundle }
    }

    pub fn decapsulate(&self, peer_ct_bundle: &[u8; HYBRID_KEM_CT_LEN]) -> [u8; 32] {
        let mut peer_x_pk = [0u8; 32];
        peer_x_pk.copy_from_slice(&peer_ct_bundle[0..32]);
        let x_ss = X25519Secret::from(self.x25519_sk).diffie_hellman(&X25519Public::from(peer_x_pk));
        let ct_arr = ml_kem::Ciphertext::<MlKem1024>::try_from(&peer_ct_bundle[32..HYBRID_KEM_CT_LEN]).unwrap_or_default();
        let pq_ss = self.mlkem_dk.decapsulate(&ct_arr).unwrap_or_default();
        let mut h = Sha384::new();
        h.update(b"HPQC-SILICON-HYBRID-KEM-V11");
        h.update(x_ss.as_bytes());
        h.update(pq_ss.as_slice());
        let d = h.finalize();
        let mut ss = [0u8; 32];
        ss.copy_from_slice(&d[0..32]);
        ss
    }
}

pub fn silicon_hybrid_encapsulate<R: RngCore + CryptoRng>(
    rng: &mut R,
    initiator_pub: &[u8; HYBRID_KEM_PUB_LEN],
) -> Result<([u8; HYBRID_KEM_CT_LEN], [u8; 32]), &'static str> {
    let mut x_sk_bytes = [0u8; 32];
    rng.fill_bytes(&mut x_sk_bytes);
    let x_sk = X25519Secret::from(x_sk_bytes);
    let x_pk = X25519Public::from(&x_sk);
    x_sk_bytes.zeroize();
    let mut init_x_pk = [0u8; 32];
    init_x_pk.copy_from_slice(&initiator_pub[0..32]);
    let x_ss = x_sk.diffie_hellman(&X25519Public::from(init_x_pk));
    let ek_enc = ml_kem::Encoded::<<MlKem1024 as KemCore>::EncapsulationKey>::try_from(&initiator_pub[32..HYBRID_KEM_PUB_LEN]).map_err(|_| "ERR_PK")?;
    let (ct, pq_ss) = <MlKem1024 as KemCore>::EncapsulationKey::from_bytes(&ek_enc).encapsulate(rng).map_err(|_| "ERR_ENC")?;
    let mut ct_bundle = [0u8; HYBRID_KEM_CT_LEN];
    ct_bundle[0..32].copy_from_slice(x_pk.as_bytes());
    ct_bundle[32..HYBRID_KEM_CT_LEN].copy_from_slice(ct.as_slice());
    let mut h = Sha384::new();
    h.update(b"HPQC-SILICON-HYBRID-KEM-V11");
    h.update(x_ss.as_bytes());
    h.update(pq_ss.as_slice());
    let d = h.finalize();
    let mut ss = [0u8; 32];
    ss.copy_from_slice(&d[0..32]);
    Ok((ct_bundle, ss))
}
