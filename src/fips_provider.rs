use crate::handshake::{HybridNodeIdentity, HybridSignature};
use zeroize::Zeroizing;

/// Interfaz estándar de abstracción para módulos criptográficos certificados (FIPS 140-3 / HSM / PKCS#11).
/// Permite que HPQC-NEXUS opere en modo software auditado o delegue claves privadas a hardware seguro
/// sin que las llaves salgan jamás del perímetro criptográfico.
pub trait CryptoHardwareProvider: Send + Sync {
    /// Identificador único SHA-384 de la identidad alojada en el módulo
    fn node_id(&self) -> [u8; 48];

    /// Exporta únicamente las llaves públicas (nunca las privadas)
    fn public_keys(&self) -> (&[u8], &[u8]);

    /// Firma el transcript vinculado dentro del enclave seguro / HSM
    fn sign_bound_transcript(&self, bound_transcript: &[u8]) -> Result<HybridSignature, &'static str>;

    /// Genera entropía certificada TRNG / DRBG SP 800-90A
    fn fill_random(&self, dest: &mut [u8]) -> Result<(), &'static str>;

    /// Purga material efímero de sesión
    fn zeroize_ephemeral(&self, buffer: &mut Zeroizing<Vec<u8>>);
}

/// Implementación de referencia en memoria protegida (ZeroizeOnDrop)
pub struct SoftwareFipsReferenceProvider {
    identity: HybridNodeIdentity,
}

impl SoftwareFipsReferenceProvider {
    pub fn new(identity: HybridNodeIdentity) -> Self {
        Self { identity }
    }
}

impl CryptoHardwareProvider for SoftwareFipsReferenceProvider {
    fn node_id(&self) -> [u8; 48] {
        self.identity.node_id()
    }

    fn public_keys(&self) -> (&[u8], &[u8]) {
        (&self.identity.ed25519_pk_bytes, &self.identity.mldsa_pk_bytes)
    }

    fn sign_bound_transcript(&self, bound_transcript: &[u8]) -> Result<HybridSignature, &'static str> {
        Ok(self.identity.sign_transcript(bound_transcript))
    }

    fn fill_random(&self, dest: &mut [u8]) -> Result<(), &'static str> {
        use ring::rand::{SecureRandom, SystemRandom};
        SystemRandom::new().fill(dest).map_err(|_| "ERR_DRBG_FAILURE")
    }

    fn zeroize_ephemeral(&self, buffer: &mut Zeroizing<Vec<u8>>) {
        use zeroize::Zeroize;
        buffer.zeroize();
    }
}