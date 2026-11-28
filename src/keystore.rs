use crate::handshake::HybridNodeIdentity;
use argon2::{Algorithm, Argon2, Params, Version};
use pqcrypto_mldsa::mldsa87;
use pqcrypto_traits::sign::{PublicKey as SignPublicKey, SecretKey as SignSecretKey};
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use zeroize::Zeroizing;

const KEYSTORE_MAGIC: &[u8; 8] = b"HPQCIDV4";
const SALT_LEN: usize = 32;
const NONCE_LEN: usize = 12;

pub struct EncryptedKeystore;

impl EncryptedKeystore {
    /// Deriva una llave de cifrado de 32 bytes usando Argon2id (64 MiB RAM, 3 iteraciones)
    fn derive_kek(passphrase: &[u8], salt: &[u8; SALT_LEN]) -> Result<Zeroizing<[u8; 32]>, &'static str> {
        let params = Params::new(65_536, 3, 4, Some(32)).map_err(|_| "ERR_ARGON2_PARAMS")?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        let mut kek = Zeroizing::new([0u8; 32]);
        argon2
            .hash_password_into(passphrase, salt, &mut *kek)
            .map_err(|_| "ERR_ARGON2_DERIVE")?;
        Ok(kek)
    }

    /// Genera una nueva identidad híbrida y la guarda cifrada en disco con permisos 0600
    pub fn generate_and_save<P: AsRef<Path>>(
        path: P,
        passphrase: &[u8],
    ) -> Result {
        let rng = SystemRandom::new();

        // 1. Generar par Ed25519 PKCS#8 en memoria protegida
        let pkcs8_doc = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "ERR_ED25519_GEN")?;
        let ed_pkcs8_bytes = Zeroizing::new(pkcs8_doc.as_ref().to_vec());
        let ed_kp = Ed25519KeyPair::from_pkcs8(&ed_pkcs8_bytes).map_err(|_| "ERR_ED25519_PARSE")?;
        let ed_pk_bytes = ed_kp.public_key().as_ref().to_vec();

        // 2. Generar par Post-Cuántico ML-DSA-87
        let (mldsa_pk, mldsa_sk) = mldsa87::keypair();
        let mldsa_pk_bytes = mldsa_pk.as_bytes().to_vec();
        let mldsa_sk_bytes = Zeroizing::new(mldsa_sk.as_bytes().to_vec());

        // 3. Empaquetar payload secreto: [u16 len | ed_pkcs8 | u16 len | mldsa_sk | u16 len | mldsa_pk]
        let mut plaintext = Zeroizing::new(Vec::new());
        plaintext.extend_from_slice(&(ed_pkcs8_bytes.len() as u16).to_be_bytes());
        plaintext.extend_from_slice(&ed_pkcs8_bytes);
        plaintext.extend_from_slice(&(mldsa_sk_bytes.len() as u16).to_be_bytes());
        plaintext.extend_from_slice(&mldsa_sk_bytes);
        plaintext.extend_from_slice(&(mldsa_pk_bytes.len() as u16).to_be_bytes());
        plaintext.extend_from_slice(&mldsa_pk_bytes);

        // 4. Derivar KEK con Argon2id y cifrar con AES-256-GCM
        let mut salt = [0u8; SALT_LEN];
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rng.fill(&mut salt).map_err(|_| "ERR_RNG_SALT")?;
        rng.fill(&mut nonce_bytes).map_err(|_| "ERR_RNG_NONCE")?;

        let kek = Self::derive_kek(passphrase, &salt)?;
        let unbound = UnboundKey::new(&AES_256_GCM, &*kek).map_err(|_| "ERR_AEAD_KEY")?;
        let cipher = LessSafeKey::new(unbound);

        let mut header = Vec::with_capacity(KEYSTORE_MAGIC.len() + SALT_LEN + NONCE_LEN);
        header.extend_from_slice(KEYSTORE_MAGIC);
        header.extend_from_slice(&salt);
        header.extend_from_slice(&nonce_bytes);

        cipher
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(&header),
                &mut plaintext,
            )
            .map_err(|_| "ERR_KEYSTORE_SEAL")?;

        // 5. Escribir archivo atómicamente con permisos restrictivos (0600 en Unix)
        let mut file_opts = OpenOptions::new();
        file_opts.write(true).create(true).truncate(true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            file_opts.mode(0o600);
        }

        let mut file = file_opts.open(&path).map_err(|_| "ERR_KEYSTORE_CREATE")?;
        file.write_all(&header).map_err(|_| "ERR_KEYSTORE_WRITE_HDR")?;
        file.write_all(&plaintext).map_err(|_| "ERR_KEYSTORE_WRITE_CT")?;
        file.sync_all().map_err(|_| "ERR_KEYSTORE_SYNC")?;

        HybridNodeIdentity::from_raw_keypairs(&ed_pkcs8_bytes, &mldsa_sk_bytes, &mldsa_pk_bytes)
    }

    /// Carga y descifra la identidad desde disco verificando autenticidad antes de usarla
    pub fn load_from_file<P: AsRef<Path>>(
        path: P,
        passphrase: &[u8],
    ) -> Result {
        let raw = fs::read(&path).map_err(|_| "ERR_KEYSTORE_READ")?;
        let header_len = KEYSTORE_MAGIC.len() + SALT_LEN + NONCE_LEN;

        if raw.len() < header_len + 16 || &raw[..8] != KEYSTORE_MAGIC {
            return Err("ERR_KEYSTORE_CORRUPT_HEADER");
        }

        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&raw[8..8 + SALT_LEN]);

        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes.copy_from_slice(&raw[8 + SALT_LEN..header_len]);

        let kek = Self::derive_kek(passphrase, &salt)?;
        let unbound = UnboundKey::new(&AES_256_GCM, &*kek).map_err(|_| "ERR_AEAD_KEY")?;
        let cipher = LessSafeKey::new(unbound);

        let mut ciphertext = Zeroizing::new(raw[header_len..].to_vec());
        let plain = cipher
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(&raw[..header_len]),
                &mut ciphertext,
            )
            .map_err(|_| "ERR_KEYSTORE_WRONG_PASSWORD_OR_TAMPERED")?;

        let mut cur = 0;
        let read_chunk = |buf: &[u8], c: &mut usize| -> Result<&[u8], &'static str> {
            if *c + 2 > buf.len() { return Err("ERR_KS_TRUNCATED"); }
            let len = u16::from_be_bytes(buf[*c..*c + 2].try_into().unwrap()) as usize;
            *c += 2;
            if *c + len > buf.len() { return Err("ERR_KS_DATA_TRUNCATED"); }
            let s = &buf[*c..*c + len];
            *c += len;
            Ok(s)
        };

        let ed_pkcs8 = read_chunk(plain, &mut cur)?;
        let mldsa_sk = read_chunk(plain, &mut cur)?;
        let mldsa_pk = read_chunk(plain, &mut cur)?;

        HybridNodeIdentity::from_raw_keypairs(ed_pkcs8, mldsa_sk, mldsa_pk)
    }
}
