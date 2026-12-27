//! Firma Post-Cuantica Basada en Hash (Merkle-WOTS+ SHA-384, V114.0.0)
//! - Indice estrictamente monotono serializado con Mutex (`sign_with_persistent_store`)
//!   que persiste el avance con fsync en disco ANTES de calcular o revelar la firma WOTS+,
//!   eliminando toda condicion de carrera TOCTOU entre hilos concurrentes.
//! - Hedged Boot Entropy (OS CSPRNG + Jitter fisico CPU + Timestamp ns) mediante HKDF-SHA384.

use crate::anti_rollback_store::AntiRollbackStore;
use crate::entropy_mixer::SovereignEntropyMixer;
use ring::{
    digest::{digest, SHA384},
    hkdf::{Salt, HKDF_SHA384},
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const TREE_HEIGHT: usize = 8;
const TREE_LEAVES: usize = 1 << TREE_HEIGHT; // 256 hojas WOTS+ unicas por arbol
const WOTS_CHAINS: usize = 32; // 32 nibbles = 128 bits de compromiso de mensaje
const WOTS_STEPS: usize = 16;

struct KeyLen32;
impl ring::hkdf::KeyType for KeyLen32 {
    fn len(&self) -> usize {
        32
    }
}

pub struct StatefulMerkleHashSigner {
    master_seed: Zeroizing<[u8; 32]>,
    leaf_lock: Mutex<u32>,
    pub merkle_root: [u8; 48],
}

pub type StatelessMerkleHashSigner = StatefulMerkleHashSigner;

pub struct StatelessMerkleSignature {
    pub leaf_index: usize,
    pub msg_salt: [u8; 16],
    pub wots_sig: [[u8; 48]; WOTS_CHAINS],
    pub auth_path: [[u8; 48]; TREE_HEIGHT],
}

fn sha384_pair(left: &[u8; 48], right: &[u8; 48]) -> [u8; 48] {
    let mut buf = [0u8; 96];
    buf[0..48].copy_from_slice(left);
    buf[48..96].copy_from_slice(right);
    let d = digest(&SHA384, &buf);
    let mut out = [0u8; 48];
    out.copy_from_slice(d.as_ref());
    out
}

fn hash_chain(start: &[u8; 48], steps: usize) -> [u8; 48] {
    let mut cur = *start;
    for _ in 0..steps {
        let d = digest(&SHA384, &cur);
        cur.copy_from_slice(d.as_ref());
    }
    cur
}

impl StatefulMerkleHashSigner {
    fn derive_wots_secret(seed: &[u8; 32], leaf_idx: usize, chain_idx: usize) -> [u8; 48] {
        let k = hmac::Key::new(hmac::HMAC_SHA384, seed);
        let mut msg = [0u8; 16];
        msg[0..8].copy_from_slice(&(leaf_idx as u64).to_be_bytes());
        msg[8..16].copy_from_slice(&(chain_idx as u64).to_be_bytes());
        let tag = hmac::sign(&k, &msg);
        let mut out = [0u8; 48];
        out.copy_from_slice(tag.as_ref());
        out
    }

    fn compute_leaf_pk(seed: &[u8; 32], leaf_idx: usize) -> [u8; 48] {
        let mut all_pub = Vec::with_capacity(WOTS_CHAINS * 48);
        for c in 0..WOTS_CHAINS {
            let sk = Self::derive_wots_secret(seed, leaf_idx, c);
            let pk = hash_chain(&sk, WOTS_STEPS);
            all_pub.extend_from_slice(&pk);
        }
        let d = digest(&SHA384, &all_pub);
        let mut leaf = [0u8; 48];
        leaf.copy_from_slice(d.as_ref());
        leaf
    }

    fn compute_subtree_root(seed: &[u8; 32], start_leaf: usize, height: usize) -> [u8; 48] {
        if height == 0 {
            return Self::compute_leaf_pk(seed, start_leaf);
        }
        let half = 1 << (height - 1);
        let left = Self::compute_subtree_root(seed, start_leaf, height - 1);
        let right = Self::compute_subtree_root(seed, start_leaf + half, height - 1);
        sha384_pair(&left, &right)
    }

    /// Constructor estandar con Hedged Entropy (OS CSPRNG + Jitter fisico CPU + Timestamp ns)
    pub fn keygen(master_seed: [u8; 32]) -> Self {
        let mut os_nonce = Zeroizing::new([0u8; 32]);
        let _ = SystemRandom::new().fill(&mut *os_nonce);
        let cpu_jitter = SovereignEntropyMixer::harvest_cpu_clock_jitter();
        let boot_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            .to_le_bytes();

        let mut salt_material = Zeroizing::new(Vec::with_capacity(32 + 48 + 16));
        salt_material.extend_from_slice(&*os_nonce);
        salt_material.extend_from_slice(&*cpu_jitter);
        salt_material.extend_from_slice(&boot_ns);

        let mut derived_seed = Zeroizing::new(master_seed);
        let salt = Salt::new(HKDF_SHA384, &salt_material);
        let prk = salt.extract(&master_seed);
        let info = [b"HPQC-NEXUS-V96-WOTS-HEDGED-BOOT".as_slice()];
        if let Ok(okm) = prk.expand(&info, KeyLen32) {
            let _ = okm.fill(&mut *derived_seed);
        }

        let root = Self::compute_subtree_root(&derived_seed, 0, TREE_HEIGHT);
        Self {
            master_seed: derived_seed,
            leaf_lock: Mutex::new(0),
            merkle_root: root,
        }
    }

    /// Constructor persistente para acoplamiento con AntiRollbackStore / NVRAM
    pub fn keygen_with_persistent_index(
        master_seed: [u8; 32],
        persisted_next_leaf: u32,
    ) -> Result<Self, &'static str> {
        if (persisted_next_leaf as usize) >= TREE_LEAVES {
            return Err("ERR_WOTS_PERSISTED_INDEX_EXHAUSTED");
        }
        let seed = Zeroizing::new(master_seed);
        let root = Self::compute_subtree_root(&seed, 0, TREE_HEIGHT);
        Ok(Self {
            master_seed: seed,
            leaf_lock: Mutex::new(persisted_next_leaf),
            merkle_root: root,
        })
    }

    pub fn current_leaf_index(&self) -> u32 {
        *self.leaf_lock.lock().unwrap()
    }

    pub fn remaining_signatures(&self) -> usize {
        let used = *self.leaf_lock.lock().unwrap() as usize;
        TREE_LEAVES.saturating_sub(used)
    }

    fn message_nibbles(salt: &[u8; 16], message: &[u8]) -> [usize; WOTS_CHAINS] {
        let mut buf = Vec::with_capacity(16 + message.len());
        buf.extend_from_slice(salt);
        buf.extend_from_slice(message);
        let d = digest(&SHA384, &buf);
        let bytes = d.as_ref();
        let mut nibbles = [0usize; WOTS_CHAINS];
        for i in 0..16 {
            nibbles[2 * i] = (bytes[i] >> 4) as usize;
            nibbles[2 * i + 1] = (bytes[i] & 0x0F) as usize;
        }
        nibbles
    }

    fn compute_signature_for_leaf(
        &self,
        leaf_index: usize,
        message: &[u8],
    ) -> Result<StatelessMerkleSignature, &'static str> {
        let mut msg_salt = [0u8; 16];
        SystemRandom::new()
            .fill(&mut msg_salt)
            .map_err(|_| "ERR_RNG")?;

        let nibbles = Self::message_nibbles(&msg_salt, message);
        let mut wots_sig = [[0u8; 48]; WOTS_CHAINS];
        for c in 0..WOTS_CHAINS {
            let sk = Self::derive_wots_secret(&self.master_seed, leaf_index, c);
            wots_sig[c] = hash_chain(&sk, nibbles[c]);
        }

        let mut auth_path = [[0u8; 48]; TREE_HEIGHT];
        for step in 0..TREE_HEIGHT {
            let sibling_node = (leaf_index >> step) ^ 1;
            let sibling_start_leaf = sibling_node << step;
            auth_path[step] =
                Self::compute_subtree_root(&self.master_seed, sibling_start_leaf, step);
        }

        Ok(StatelessMerkleSignature {
            leaf_index,
            msg_salt,
            wots_sig,
            auth_path,
        })
    }

    /// Firma Write-Ahead atomica bajo Mutex: persiste con fsync en disco el nuevo indice ANTES
    /// de incrementar en RAM o generar la firma WOTS+, eliminando cualquier carrera TOCTOU.
    pub fn sign_with_persistent_store(
        &self,
        store: &mut AntiRollbackStore,
        message: &[u8],
    ) -> Result<StatelessMerkleSignature, &'static str> {
        let mut guard = self.leaf_lock.lock().map_err(|_| "ERR_WOTS_LOCK_POISONED")?;
        let leaf_idx_u32 = *guard;
        let leaf_index = leaf_idx_u32 as usize;
        if leaf_index >= TREE_LEAVES {
            return Err("ERR_WOTS_MERKLE_TREE_EXHAUSTED_ROTATE_ROOT");
        }
        let next_persisted = (leaf_idx_u32 as u64) + 1;
        store.advance_command_seq(next_persisted)?;
        *guard = leaf_idx_u32 + 1;
        drop(guard);
        self.compute_signature_for_leaf(leaf_index, message)
    }

    pub fn sign_stateless(&self, message: &[u8]) -> Result<StatelessMerkleSignature, &'static str> {
        let mut guard = self.leaf_lock.lock().map_err(|_| "ERR_WOTS_LOCK_POISONED")?;
        let leaf_idx_u32 = *guard;
        let leaf_index = leaf_idx_u32 as usize;
        if leaf_index >= TREE_LEAVES {
            return Err("ERR_WOTS_MERKLE_TREE_EXHAUSTED_ROTATE_ROOT");
        }
        *guard = leaf_idx_u32 + 1;
        drop(guard);
        self.compute_signature_for_leaf(leaf_index, message)
    }

    pub fn verify_stateless(
        merkle_root: &[u8; 48],
        message: &[u8],
        sig: &StatelessMerkleSignature,
    ) -> bool {
        if sig.leaf_index >= TREE_LEAVES {
            return false;
        }
        let nibbles = Self::message_nibbles(&sig.msg_salt, message);
        let mut all_pub = Vec::with_capacity(WOTS_CHAINS * 48);
        for c in 0..WOTS_CHAINS {
            let remaining = WOTS_STEPS - nibbles[c];
            let pk_c = hash_chain(&sig.wots_sig[c], remaining);
            all_pub.extend_from_slice(&pk_c);
        }
        let leaf_d = digest(&SHA384, &all_pub);
        let mut node = [0u8; 48];
        node.copy_from_slice(leaf_d.as_ref());

        let mut idx = sig.leaf_index;
        for step in 0..TREE_HEIGHT {
            if (idx & 1) == 0 {
                node = sha384_pair(&node, &sig.auth_path[step]);
            } else {
                node = sha384_pair(&sig.auth_path[step], &node);
            }
            idx /= 2;
        }
        node.ct_eq(merkle_root).unwrap_u8() == 1
    }
}
