//! Firma Post-Cuantica Basada en Hash con Encadenamiento de Arboles Merkle (Merkle-WOTS+ SHA-384, V115.0.0)
//! - Encadenamiento Forward-Secure: las hojas 0..254 firman mensajes; la hoja 255 firma
//!   automaticamente la nueva raiz Merkle de la siguiente epoca y purga la semilla anterior.
//! - Serializado con Mutex (`sign_with_persistent_store`) para persistencia Write-Ahead sin carrera TOCTOU.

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
use zeroize::{Zeroize, Zeroizing};

const TREE_HEIGHT: usize = 8;
const TREE_LEAVES: usize = 1 << TREE_HEIGHT; // 256 hojas WOTS+ por arbol
const USABLE_LEAVES_PER_EPOCH: usize = TREE_LEAVES - 1; // 0..254 mensajes, 255 delega siguiente arbol
const WOTS_CHAINS: usize = 32;
const WOTS_STEPS: usize = 16;

struct KeyLen32;
impl ring::hkdf::KeyType for KeyLen32 {
    fn len(&self) -> usize {
        32
    }
}

#[derive(Clone)]
pub struct MerkleEpochDelegation {
    pub parent_epoch: u32,
    pub parent_root: [u8; 48],
    pub child_root: [u8; 48],
    pub delegation_sig: Box<StatelessMerkleSignature>,
}

struct SignerMutableState {
    master_seed: Zeroizing<[u8; 32]>,
    tree_epoch: u32,
    next_leaf_index: u32,
    current_merkle_root: [u8; 48],
    delegation_chain: Vec<MerkleEpochDelegation>,
}

pub struct StatefulMerkleHashSigner {
    state: Mutex<SignerMutableState>,
    pub initial_merkle_root: [u8; 48],
    pub merkle_root: [u8; 48],
}

pub type StatelessMerkleHashSigner = StatefulMerkleHashSigner;

#[derive(Clone)]
pub struct StatelessMerkleSignature {
    pub tree_epoch: u32,
    pub leaf_index: usize,
    pub msg_salt: [u8; 16],
    pub wots_sig: [[u8; 48]; WOTS_CHAINS],
    pub auth_path: [[u8; 48]; TREE_HEIGHT],
    pub epoch_chain: Vec<MerkleEpochDelegation>,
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

    fn derive_next_epoch_seed(
        current_seed: &[u8; 32],
        parent_root: &[u8; 48],
        next_epoch: u32,
    ) -> Zeroizing<[u8; 32]> {
        let mut salt_buf = [0u8; 52];
        salt_buf[0..48].copy_from_slice(parent_root);
        salt_buf[48..52].copy_from_slice(&next_epoch.to_be_bytes());
        let salt = Salt::new(HKDF_SHA384, &salt_buf);
        let prk = salt.extract(current_seed);
        let info = [b"HPQC-V126-MERKLE-EPOCH-CHAIN".as_slice()];
        let mut next_seed = Zeroizing::new([0u8; 32]);
        if let Ok(okm) = prk.expand(&info, KeyLen32) {
            let _ = okm.fill(&mut *next_seed);
        }
        next_seed
    }

    fn delegation_message(parent_epoch: u32, child_root: &[u8; 48]) -> [u8; 80] {
        let mut msg = [0u8; 80];
        msg[0..28].copy_from_slice(b"HPQC-MERKLE-ROOT-DELEGATION!");
        msg[28..32].copy_from_slice(&parent_epoch.to_be_bytes());
        msg[32..80].copy_from_slice(child_root);
        msg
    }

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
            state: Mutex::new(SignerMutableState {
                master_seed: derived_seed,
                tree_epoch: 0,
                next_leaf_index: 0,
                current_merkle_root: root,
                delegation_chain: Vec::new(),
            }),
            initial_merkle_root: root,
            merkle_root: root,
        }
    }

    pub fn keygen_with_persistent_index(
        master_seed: [u8; 32],
        persisted_next_leaf: u32,
    ) -> Result<Self, &'static str> {
        if (persisted_next_leaf as usize) >= USABLE_LEAVES_PER_EPOCH {
            return Err("ERR_WOTS_PERSISTED_INDEX_EXHAUSTED");
        }
        let seed = Zeroizing::new(master_seed);
        let root = Self::compute_subtree_root(&seed, 0, TREE_HEIGHT);
        Ok(Self {
            state: Mutex::new(SignerMutableState {
                master_seed: seed,
                tree_epoch: 0,
                next_leaf_index: persisted_next_leaf,
                current_merkle_root: root,
                delegation_chain: Vec::new(),
            }),
            initial_merkle_root: root,
            merkle_root: root,
        })
    }

    pub fn current_leaf_index(&self) -> u32 {
        self.state.lock().unwrap().next_leaf_index
    }

    pub fn current_tree_epoch(&self) -> u32 {
        self.state.lock().unwrap().tree_epoch
    }

    pub fn remaining_signatures(&self) -> usize {
        let used = self.state.lock().unwrap().next_leaf_index as usize;
        USABLE_LEAVES_PER_EPOCH.saturating_sub(used)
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

    fn compute_raw_leaf_sig(
        seed: &[u8; 32],
        tree_epoch: u32,
        leaf_index: usize,
        message: &[u8],
        epoch_chain: Vec<MerkleEpochDelegation>,
    ) -> Result<StatelessMerkleSignature, &'static str> {
        let mut msg_salt = [0u8; 16];
        SystemRandom::new()
            .fill(&mut msg_salt)
            .map_err(|_| "ERR_RNG")?;

        let nibbles = Self::message_nibbles(&msg_salt, message);
        let mut wots_sig = [[0u8; 48]; WOTS_CHAINS];
        for c in 0..WOTS_CHAINS {
            let sk = Self::derive_wots_secret(seed, leaf_index, c);
            wots_sig[c] = hash_chain(&sk, nibbles[c]);
        }

        let mut auth_path = [[0u8; 48]; TREE_HEIGHT];
        for step in 0..TREE_HEIGHT {
            let sibling_node = (leaf_index >> step) ^ 1;
            let sibling_start_leaf = sibling_node << step;
            auth_path[step] = Self::compute_subtree_root(seed, sibling_start_leaf, step);
        }

        Ok(StatelessMerkleSignature {
            tree_epoch,
            leaf_index,
            msg_salt,
            wots_sig,
            auth_path,
            epoch_chain,
        })
    }

    /// Si el árbol actual alcanzó su hoja 255, firma la nueva raíz Merkle de la época siguiente
    /// con la hoja reservada 255 y purga inmediatamente la semilla de la época anterior.
    fn rotate_merkle_tree_if_needed(st: &mut SignerMutableState) -> Result<(), &'static str> {
        if (st.next_leaf_index as usize) < USABLE_LEAVES_PER_EPOCH {
            return Ok(());
        }
        let next_epoch = st
            .tree_epoch
            .checked_add(1)
            .ok_or("ERR_MERKLE_EPOCH_OVERFLOW")?;
        let next_seed =
            Self::derive_next_epoch_seed(&st.master_seed, &st.current_merkle_root, next_epoch);
        let child_root = Self::compute_subtree_root(&next_seed, 0, TREE_HEIGHT);

        let del_msg = Self::delegation_message(st.tree_epoch, &child_root);
        let delegation_sig = Self::compute_raw_leaf_sig(
            &st.master_seed,
            st.tree_epoch,
            USABLE_LEAVES_PER_EPOCH, // Hoja 255 reservada para delegación
            &del_msg,
            Vec::new(),
        )?;

        st.delegation_chain.push(MerkleEpochDelegation {
            parent_epoch: st.tree_epoch,
            parent_root: st.current_merkle_root,
            child_root,
            delegation_sig: Box::new(delegation_sig),
        });

        // Forward Secrecy estricta: destruir semilla saliente
        st.master_seed.zeroize();
        st.master_seed = next_seed;
        st.tree_epoch = next_epoch;
        st.next_leaf_index = 0;
        st.current_merkle_root = child_root;
        Ok(())
    }

    pub fn sign_with_persistent_store(
        &self,
        store: &mut AntiRollbackStore,
        message: &[u8],
    ) -> Result<StatelessMerkleSignature, &'static str> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| "ERR_WOTS_LOCK_POISONED")?;
        Self::rotate_merkle_tree_if_needed(&mut st)?;

        let global_seq = ((st.tree_epoch as u64) * (USABLE_LEAVES_PER_EPOCH as u64))
            + (st.next_leaf_index as u64)
            + 1;
        store.advance_command_seq(global_seq)?;

        let leaf_index = st.next_leaf_index as usize;
        st.next_leaf_index += 1;

        Self::compute_raw_leaf_sig(
            &st.master_seed,
            st.tree_epoch,
            leaf_index,
            message,
            st.delegation_chain.clone(),
        )
    }

    pub fn sign_stateless(&self, message: &[u8]) -> Result<StatelessMerkleSignature, &'static str> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| "ERR_WOTS_LOCK_POISONED")?;
        Self::rotate_merkle_tree_if_needed(&mut st)?;

        let leaf_index = st.next_leaf_index as usize;
        st.next_leaf_index += 1;

        Self::compute_raw_leaf_sig(
            &st.master_seed,
            st.tree_epoch,
            leaf_index,
            message,
            st.delegation_chain.clone(),
        )
    }

    fn verify_single_tree_leaf(
        expected_root: &[u8; 48],
        message: &[u8],
        sig: &StatelessMerkleSignature,
        max_leaf_allowed: usize,
    ) -> bool {
        if sig.leaf_index >= max_leaf_allowed {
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
        node.ct_eq(expected_root).unwrap_u8() == 1
    }

    /// Verifica tanto firmas de época 0 como cadenas delegadas multi-época ancladas a `initial_merkle_root`
    pub fn verify_stateless(
        anchor_merkle_root: &[u8; 48],
        message: &[u8],
        sig: &StatelessMerkleSignature,
    ) -> bool {
        if sig.tree_epoch == 0 {
            if !sig.epoch_chain.is_empty() {
                return false;
            }
            return Self::verify_single_tree_leaf(
                anchor_merkle_root,
                message,
                sig,
                USABLE_LEAVES_PER_EPOCH,
            );
        }

        if sig.epoch_chain.len() != (sig.tree_epoch as usize) {
            return false;
        }

        let mut trusted_root = *anchor_merkle_root;
        for (expected_ep, link) in sig.epoch_chain.iter().enumerate() {
            if link.parent_epoch != (expected_ep as u32)
                || link.parent_root.ct_eq(&trusted_root).unwrap_u8() != 1
            {
                return false;
            }
            let del_msg = Self::delegation_message(link.parent_epoch, &link.child_root);
            if !Self::verify_single_tree_leaf(
                &trusted_root,
                &del_msg,
                &link.delegation_sig,
                TREE_LEAVES,
            ) {
                return false;
            }
            trusted_root = link.child_root;
        }

        Self::verify_single_tree_leaf(&trusted_root, message, sig, USABLE_LEAVES_PER_EPOCH)
    }
}
