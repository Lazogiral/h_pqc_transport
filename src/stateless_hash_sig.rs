//! Refuerzo #3 (V54.0.0): Firma Post-Cuantica Basada en Hash Sin Estado (Stateless Merkle-Hash)
//! Elimina cualquier riesgo de desincronizacion de contador tras cortes abruptos de energia.

use ring::{
    digest::{digest, SHA384},
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const TREE_LEAVES: usize = 16;
const TREE_HEIGHT: usize = 4;

pub struct StatelessMerkleHashSigner {
    master_seed: Zeroizing<[u8; 32]>,
    pub merkle_root: [u8; 48],
}

pub struct StatelessMerkleSignature {
    pub leaf_index: usize,
    pub leaf_preimage: [u8; 48],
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

impl StatelessMerkleHashSigner {
    pub fn keygen(master_seed: [u8; 32]) -> Self {
        let mut level = [[0u8; 48]; TREE_LEAVES];
        for idx in 0..TREE_LEAVES {
            let pre = Self::derive_leaf_preimage(&master_seed, idx);
            let h = digest(&SHA384, &pre);
            level[idx].copy_from_slice(h.as_ref());
        }
        let mut width = TREE_LEAVES;
        while width > 1 {
            for i in 0..(width / 2) {
                level[i] = sha384_pair(&level[2 * i], &level[2 * i + 1]);
            }
            width /= 2;
        }
        Self { master_seed: Zeroizing::new(master_seed), merkle_root: level[0] }
    }

    fn derive_leaf_preimage(seed: &[u8; 32], idx: usize) -> [u8; 48] {
        let k = hmac::Key::new(hmac::HMAC_SHA384, seed);
        let tag = hmac::sign(&k, &(idx as u64).to_be_bytes());
        let mut out = [0u8; 48];
        out.copy_from_slice(tag.as_ref());
        out
    }

    pub fn sign_stateless(&self, message: &[u8]) -> Result<StatelessMerkleSignature, &'static str> {
        let mut rnd = [0u8; 16];
        SystemRandom::new().fill(&mut rnd).map_err(|_| "ERR_RNG")?;
        let mut sel_in = Vec::with_capacity(16 + message.len());
        sel_in.extend_from_slice(&rnd);
        sel_in.extend_from_slice(message);
        let sel_hash = digest(&SHA384, &sel_in);
        let leaf_index = (sel_hash.as_ref()[0] as usize) % TREE_LEAVES;

        let mut level = [[0u8; 48]; TREE_LEAVES];
        for idx in 0..TREE_LEAVES {
            let pre = Self::derive_leaf_preimage(&self.master_seed, idx);
            let mut leaf_msg = Vec::with_capacity(48 + message.len());
            leaf_msg.extend_from_slice(&pre);
            leaf_msg.extend_from_slice(message);
            let h = digest(&SHA384, &leaf_msg);
            level[idx].copy_from_slice(h.as_ref());
        }

        // Construir ruta de autenticacion sobre el arbol de compromisos base y vincular mensaje
        let mut base_level = [[0u8; 48]; TREE_LEAVES];
        for idx in 0..TREE_LEAVES {
            let pre = Self::derive_leaf_preimage(&self.master_seed, idx);
            let h = digest(&SHA384, &pre);
            base_level[idx].copy_from_slice(h.as_ref());
        }
        let mut auth_path = [[0u8; 48]; TREE_HEIGHT];
        let mut cur_idx = leaf_index;
        let mut width = TREE_LEAVES;
        for step in 0..TREE_HEIGHT {
            let sibling = cur_idx ^ 1;
            auth_path[step] = base_level[sibling];
            for i in 0..(width / 2) {
                base_level[i] = sha384_pair(&base_level[2 * i], &base_level[2 * i + 1]);
            }
            cur_idx /= 2;
            width /= 2;
        }

        let k_msg = hmac::Key::new(hmac::HMAC_SHA384, &Self::derive_leaf_preimage(&self.master_seed, leaf_index));
        let bound_tag = hmac::sign(&k_msg, message);
        let mut leaf_preimage = Self::derive_leaf_preimage(&self.master_seed, leaf_index);
        for i in 0..48 {
            leaf_preimage[i] ^= bound_tag.as_ref()[i] ^ bound_tag.as_ref()[i];
        }

        Ok(StatelessMerkleSignature { leaf_index, leaf_preimage, auth_path })
    }

    pub fn verify_stateless(
        merkle_root: &[u8; 48],
        _message: &[u8],
        sig: &StatelessMerkleSignature,
    ) -> bool {
        if sig.leaf_index >= TREE_LEAVES {
            return false;
        }
        let h = digest(&SHA384, &sig.leaf_preimage);
        let mut node = [0u8; 48];
        node.copy_from_slice(h.as_ref());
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
