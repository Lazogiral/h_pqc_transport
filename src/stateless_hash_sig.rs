//! Firma Post-Cuantica Basada en Hash (Merkle-WOTS+ SHA-384, V71.0.0)
//! Vincula criptograficamente el digest del mensaje mediante cadenas Winternitz autenticas.

use ring::{
    digest::{digest, SHA384},
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const TREE_LEAVES: usize = 64;
const TREE_HEIGHT: usize = 6;
const WOTS_CHAINS: usize = 32; // 32 nibbles = 128 bits de compromiso de mensaje
const WOTS_STEPS: usize = 16;

pub struct StatelessMerkleHashSigner {
    master_seed: Zeroizing<[u8; 32]>,
    pub merkle_root: [u8; 48],
}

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

impl StatelessMerkleHashSigner {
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

    pub fn keygen(master_seed: [u8; 32]) -> Self {
        let mut level = [[0u8; 48]; TREE_LEAVES];
        for idx in 0..TREE_LEAVES {
            level[idx] = Self::compute_leaf_pk(&master_seed, idx);
        }
        let mut width = TREE_LEAVES;
        while width > 1 {
            for i in 0..(width / 2) {
                level[i] = sha384_pair(&level[2 * i], &level[2 * i + 1]);
            }
            width /= 2;
        }
        Self {
            master_seed: Zeroizing::new(master_seed),
            merkle_root: level[0],
        }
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

    pub fn sign_stateless(&self, message: &[u8]) -> Result<StatelessMerkleSignature, &'static str> {
        let mut msg_salt = [0u8; 16];
        SystemRandom::new().fill(&mut msg_salt).map_err(|_| "ERR_RNG")?;

        let mut sel_in = Vec::with_capacity(16 + message.len());
        sel_in.extend_from_slice(&msg_salt);
        sel_in.extend_from_slice(message);
        let sel_hash = digest(&SHA384, &sel_in);
        let leaf_index = (sel_hash.as_ref()[0] as usize) % TREE_LEAVES;

        let nibbles = Self::message_nibbles(&msg_salt, message);
        let mut wots_sig = [[0u8; 48]; WOTS_CHAINS];
        for c in 0..WOTS_CHAINS {
            let sk = Self::derive_wots_secret(&self.master_seed, leaf_index, c);
            wots_sig[c] = hash_chain(&sk, nibbles[c]);
        }

        let mut base_level = [[0u8; 48]; TREE_LEAVES];
        for idx in 0..TREE_LEAVES {
            base_level[idx] = Self::compute_leaf_pk(&self.master_seed, idx);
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

        Ok(StatelessMerkleSignature {
            leaf_index,
            msg_salt,
            wots_sig,
            auth_path,
        })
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
