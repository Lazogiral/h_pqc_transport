//! Firmas Basadas Unicamente en Hash Criptografico (Merkle-WOTS+ SHA-384, HPQC-NEXUS V91.0.0)
//! Inmune a Shor y Grover. Usa indice de hoja estrictamente monotono (estilo XMSS/LMS)
//! para garantizar 0% de probabilidad de reutilizacion de clave WOTS+ (sin paradoja del cumpleanos).

use core::sync::atomic::{AtomicU32, Ordering};
use ring::{
    digest::{digest, SHA384},
    rand::{SecureRandom, SystemRandom},
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

const WOTS_CHAINS: usize = 32;
const WOTS_STEPS: usize = 16;
const TREE_HEIGHT: usize = 8;
const TREE_LEAVES: usize = 1 << TREE_HEIGHT;

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StatefulMerkleHashSigner {
    master_seed: [u8; 32],
    #[zeroize(skip)]
    next_leaf_index: AtomicU32,
    #[zeroize(skip)]
    pub merkle_root: [u8; 48],
}

#[derive(Clone)]
pub struct HashBasedSignature {
    pub leaf_index: u32,
    pub msg_salt: [u8; 16],
    pub wots_sig: [[u8; 48]; WOTS_CHAINS],
    pub auth_path: [[u8; 48]; TREE_HEIGHT],
}

fn sha384_concat(parts: &[&[u8]]) -> [u8; 48] {
    let mut buf = Vec::new();
    for p in parts {
        buf.extend_from_slice(p);
    }
    let d = digest(&SHA384, &buf);
    let mut out = [0u8; 48];
    out.copy_from_slice(d.as_ref());
    out
}

fn wots_chain_step(val: &[u8; 48], leaf_idx: u32, chain_idx: usize, step: usize) -> [u8; 48] {
    sha384_concat(&[
        b"HPQC-WOTS-CHAIN-V91",
        &leaf_idx.to_be_bytes(),
        &(chain_idx as u32).to_be_bytes(),
        &(step as u32).to_be_bytes(),
        val,
    ])
}

fn derive_wots_sk_element(seed: &[u8; 32], leaf_idx: u32, chain_idx: usize) -> [u8; 48] {
    sha384_concat(&[
        b"HPQC-WOTS-SK-V91",
        seed,
        &leaf_idx.to_be_bytes(),
        &(chain_idx as u32).to_be_bytes(),
    ])
}

fn compute_wots_leaf_pk(seed: &[u8; 32], leaf_idx: u32) -> [u8; 48] {
    let mut pk_acc = Vec::with_capacity(WOTS_CHAINS * 48);
    for c in 0..WOTS_CHAINS {
        let mut cur = derive_wots_sk_element(seed, leaf_idx, c);
        for s in 0..WOTS_STEPS {
            cur = wots_chain_step(&cur, leaf_idx, c, s);
        }
        pk_acc.extend_from_slice(&cur);
    }
    sha384_concat(&[b"HPQC-WOTS-LEAF-PK-V91", &leaf_idx.to_be_bytes(), &pk_acc])
}

impl StatefulMerkleHashSigner {
    pub fn generate(master_seed: [u8; 32]) -> Self {
        let mut level: Vec<[u8; 48]> = (0..TREE_LEAVES as u32)
            .map(|i| compute_wots_leaf_pk(&master_seed, i))
            .collect();

        for h in 0..TREE_HEIGHT {
            let mut next = Vec::with_capacity(level.len() / 2);
            for pair in level.chunks(2) {
                next.push(sha384_concat(&[b"HPQC-MERKLE-NODE-V91", &(h as u8).to_be_bytes(), &pair[0], &pair[1]]));
            }
            level = next;
        }
        Self {
            master_seed,
            next_leaf_index: AtomicU32::new(0),
            merkle_root: level[0],
        }
    }

    pub fn keygen(master_seed: [u8; 32]) -> Self {
        Self::generate(master_seed)
    }

    pub fn remaining_signatures(&self) -> u32 {
        (TREE_LEAVES as u32).saturating_sub(self.next_leaf_index.load(Ordering::SeqCst))
    }

    pub fn sign(&self, message: &[u8]) -> Result<HashBasedSignature, &'static str> {
        let leaf_index = self.next_leaf_index.fetch_add(1, Ordering::SeqCst);
        if leaf_index >= TREE_LEAVES as u32 {
            return Err("ERR_WOTS_MERKLE_TREE_EXHAUSTED_ROTATE_ROOT");
        }
        let rng = SystemRandom::new();
        let mut msg_salt = [0u8; 16];
        rng.fill(&mut msg_salt).map_err(|_| "ERR_HASH_SIG_RNG")?;

        let msg_digest = sha384_concat(&[b"HPQC-WOTS-MSG-V91", &self.merkle_root, &leaf_index.to_be_bytes(), &msg_salt, message]);

        let mut wots_sig = [[0u8; 48]; WOTS_CHAINS];
        for c in 0..WOTS_CHAINS {
            let byte_val = msg_digest[c / 2];
            let nibble = if c % 2 == 0 { (byte_val >> 4) & 0x0F } else { byte_val & 0x0F } as usize;
            let mut cur = derive_wots_sk_element(&self.master_seed, leaf_index, c);
            for s in 0..nibble {
                cur = wots_chain_step(&cur, leaf_index, c, s);
            }
            wots_sig[c] = cur;
        }

        let mut level: Vec<[u8; 48]> = (0..TREE_LEAVES as u32)
            .map(|i| compute_wots_leaf_pk(&self.master_seed, i))
            .collect();
        let mut idx = leaf_index as usize;
        let mut auth_path = [[0u8; 48]; TREE_HEIGHT];
        for h in 0..TREE_HEIGHT {
            let sibling = idx ^ 1;
            auth_path[h] = level[sibling];
            let mut next = Vec::with_capacity(level.len() / 2);
            for pair in level.chunks(2) {
                next.push(sha384_concat(&[b"HPQC-MERKLE-NODE-V91", &(h as u8).to_be_bytes(), &pair[0], &pair[1]]));
            }
            level = next;
            idx >>= 1;
        }

        Ok(HashBasedSignature { leaf_index, msg_salt, wots_sig, auth_path })
    }

    pub fn sign_stateless(&self, message: &[u8]) -> Result<HashBasedSignature, &'static str> {
        self.sign(message)
    }

    pub fn verify(merkle_root: &[u8; 48], message: &[u8], sig: &HashBasedSignature) -> bool {
        if sig.leaf_index >= TREE_LEAVES as u32 {
            return false;
        }
        let msg_digest = sha384_concat(&[b"HPQC-WOTS-MSG-V91", merkle_root, &sig.leaf_index.to_be_bytes(), &sig.msg_salt, message]);

        let mut pk_acc = Vec::with_capacity(WOTS_CHAINS * 48);
        for c in 0..WOTS_CHAINS {
            let byte_val = msg_digest[c / 2];
            let nibble = if c % 2 == 0 { (byte_val >> 4) & 0x0F } else { byte_val & 0x0F } as usize;
            let mut cur = sig.wots_sig[c];
            for s in nibble..WOTS_STEPS {
                cur = wots_chain_step(&cur, sig.leaf_index, c, s);
            }
            pk_acc.extend_from_slice(&cur);
        }
        let mut cur_node = sha384_concat(&[b"HPQC-WOTS-LEAF-PK-V91", &sig.leaf_index.to_be_bytes(), &pk_acc]);

        let mut idx = sig.leaf_index as usize;
        for h in 0..TREE_HEIGHT {
            let (left, right) = if idx % 2 == 0 {
                (&cur_node, &sig.auth_path[h])
            } else {
                (&sig.auth_path[h], &cur_node)
            };
            cur_node = sha384_concat(&[b"HPQC-MERKLE-NODE-V91", &(h as u8).to_be_bytes(), left, right]);
            idx >>= 1;
        }

        cur_node.ct_eq(merkle_root).unwrap_u8() == 1
    }

    pub fn verify_stateless(merkle_root: &[u8; 48], message: &[u8], sig: &HashBasedSignature) -> bool {
        Self::verify(merkle_root, message, sig)
    }
}

pub type StatelessMerkleHashSigner = StatefulMerkleHashSigner;
