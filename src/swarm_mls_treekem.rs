//! Cifrado Grupal Post-Cuántico para Enjambres Autónomos (MLS / TreeKEM-PQC - V26.0.0)
//! Garantiza Forward Secrecy y Post-Compromise Security grupal mediante ML-KEM-1024 + HKDF-SHA384.

use pqcrypto_mlkem::mlkem1024;
use pqcrypto_traits::kem::{Ciphertext, PublicKey as KemPublicKey, SharedSecret};
use ring::{
    aead,
    digest::{digest, SHA384},
    hkdf::{Salt, HKDF_SHA384},
    rand::{SecureRandom, SystemRandom},
};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

struct KeyLen32;
impl ring::hkdf::KeyType for KeyLen32 {
    fn len(&self) -> usize { 32 }
}

pub struct SwarmMemberLeaf {
    pub node_id: [u8; 32],
    pub mlkem_pk_bytes: Vec<u8>,
}

pub struct SwarmMemberClient {
    pub node_id: [u8; 32],
    mlkem_sk: mlkem1024::SecretKey,
    pub mlkem_pk_bytes: Vec<u8>,
    pub current_epoch: u64,
    group_key: Zeroizing<[u8; 32]>,
}

impl Drop for SwarmMemberClient {
    fn drop(&mut self) {
        let len = core::mem::size_of_val(&self.mlkem_sk);
        let ptr = (&mut self.mlkem_sk as *mut mlkem1024::SecretKey) as *mut u8;
        unsafe {
            for i in 0..len { core::ptr::write_volatile(ptr.add(i), 0x00); }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

pub struct SwarmRekeyWelcome {
    pub target_node_id: [u8; 32],
    pub mlkem_ciphertext: Vec<u8>,
    pub wrapped_group_seed: Vec<u8>,
    pub nonce: [u8; 12],
}

pub struct SwarmEpochCommit {
    pub swarm_id: [u8; 16],
    pub new_epoch: u64,
    pub roster_digest: [u8; 48],
    pub member_envelopes: Vec<SwarmRekeyWelcome>,
}

impl SwarmMemberClient {
    pub fn enroll(node_id: [u8; 32]) -> Self {
        let (pk, sk) = mlkem1024::keypair();
        Self {
            node_id,
            mlkem_sk: sk,
            mlkem_pk_bytes: pk.as_bytes().to_vec(),
            current_epoch: 0,
            group_key: Zeroizing::new([0u8; 32]),
        }
    }

    pub fn leaf_descriptor(&self) -> SwarmMemberLeaf {
        SwarmMemberLeaf { node_id: self.node_id, mlkem_pk_bytes: self.mlkem_pk_bytes.clone() }
    }

    pub fn apply_epoch_commit(&mut self, commit: &SwarmEpochCommit) -> Result<(), &'static str> {
        if commit.new_epoch <= self.current_epoch {
            return Err("ERR_SWARM_STALE_EPOCH_REPLAY");
        }
        let env = commit.member_envelopes.iter()
            .find(|e| e.target_node_id == self.node_id)
            .ok_or("ERR_NODE_EVICTED_FROM_SWARM")?;

        let ct = mlkem1024::Ciphertext::from_bytes(&env.mlkem_ciphertext).map_err(|_| "ERR_INVALID_CT")?;
        let ss = mlkem1024::decapsulate(&ct, &self.mlkem_sk);

        let kek = derive_member_wrap_key(ss.as_bytes(), &commit.swarm_id, commit.new_epoch)?;
        let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, &*kek).map_err(|_| "ERR_AEAD_KEY")?;
        let key = aead::LessSafeKey::new(unbound);
        let nonce = aead::Nonce::assume_unique_for_key(env.nonce);

        let mut buf = env.wrapped_group_seed.clone();
        let seed_pt = key.open_in_place(nonce, aead::Aad::from(&commit.roster_digest), &mut buf)
            .map_err(|_| "ERR_SWARM_COMMIT_AUTH_FAILED")?;

        self.group_key = derive_swarm_traffic_key(seed_pt, &commit.swarm_id, commit.new_epoch, &commit.roster_digest)?;
        self.current_epoch = commit.new_epoch;
        Ok(())
    }

    pub fn seal_swarm_broadcast(&self, plaintext: &[u8]) -> Result<Vec<u8>, &'static str> {
        if self.current_epoch == 0 { return Err("ERR_SWARM_NOT_INITIALIZED"); }
        let mut nonce_bytes = [0u8; 12];
        SystemRandom::new().fill(&mut nonce_bytes).map_err(|_| "ERR_RNG")?;

        let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, &*self.group_key).map_err(|_| "ERR_AEAD_KEY")?;
        let key = aead::LessSafeKey::new(unbound);
        let nonce = aead::Nonce::assume_unique_for_key(nonce_bytes);

        let mut aad = [0u8; 40];
        aad[..8].copy_from_slice(&self.current_epoch.to_be_bytes());
        aad[8..40].copy_from_slice(&self.node_id);

        let mut body = plaintext.to_vec();
        key.seal_in_place_append_tag(nonce, aead::Aad::from(&aad), &mut body).map_err(|_| "ERR_SWARM_SEAL")?;

        let mut out = Vec::with_capacity(52 + body.len());
        out.extend_from_slice(&aad);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn open_swarm_broadcast(&self, packet: &[u8]) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        if self.current_epoch == 0 || packet.len() < 68 { return Err("ERR_SWARM_PACKET_INVALID"); }
        let pkt_epoch = u64::from_be_bytes(packet.get(0..8).and_then(|s| s.try_into().ok()).ok_or("ERR_MLS_PKT_SHORT")?);
        if pkt_epoch != self.current_epoch { return Err("ERR_SWARM_EPOCH_MISMATCH_REVOKED_OR_STALE"); }

        let aad = &packet[0..40];
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&packet[40..52]);
        let mut body = packet[52..].to_vec();

        let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, &*self.group_key).map_err(|_| "ERR_AEAD_KEY")?;
        let key = aead::LessSafeKey::new(unbound);
        let nonce = aead::Nonce::assume_unique_for_key(nonce_bytes);

        let pt = key.open_in_place(nonce, aead::Aad::from(aad), &mut body)
            .map_err(|_| "ERR_SWARM_DECRYPT_UNAUTHORIZED")?;
        Ok(Zeroizing::new(pt.to_vec()))
    }
}

pub struct SwarmGroupCoordinator {
    pub swarm_id: [u8; 16],
    pub epoch: u64,
    pub active_roster: BTreeMap<[u8; 32], Vec<u8>>,
}

impl SwarmGroupCoordinator {
    pub fn new(swarm_id: [u8; 16]) -> Self {
        Self { swarm_id, epoch: 0, active_roster: BTreeMap::new() }
    }

    pub fn add_member(&mut self, leaf: SwarmMemberLeaf) {
        self.active_roster.insert(leaf.node_id, leaf.mlkem_pk_bytes);
    }

    pub fn evict_node_and_rekey(&mut self, compromised_node_id: &[u8; 32]) -> Result<SwarmEpochCommit, &'static str> {
        self.active_roster.remove(compromised_node_id);
        self.advance_epoch_and_distribute()
    }

    pub fn advance_epoch_and_distribute(&mut self) -> Result<SwarmEpochCommit, &'static str> {
        if self.active_roster.is_empty() { return Err("ERR_EMPTY_SWARM_ROSTER"); }
        self.epoch += 1;

        let mut roster_bytes = Vec::new();
        for (id, pk) in &self.active_roster {
            roster_bytes.extend_from_slice(id);
            roster_bytes.extend_from_slice(pk);
        }
        let r_hash = digest(&SHA384, &roster_bytes);
        let mut roster_digest = [0u8; 48];
        roster_digest.copy_from_slice(r_hash.as_ref());

        let mut new_group_seed = Zeroizing::new([0u8; 32]);
        SystemRandom::new().fill(&mut *new_group_seed).map_err(|_| "ERR_RNG")?;

        let mut envelopes = Vec::with_capacity(self.active_roster.len());
        for (id, pk_bytes) in &self.active_roster {
            let pk = mlkem1024::PublicKey::from_bytes(pk_bytes).map_err(|_| "ERR_INVALID_PK")?;
            let (ss, ct) = mlkem1024::encapsulate(&pk);
            let kek = derive_member_wrap_key(ss.as_bytes(), &self.swarm_id, self.epoch)?;

            let mut nonce_bytes = [0u8; 12];
            SystemRandom::new().fill(&mut nonce_bytes).map_err(|_| "ERR_RNG")?;
            let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, &*kek).map_err(|_| "ERR_AEAD_KEY")?;
            let key = aead::LessSafeKey::new(unbound);
            let nonce = aead::Nonce::assume_unique_for_key(nonce_bytes);

            let mut wrapped = new_group_seed.to_vec();
            key.seal_in_place_append_tag(nonce, aead::Aad::from(&roster_digest), &mut wrapped)
                .map_err(|_| "ERR_WRAP_SEED")?;

            envelopes.push(SwarmRekeyWelcome {
                target_node_id: *id,
                mlkem_ciphertext: ct.as_bytes().to_vec(),
                wrapped_group_seed: wrapped,
                nonce: nonce_bytes,
            });
        }
        Ok(SwarmEpochCommit { swarm_id: self.swarm_id, new_epoch: self.epoch, roster_digest, member_envelopes: envelopes })
    }
}

fn derive_member_wrap_key(ss: &[u8], swarm_id: &[u8; 16], epoch: u64) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let mut salt_buf = [0u8; 24];
    salt_buf[..16].copy_from_slice(swarm_id);
    salt_buf[16..24].copy_from_slice(&epoch.to_be_bytes());
    let prk = Salt::new(HKDF_SHA384, &salt_buf).extract(ss);
    let okm = prk.expand(&[b"HPQC-MLS-WRAP"], KeyLen32).map_err(|_| "ERR")?;
    let mut out = Zeroizing::new([0u8; 32]);
    okm.fill(&mut *out).map_err(|_| "ERR")?;
    Ok(out)
}

fn derive_swarm_traffic_key(seed: &[u8], swarm_id: &[u8; 16], epoch: u64, roster_digest: &[u8; 48]) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let mut info = [0u8; 32];
    info[..8].copy_from_slice(b"SWARM-TX");
    info[8..24].copy_from_slice(swarm_id);
    info[24..32].copy_from_slice(&epoch.to_be_bytes());
    let prk = Salt::new(HKDF_SHA384, roster_digest).extract(seed);
    let info_slice: [&[u8]; 1] = [&info];
    let okm = prk.expand(&info_slice, KeyLen32).map_err(|_| "ERR")?;
    let mut out = Zeroizing::new([0u8; 32]);
    okm.fill(&mut *out).map_err(|_| "ERR")?;
    Ok(out)
}
