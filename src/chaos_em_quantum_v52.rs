use crate::ram_sentinel::ColdBootRamSentinel;
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, CHACHA20_POLY1305},
    digest::{digest, SHA384},
    hkdf::{Salt, HKDF_SHA384},
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

struct KeyLen32;
impl ring::hkdf::KeyType for KeyLen32 {
    fn len(&self) -> usize { 32 }
}

pub struct EmPowerAnomalyDetector {
    pub baseline_mw: u32,
    pub tolerance_mw: u32,
}

impl EmPowerAnomalyDetector {
    pub const fn new(baseline_mw: u32, tolerance_mw: u32) -> Self {
        Self { baseline_mw, tolerance_mw }
    }
    pub fn is_em_signature_honest(&self, observed_mw: u32) -> bool {
        use core::hint::black_box;
        use core::sync::atomic::{fence, Ordering};
        let min_mw = self.baseline_mw.saturating_sub(self.tolerance_mw);
        let max_mw = self.baseline_mw.saturating_add(self.tolerance_mw);
        let mut quorum_sum: u32 = 0;
        if black_box(observed_mw) >= black_box(min_mw) { quorum_sum = quorum_sum.wrapping_add(0x1111_2222); }
        fence(Ordering::SeqCst);
        if black_box(observed_mw) <= black_box(max_mw) { quorum_sum = quorum_sum.wrapping_add(0x2222_1111); }
        fence(Ordering::SeqCst);
        black_box(quorum_sum) == 0x3333_3333u32
    }
}

pub struct ChaosBattlefieldCluster {
    pub total_nodes: usize,
    pub min_quorum: usize,
    pub alive_bitmask: u8,
    node_keys: [[u8; 32]; 6],
    pub em_detector: EmPowerAnomalyDetector,
}

impl ChaosBattlefieldCluster {
    pub fn deploy_6_node_swarm(em_detector: EmPowerAnomalyDetector) -> Self {
        let mut node_keys = [[0u8; 32]; 6];
        for i in 0..6 { node_keys[i] = [(i as u8 + 1).wrapping_mul(0x37); 32]; }
        Self { total_nodes: 6, min_quorum: 3, alive_bitmask: 0b0011_1111, node_keys, em_detector }
    }

    pub fn execute_traitor_node_o1(&mut self, node_idx: usize) {
        if node_idx < 6 {
            self.alive_bitmask &= !(1u8 << node_idx);
            self.node_keys[node_idx] = [0u8; 32];
        }
    }

    pub fn surviving_nodes_count(&self) -> usize {
        self.alive_bitmask.count_ones() as usize
    }

    pub fn process_mission_under_chaos(
        &mut self,
        observed_em_mw: &[u32; 6],
        sentinel: &mut ColdBootRamSentinel,
    ) -> Result<[u8; 32], &'static str> {
        for idx in 0..6 {
            if ((self.alive_bitmask >> idx) & 1) == 1 && !self.em_detector.is_em_signature_honest(observed_em_mw[idx]) {
                self.execute_traitor_node_o1(idx);
            }
        }
        if self.surviving_nodes_count() < self.min_quorum {
            sentinel.emergency_purge_ram_key();
            return Err("ERR_CHAOS_QUORUM_BELOW_50_PERCENT_RAM_PURGED");
        }
        let mut q_in = Vec::with_capacity(96);
        let mut taken = 0;
        for idx in 0..6 {
            if ((self.alive_bitmask >> idx) & 1) == 1 {
                q_in.extend_from_slice(&self.node_keys[idx]);
                taken += 1;
                if taken == self.min_quorum { break; }
            }
        }
        let d = digest(&SHA384, &q_in);
        let mut out = [0u8; 32];
        out.copy_from_slice(&d.as_ref()[..32]);
        Ok(out)
    }
}

pub struct QuantumRedundantCascadeCipher {
    k_aes: Zeroizing<[u8; 32]>,
    k_chacha: Zeroizing<[u8; 32]>,
    k_arx: Zeroizing<[u8; 32]>,
    k_outer_mac: Zeroizing<[u8; 32]>,
}

impl QuantumRedundantCascadeCipher {
    pub fn from_hybrid_pqc_secret(master: &[u8; 32]) -> Result<Self, &'static str> {
        let derive = |label: &[u8]| -> Result<Zeroizing<[u8; 32]>, &'static str> {
            let salt = Salt::new(HKDF_SHA384, b"HPQC-NEXUS-V114-QUANTUM-CASCADE");
            let prk = salt.extract(master);
            let info = [label];
            let okm = prk.expand(&info, KeyLen32).map_err(|_| "ERR_HKDF")?;
            let mut out = Zeroizing::new([0u8; 32]);
            okm.fill(&mut *out).map_err(|_| "ERR_HKDF_FILL")?;
            Ok(out)
        };
        Ok(Self {
            k_aes: derive(b"LAYER-1-AES256GCM")?,
            k_chacha: derive(b"LAYER-2-CHACHA20POLY1305")?,
            k_arx: derive(b"LAYER-3-QUANTUM-ARX-SPONGE")?,
            k_outer_mac: derive(b"LAYER-3-OUTER-ETM-MAC")?,
        })
    }

    fn build_cascade_aad(n1: &[u8; 12], n2: &[u8; 12], n3: &[u8; 12]) -> [u8; 36] {
        let mut aad = [0u8; 36];
        aad[0..12].copy_from_slice(n1);
        aad[12..24].copy_from_slice(n2);
        aad[24..36].copy_from_slice(n3);
        aad
    }

    /// Esponja de flujo SHA-384 de estado completo (48 bytes por bloque, sin truncamiento) y nonce exclusivo n3
    fn arx_xor(&self, nonce_arx: &[u8; 12], data: &mut [u8]) {
        let mut s_in = Zeroizing::new(Vec::with_capacity(52));
        s_in.extend_from_slice(b"ARX-L3\x00\x00");
        s_in.extend_from_slice(&*self.k_arx);
        s_in.extend_from_slice(nonce_arx);
        let mut blk = Zeroizing::new(digest(&SHA384, &s_in).as_ref().to_vec());
        for (i, b) in data.iter_mut().enumerate() {
            if i > 0 && i % 48 == 0 {
                let next = digest(&SHA384, &blk).as_ref().to_vec();
                *blk = next;
            }
            *b ^= blk[i % 48];
        }
    }

    fn compute_outer_etm_tag(&self, body: &[u8]) -> [u8; 16] {
        let key = hmac::Key::new(hmac::HMAC_SHA384, &*self.k_outer_mac);
        let tag = hmac::sign(&key, body);
        let mut out = [0u8; 16];
        out.copy_from_slice(&tag.as_ref()[..16]);
        out
    }

    pub fn seal_triple_cascade(&self, pt: &[u8]) -> Result<Vec<u8>, &'static str> {
        let rng = SystemRandom::new();
        let (mut n1, mut n2, mut n3) = ([0u8; 12], [0u8; 12], [0u8; 12]);
        rng.fill(&mut n1).map_err(|_| "ERR_RNG")?;
        rng.fill(&mut n2).map_err(|_| "ERR_RNG")?;
        rng.fill(&mut n3).map_err(|_| "ERR_RNG")?;
        let cascade_aad = Self::build_cascade_aad(&n1, &n2, &n3);

        let mut buf1 = pt.to_vec();
        let k1 = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &*self.k_aes).map_err(|_| "ERR_AES")?);
        k1.seal_in_place_append_tag(Nonce::assume_unique_for_key(n1), Aad::from(&cascade_aad), &mut buf1)
            .map_err(|_| "ERR_AES")?;

        let mut buf2 = buf1;
        let k2 = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &*self.k_chacha).map_err(|_| "ERR_CHACHA")?);
        k2.seal_in_place_append_tag(Nonce::assume_unique_for_key(n2), Aad::from(&cascade_aad), &mut buf2)
            .map_err(|_| "ERR_CHACHA")?;

        self.arx_xor(&n3, &mut buf2);
        let mut pkt = Vec::with_capacity(36 + buf2.len() + 16);
        pkt.extend_from_slice(&n1);
        pkt.extend_from_slice(&n2);
        pkt.extend_from_slice(&n3);
        pkt.extend_from_slice(&buf2);
        let outer_tag = self.compute_outer_etm_tag(&pkt);
        pkt.extend_from_slice(&outer_tag);
        Ok(pkt)
    }

    pub fn open_triple_cascade(&self, pkt: &[u8]) -> Result<Vec<u8>, &'static str> {
        if pkt.len() < 84 { return Err("ERR_SHORT"); }
        let (body, recv_outer_tag) = pkt.split_at(pkt.len() - 16);
        let expected_outer_tag = self.compute_outer_etm_tag(body);
        if recv_outer_tag.ct_eq(&expected_outer_tag).unwrap_u8() != 1 {
            return Err("ERR_OUTER_CASCADE_MAC_MISMATCH");
        }

        let n1: [u8; 12] = body[0..12].try_into().unwrap();
        let n2: [u8; 12] = body[12..24].try_into().unwrap();
        let n3: [u8; 12] = body[24..36].try_into().unwrap();
        let cascade_aad = Self::build_cascade_aad(&n1, &n2, &n3);
        let mut buf2 = body[36..].to_vec();
        self.arx_xor(&n3, &mut buf2);

        let k2 = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &*self.k_chacha).map_err(|_| "ERR_CHACHA")?);
        let b1 = k2
            .open_in_place(Nonce::assume_unique_for_key(n2), Aad::from(&cascade_aad), &mut buf2)
            .map_err(|_| "ERR_CHACHA")?;
        let mut buf1 = b1.to_vec();

        let k1 = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &*self.k_aes).map_err(|_| "ERR_AES")?);
        let pt = k1
            .open_in_place(Nonce::assume_unique_for_key(n1), Aad::from(&cascade_aad), &mut buf1)
            .map_err(|_| "ERR_AES")?;
        let _ = pt.ct_eq(pt);
        Ok(pt.to_vec())
    }
}

impl Drop for ChaosBattlefieldCluster {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.alive_bitmask.zeroize();
        for slot in self.node_keys.iter_mut() {
            slot.zeroize();
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    }
}
