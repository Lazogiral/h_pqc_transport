//! Criptografia Caotica No Lineal, Detector EM y Cascada Tri-Algoritmo (HPQC-NEXUS V91.0.0)
//! Capa 1: AES-256-GCM + Capa 2: ChaCha20-Poly1305 + Capa 3: ARX-SHA384 + HMAC-SHA384 (Encrypt-then-MAC).

use crate::ram_sentinel::ColdBootRamSentinel;
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, CHACHA20_POLY1305},
    digest::{digest, SHA384},
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

pub struct LogisticTentChaosPrng {
    x_q64: u64,
    mu_q64: u64,
}

impl LogisticTentChaosPrng {
    pub fn from_pqc_seed(seed: &[u8; 32]) -> Self {
        let mut a = u64::from_le_bytes(seed[0..8].try_into().unwrap()) | 1;
        let b = u64::from_le_bytes(seed[8..16].try_into().unwrap());
        let mu = 0xF800_0000_0000_0000u64 | (b >> 5);
        for _ in 0..32 {
            a = Self::iterate_map(a, mu);
        }
        Self { x_q64: a, mu_q64: mu }
    }

    #[inline(always)]
    fn iterate_map(x: u64, mu: u64) -> u64 {
        let tent = if (x >> 63) == 0 { x << 1 } else { (!x) << 1 };
        let prod = ((tent as u128) * (mu as u128)) >> 64;
        (prod as u64).rotate_left(13) ^ x.wrapping_mul(0x9E37_79B9_7F4A_7C15)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.x_q64 = Self::iterate_map(self.x_q64, self.mu_q64);
        self.x_q64
    }

    pub fn compute_lyapunov_divergence_bits(seed: &[u8; 32], rounds: usize) -> usize {
        let mut s_perturbed = *seed;
        s_perturbed[0] ^= 0x01;
        let mut p1 = Self::from_pqc_seed(seed);
        let mut p2 = Self::from_pqc_seed(&s_perturbed);
        let mut diff_bits = 0usize;
        for _ in 0..rounds {
            diff_bits += (p1.next_u64() ^ p2.next_u64()).count_ones() as usize;
        }
        diff_bits / rounds.max(1)
    }
}

pub struct ChaosBattlefieldCluster {
    prng: LogisticTentChaosPrng,
    detector: EmPowerAnomalyDetector,
    active_nodes: [bool; 6],
    node_shares: [[u8; 32]; 6],
}

impl Drop for ChaosBattlefieldCluster {
    fn drop(&mut self) {
        for s in &mut self.node_shares {
            s.zeroize();
        }
    }
}

impl ChaosBattlefieldCluster {
    pub fn from_pqc_seed(seed: &[u8; 32]) -> Result<Self, &'static str> {
        let mut prng = LogisticTentChaosPrng::from_pqc_seed(seed);
        let mut shares = [[0u8; 32]; 6];
        for n in 0..6 {
            for i in 0..4 {
                shares[n][i * 8..(i + 1) * 8].copy_from_slice(&prng.next_u64().to_le_bytes());
            }
        }
        Ok(Self {
            prng,
            detector: EmPowerAnomalyDetector::new(500, 40),
            active_nodes: [true; 6],
            node_shares: shares,
        })
    }

    pub fn deploy_6_node_swarm(detector: EmPowerAnomalyDetector) -> Self {
        let mut cluster = Self::from_pqc_seed(&[0x42u8; 32]).unwrap();
        cluster.detector = detector;
        cluster
    }

    pub fn execute_traitor_node_o1(&mut self, node_idx: usize) {
        if node_idx < 6 {
            self.active_nodes[node_idx] = false;
            self.node_shares[node_idx].zeroize();
        }
    }

    pub fn surviving_nodes_count(&self) -> usize {
        self.active_nodes.iter().filter(|&&active| active).count()
    }

        pub fn process_mission_under_chaos(
        &mut self,
        node_latencies_ns: &[u64; 6],
        sentinel: &mut ColdBootRamSentinel,
    ) -> Result<[u8; 32], &'static str> {
        let mut healthy_count = 0usize;
        let mut acc = Vec::with_capacity(6 * 32 + 16);
        acc.extend_from_slice(b"HPQC-CHAOS-QUORUM-V52");

        for i in 0..6 {
            if !self.active_nodes[i] {
                continue;
            }
            if !self.detector.is_em_signature_honest(node_latencies_ns[i]) {
                self.execute_traitor_node_o1(i);
                continue;
            }
            healthy_count += 1;
            acc.extend_from_slice(&self.node_shares[i]);
        }

        if healthy_count < 3 {
            *sentinel = unsafe { core::mem::zeroed() };
            return Err("ERR_CHAOS_QUORUM_BELOW_50_PERCENT_RAM_PURGED");
        }

        let d = digest(&SHA384, &acc);
        let mut quorum_key = [0u8; 32];
        quorum_key.copy_from_slice(&d.as_ref()[..32]);
        Ok(quorum_key)
    }

        pub fn broadcast_swarm_order(&mut self, order: &[u8]) -> Result<Vec<Vec<u8>>, &'static str> {
        let mut packets = Vec::with_capacity(6);
        for node in 0..6u8 {
            if !self.active_nodes[node as usize] {
                continue;
            }
            let block = self.next_chaotic_block();
            let mut pkt = Vec::with_capacity(1 + 32 + order.len());
            pkt.push(node);
            pkt.extend_from_slice(&block);
            pkt.extend_from_slice(order);
            packets.push(pkt);
        }
        Ok(packets)
    }

    pub fn next_chaotic_block(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..(i + 1) * 8].copy_from_slice(&self.prng.next_u64().to_le_bytes());
        }
        out
    }

    pub fn lyapunov_avalanche_ratio(&self, seed: &[u8; 32], samples: usize) -> f64 {
        let avg_bits = LogisticTentChaosPrng::compute_lyapunov_divergence_bits(seed, samples.max(1));
        (avg_bits as f64) / 64.0
    }
}

pub struct EmPowerAnomalyDetector {
    baseline_ns: u64,
    tolerance_ns: u64,
}

impl EmPowerAnomalyDetector {
    pub fn new(baseline_ns: u64, tolerance_ns: u64) -> Self {
        Self { baseline_ns, tolerance_ns }
    }

    pub fn is_em_signature_honest(&self, elapsed_ns: u64) -> bool {
        let min_ok = self.baseline_ns.saturating_sub(self.tolerance_ns);
        let max_ok = self.baseline_ns.saturating_add(self.tolerance_ns);
        elapsed_ns >= min_ok && elapsed_ns <= max_ok
    }

    pub fn inspect_execution_timing(&self, elapsed_ns: u64) -> Result<(), &'static str> {
        if !self.is_em_signature_honest(elapsed_ns) {
            return Err("ERR_EM_POWER_SIDE_CHANNEL_PROBE_ANOMALY");
        }
        Ok(())
    }
}

pub struct QuantumRedundantCascadeCipher {
    k_aes: [u8; 32],
    k_chacha: [u8; 32],
    k_arx: [u8; 32],
    k_outer_mac: [u8; 32],
}

impl Drop for QuantumRedundantCascadeCipher {
    fn drop(&mut self) {
        self.k_aes.zeroize();
        self.k_chacha.zeroize();
        self.k_arx.zeroize();
        self.k_outer_mac.zeroize();
    }
}

impl QuantumRedundantCascadeCipher {
    pub fn from_master_secret(master: &[u8; 32]) -> Self {
        let d1 = digest(&SHA384, &[b"CASCADE-L1-AES".as_slice(), master].concat());
        let d2 = digest(&SHA384, &[b"CASCADE-L2-CHACHA".as_slice(), master].concat());
        let d3 = digest(&SHA384, &[b"CASCADE-L3-ARX".as_slice(), master].concat());
        let d4 = digest(&SHA384, &[b"CASCADE-L4-OUTER-MAC".as_slice(), master].concat());
        let (mut k1, mut k2, mut k3, mut k4) = ([0u8; 32], [0u8; 32], [0u8; 32], [0u8; 32]);
        k1.copy_from_slice(&d1.as_ref()[..32]);
        k2.copy_from_slice(&d2.as_ref()[..32]);
        k3.copy_from_slice(&d3.as_ref()[..32]);
        k4.copy_from_slice(&d4.as_ref()[..32]);
        Self { k_aes: k1, k_chacha: k2, k_arx: k3, k_outer_mac: k4 }
    }

    pub fn from_hybrid_pqc_secret(master: &[u8; 32]) -> Result<Self, &'static str> {
        Ok(Self::from_master_secret(master))
    }

    fn arx_xor(&self, nonce: &[u8; 12], data: &mut [u8]) {
        for (idx, chunk) in data.chunks_mut(48).enumerate() {
            let ks = digest(&SHA384, &[&self.k_arx[..], nonce, &(idx as u64).to_be_bytes()].concat());
            for (b, k) in chunk.iter_mut().zip(ks.as_ref().iter()) {
                *b ^= *k;
            }
        }
    }

    fn compute_outer_mac(&self, payload_without_mac: &[u8]) -> [u8; 16] {
        let key = hmac::Key::new(hmac::HMAC_SHA384, &self.k_outer_mac);
        let tag = hmac::sign(&key, payload_without_mac);
        let mut out = [0u8; 16];
        out.copy_from_slice(&tag.as_ref()[..16]);
        out
    }

    pub fn seal_triple_cascade(&self, plaintext: &[u8]) -> Result<Vec<u8>, &'static str> {
        let rng = SystemRandom::new();
        let (mut n1, mut n2) = ([0u8; 12], [0u8; 12]);
        rng.fill(&mut n1).map_err(|_| "ERR_CASCADE_RNG")?;
        rng.fill(&mut n2).map_err(|_| "ERR_CASCADE_RNG")?;

        let aes = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &self.k_aes).map_err(|_| "ERR_AES")?);
        let mut buf = plaintext.to_vec();
        aes.seal_in_place_append_tag(Nonce::assume_unique_for_key(n1), Aad::empty(), &mut buf)
            .map_err(|_| "ERR_AES_SEAL")?;

        let chacha = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &self.k_chacha).map_err(|_| "ERR_CHACHA")?);
        chacha.seal_in_place_append_tag(Nonce::assume_unique_for_key(n2), Aad::empty(), &mut buf)
            .map_err(|_| "ERR_CHACHA_SEAL")?;

        self.arx_xor(&n1, &mut buf);

        let mut out = Vec::with_capacity(24 + buf.len() + 16);
        out.extend_from_slice(&n1);
        out.extend_from_slice(&n2);
        out.extend_from_slice(&buf);
        let outer_mac = self.compute_outer_mac(&out);
        out.extend_from_slice(&outer_mac);
        Ok(out)
    }

    pub fn open_triple_cascade(&self, blob: &[u8]) -> Result<Vec<u8>, &'static str> {
        if blob.len() < 24 + 32 + 16 {
            return Err("ERR_CASCADE_TRUNCATED");
        }
        let mac_offset = blob.len() - 16;
        let expected_mac = self.compute_outer_mac(&blob[..mac_offset]);
        if blob[mac_offset..].ct_eq(&expected_mac).unwrap_u8() != 1 {
            return Err("ERR_CASCADE_OUTER_MAC_REJECTED");
        }

        let mut n1 = [0u8; 12];
        let mut n2 = [0u8; 12];
        n1.copy_from_slice(&blob[0..12]);
        n2.copy_from_slice(&blob[12..24]);
        let mut buf = blob[24..mac_offset].to_vec();

        self.arx_xor(&n1, &mut buf);

        let chacha = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &self.k_chacha).map_err(|_| "ERR_CHACHA")?);
        let l2 = chacha.open_in_place(Nonce::assume_unique_for_key(n2), Aad::empty(), &mut buf)
            .map_err(|_| "ERR_CHACHA_OPEN")?.len();
        buf.truncate(l2);

        let aes = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &self.k_aes).map_err(|_| "ERR_AES")?);
        let plain = aes.open_in_place(Nonce::assume_unique_for_key(n1), Aad::empty(), &mut buf)
            .map_err(|_| "ERR_AES_OPEN")?;
        Ok(plain.to_vec())
    }
}
