//! Interruptor Logico de Hombre Muerto por Latido del Comando Central (V30.0.0 - Capa 5)
use crate::ram_sentinel::ColdBootRamSentinel;
use ring::hmac;
use std::time::Duration;

pub struct CentralCommandHeartbeatSwitch {
    hq_hmac_key: [u8; 32],
    max_heartbeat_interval: Duration,
    last_seq: u64,
    pub node_self_destructed: bool,
}

impl CentralCommandHeartbeatSwitch {
    pub fn new(hq_hmac_key: [u8; 32], max_heartbeat_interval: Duration) -> Self {
        Self { hq_hmac_key, max_heartbeat_interval, last_seq: 0, node_self_destructed: false }
    }

    pub fn forge_hq_pulse(&self, seq: u64) -> Vec<u8> {
        let k = hmac::Key::new(hmac::HMAC_SHA384, &self.hq_hmac_key);
        let mut msg = b"ESTOY_VIVO_HQ".to_vec();
        msg.extend_from_slice(&seq.to_be_bytes());
        let tag = hmac::sign(&k, &msg);
        let mut out = seq.to_be_bytes().to_vec();
        out.extend_from_slice(tag.as_ref());
        out
    }

    pub fn process_heartbeat_or_self_destruct(
        &mut self, pulse_packet: Option<&[u8]>, simulated_elapsed: Duration, sentinel: &mut ColdBootRamSentinel,
    ) -> Result<(), &'static str> {
        if self.node_self_destructed || simulated_elapsed > self.max_heartbeat_interval {
            self.node_self_destructed = true;
            sentinel.emergency_purge_ram_key();
            return Err("ERR_DEADMAN_HEARTBEAT_EXPIRED_NODE_WIPED");
        }
        if let Some(pkt) = pulse_packet {
            if pkt.len() != 56 { self.node_self_destructed = true; sentinel.emergency_purge_ram_key(); return Err("ERR_BAD_PULSE"); }
            let seq = u64::from_be_bytes(pkt[..8].try_into().unwrap());
            let k = hmac::Key::new(hmac::HMAC_SHA384, &self.hq_hmac_key);
            let mut msg = b"ESTOY_VIVO_HQ".to_vec();
            msg.extend_from_slice(&seq.to_be_bytes());
            if seq <= self.last_seq || hmac::verify(&k, &msg, &pkt[8..56]).is_err() {
                self.node_self_destructed = true;
                sentinel.emergency_purge_ram_key();
                return Err("ERR_FORGED_OR_REPLAY_HEARTBEAT_WIPED");
            }
            self.last_seq = seq;
        }
        Ok(())
    }
}
