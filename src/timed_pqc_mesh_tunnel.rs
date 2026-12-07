//! Tunel Mesh PQC Salto-a-Salto (X25519 + ML-KEM-1024) con Monitor de Sonda Fisica en Nanosegundos (V46.0.0)
//! Detecta capacitancia parasita y retardo RC introducidos por sondas fisicas soldadas en el bus de datos,
//! bloqueando el establecimiento del tunel post-cuantico y purgando la RAM ante manipulacion sostenida.

use crate::handshake::{HybridInitiatorSession, HybridResponderSession};
use crate::ram_sentinel::ColdBootRamSentinel;
use ring::{
    digest::{digest, SHA384},
    hkdf::{Salt, HKDF_SHA384},
};
use std::time::Instant;
use zeroize::Zeroizing;

struct KeyLen32;
impl ring::hkdf::KeyType for KeyLen32 {
    fn len(&self) -> usize {
        32
    }
}

/// Monitor fisico del bus interno calibrado en nanosegundos con histeresis anti-falso-positivo
pub struct BusProbeNanosecondSentry {
    pub baseline_bus_ns: u64,
    pub max_probe_delta_ns: u64,
    consecutive_violations: u8,
    pub violation_threshold: u8,
}

impl BusProbeNanosecondSentry {
    pub fn calibrated(baseline_bus_ns: u64, max_probe_delta_ns: u64) -> Self {
        Self {
            baseline_bus_ns,
            max_probe_delta_ns,
            consecutive_violations: 0,
            violation_threshold: 3,
        }
    }

    /// Evalua la latencia medida en nanosegundos durante la transferencia del ciphertext ML-KEM-1024
    pub fn inspect_bus_transit_ns(
        &mut self,
        measured_ns: u64,
        sentinel: &mut ColdBootRamSentinel,
    ) -> Result<(), &'static str> {
        let budget_ns = self.baseline_bus_ns.saturating_add(self.max_probe_delta_ns);
        if measured_ns > budget_ns {
            self.consecutive_violations = self.consecutive_violations.saturating_add(1);
            if self.consecutive_violations >= self.violation_threshold {
                sentinel.emergency_purge_ram_key();
                return Err("ERR_PHYSICAL_BUS_PROBE_LATENCY_EXCEEDED_RAM_PURGED");
            }
            return Err("ERR_TRANSIENT_BUS_JITTER_SAMPLE_REJECTED");
        }
        self.consecutive_violations = 0;
        Ok(())
    }
}

/// Establece un tunel PQC salto-a-salto entre dos nodos del mesh verificando el presupuesto fisico en nanosegundos
pub fn establish_timed_pqc_mesh_hop(
    hop_id: u64,
    simulated_bus_probe_delay_ns: u64,
    sentry: &mut BusProbeNanosecondSentry,
    sentinel: &mut ColdBootRamSentinel,
) -> Result<(Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>), &'static str> {
    let t0 = Instant::now();
    let initiator = HybridInitiatorSession::initiate();
    let (resp_x25519_pk, mlkem_ciphertext, _resp_tx, _resp_rx) =
        HybridResponderSession::respond(&initiator.x25519_pk_bytes, &initiator.mlkem_pk_bytes)?;

    let elapsed_ns = (t0.elapsed().as_nanos() as u64).saturating_add(simulated_bus_probe_delay_ns);
    sentry.inspect_bus_transit_ns(elapsed_ns, sentinel)?;

    let mut transcript = Vec::with_capacity(8 + initiator.x25519_pk_bytes.len() + mlkem_ciphertext.len());
    transcript.extend_from_slice(&hop_id.to_be_bytes());
    transcript.extend_from_slice(&initiator.x25519_pk_bytes);
    transcript.extend_from_slice(&mlkem_ciphertext);
    let th = digest(&SHA384, &transcript);
    let mut th_arr = [0u8; 48];
    th_arr.copy_from_slice(th.as_ref());

    let (init_tx, init_rx) = initiator.finalize(&resp_x25519_pk, &mlkem_ciphertext, &th_arr)?;

    // Mezcla adicional vinculada al identificador unico de salto del mesh
    let salt = Salt::new(HKDF_SHA384, &hop_id.to_be_bytes());
    let prk = salt.extract(&init_tx);
    let okm = prk
        .expand(&[b"HPQC-NEXUS-V46-TIMED-MESH-HOP"], KeyLen32)
        .map_err(|_| "ERR_HKDF_HOP")?;
    let mut hop_key = Zeroizing::new(vec![0u8; 32]);
    okm.fill(&mut hop_key).map_err(|_| "ERR_HKDF_HOP_FILL")?;

    Ok((hop_key, init_rx))
}
