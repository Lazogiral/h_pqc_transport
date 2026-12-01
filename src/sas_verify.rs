use crate::revocation::compute_node_fingerprint;
use ring::digest::{digest, SHA384};

const SAS_WORDS: [&str; 32] = [
    "ALFA", "ATLAS", "BRAVO", "CONDOR", "DELTA", "ECO", "FARO", "GAMA",
    "HALCON", "INDIO", "JADE", "KILO", "LIMA", "MAGMA", "NEXO", "OMEGA",
    "ORION", "PULSAR", "QUASAR", "RADAR", "SIERRA", "TANGO", "TITAN", "ULTRA",
    "VECTOR", "VORTEX", "XENON", "ZETA", "ANDES", "BOREAL", "CUMBRE", "FENIX",
];

pub fn compute_mutual_sas_words(ed_a: &[u8], pq_a: &[u8], ed_b: &[u8], pq_b: &[u8]) -> String {
    let fp_a = compute_node_fingerprint(ed_a, pq_a);
    let fp_b = compute_node_fingerprint(ed_b, pq_b);
    let (first, second) = if fp_a <= fp_b { (fp_a, fp_b) } else { (fp_b, fp_a) };
    let mut combined = Vec::with_capacity(96);
    combined.extend_from_slice(&first);
    combined.extend_from_slice(&second);
    let h = digest(&SHA384, &combined);
    let bytes = h.as_ref();
    (0..6).map(|i| SAS_WORDS[(bytes[i] as usize) & 0x1F]).collect::<Vec<_>>().join("-")
}
