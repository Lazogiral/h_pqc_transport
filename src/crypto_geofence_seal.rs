//! Cifrado Basado en Ubicacion Autenticada (Cryptographic Geo-Fencing Anti-Spoofing, V39.0.0)
//! Bloquea las claves y purga la RAM automaticamente si el nodo sale del perimetro operativo autorizado.

use crate::ram_sentinel::ColdBootRamSentinel;
use ring::{hkdf::{Salt, HKDF_SHA384}, hmac};
use zeroize::Zeroizing;

struct KeyLen32;
impl ring::hkdf::KeyType for KeyLen32 {
    fn len(&self) -> usize { 32 }
}

pub struct OperationalGeoFence {
    pub min_lat_microdeg: i64,
    pub max_lat_microdeg: i64,
    pub min_lon_microdeg: i64,
    pub max_lon_microdeg: i64,
    pub zone_id: u32,
}

impl OperationalGeoFence {
    pub fn contains(&self, lat_microdeg: i64, lon_microdeg: i64) -> bool {
        (self.min_lat_microdeg..=self.max_lat_microdeg).contains(&lat_microdeg)
            && (self.min_lon_microdeg..=self.max_lon_microdeg).contains(&lon_microdeg)
    }
}

pub fn derive_geofenced_mission_key(
    base_secret: &[u8; 32],
    gnss_beacon_hmac_key: &[u8; 32],
    lat_microdeg: i64,
    lon_microdeg: i64,
    external_gnss_mac: &[u8],
    fence: &OperationalGeoFence,
    sentinel: &mut ColdBootRamSentinel,
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    // 1. Verificar firma externa de baliza GNSS (bloquea GPS spoofing)
    let k_mac = hmac::Key::new(hmac::HMAC_SHA384, gnss_beacon_hmac_key);
    let mut msg = Vec::with_capacity(20);
    msg.extend_from_slice(&fence.zone_id.to_be_bytes());
    msg.extend_from_slice(&lat_microdeg.to_be_bytes());
    msg.extend_from_slice(&lon_microdeg.to_be_bytes());
    if hmac::verify(&k_mac, &msg, external_gnss_mac).is_err() {
        sentinel.emergency_purge_ram_key();
        return Err("ERR_GNSS_SPOOFING_DETECTED_RAM_PURGED");
    }

    // 2. Si el nodo fue capturado y trasladado fuera de la zona operativa -> purga inmediata
    if !fence.contains(lat_microdeg, lon_microdeg) {
        sentinel.emergency_purge_ram_key();
        return Err("ERR_NODE_OUTSIDE_GEOFENCE_CAPTURED_RAM_PURGED");
    }

    let salt = Salt::new(HKDF_SHA384, &fence.zone_id.to_be_bytes());
    let prk = salt.extract(base_secret);
    let okm = prk.expand(&[b"HPQC-NEXUS-GEOFENCE-KEY-V39"], KeyLen32).map_err(|_| "ERR_HKDF")?;
    let mut out = Zeroizing::new([0u8; 32]);
    okm.fill(&mut *out).map_err(|_| "ERR_HKDF_FILL")?;
    Ok(out)
}
