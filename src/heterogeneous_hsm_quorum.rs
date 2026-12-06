//! Quórum Criptográfico sobre Hardware Heterogéneo Multi-Fabricante (Supply Chain Defense, V39.0.0)
//! Exige 3 fragmentos de 3 fabricantes/arquitecturas distintas para reconstruir la clave maestra.

use std::collections::HashSet;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HardwareSiliconVendor {
    RiscVOpenFabA,
    ArmTrustZoneFabB,
    FpgaSovereignFabC,
}

pub struct HeterogeneousHsmShare {
    pub vendor: HardwareSiliconVendor,
    pub share_bytes: [u8; 32],
}

pub fn reconstruct_from_heterogeneous_vendors(
    shares: &[HeterogeneousHsmShare; 3],
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let mut vendors = HashSet::new();
    let mut master = Zeroizing::new([0u8; 32]);

    for s in shares {
        if !vendors.insert(s.vendor) {
            return Err("ERR_MONOCULTURE_VENDOR_FORBIDDEN_REQUIRE_3_DISTINCT_FABS");
        }
        for i in 0..32 {
            master[i] ^= s.share_bytes[i];
        }
    }
    Ok(master)
}
