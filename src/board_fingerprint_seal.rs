//! Enclave Sellado a Huella Física de Placa (Hardware-Bound Software Root - V109.0.0)
//! Permite despliegue rápido en drones y hardware sin TPM 2.0 discreto (/dev/tpmrm0),
//! anclando las claves a la identidad única del silicio/placa + Secreto de Misión.

use crate::hardware_hsm_provider::{HardwareRootOfTrust, Tpm2HardwareEnclave};
use ring::hkdf;
use std::fs;
use zeroize::Zeroizing;

pub struct BoardFingerprintEnclave {
    inner_enclave: Tpm2HardwareEnclave,
}

impl BoardFingerprintEnclave {
    /// Deriva una raíz de sellado única vinculada al hardware físico actual y al secreto de misión
    pub fn bind_to_current_board(mission_psk: &[u8; 32]) -> Self {
        let mut hw_material = Zeroizing::new(Vec::with_capacity(256));
        for probe_path in [
            "/etc/machine-id",
            "/sys/class/dmi/id/product_uuid",
            "/sys/firmware/devicetree/base/serial-number",
        ] {
            if let Ok(content) = fs::read(probe_path) {
                hw_material.extend_from_slice(&content);
            }
        }
        hw_material.extend_from_slice(b"HPQC-BOARD-BOUND-V18");

        let salt = hkdf::Salt::new(hkdf::HKDF_SHA384, mission_psk);
        let prk = salt.extract(&hw_material);
        let okm = prk.expand(&[b"BOARD-SRK-32"], hkdf::HKDF_SHA256).unwrap();
        let mut board_srk = Zeroizing::new([0u8; 32]);
        okm.fill(&mut *board_srk).unwrap();

        Self {
            inner_enclave: Tpm2HardwareEnclave::initialize_with_hardware_probe(*board_srk),
        }
    }

    /// Permite simular cambio de placa/clonación de tarjeta SD en pruebas de laboratorio
    pub fn bind_with_custom_board_id(mission_psk: &[u8; 32], simulated_board_serial: &[u8]) -> Self {
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA384, mission_psk);
        let prk = salt.extract(simulated_board_serial);
        let okm = prk.expand(&[b"BOARD-SRK-32"], hkdf::HKDF_SHA256).unwrap();
        let mut board_srk = Zeroizing::new([0u8; 32]);
        okm.fill(&mut *board_srk).unwrap();

        Self {
            inner_enclave: Tpm2HardwareEnclave::initialize_with_hardware_probe(*board_srk),
        }
    }
}

impl HardwareRootOfTrust for BoardFingerprintEnclave {
    fn hardware_backend_name(&self) -> &'static str {
        "BOARD_FINGERPRINT_HKDF_SEALED_ENCLAVE"
    }

    fn seal_csp_to_hardware(&self, plaintext_csp: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.inner_enclave.seal_csp_to_hardware(plaintext_csp)
    }

    fn unseal_csp_from_hardware(&self, sealed_blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        self.inner_enclave.unseal_csp_from_hardware(sealed_blob)
    }
}
