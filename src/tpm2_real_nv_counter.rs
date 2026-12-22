//! Controlador Real de Contador Monotónico Hardware TPM 2.0 (/dev/tpmrm0) — V106.0.0
//! Opera directamente contra chips físicos Infineon OPTIGA SLB 9670 / Nuvoton NPCT750
//! con validación estricta del identificador de índice NV contra inyección de flags.

use crate::hardware_hsm_provider::SiliconOtpCounter;
use std::path::Path;
use std::process::Command;

pub fn validate_tpm2_nv_index_hex(nv_index_hex: &str) -> Result<(), &'static str> {
    let hex_digits = nv_index_hex
        .strip_prefix("0x")
        .or_else(|| nv_index_hex.strip_prefix("0X"))
        .ok_or("ERR_INVALID_TPM2_NV_INDEX_PREFIX")?;

    if hex_digits.is_empty()
        || hex_digits.len() > 8
        || !hex_digits.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Err("ERR_INVALID_TPM2_NV_INDEX_FORMAT");
    }
    Ok(())
}

#[derive(Debug)]
pub struct LinuxTpm2NvCounter {
    pub nv_index_hex: String,
    pub device_path: String,
}

impl LinuxTpm2NvCounter {
    pub fn connect(nv_index_hex: &str) -> Result<Self, &'static str> {
        validate_tpm2_nv_index_hex(nv_index_hex)?;

        let dev = if Path::new("/dev/tpmrm0").exists() {
            "/dev/tpmrm0"
        } else if Path::new("/dev/tpm0").exists() {
            "/dev/tpm0"
        } else {
            return Err("ERR_NO_PHYSICAL_TPM2_DEVICE_IN_DEV");
        };

        let tool_check = Command::new("which").arg("tpm2_nvread").output();
        if tool_check.map(|o| !o.status.success()).unwrap_or(true) {
            return Err("ERR_TPM2_TSS_TOOLS_NOT_INSTALLED");
        }

        Ok(Self {
            nv_index_hex: nv_index_hex.to_string(),
            device_path: dev.to_string(),
        })
    }

    pub fn provision_hardware_nv_counter(&self) -> Result<(), &'static str> {
        validate_tpm2_nv_index_hex(&self.nv_index_hex)?;
        let status = Command::new("tpm2_nvdefine")
            .env("TPM2TOOLS_TCTI", format!("device:{}", self.device_path))
            .args([
                &self.nv_index_hex,
                "-C",
                "o",
                "-s",
                "8",
                "-a",
                "nt=counter|ownerread|ownerwrite|authread|authwrite",
            ])
            .status()
            .map_err(|_| "ERR_TPM2_NVDEFINE_EXEC")?;

        if !status.success() {
            return Err("ERR_TPM2_NVDEFINE_REJECTED_BY_CHIP");
        }
        Ok(())
    }
}

impl SiliconOtpCounter for LinuxTpm2NvCounter {
    fn read_monotonic_fuse(&self) -> Result<u64, &'static str> {
        validate_tpm2_nv_index_hex(&self.nv_index_hex)?;
        let output = Command::new("tpm2_nvread")
            .env("TPM2TOOLS_TCTI", format!("device:{}", self.device_path))
            .args([&self.nv_index_hex, "-C", "o", "-s", "8"])
            .output()
            .map_err(|_| "ERR_TPM2_NVREAD_EXEC")?;

        if !output.status.success() || output.stdout.len() < 8 {
            return Err("ERR_TPM2_NVREAD_FAILED");
        }
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&output.stdout[..8]);
        Ok(u64::from_be_bytes(bytes))
    }

    fn burn_next_fuse(&mut self) -> Result<u64, &'static str> {
        validate_tpm2_nv_index_hex(&self.nv_index_hex)?;
        let status = Command::new("tpm2_nvincrement")
            .env("TPM2TOOLS_TCTI", format!("device:{}", self.device_path))
            .args([&self.nv_index_hex, "-C", "o"])
            .status()
            .map_err(|_| "ERR_TPM2_NVINCREMENT_EXEC")?;

        if !status.success() {
            return Err("ERR_TPM2_NVINCREMENT_FAILED");
        }
        self.read_monotonic_fuse()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TpmDeploymentPolicy {
    StrictHardwareOnly,
    AllowMissionSealedFallback,
}

pub enum AdaptiveOtpBackend {
    PhysicalTpm2(LinuxTpm2NvCounter),
    SoftwareMissionSealed(crate::hardware_hsm_provider::SimulatedSiliconOtp),
}

impl AdaptiveOtpBackend {
    pub fn initialize_with_policy(
        nv_index_hex: &str,
        policy: TpmDeploymentPolicy,
        fallback_initial_seq: u64,
    ) -> Result<Self, &'static str> {
        validate_tpm2_nv_index_hex(nv_index_hex)?;
        match LinuxTpm2NvCounter::connect(nv_index_hex) {
            Ok(tpm) => Ok(Self::PhysicalTpm2(tpm)),
            Err(e) => match policy {
                TpmDeploymentPolicy::StrictHardwareOnly => Err(e),
                TpmDeploymentPolicy::AllowMissionSealedFallback => Ok(Self::SoftwareMissionSealed(
                    crate::hardware_hsm_provider::SimulatedSiliconOtp::new(fallback_initial_seq),
                )),
            },
        }
    }
}
