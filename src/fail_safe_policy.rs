//! Matriz de Supervivencia y Modo Degradado (Limp Mode - V31.0.0)
//! Tier 1 (Degradacion): fallo TPM -> bloquea llaves maestras, mantiene telemetria basica.
//! Tier 2 (Aislamiento): Cold Boot o debugger -> purga RAM agresiva y bloqueo fatal inmediato.
//! Tier 3 (Soberania): silencio de Heartbeat -> auto-borrado y exige llave fisica USB/SmartCard.

use crate::ram_sentinel::ColdBootRamSentinel;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimpModeTier {
    NominalSoberano,
    Tier1DegradadoRestringido,
    Tier2AislamientoPanicoRam,
    Tier3SoberaniaRequiereLlaveFisica,
}

#[derive(Debug, Clone)]
pub struct SurvivalPolicyState {
    pub tier: LimpModeTier,
    pub acceso_llaves_maestras: bool,
    pub telemetria_supervivencia_activa: bool,
    pub requiere_reprovisionamiento_usb_smartcard: bool,
}

pub fn evaluate_fail_safe_matrix(
    tpm_attestation_ok: bool,
    cold_boot_or_debugger_detected: bool,
    hq_heartbeat_alive: bool,
    physical_smartcard_present: bool,
    sentinel: &mut ColdBootRamSentinel,
) -> SurvivalPolicyState {
    // Tier 2 tiene prioridad maxima: ataque fisico o debugger -> purga RAM y aislamiento total
    if cold_boot_or_debugger_detected {
        sentinel.emergency_purge_ram_key();
        return SurvivalPolicyState {
            tier: LimpModeTier::Tier2AislamientoPanicoRam,
            acceso_llaves_maestras: false,
            telemetria_supervivencia_activa: false,
            requiere_reprovisionamiento_usb_smartcard: true,
        };
    }

    // Tier 3: perdida de latido del Comando Central -> auto-borrado y exige llave fisica
    if !hq_heartbeat_alive && !physical_smartcard_present {
        sentinel.emergency_purge_ram_key();
        return SurvivalPolicyState {
            tier: LimpModeTier::Tier3SoberaniaRequiereLlaveFisica,
            acceso_llaves_maestras: false,
            telemetria_supervivencia_activa: false,
            requiere_reprovisionamiento_usb_smartcard: true,
        };
    }

    // Tier 1: fallo de atestacion TPM -> modo restringido (sin llaves maestras, con enlace basico)
    if !tpm_attestation_ok {
        return SurvivalPolicyState {
            tier: LimpModeTier::Tier1DegradadoRestringido,
            acceso_llaves_maestras: false,
            telemetria_supervivencia_activa: true,
            requiere_reprovisionamiento_usb_smartcard: false,
        };
    }

    SurvivalPolicyState {
        tier: LimpModeTier::NominalSoberano,
        acceso_llaves_maestras: true,
        telemetria_supervivencia_activa: true,
        requiere_reprovisionamiento_usb_smartcard: false,
    }
}
