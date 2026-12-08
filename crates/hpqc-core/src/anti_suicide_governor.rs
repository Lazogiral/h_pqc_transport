//! Gobernador Anti-Suicidio Accidental en Produccion V55.0.0 (#![no_std], #![deny(unsafe_code)])
//! Evita que un rayo cosmico (SEU) o un microcorte electrico mate el entorno de produccion:
//! 1. Auto-curacion silenciosa TMR 2-de-3 ante bit-flips por radiacion.
//! 2. Ventana de gracia transitoria (< 5000 us) ante caidas breves de voltaje.
//! 3. Purga letal de RAM autorizada unicamente por consenso de >= 2 dominios ortogonales.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GovernorAction {
    ContinueNominal,
    HealedCosmicRaySeuSilently,
    TransientBrownoutGraceHold,
    LethalRamPurgeAuthorized,
}

/// Registro triplicado (Triple Modular Redundancy) resistente a rayos cosmicos (SEU)
#[derive(Clone, Copy)]
pub struct CosmicRayTmrWord {
    a: u32,
    b: u32,
    c: u32,
}

impl CosmicRayTmrWord {
    pub const fn new(val: u32) -> Self {
        Self { a: val, b: val, c: val }
    }

    /// Lee y auto-repara silenciosamente por votacion mayoritaria 2-de-3
    pub fn read_and_self_heal(&mut self) -> (u32, bool) {
        let voted = (self.a & self.b) | (self.b & self.c) | (self.a & self.c);
        let had_seu = self.a != voted || self.b != voted || self.c != voted;
        self.a = voted;
        self.b = voted;
        self.c = voted;
        (voted, had_seu)
    }

    pub fn inject_cosmic_ray_upset_on_copy_a(&mut self, bit: u8) {
        self.a ^= 1u32 << (bit % 32);
    }
}

pub struct AntiSuicideProductionGovernor {
    pub state_word: CosmicRayTmrWord,
    pub cosmic_seu_healed_count: u32,
    pub max_transient_brownout_us: u64,
}

impl AntiSuicideProductionGovernor {
    pub const fn new(initial_state: u32, max_transient_brownout_us: u64) -> Self {
        Self {
            state_word: CosmicRayTmrWord::new(initial_state),
            cosmic_seu_healed_count: 0,
            max_transient_brownout_us,
        }
    }

    /// Evalua telemetria fisica y criptografica antes de autorizar cualquier purga destructiva
    pub fn evaluate_production_safety(
        &mut self,
        brownout_duration_us: u64,
        critical_voltage_loss: bool,
        crypto_integrity_breach: bool,
        physical_tamper_tripped: bool,
    ) -> GovernorAction {
        let (_val, had_seu) = self.state_word.read_and_self_heal();
        if had_seu {
            self.cosmic_seu_healed_count = self.cosmic_seu_healed_count.saturating_add(1);
        }

        // Contar cuantos dominios ortogonales confirman un ataque real (minimo 2 requeridos)
        let mut orthogonal_alarms: u8 = 0;
        if critical_voltage_loss && brownout_duration_us > self.max_transient_brownout_us {
            orthogonal_alarms += 1;
        }
        if crypto_integrity_breach {
            orthogonal_alarms += 1;
        }
        if physical_tamper_tripped {
            orthogonal_alarms += 1;
        }

        if orthogonal_alarms >= 2 {
            return GovernorAction::LethalRamPurgeAuthorized;
        }
        if critical_voltage_loss && brownout_duration_us <= self.max_transient_brownout_us {
            return GovernorAction::TransientBrownoutGraceHold;
        }
        if had_seu {
            return GovernorAction::HealedCosmicRaySeuSilently;
        }
        GovernorAction::ContinueNominal
    }
}
