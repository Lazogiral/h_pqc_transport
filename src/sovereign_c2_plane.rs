//! Capa de Control y Comando Soberana (C2) con 4 Silos de Privilegio, Confirmacion 2P-Auth
//! y Heartbeat Desafio-Respuesta con Fail-Safe Diferenciado por Plataforma.

use crate::handshake::{HybridNodeIdentity, HybridSignature};
use ring::{
    digest::{digest, SHA384},
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub const TWO_PHASE_AUTH_WINDOW: Duration = Duration::from_secs(5);
pub const MAX_MISSED_HEARTBEATS_BEFORE_FAILSAFE: u8 = 3;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ControlPrivilegeSilo {
    TelemetryReadOnly = 1,
    NavigationGuidance = 2,
    AdministrationMaintenance = 3,
    CriticalActuation = 4,
}

impl ControlPrivilegeSilo {
    pub fn domain_label(self) -> &'static [u8] {
        match self {
            Self::TelemetryReadOnly => b"HPQC-C2-SILO-1-TELEMETRY-READONLY",
            Self::NavigationGuidance => b"HPQC-C2-SILO-2-NAVIGATION-GUIDANCE",
            Self::AdministrationMaintenance => b"HPQC-C2-SILO-3-ADMIN-MAINTENANCE",
            Self::CriticalActuation => b"HPQC-C2-SILO-4-CRITICAL-ACTUATION",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformType {
    AutonomousDrone,
    OrbitalSatellite,
    CriticalInfrastructureEnclave,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformFailSafeAction {
    NominalOperation,
    DroneAutonomousRthInertial,
    SatelliteSolarSafeModeHold,
    CriticalEnclaveLockAndPurge,
}

/// Heartbeat Desafio-Respuesta HMAC-SHA384 con histeresis anti-jitter (3 fallos consecutivos)
pub struct BidirectionalC2Heartbeat {
    session_key: Zeroizing<[u8; 32]>,
    platform: PlatformType,
    pending_challenge: Option<[u8; 16]>,
    node_monotonic_counter: u64,
    consecutive_misses: u8,
    pub failsafe_state: PlatformFailSafeAction,
}

impl BidirectionalC2Heartbeat {
    pub fn new(session_key: [u8; 32], platform: PlatformType) -> Self {
        Self {
            session_key: Zeroizing::new(session_key),
            platform,
            pending_challenge: None,
            node_monotonic_counter: 0,
            consecutive_misses: 0,
            failsafe_state: PlatformFailSafeAction::NominalOperation,
        }
    }

    pub fn issue_server_challenge(&mut self) -> Result<[u8; 16], &'static str> {
        let mut nonce = [0u8; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| "ERR_C2_HB_RNG")?;
        self.pending_challenge = Some(nonce);
        Ok(nonce)
    }

    pub fn compute_node_response(
        session_key: &[u8; 32],
        server_nonce: &[u8; 16],
        node_counter: u64,
    ) -> [u8; 32] {
        let key = hmac::Key::new(hmac::HMAC_SHA384, session_key);
        let mut msg = Vec::with_capacity(48);
        msg.extend_from_slice(b"HPQC-C2-HEARTBEAT-RESPONSE");
        msg.extend_from_slice(server_nonce);
        msg.extend_from_slice(&node_counter.to_be_bytes());
        let tag = hmac::sign(&key, &msg);
        let mut out = [0u8; 32];
        out.copy_from_slice(&tag.as_ref()[..32]);
        out
    }

    pub fn verify_node_heartbeat(
        &mut self,
        node_counter: u64,
        response_mac: &[u8; 32],
    ) -> Result<(), &'static str> {
        let Some(challenge) = self.pending_challenge.take() else {
            return Err("ERR_C2_NO_PENDING_CHALLENGE");
        };
        if node_counter <= self.node_monotonic_counter {
            self.register_missed_heartbeat();
            return Err("ERR_C2_HEARTBEAT_COUNTER_REPLAY");
        }
        let expected = Self::compute_node_response(&self.session_key, &challenge, node_counter);
        if expected.ct_eq(response_mac).unwrap_u8() != 1 {
            self.register_missed_heartbeat();
            return Err("ERR_C2_HEARTBEAT_MAC_INVALID");
        }
        self.node_monotonic_counter = node_counter;
        self.consecutive_misses = 0;
        self.failsafe_state = PlatformFailSafeAction::NominalOperation;
        Ok(())
    }

    pub fn register_missed_heartbeat(&mut self) -> PlatformFailSafeAction {
        self.pending_challenge = None;
        self.consecutive_misses = self.consecutive_misses.saturating_add(1);
        if self.consecutive_misses >= MAX_MISSED_HEARTBEATS_BEFORE_FAILSAFE {
            self.failsafe_state = match self.platform {
                PlatformType::AutonomousDrone => PlatformFailSafeAction::DroneAutonomousRthInertial,
                PlatformType::OrbitalSatellite => PlatformFailSafeAction::SatelliteSolarSafeModeHold,
                PlatformType::CriticalInfrastructureEnclave => {
                    self.session_key.zeroize();
                    PlatformFailSafeAction::CriticalEnclaveLockAndPurge
                }
            };
        }
        self.failsafe_state
    }
}
struct PreparedIntent {
    silo: ControlPrivilegeSilo,
    command_seq: u64,
    payload_digest_sha384: [u8; 48],
    challenge_token: [u8; 32],
    prepared_at: Instant,
}

impl Zeroize for PreparedIntent {
    fn zeroize(&mut self) {
        self.command_seq = 0;
        self.payload_digest_sha384.zeroize();
        self.challenge_token.zeroize();
    }
}

/// Controlador C2 de 4 Silos de Privilegio con Gate 2P-Auth (ventana estricta de 5 segundos)
pub struct SovereignC2Controller {
    hq_ed_pk: Vec<u8>,
    hq_mldsa_pk: Vec<u8>,
    local_op_ed_pk: Vec<u8>,
    local_op_mldsa_pk: Vec<u8>,
    last_executed_seq: u64,
    pending_intent: Option<PreparedIntent>,
}

impl SovereignC2Controller {
    pub fn new(
        hq_ed_pk: Vec<u8>,
        hq_mldsa_pk: Vec<u8>,
        local_op_ed_pk: Vec<u8>,
        local_op_mldsa_pk: Vec<u8>,
    ) -> Self {
        Self {
            hq_ed_pk,
            hq_mldsa_pk,
            local_op_ed_pk,
            local_op_mldsa_pk,
            last_executed_seq: 0,
            pending_intent: None,
        }
    }

    fn compute_payload_digest(silo: ControlPrivilegeSilo, seq: u64, payload: &[u8]) -> [u8; 48] {
        let mut buf = Vec::with_capacity(64 + payload.len());
        buf.extend_from_slice(silo.domain_label());
        buf.extend_from_slice(&seq.to_be_bytes());
        buf.extend_from_slice(payload);
        let d = digest(&SHA384, &buf);
        let mut out = [0u8; 48];
        out.copy_from_slice(d.as_ref());
        out
    }

    pub fn build_single_step_transcript(
        silo: ControlPrivilegeSilo,
        seq: u64,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + payload.len());
        out.extend_from_slice(silo.domain_label());
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    pub fn build_two_phase_execute_transcript(
        silo: ControlPrivilegeSilo,
        seq: u64,
        challenge_token: &[u8; 32],
        payload: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(96 + payload.len());
        out.extend_from_slice(b"HPQC-2P-AUTH-EXECUTE::");
        out.extend_from_slice(silo.domain_label());
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(challenge_token);
        out.extend_from_slice(payload);
        out
    }

    /// Ejecuta comandos de Silo 1 (Telemetria) y Silo 2 (Navegacion) en un solo paso
    pub fn execute_standard_silo(
        &mut self,
        silo: ControlPrivilegeSilo,
        seq: u64,
        payload: &[u8],
        operator_sig_opt: Option<&HybridSignature>,
    ) -> Result<Vec<u8>, &'static str> {
        if seq <= self.last_executed_seq {
            return Err("ERR_C2_REPLAY_SEQUENCE");
        }
        match silo {
            ControlPrivilegeSilo::TelemetryReadOnly => {
                self.last_executed_seq = seq;
                Ok(payload.to_vec())
            }
            ControlPrivilegeSilo::NavigationGuidance => {
                let sig = operator_sig_opt.ok_or("ERR_C2_SILO2_REQUIRES_OPERATOR_SIGNATURE")?;
                let transcript = Self::build_single_step_transcript(silo, seq, payload);
                if !HybridNodeIdentity::verify_transcript(
                    &self.local_op_ed_pk,
                    &self.local_op_mldsa_pk,
                    &transcript,
                    sig,
                ) {
                    return Err("ERR_C2_SILO2_INVALID_HYBRID_SIGNATURE");
                }
                self.last_executed_seq = seq;
                Ok(payload.to_vec())
            }
            ControlPrivilegeSilo::AdministrationMaintenance
            | ControlPrivilegeSilo::CriticalActuation => {
                Err("ERR_C2_PRIVILEGED_SILO_REQUIRES_2P_AUTH")
            }
        }
    }

    /// Paso 1 (2P-Auth): Registra intencion para Silo 3 o Silo 4 y emite token de desafio (5s TTL)
    pub fn prepare_privileged_command(
        &mut self,
        silo: ControlPrivilegeSilo,
        seq: u64,
        payload: &[u8],
        operator_prepare_sig: &HybridSignature,
    ) -> Result<[u8; 32], &'static str> {
        if matches!(
            silo,
            ControlPrivilegeSilo::TelemetryReadOnly | ControlPrivilegeSilo::NavigationGuidance
        ) {
            return Err("ERR_C2_SILO_DOES_NOT_USE_2P_AUTH");
        }
        if seq.le(&self.last_executed_seq) {
            return Err("ERR_C2_REPLAY_SEQUENCE");
        }

        let mut prep_transcript = Vec::with_capacity(64 + payload.len());
        prep_transcript.extend_from_slice(b"HPQC-2P-AUTH-PREPARE::");
        prep_transcript.extend_from_slice(silo.domain_label());
        prep_transcript.extend_from_slice(&seq.to_be_bytes());
        prep_transcript.extend_from_slice(payload);

        if !HybridNodeIdentity::verify_transcript(
            &self.local_op_ed_pk,
            &self.local_op_mldsa_pk,
            &prep_transcript,
            operator_prepare_sig,
        ) {
            return Err("ERR_C2_PREPARE_SIGNATURE_INVALID");
        }

        let mut challenge_token = [0u8; 32];
        SystemRandom::new()
            .fill(&mut challenge_token)
            .map_err(|_| "ERR_C2_2PAUTH_RNG")?;

        if let Some(mut old) = self.pending_intent.take() {
            old.zeroize();
        }

        self.pending_intent = Some(PreparedIntent {
            silo,
            command_seq: seq,
            payload_digest_sha384: Self::compute_payload_digest(silo, seq, payload),
            challenge_token,
            prepared_at: Instant::now(),
        });

        Ok(challenge_token)
    }

    /// Paso 2 (2P-Auth): Valida ventana <= 5s, token de desafio y firmas (Sello Dual en Silo 4)
    pub fn execute_privileged_command(
        &mut self,
        silo: ControlPrivilegeSilo,
        seq: u64,
        payload: &[u8],
        challenge_token: &[u8; 32],
        operator_exec_sig: &HybridSignature,
        hq_golden_seal_sig: Option<&HybridSignature>,
    ) -> Result<Vec<u8>, &'static str> {
        let mut intent = self
            .pending_intent
            .take()
            .ok_or("ERR_C2_NO_PREPARED_INTENT")?;

        if intent.prepared_at.elapsed() > TWO_PHASE_AUTH_WINDOW {
            intent.zeroize();
            return Err("ERR_C2_2P_AUTH_WINDOW_EXPIRED");
        }

        let actual_digest = Self::compute_payload_digest(silo, seq, payload);
        let token_ok = intent.challenge_token.ct_eq(challenge_token).unwrap_u8() == 1;
        let digest_ok = intent.payload_digest_sha384.ct_eq(&actual_digest).unwrap_u8() == 1;

        if intent.silo != silo || intent.command_seq != seq || !token_ok || !digest_ok {
            intent.zeroize();
            return Err("ERR_C2_2P_AUTH_PARAMETER_OR_TOKEN_MISMATCH");
        }

        let exec_transcript =
            Self::build_two_phase_execute_transcript(silo, seq, challenge_token, payload);

        if !HybridNodeIdentity::verify_transcript(
            &self.local_op_ed_pk,
            &self.local_op_mldsa_pk,
            &exec_transcript,
            operator_exec_sig,
        ) {
            intent.zeroize();
            return Err("ERR_C2_OPERATOR_EXECUTE_SIGNATURE_INVALID");
        }

        if silo == ControlPrivilegeSilo::CriticalActuation {
            let hq_sig = hq_golden_seal_sig.ok_or("ERR_C2_SILO4_REQUIRES_HQ_GOLDEN_SEAL")?;
            if !HybridNodeIdentity::verify_transcript(
                &self.hq_ed_pk,
                &self.hq_mldsa_pk,
                &exec_transcript,
                hq_sig,
            ) {
                intent.zeroize();
                return Err("ERR_C2_HQ_GOLDEN_SEAL_SIGNATURE_INVALID");
            }
        }

        intent.zeroize();
        self.last_executed_seq = seq;
        Ok(payload.to_vec())
    }
}


