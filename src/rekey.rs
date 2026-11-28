use crate::handshake::{HybridInitiatorSession, HybridResponderSession};
use crate::shield::AeadEngine;
use crate::transport::{CovertTransport, WIRE_MTU};
use ring::hkdf::{Salt, HKDF_SHA384};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

struct KeyLen32;
impl ring::hkdf::KeyType for KeyLen32 {
    fn len(&self) -> usize { 32 }
}

pub const CTRL_APP_DATA: u8 = 0xA0;
pub const CTRL_REKEY_INIT: u8 = 0xA1;
pub const CTRL_REKEY_RESP: u8 = 0xA2;

#[derive(Clone, Copy)]
pub struct RekeyPolicy {
    pub min_packets_threshold: u64,
    pub max_packets_threshold: u64,
    pub min_interval_secs: u64,
    pub max_interval_secs: u64,
    pub previous_epoch_grace_secs: u64,
    /// Intervalo en milisegundos para retransmitir solicitudes de Rekeying ante pérdida UDP
    pub rekey_retransmit_ms: u64,
}

impl Default for RekeyPolicy {
    fn default() -> Self {
        Self {
            min_packets_threshold: 40_000,
            max_packets_threshold: 65_000,
            min_interval_secs: 180,
            max_interval_secs: 300,
            previous_epoch_grace_secs: 10, // Ventana amplia ante pérdida/reordenamiento UDP
            rekey_retransmit_ms: 400,
        }
    }
}

struct PendingRekeyState {
    target_epoch: u32,
    init_session: HybridInitiatorSession,
    cached_request_blob: Zeroizing<Vec<u8>>,
    last_transmitted: Instant,
}

/// Motor de doble época resiliente a pérdida de paquetes UDP e idempotente
pub struct EpochTunnelEngine {
    pub current_epoch: u32,
    pub active_engine: AeadEngine,
    previous_engine: Option<(AeadEngine, Instant)>,
    policy: RekeyPolicy,
    next_packet_limit: u64,
    next_time_limit: Instant,
    pending_rekey: Option<PendingRekeyState>,
    /// Respuesta cacheada de la última rotación para responder idempotentemente a retransmisiones
    last_completed_response: Option<(u32, Zeroizing<Vec<u8>>)>,
}

impl EpochTunnelEngine {
    pub fn new(initial_engine: AeadEngine, policy: RekeyPolicy) -> Self {
        let (pkt_lim, time_lim) = Self::roll_next_thresholds(policy);
        Self {
            current_epoch: 0,
            active_engine: initial_engine,
            previous_engine: None,
            policy,
            next_packet_limit: pkt_lim,
            next_time_limit: time_lim,
            pending_rekey: None,
            last_completed_response: None,
        }
    }

    fn roll_next_thresholds(policy: RekeyPolicy) -> (u64, Instant) {
        let pkt_lim = CovertTransport::csprng_range(
            policy.min_packets_threshold,
            policy.max_packets_threshold,
        )
        .unwrap_or(policy.min_packets_threshold);

        let secs = CovertTransport::csprng_range(
            policy.min_interval_secs,
            policy.max_interval_secs,
        )
        .unwrap_or(policy.min_interval_secs);

        (pkt_lim, Instant::now() + Duration::from_secs(secs))
    }

    pub fn should_initiate_rekey(&self) -> bool {
        if self.pending_rekey.is_some() {
            return false;
        }
        self.active_engine.current_tx_sequence() >= self.next_packet_limit
            || Instant::now() >= self.next_time_limit
    }

    /// Si hay una rotación en curso sin respuesta, devuelve el blob a retransmitir tras `rekey_retransmit_ms`
    pub fn poll_rekey_retransmission(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        let pending = self.pending_rekey.as_mut()?;
        if pending.last_transmitted.elapsed() >= Duration::from_millis(self.policy.rekey_retransmit_ms) {
            pending.last_transmitted = Instant::now();
            return Some(pending.cached_request_blob.clone());
        }
        None
    }

    pub fn cleanup_expired_epoch(&mut self) {
        if let Some((_, expires_at)) = &self.previous_engine {
            if Instant::now() >= *expires_at {
                self.previous_engine = None;
                self.last_completed_response = None;
            }
        }
    }

    fn derive_next_epoch_keys(
        chaining_secret: &[u8],
        new_tx: &[u8],
        new_rx: &[u8],
        next_epoch: u32,
    ) -> Result<(Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>), &'static str> {
        let mut salt_bytes = Vec::with_capacity(36);
        salt_bytes.extend_from_slice(b"HPQC-EPOCH-ROTATION-V4-");
        salt_bytes.extend_from_slice(&next_epoch.to_be_bytes());

        let salt = Salt::new(HKDF_SHA384, &salt_bytes);

        let mut ikm_tx = Zeroizing::new(Vec::with_capacity(64));
        ikm_tx.extend_from_slice(chaining_secret);
        ikm_tx.extend_from_slice(new_tx);
        let prk_tx = salt.extract(&ikm_tx);
        let okm_tx = prk_tx.expand(&[b"NEXT-TX".as_slice()], KeyLen32).map_err(|_| "ERR_HKDF")?;
        let mut final_tx = Zeroizing::new(vec![0u8; 32]);
        okm_tx.fill(&mut final_tx).map_err(|_| "ERR_HKDF")?;

        let mut ikm_rx = Zeroizing::new(Vec::with_capacity(64));
        ikm_rx.extend_from_slice(chaining_secret);
        ikm_rx.extend_from_slice(new_rx);
        let prk_rx = salt.extract(&ikm_rx);
        let okm_rx = prk_rx.expand(&[b"NEXT-RX".as_slice()], KeyLen32).map_err(|_| "ERR_HKDF")?;
        let mut final_rx = Zeroizing::new(vec![0u8; 32]);
        okm_rx.fill(&mut final_rx).map_err(|_| "ERR_HKDF")?;

        Ok((final_tx, final_rx))
    }

    /// PASO 1 (Iniciador): Genera y cachea el payload de solicitud (`CTRL_REKEY_INIT`)
    pub fn create_rekey_request(&mut self) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        if self.pending_rekey.is_some() {
            return Err("ERR_REKEY_ALREADY_IN_PROGRESS");
        }
        let target_epoch = self.current_epoch.checked_add(1).ok_or("ERR_EPOCH_OVERFLOW")?;
        let init_session = HybridInitiatorSession::initiate();

        let mut msg = Zeroizing::new(Vec::with_capacity(1 + 4 + 32 + init_session.mlkem_pk_bytes.len()));
        msg.push(CTRL_REKEY_INIT);
        msg.extend_from_slice(&target_epoch.to_be_bytes());
        msg.extend_from_slice(&init_session.x25519_pk_bytes);
        msg.extend_from_slice(&init_session.mlkem_pk_bytes);

        self.pending_rekey = Some(PendingRekeyState {
            target_epoch,
            init_session,
            cached_request_blob: msg.clone(),
            last_transmitted: Instant::now(),
        });
        Ok(msg)
    }

    /// PASO 2 (Receptor): Procesa `CTRL_REKEY_INIT` de forma 100% idempotente ante retransmisiones UDP
    pub fn handle_rekey_request(&mut self, payload: &[u8]) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        if payload.len() < 1 + 4 + 32 || payload[0] != CTRL_REKEY_INIT {
            return Err("ERR_INVALID_REKEY_INIT");
        }
        let target_epoch = u32::from_be_bytes(payload[1..5].try_into().unwrap());

        // IDEMPOTENCIA: Si ya rotamos a esta época y recibimos una retransmisión, devolvemos la respuesta cacheada
        if target_epoch == self.current_epoch {
            if let Some((cached_epoch, ref cached_resp)) = self.last_completed_response {
                if cached_epoch == target_epoch {
                    return Ok(cached_resp.clone());
                }
            }
        }

        if target_epoch != self.current_epoch + 1 {
            return Err("ERR_UNEXPECTED_TARGET_EPOCH");
        }

        let peer_x25519_pk = &payload[5..37];
        let peer_mlkem_pk = &payload[37..];

        let (local_x25519_pk, mlkem_ct, ss_cl, ss_pq) =
            HybridResponderSession::respond(peer_x25519_pk, peer_mlkem_pk)?;

        let mut transcript = Vec::new();
        transcript.extend_from_slice(b"HPQC-IN-BAND-REKEY-V4");
        transcript.extend_from_slice(&target_epoch.to_be_bytes());
        transcript.extend_from_slice(peer_x25519_pk);
        transcript.extend_from_slice(peer_mlkem_pk);
        transcript.extend_from_slice(&local_x25519_pk);
        transcript.extend_from_slice(&mlkem_ct);

        let (raw_next_tx, raw_next_rx) =
            HybridResponderSession::finalize_keys(&ss_cl, &ss_pq, &transcript)?;

        let chaining_secret = self.active_engine.derive_chaining_secret()?;
        let (final_tx, final_rx) =
            Self::derive_next_epoch_keys(&chaining_secret, &raw_next_tx, &raw_next_rx, target_epoch)?;

        let grace_deadline = Instant::now() + Duration::from_secs(self.policy.previous_epoch_grace_secs);
        let old_engine = std::mem::replace(
            &mut self.active_engine,
            AeadEngine::initialize(final_tx, final_rx),
        );
        self.previous_engine = Some((old_engine, grace_deadline));
        self.current_epoch = target_epoch;
        let (pkt_lim, time_lim) = Self::roll_next_thresholds(self.policy);
        self.next_packet_limit = pkt_lim;
        self.next_time_limit = time_lim;

        let mut resp = Zeroizing::new(Vec::with_capacity(1 + 4 + 32 + mlkem_ct.len()));
        resp.push(CTRL_REKEY_RESP);
        resp.extend_from_slice(&target_epoch.to_be_bytes());
        resp.extend_from_slice(&local_x25519_pk);
        resp.extend_from_slice(&mlkem_ct);

        self.last_completed_response = Some((target_epoch, resp.clone()));
        Ok(resp)
    }

    /// PASO 3 (Iniciador): Recibe `CTRL_REKEY_RESP` y conmuta atómicamente a la nueva época
    pub fn handle_rekey_response(&mut self, payload: &[u8]) -> Result<(), &'static str> {
        if payload.len() < 1 + 4 + 32 || payload[0] != CTRL_REKEY_RESP {
            return Err("ERR_INVALID_REKEY_RESP");
        }
        let target_epoch = u32::from_be_bytes(payload[1..5].try_into().unwrap());
        let pending = self.pending_rekey.take().ok_or("ERR_NO_PENDING_REKEY")?;

        if target_epoch != pending.target_epoch {
            self.pending_rekey = Some(pending); // Restaurar estado si llegó un paquete erróneo
            return Err("ERR_EPOCH_MISMATCH");
        }

        let resp_x25519_pk = &payload[5..37];
        let mlkem_ct = &payload[37..];

        let mut transcript = Vec::new();
        transcript.extend_from_slice(b"HPQC-IN-BAND-REKEY-V4");
        transcript.extend_from_slice(&target_epoch.to_be_bytes());
        transcript.extend_from_slice(&pending.init_session.x25519_pk_bytes);
        transcript.extend_from_slice(&pending.init_session.mlkem_pk_bytes);
        transcript.extend_from_slice(resp_x25519_pk);
        transcript.extend_from_slice(mlkem_ct);

        let (raw_next_tx, raw_next_rx) =
            pending.init_session.finalize(resp_x25519_pk, mlkem_ct, &transcript)?;

        let chaining_secret = self.active_engine.derive_chaining_secret()?;
        let (final_tx, final_rx) =
            Self::derive_next_epoch_keys(&chaining_secret, &raw_next_tx, &raw_next_rx, target_epoch)?;

        let grace_deadline = Instant::now() + Duration::from_secs(self.policy.previous_epoch_grace_secs);
        let old_engine = std::mem::replace(
            &mut self.active_engine,
            AeadEngine::initialize(final_tx, final_rx),
        );
        self.previous_engine = Some((old_engine, grace_deadline));
        self.current_epoch = target_epoch;
        let (pkt_lim, time_lim) = Self::roll_next_thresholds(self.policy);
        self.next_packet_limit = pkt_lim;
        self.next_time_limit = time_lim;

        Ok(())
    }

    pub fn decapsulate_with_epoch_fallback(
        &mut self,
        packet: &[u8; WIRE_MTU],
    ) -> Result<crate::transport::DecapsulatedItem, &'static str> {
        self.cleanup_expired_epoch();

        if let Ok(item) = CovertTransport::decapsulate_single_packet(&mut self.active_engine, packet) {
            return Ok(item);
        }

        if let Some((ref mut prev_engine, _)) = self.previous_engine {
            return CovertTransport::decapsulate_single_packet(prev_engine, packet);
        }

        Err("ERR_DECAPSULATE_ALL_EPOCHS_FAILED")
    }
}