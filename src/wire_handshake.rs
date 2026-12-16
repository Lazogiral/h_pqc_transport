use crate::handshake::{
    HybridInitiatorSession, HybridNodeIdentity, HybridResponderSession, HybridSignature,
};
use crate::obfuscator::{WireObfuscator, OBFUSCATED_INNER_MTU};
use crate::shield::AeadEngine;
use crate::transport::WIRE_MTU;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::time::timeout;
use zeroize::Zeroizing;

const MSG_CLIENT_HELLO: u8 = 0x10;
const MSG_SERVER_RETRY: u8 = 0x11;
const MSG_HANDSHAKE_FRAG: u8 = 0x12;

const SUB_CLIENT_AUTH_KEM: u8 = 0x01;
const SUB_SERVER_AUTH_CONFIRM: u8 = 0x02;
const SUB_CLIENT_AUTH_ACK: u8 = 0x03;

const HANDSHAKE_FRAG_HEADER: usize = 12; // [1B type][1B subtype][4B sess][2B idx][2B data_total][2B fec_total]
const MAX_HANDSHAKE_FRAG_PAYLOAD: usize = OBFUSCATED_INNER_MTU - HANDSHAKE_FRAG_HEADER; // 980B
const COOKIE_TTL_SECS: u64 = 15;

/// Caché Anti-Replay que impide reutilizar un `client_nonce` dentro del TTL de la Cookie
pub struct HandshakeReplayCache {
    seen_nonces: Mutex<HashMap<[u8; 16], Instant>>,
}

impl HandshakeReplayCache {
    pub fn new() -> Self {
        Self { seen_nonces: Mutex::new(HashMap::new()) }
    }
    pub fn check_and_insert(&self, nonce: [u8; 16]) -> bool {
        let mut guard = self.seen_nonces.lock().unwrap();
        let now = Instant::now();
        guard.retain(|_, exp| *exp > now);
        if guard.contains_key(&nonce) { return false; }
        guard.insert(nonce, now + Duration::from_secs(COOKIE_TTL_SECS + 2));
        true
    }
}

struct RotatingCookieState {
    current_key: hmac::Key,
    previous_key: Option<hmac::Key>,
    rotated_at: Instant,
    epoch_start: Instant,
}

pub struct StatelessCookieManager {
    state: Mutex<RotatingCookieState>,
}

impl StatelessCookieManager {
    fn gen_hmac_key() -> hmac::Key {
        let rng = SystemRandom::new();
        let mut key_bytes = Zeroizing::new([0u8; 48]);
        rng.fill(&mut *key_bytes).expect("ERR_COOKIE_KEYGEN");
        hmac::Key::new(hmac::HMAC_SHA384, &*key_bytes)
    }
    pub fn new() -> Self {
        let now = Instant::now();
        Self {
            state: Mutex::new(RotatingCookieState {
                current_key: Self::gen_hmac_key(),
                previous_key: None,
                rotated_at: now,
                epoch_start: now,
            }),
        }
    }
    pub fn generate_cookie(&self, peer: SocketAddr, client_nonce: &[u8; 16], server_nonce: &[u8; 16]) -> Vec<u8> {
        let mut guard = self.state.lock().unwrap();
        let now = Instant::now();
        if now.duration_since(guard.rotated_at) >= Duration::from_secs(60) {
            let old_key = std::mem::replace(&mut guard.current_key, Self::gen_hmac_key());
            guard.previous_key = Some(old_key);
            guard.rotated_at = now;
        }
        let mono_secs = now.duration_since(guard.epoch_start).as_secs();
        let mut data = Vec::new();
        data.extend_from_slice(&mono_secs.to_be_bytes());
        data.extend_from_slice(peer.to_string().as_bytes());
        data.extend_from_slice(client_nonce);
        data.extend_from_slice(server_nonce);
        let tag = hmac::sign(&guard.current_key, &data);
        let mut cookie = Vec::with_capacity(8 + tag.as_ref().len());
        cookie.extend_from_slice(&mono_secs.to_be_bytes());
        cookie.extend_from_slice(tag.as_ref());
        cookie
    }
    pub fn verify_cookie(&self, peer: SocketAddr, client_nonce: &[u8; 16], server_nonce: &[u8; 16], cookie: &[u8]) -> bool {
        if cookie.len() != 8 + 48 { return false; }
        let guard = self.state.lock().unwrap();
        let ts = u64::from_be_bytes(cookie[0..8].try_into().unwrap());
        let now_mono = Instant::now().duration_since(guard.epoch_start).as_secs();
        if now_mono.saturating_sub(ts) > COOKIE_TTL_SECS { return false; }
        let mut data = Vec::new();
        data.extend_from_slice(&ts.to_be_bytes());
        data.extend_from_slice(peer.to_string().as_bytes());
        data.extend_from_slice(client_nonce);
        data.extend_from_slice(server_nonce);
        if hmac::verify(&guard.current_key, &data, &cookie[8..]).is_ok() { return true; }
        if let Some(ref prev_key) = guard.previous_key {
            return hmac::verify(prev_key, &data, &cookie[8..]).is_ok();
        }
        false
    }
}

/// Genera N fragmentos de datos + 2 paquetes de paridad FEC entrelazada (P_even y P_odd).
/// Permite reconstruir en O(1) hasta 2 paquetes consecutivos perdidos por jamming/interferencia RF.
fn fragment_obfuscated_blob(
    obfuscator: &WireObfuscator,
    subtype: u8,
    session_id: u32,
    blob: &[u8],
) -> Result<Vec<[u8; WIRE_MTU]>, &'static str> {
    let chunks: Vec<&[u8]> = blob.chunks(MAX_HANDSHAKE_FRAG_PAYLOAD).collect();
    let data_total = chunks.len() as u16;
    if data_total == 0 || data_total > 64 {
        return Err("ERR_INVALID_FEC_BLOCK_COUNT");
    }

    let mut data_blocks: Vec<Zeroizing<[u8; MAX_HANDSHAKE_FRAG_PAYLOAD]>> =
        Vec::with_capacity(chunks.len());
    for chunk in &chunks {
        let mut blk = Zeroizing::new([0u8; MAX_HANDSHAKE_FRAG_PAYLOAD]);
        blk[..chunk.len()].copy_from_slice(chunk);
        data_blocks.push(blk);
    }

    // Paridad Entrelazada:
    // parity_even = XOR de bloques pares (0, 2, 4, ...)
    // parity_odd  = XOR de bloques impares (1, 3, 5, ...)
    let mut parity_even = Zeroizing::new([0u8; MAX_HANDSHAKE_FRAG_PAYLOAD]);
    let mut parity_odd = Zeroizing::new([0u8; MAX_HANDSHAKE_FRAG_PAYLOAD]);

    for (i, blk) in data_blocks.iter().enumerate() {
        let target_parity = if i % 2 == 0 { &mut parity_even } else { &mut parity_odd };
        for b in 0..MAX_HANDSHAKE_FRAG_PAYLOAD {
            target_parity[b] ^= blk[b];
        }
    }

    let fec_total = data_total + 2;
    let rng = SystemRandom::new();
    let mut out = Vec::with_capacity(fec_total as usize);

    let all_blocks = data_blocks
        .iter()
        .chain(std::iter::once(&parity_even))
        .chain(std::iter::once(&parity_odd));

    for (idx, block) in all_blocks.enumerate() {
        let mut inner = Zeroizing::new([0u8; OBFUSCATED_INNER_MTU]);
        rng.fill(&mut *inner).map_err(|_| "ERR_RNG")?;

        inner[0] = MSG_HANDSHAKE_FRAG;
        inner[1] = subtype;
        inner[2..6].copy_from_slice(&session_id.to_be_bytes());
        inner[6..8].copy_from_slice(&(idx as u16).to_be_bytes());
        inner[8..10].copy_from_slice(&data_total.to_be_bytes());
        inner[10..12].copy_from_slice(&fec_total.to_be_bytes());
        inner[HANDSHAKE_FRAG_HEADER..].copy_from_slice(&**block);

        out.push(obfuscator.cloak_packet(&inner)?);
    }
    Ok(out)
}

/// Reconstrucción FEC O(1): recupera 1 pérdida cualquiera o 2 pérdidas consecutivas (1 par + 1 impar)
fn try_fec_reconstruct(
    frags: &mut BTreeMap<u16, Zeroizing<Vec<u8>>>,
    data_total: u16,
) -> Option<Zeroizing<Vec<u8>>> {
    let n = data_total as usize;
    let mut missing_even: Vec<usize> = Vec::new();
    let mut missing_odd: Vec<usize> = Vec::new();

    for i in 0..n {
        if !frags.contains_key(&(i as u16)) {
            if i % 2 == 0 {
                missing_even.push(i);
            } else {
                missing_odd.push(i);
            }
        }
    }

    // Recuperar bloque par faltante usando parity_even (idx == data_total)
    if missing_even.len() == 1 {
        let m = missing_even[0];
        if let Some(p_even) = frags.get(&data_total) {
            let mut recovered = Zeroizing::new(vec![0u8; MAX_HANDSHAKE_FRAG_PAYLOAD]);
            recovered.copy_from_slice(p_even);
            for i in (0..n).step_by(2) {
                if i != m {
                    let blk = frags.get(&(i as u16))?;
                    for b in 0..MAX_HANDSHAKE_FRAG_PAYLOAD {
                        recovered[b] ^= blk[b];
                    }
                }
            }
            frags.insert(m as u16, recovered);
            missing_even.clear();
        }
    }

    // Recuperar bloque impar faltante usando parity_odd (idx == data_total + 1)
    if missing_odd.len() == 1 {
        let m = missing_odd[0];
        if let Some(p_odd) = frags.get(&(data_total + 1)) {
            let mut recovered = Zeroizing::new(vec![0u8; MAX_HANDSHAKE_FRAG_PAYLOAD]);
            recovered.copy_from_slice(p_odd);
            for i in (1..n).step_by(2) {
                if i != m {
                    let blk = frags.get(&(i as u16))?;
                    for b in 0..MAX_HANDSHAKE_FRAG_PAYLOAD {
                        recovered[b] ^= blk[b];
                    }
                }
            }
            frags.insert(m as u16, recovered);
            missing_odd.clear();
        }
    }

    if missing_even.is_empty() && missing_odd.is_empty() {
        let mut full = Zeroizing::new(Vec::with_capacity(n * MAX_HANDSHAKE_FRAG_PAYLOAD));
        for i in 0..data_total {
            full.extend_from_slice(frags.get(&i)?);
        }
        return Some(full);
    }

    None
}

fn push_len_prefixed(buf: &mut Vec<u8>, slice: &[u8]) {
    buf.extend_from_slice(&(slice.len() as u16).to_be_bytes());
    buf.extend_from_slice(slice);
}

fn read_len_prefixed<'a>(buf: &'a [u8], cursor: &mut usize) -> Result<&'a [u8], &'static str> {
    if *cursor + 2 > buf.len() {
        return Err("ERR_WIRE_TRUNCATED_LEN");
    }
    let len = u16::from_be_bytes(buf[*cursor..*cursor + 2].try_into().unwrap()) as usize;
    *cursor += 2;
    if *cursor + len > buf.len() {
        return Err("ERR_WIRE_TRUNCATED_DATA");
    }
    let out = &buf[*cursor..*cursor + len];
    *cursor += len;
    Ok(out)
}

async fn receive_assembled_obfuscated_blob(
    socket: &UdpSocket,
    obfuscator: &WireObfuscator,
    expected_subtype: u8,
    expected_session: u32,
) -> Result<(SocketAddr, Zeroizing<Vec<u8>>), &'static str> {
    let mut frags: BTreeMap<u16, Zeroizing<Vec<u8>>> = BTreeMap::new();
    let mut locked_data_total: Option<u16> = None;
    let mut locked_fec_total: Option<u16> = None;
    let mut locked_addr: Option<SocketAddr> = None;
    let mut wire_buf = [0u8; WIRE_MTU];

    loop {
        let (n, addr) = timeout(Duration::from_secs(5), socket.recv_from(&mut wire_buf))
            .await
            .map_err(|_| "ERR_HANDSHAKE_TIMEOUT")?
            .map_err(|_| "ERR_SOCKET_RECV")?;

        if n != WIRE_MTU {
            continue;
        }

        let Ok(inner) = obfuscator.uncloak_packet(&wire_buf) else {
            continue;
        };

        if inner[0] != MSG_HANDSHAKE_FRAG || inner[1] != expected_subtype {
            continue;
        }

        let sess = u32::from_be_bytes(inner[2..6].try_into().unwrap());
        if expected_session != 0 && sess != expected_session {
            continue;
        }

        if let Some(first_addr) = locked_addr {
            if addr != first_addr {
                continue;
            }
        } else {
            locked_addr = Some(addr);
        }

        let idx = u16::from_be_bytes(inner[6..8].try_into().unwrap());
        let data_total = u16::from_be_bytes(inner[8..10].try_into().unwrap());
        let fec_total = u16::from_be_bytes(inner[10..12].try_into().unwrap());

        if data_total == 0 || fec_total < data_total || idx >= fec_total {
            return Err("ERR_INVALID_FRAG_BOUNDS");
        }

        if let (Some(prev_d), Some(prev_f)) = (locked_data_total, locked_fec_total) {
            if data_total != prev_d || fec_total != prev_f {
                return Err("ERR_INCONSISTENT_FRAG_TOTAL");
            }
        } else {
            locked_data_total = Some(data_total);
            locked_fec_total = Some(fec_total);
        }

        frags.insert(idx, Zeroizing::new(inner[HANDSHAKE_FRAG_HEADER..].to_vec()));

        if (frags.len() as u16) >= data_total {
            if let Some(full) = try_fec_reconstruct(&mut frags, data_total) {
                return Ok((addr, full));
            }
        }
    }
}

pub struct WireHandshake;

impl WireHandshake {
    /// CLIENTE (Initiator): Handshake Anti-DPI con retransmisión exponencial ante pérdida UDP
    pub async fn connect_over_udp(
        socket: &UdpSocket,
        server_addr: SocketAddr,
        local_id: &HybridNodeIdentity,
        expected_server_ed_pk: &[u8],
        expected_server_mldsa_pk: &[u8],
        obfuscator: &WireObfuscator,
    ) -> Result<AeadEngine, &'static str> {
        let rng = SystemRandom::new();
        let mut client_nonce = [0u8; 16];
        rng.fill(&mut client_nonce).map_err(|_| "ERR_RNG")?;

        let mut sess_bytes = [0u8; 4];
        rng.fill(&mut sess_bytes).map_err(|_| "ERR_RNG")?;
        let session_id = u32::from_be_bytes(sess_bytes);

        let init_session = HybridInitiatorSession::initiate();

        // VUELO 1: ClientHello ofuscado (992B -> 1024B) con reintentos ante pérdida UDP
        let mut inner_hello = Zeroizing::new([0u8; OBFUSCATED_INNER_MTU]);
        rng.fill(&mut *inner_hello).map_err(|_| "ERR_RNG")?;
        inner_hello[0] = MSG_CLIENT_HELLO;
        inner_hello[1..5].copy_from_slice(&session_id.to_be_bytes());
        inner_hello[5..21].copy_from_slice(&client_nonce);
        inner_hello[21..53].copy_from_slice(&init_session.x25519_pk_bytes);

        let cloaked_hello = obfuscator.cloak_packet(&inner_hello)?;
        let mut retry_buf = [0u8; WIRE_MTU];
        let mut server_nonce = [0u8; 16]; let mut cookie = Vec::new();

        for attempt in 0..4u32 {
            socket.send_to(&cloaked_hello, server_addr).await.map_err(|_| "ERR_SEND_HELLO")?;
            let wait_ms = 300 * (1 << attempt); // Backoff: 300ms, 600ms, 1200ms, 2400ms

            if let Ok(Ok((n, addr))) = timeout(Duration::from_millis(wait_ms), socket.recv_from(&mut retry_buf)).await {
                if addr == server_addr && n == WIRE_MTU {
                    if let Ok(inner_retry) = obfuscator.uncloak_packet(&retry_buf) {
                        if inner_retry[0] == MSG_SERVER_RETRY {
                            server_nonce.copy_from_slice(&inner_retry[1..17]); cookie = inner_retry[17..73].to_vec();
                            break;
                        }
                    }
                }
            }
        }
        if cookie.is_empty() {
            return Err("ERR_HANDSHAKE_NO_RETRY_RESPONSE");
        }

        // VUELO 3: Enviar Cookie + Identidad + ML-KEM-1024 con retransmisión ante pérdida UDP
        let mut client_blob = Zeroizing::new(Vec::new());
        push_len_prefixed(&mut client_blob, &client_nonce);
        push_len_prefixed(&mut client_blob, &server_nonce);
        push_len_prefixed(&mut client_blob, &cookie);
        push_len_prefixed(&mut client_blob, &local_id.ed25519_pk_bytes);
        push_len_prefixed(&mut client_blob, &local_id.mldsa_pk_bytes);
        push_len_prefixed(&mut client_blob, &init_session.x25519_pk_bytes);
        push_len_prefixed(&mut client_blob, &init_session.mlkem_pk_bytes);

        let client_frags = fragment_obfuscated_blob(obfuscator, SUB_CLIENT_AUTH_KEM, session_id, &client_blob)?;
        let mut server_blob_opt = None;

        for attempt in 0..4u32 {
            for frag in &client_frags {
                socket.send_to(frag, server_addr).await.map_err(|_| "ERR_SEND_CLIENT_KEM")?;
            }

            let wait_ms = 500 * (1 << attempt); // Backoff: 500ms, 1000ms, 2000ms, 4000ms
            if let Ok(Ok((resp_addr, blob))) = timeout(
                Duration::from_millis(wait_ms),
                receive_assembled_obfuscated_blob(socket, obfuscator, SUB_SERVER_AUTH_CONFIRM, session_id),
            )
            .await
            {
                if resp_addr == server_addr {
                    server_blob_opt = Some(blob);
                    break;
                }
            }
        }

        let server_blob = server_blob_opt.ok_or("ERR_HANDSHAKE_VUELO_3_4_TIMEOUT")?;

        let mut cur = 0;
        let resp_x25519_pk = read_len_prefixed(&server_blob, &mut cur)?;
        let mlkem_ct = read_len_prefixed(&server_blob, &mut cur)?;
        let srv_ed_sig = read_len_prefixed(&server_blob, &mut cur)?;
        let srv_mldsa_sig = read_len_prefixed(&server_blob, &mut cur)?;

        let mut sb = [0u8; 32]; sb[..16].copy_from_slice(&client_nonce); sb[16..].copy_from_slice(&server_nonce);
        let bound_transcript = HybridNodeIdentity::build_bound_transcript(
            &sb,
            &local_id.ed25519_pk_bytes,
            &local_id.mldsa_pk_bytes,
            expected_server_ed_pk,
            expected_server_mldsa_pk,
            &init_session.x25519_pk_bytes,
            &init_session.mlkem_pk_bytes,
            resp_x25519_pk,
            mlkem_ct,
        );

        let server_sig = HybridSignature {
            ed25519_sig: srv_ed_sig.to_vec(),
            mldsa_sig: srv_mldsa_sig.to_vec(),
        };

        if !HybridNodeIdentity::verify_transcript(
            expected_server_ed_pk,
            expected_server_mldsa_pk,
            &bound_transcript,
            &server_sig,
        ) {
            return Err("ERR_SERVER_HYBRID_SIGNATURE_INVALID");
        }

        // VUELO 5: Confirmación mutua con doble envío táctico anti-pérdida
        let client_sig = local_id.sign_transcript(&bound_transcript);
        let mut auth_ack_blob = Zeroizing::new(Vec::new());
        push_len_prefixed(&mut auth_ack_blob, &client_sig.ed25519_sig);
        push_len_prefixed(&mut auth_ack_blob, &client_sig.mldsa_sig);

        let ack_frags = fragment_obfuscated_blob(obfuscator, SUB_CLIENT_AUTH_ACK, session_id, &auth_ack_blob)?;
        for _ in 0..2 {
            for frag in &ack_frags {
                socket.send_to(frag, server_addr).await.map_err(|_| "ERR_SEND_CLIENT_ACK")?;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let (tx_key, rx_key) = init_session.finalize(resp_x25519_pk, mlkem_ct, &bound_transcript)?;
        Ok(AeadEngine::initialize(tx_key, rx_key))
    }

    /// SERVIDOR (Responder): Anti-DPI + Anti-DDoS Stateless + Anti-Replay Cache + Zero-Trust ACL
    pub async fn accept_over_udp(
        socket: &UdpSocket,
        local_id: &HybridNodeIdentity,
        cookie_mgr: &StatelessCookieManager,
        replay_cache: &HandshakeReplayCache,
        authorized_peers: &HashSet<[u8; 48]>,
        obfuscator: &WireObfuscator,
    ) -> Result<(SocketAddr, [u8; 48], AeadEngine), &'static str> {
        let rng = SystemRandom::new();
        let mut wire_buf = [0u8; WIRE_MTU];

        // 1. Esperar ClientHello desenmascarado (ignora ruido externo sin revelar el servicio)
        let (peer_addr, session_id) = loop {
            let (n, addr) = socket.recv_from(&mut wire_buf).await.map_err(|_| "ERR_RECV_HELLO")?;
            if n != WIRE_MTU {
                continue;
            }
            let Ok(inner) = obfuscator.uncloak_packet(&wire_buf) else {
                continue;
            };

            if inner[0] == MSG_CLIENT_HELLO {
                let sess_id = u32::from_be_bytes(inner[1..5].try_into().unwrap());
                let mut client_nonce = [0u8; 16];
                client_nonce.copy_from_slice(&inner[5..21]);

                let mut server_nonce = [0u8; 16]; rng.fill(&mut server_nonce).map_err(|_| "ERR_RNG")?;
                let cookie = cookie_mgr.generate_cookie(addr, &client_nonce, &server_nonce);
                let mut inner_retry = Zeroizing::new([0u8; OBFUSCATED_INNER_MTU]);
                rng.fill(&mut *inner_retry).map_err(|_| "ERR_RNG")?;
                inner_retry[0] = MSG_SERVER_RETRY;
                inner_retry[1..17].copy_from_slice(&server_nonce);
                inner_retry[17..73].copy_from_slice(&cookie);

                let cloaked_retry = obfuscator.cloak_packet(&inner_retry)?;
                socket.send_to(&cloaked_retry, addr).await.map_err(|_| "ERR_SEND_RETRY")?;
                break (addr, sess_id);
            }
        };

        // 2. Recibir ClientAuthKEM ofuscado y validar Cookie + Nonce Replay + Lista Blanca
        let (addr2, client_blob) =
            receive_assembled_obfuscated_blob(socket, obfuscator, SUB_CLIENT_AUTH_KEM, session_id).await?;
        if addr2 != peer_addr {
            return Err("ERR_PEER_IP_CHANGED");
        }

        let mut cur = 0;
        let client_nonce_slice = read_len_prefixed(&client_blob, &mut cur)?;
        let srv_nonce_slice = read_len_prefixed(&client_blob, &mut cur)?;
        let cookie = read_len_prefixed(&client_blob, &mut cur)?;
        let cli_ed_pk = read_len_prefixed(&client_blob, &mut cur)?;
        let cli_mldsa_pk = read_len_prefixed(&client_blob, &mut cur)?;
        let cli_x25519_pk = read_len_prefixed(&client_blob, &mut cur)?;
        let cli_mlkem_pk = read_len_prefixed(&client_blob, &mut cur)?;

        let client_nonce: [u8; 16] = client_nonce_slice
            .try_into()
            .map_err(|_| "ERR_INVALID_NONCE_LEN")?;

        let server_nonce: [u8; 16] = srv_nonce_slice.try_into().map_err(|_| "ERR_SRV_NONCE")?;
        if !cookie_mgr.verify_cookie(peer_addr, &client_nonce, &server_nonce, cookie) {
            return Err("ERR_INVALID_OR_EXPIRED_COOKIE");
        }

        // DEFENSA ANTI-REPLAY: Bloquea repetición de Vuelo 3 dentro de los 15s de validez de Cookie
        if !replay_cache.check_and_insert(client_nonce) {
            return Err("ERR_HANDSHAKE_NONCE_REPLAY_DETECTED");
        }

        // DEFENSA ZERO-TRUST: Verificar NodeID en lista blanca ANTES de gastar CPU en PQC
        let peer_node_id = HybridNodeIdentity::compute_node_id(cli_ed_pk, cli_mldsa_pk);
        if !authorized_peers.contains(&peer_node_id) {
            return Err("ERR_UNAUTHORIZED_PEER_IDENTITY");
        }
            crate::hybrid_downgrade_guard::enforce_strict_hybrid_kem_offer(cli_x25519_pk, cli_mlkem_pk)?;


        // 3. Ejecutar KEM Post-Cuántico + ECDHE y firmar transcript
        let (resp_x25519_pk, mlkem_ct, ss_cl, ss_pq) =
            HybridResponderSession::respond(cli_x25519_pk, cli_mlkem_pk)?;

        let mut sb = [0u8; 32]; sb[..16].copy_from_slice(&client_nonce); sb[16..].copy_from_slice(&server_nonce);
        let bound_transcript = HybridNodeIdentity::build_bound_transcript(
            &sb,
            cli_ed_pk,
            cli_mldsa_pk,
            &local_id.ed25519_pk_bytes,
            &local_id.mldsa_pk_bytes,
            cli_x25519_pk,
            cli_mlkem_pk,
            &resp_x25519_pk,
            &mlkem_ct,
        );

        let srv_sig = local_id.sign_transcript(&bound_transcript);

        let mut server_blob = Zeroizing::new(Vec::new());
        push_len_prefixed(&mut server_blob, &resp_x25519_pk);
        push_len_prefixed(&mut server_blob, &mlkem_ct);
        push_len_prefixed(&mut server_blob, &srv_sig.ed25519_sig);
        push_len_prefixed(&mut server_blob, &srv_sig.mldsa_sig);

        let server_frags = fragment_obfuscated_blob(obfuscator, SUB_SERVER_AUTH_CONFIRM, session_id, &server_blob)?;
        for frag in &server_frags {
            socket.send_to(frag, peer_addr).await.map_err(|_| "ERR_SEND_SERVER_CONFIRM")?;
        }

        // 4. Recibir y verificar Firma Híbrida del Cliente (SUB_CLIENT_AUTH_ACK)
        let (addr3, ack_blob) =
            receive_assembled_obfuscated_blob(socket, obfuscator, SUB_CLIENT_AUTH_ACK, session_id).await?;
        if addr3 != peer_addr {
            return Err("ERR_PEER_IP_CHANGED");
        }

        let mut ack_cur = 0;
        let cli_ed_sig = read_len_prefixed(&ack_blob, &mut ack_cur)?;
        let cli_mldsa_sig = read_len_prefixed(&ack_blob, &mut ack_cur)?;

        let client_sig = HybridSignature {
            ed25519_sig: cli_ed_sig.to_vec(),
            mldsa_sig: cli_mldsa_sig.to_vec(),
        };

        crate::hybrid_downgrade_guard::enforce_strict_hybrid_identity_and_sig(
           cli_ed_pk,
           cli_mldsa_pk,
           cli_ed_sig,
           cli_mldsa_sig,
        )?;


        if !HybridNodeIdentity::verify_transcript(
            cli_ed_pk,
            cli_mldsa_pk,
            &bound_transcript,
            &client_sig,
        ) {
            return Err("ERR_CLIENT_HYBRID_SIGNATURE_INVALID");
        }

        let (tx_key, rx_key) =
            HybridResponderSession::finalize_keys(&ss_cl, &ss_pq, &bound_transcript)?;

        Ok((peer_addr, peer_node_id, AeadEngine::initialize(tx_key, rx_key)))
    }
}