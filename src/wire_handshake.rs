use crate::handshake::{
    HybridInitiatorSession, HybridNodeIdentity, HybridResponderSession, HybridSignature,
};
use crate::obfuscator::{WireObfuscator, OBFUSCATED_INNER_MTU};
use crate::shield::AeadEngine;
use crate::transcript_kdf::HandshakeTranscript;
use crate::transport::WIRE_MTU;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::net::UdpSocket;
use tokio::time::timeout;
use zeroize::Zeroizing;

const MSG_CLIENT_HELLO: u8 = 0x10;
const MSG_SERVER_RETRY: u8 = 0x11;
const MSG_HANDSHAKE_FRAG: u8 = 0x12;

const SUB_CLIENT_AUTH_KEM: u8 = 0x01;
const SUB_SERVER_AUTH_CONFIRM: u8 = 0x02;
const SUB_CLIENT_AUTH_ACK: u8 = 0x03;

const HANDSHAKE_FRAG_HEADER: usize = 12;
const MAX_HANDSHAKE_FRAG_PAYLOAD: usize = OBFUSCATED_INNER_MTU - HANDSHAKE_FRAG_HEADER;
const COOKIE_TTL_SECS: u64 = 15;

fn build_session_bound_transcript(
    session_id: u32,
    client_nonce: &[u8; 16],
    server_nonce: &[u8; 16],
    init_ed_pk: &[u8],
    init_mldsa_pk: &[u8],
    resp_ed_pk: &[u8],
    resp_mldsa_pk: &[u8],
    init_x25519_pk: &[u8],
    init_mlkem_pk: &[u8],
    resp_x25519_pk: &[u8],
    mlkem_ct: &[u8],
) -> [u8; 48] {
    let mut tx = HandshakeTranscript::new("HPQC-NEXUS-V113.0.0-UDP-WIRE");
    tx.append_message(b"SESSION_ID", &session_id.to_be_bytes());
    tx.append_message(b"CLIENT_NONCE", client_nonce);
    tx.append_message(b"SERVER_NONCE", server_nonce);
    tx.append_message(b"INIT_ED25519_PK", init_ed_pk);
    tx.append_message(b"INIT_MLDSA87_PK", init_mldsa_pk);
    tx.append_message(b"RESP_ED25519_PK", resp_ed_pk);
    tx.append_message(b"RESP_MLDSA87_PK", resp_mldsa_pk);
    tx.append_ephemeral_keys(init_mlkem_pk, init_x25519_pk, mlkem_ct, resp_x25519_pk);
    tx.finalize_hash()
}

fn compute_wire_key_confirm_mac(
    i2r_key: &[u8],
    r2i_key: &[u8],
    bound_transcript: &[u8; 48],
    role_label: &[u8],
) -> [u8; 32] {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(&i2r_key[..32]);
    ikm[32..64].copy_from_slice(&r2i_key[..32]);
    let k = hmac::Key::new(hmac::HMAC_SHA384, &*ikm);
    let mut msg = Vec::with_capacity(role_label.len() + 48);
    msg.extend_from_slice(role_label);
    msg.extend_from_slice(bound_transcript);
    let tag = hmac::sign(&k, &msg);
    let mut out = [0u8; 32];
    out.copy_from_slice(&tag.as_ref()[..32]);
    out
}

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
    pub fn generate_cookie_bound(
        &self,
        peer: SocketAddr,
        session_id: u32,
        client_nonce: &[u8; 16],
        server_nonce: &[u8; 16],
        init_x25519_pk: &[u8],
    ) -> Vec<u8> {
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
        data.extend_from_slice(&session_id.to_be_bytes());
        data.extend_from_slice(peer.to_string().as_bytes());
        data.extend_from_slice(client_nonce);
        data.extend_from_slice(server_nonce);
        data.extend_from_slice(init_x25519_pk);
        let tag = hmac::sign(&guard.current_key, &data);
        let mut cookie = Vec::with_capacity(8 + tag.as_ref().len());
        cookie.extend_from_slice(&mono_secs.to_be_bytes());
        cookie.extend_from_slice(tag.as_ref());
        cookie
    }
    pub fn verify_cookie_bound(
        &self,
        peer: SocketAddr,
        session_id: u32,
        client_nonce: &[u8; 16],
        server_nonce: &[u8; 16],
        init_x25519_pk: &[u8],
        cookie: &[u8],
    ) -> bool {
        if cookie.len() != 8 + 48 { return false; }
        let guard = self.state.lock().unwrap();
        let ts = u64::from_be_bytes(cookie.get(0..8).unwrap().try_into().unwrap());
        let now_mono = Instant::now().duration_since(guard.epoch_start).as_secs();
        if now_mono.saturating_sub(ts) > COOKIE_TTL_SECS { return false; }
        let mut data = Vec::new();
        data.extend_from_slice(&ts.to_be_bytes());
        data.extend_from_slice(&session_id.to_be_bytes());
        data.extend_from_slice(peer.to_string().as_bytes());
        data.extend_from_slice(client_nonce);
        data.extend_from_slice(server_nonce);
        data.extend_from_slice(init_x25519_pk);
        if hmac::verify(&guard.current_key, &data, cookie.get(8..).unwrap()).is_ok() { return true; }
        if let Some(ref prev_key) = guard.previous_key {
            return hmac::verify(prev_key, &data, cookie.get(8..).unwrap()).is_ok();
        }
        false
    }
    pub fn generate_cookie(&self, peer: SocketAddr, client_nonce: &[u8; 16], server_nonce: &[u8; 16]) -> Vec<u8> {
        self.generate_cookie_bound(peer, 0, client_nonce, server_nonce, &[])
    }
    pub fn verify_cookie(&self, peer: SocketAddr, client_nonce: &[u8; 16], server_nonce: &[u8; 16], cookie: &[u8]) -> bool {
        self.verify_cookie_bound(peer, 0, client_nonce, server_nonce, &[], cookie)
    }
}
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
        blk.get_mut(..chunk.len()).unwrap().copy_from_slice(chunk);
        data_blocks.push(blk);
    }

    let mut parity_even = Zeroizing::new([0u8; MAX_HANDSHAKE_FRAG_PAYLOAD]);
    let mut parity_odd = Zeroizing::new([0u8; MAX_HANDSHAKE_FRAG_PAYLOAD]);

    for (i, blk) in data_blocks.iter().enumerate() {
        let target_parity = if i % 2 == 0 { &mut parity_even } else { &mut parity_odd };
        for b in 0..MAX_HANDSHAKE_FRAG_PAYLOAD {
            let v = *blk.get(b).unwrap();
            *target_parity.get_mut(b).unwrap() ^= v;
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

        *inner.get_mut(0).unwrap() = MSG_HANDSHAKE_FRAG;
        *inner.get_mut(1).unwrap() = subtype;
        inner.get_mut(2..6).unwrap().copy_from_slice(&session_id.to_be_bytes());
        inner.get_mut(6..8).unwrap().copy_from_slice(&(idx as u16).to_be_bytes());
        inner.get_mut(8..10).unwrap().copy_from_slice(&data_total.to_be_bytes());
        inner.get_mut(10..12).unwrap().copy_from_slice(&fec_total.to_be_bytes());
        inner.get_mut(HANDSHAKE_FRAG_HEADER..).unwrap().copy_from_slice(&**block);

        out.push(obfuscator.cloak_packet(&inner)?);
    }
    Ok(out)
}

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

    if missing_even.len() == 1 {
        let m = missing_even[0];
        if let Some(p_even) = frags.get(&data_total) {
            let mut recovered = Zeroizing::new(vec![0u8; MAX_HANDSHAKE_FRAG_PAYLOAD]);
            recovered.copy_from_slice(p_even);
            for i in (0..n).step_by(2) {
                if i != m {
                    let blk = frags.get(&(i as u16))?;
                    for b in 0..MAX_HANDSHAKE_FRAG_PAYLOAD {
                        let v = *blk.get(b).unwrap();
                        *recovered.get_mut(b).unwrap() ^= v;
                    }
                }
            }
            frags.insert(m as u16, recovered);
            missing_even.clear();
        }
    }

    if missing_odd.len() == 1 {
        let m = missing_odd[0];
        if let Some(p_odd) = frags.get(&(data_total + 1)) {
            let mut recovered = Zeroizing::new(vec![0u8; MAX_HANDSHAKE_FRAG_PAYLOAD]);
            recovered.copy_from_slice(p_odd);
            for i in (1..n).step_by(2) {
                if i != m {
                    let blk = frags.get(&(i as u16))?;
                    for b in 0..MAX_HANDSHAKE_FRAG_PAYLOAD {
                        let v = *blk.get(b).unwrap();
                        *recovered.get_mut(b).unwrap() ^= v;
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
    let len = u16::from_be_bytes(buf.get(*cursor..*cursor + 2).unwrap().try_into().unwrap()) as usize;
    *cursor += 2;
    if *cursor + len > buf.len() {
        return Err("ERR_WIRE_TRUNCATED_DATA");
    }
    let out = buf.get(*cursor..*cursor + len).unwrap();
    *cursor += len;
    Ok(out)
}

async fn receive_assembled_obfuscated_blob_with_timeout(
    socket: &UdpSocket,
    obfuscator: &WireObfuscator,
    expected_subtype: u8,
    expected_session: u32,
    max_wait: Duration,
) -> Result<(SocketAddr, Zeroizing<Vec<u8>>), &'static str> {
    let mut frags: BTreeMap<u16, Zeroizing<Vec<u8>>> = BTreeMap::new();
    let mut locked_data_total: Option<u16> = None;
    let mut locked_fec_total: Option<u16> = None;
    let mut locked_addr: Option<SocketAddr> = None;
    let mut wire_buf = [0u8; WIRE_MTU];
    let deadline = Instant::now() + max_wait;

    loop {
        let rem = deadline
            .checked_duration_since(Instant::now())
            .ok_or("ERR_HANDSHAKE_TIMEOUT")?;
        let (n, addr) = timeout(rem, socket.recv_from(&mut wire_buf))
            .await
            .map_err(|_| "ERR_HANDSHAKE_TIMEOUT")?
            .map_err(|_| "ERR_SOCKET_RECV")?;

        if n != WIRE_MTU {
            continue;
        }
        let Ok(inner) = obfuscator.uncloak_packet(&wire_buf) else {
            continue;
        };
        if inner.first() != Some(&MSG_HANDSHAKE_FRAG) || inner.get(1) != Some(&expected_subtype) {
            continue;
        }
        let sess = u32::from_be_bytes(inner.get(2..6).unwrap().try_into().unwrap());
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

        let idx = u16::from_be_bytes(inner.get(6..8).unwrap().try_into().unwrap());
        let data_total = u16::from_be_bytes(inner.get(8..10).unwrap().try_into().unwrap());
        let fec_total = u16::from_be_bytes(inner.get(10..12).unwrap().try_into().unwrap());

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

        frags.insert(idx, Zeroizing::new(inner.get(HANDSHAKE_FRAG_HEADER..).unwrap().to_vec()));
        if (frags.len() as u16) >= data_total {
            if let Some(full) = try_fec_reconstruct(&mut frags, data_total) {
                return Ok((addr, full));
            }
        }
    }
}

async fn receive_assembled_obfuscated_blob(
    socket: &UdpSocket,
    obfuscator: &WireObfuscator,
    expected_subtype: u8,
    expected_session: u32,
) -> Result<(SocketAddr, Zeroizing<Vec<u8>>), &'static str> {
    receive_assembled_obfuscated_blob_with_timeout(
        socket,
        obfuscator,
        expected_subtype,
        expected_session,
        Duration::from_secs(5),
    )
    .await
}

pub struct WireHandshake;

impl WireHandshake {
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

        let mut inner_hello = Zeroizing::new([0u8; OBFUSCATED_INNER_MTU]);
        rng.fill(&mut *inner_hello).map_err(|_| "ERR_RNG")?;
        *inner_hello.get_mut(0).unwrap() = MSG_CLIENT_HELLO;
        inner_hello.get_mut(1..5).unwrap().copy_from_slice(&session_id.to_be_bytes());
        inner_hello.get_mut(5..21).unwrap().copy_from_slice(&client_nonce);
        inner_hello.get_mut(21..53).unwrap().copy_from_slice(&init_session.x25519_pk_bytes);

        let cloaked_hello = obfuscator.cloak_packet(&inner_hello)?;
        let mut retry_buf = [0u8; WIRE_MTU];
        let mut server_nonce = [0u8; 16];
        let mut cookie = Vec::new();

        for attempt in 0..4u32 {
            socket.send_to(&cloaked_hello, server_addr).await.map_err(|_| "ERR_SEND_HELLO")?;
            let wait_ms = 300 * (1 << attempt);

            if let Ok(Ok((n, addr))) = timeout(Duration::from_millis(wait_ms), socket.recv_from(&mut retry_buf)).await {
                if addr == server_addr && n == WIRE_MTU {
                    if let Ok(inner_retry) = obfuscator.uncloak_packet(&retry_buf) {
                        if inner_retry.first() == Some(&MSG_SERVER_RETRY) {
                            server_nonce.copy_from_slice(inner_retry.get(1..17).unwrap());
                            cookie = inner_retry.get(17..73).unwrap().to_vec();
                            break;
                        }
                    }
                }
            }
        }
        if cookie.is_empty() {
            return Err("ERR_HANDSHAKE_NO_RETRY_RESPONSE");
        }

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

            let wait_ms = 500 * (1 << attempt);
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
        let srv_kc_mac = read_len_prefixed(&server_blob, &mut cur)?;

        let bound_transcript = build_session_bound_transcript(
            session_id,
            &client_nonce,
            &server_nonce,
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

        let (tx_key, rx_key) = init_session.finalize(resp_x25519_pk, mlkem_ct, &bound_transcript)?;

        // Key Confirmation explícita del servidor (Vuelo 4)
        let expected_srv_kc = compute_wire_key_confirm_mac(&tx_key, &rx_key, &bound_transcript, b"HPQC-KC-SERVER-V113");
        if srv_kc_mac.len() != 32 || srv_kc_mac.ct_eq(&expected_srv_kc).unwrap_u8() != 1 {
            return Err("ERR_SERVER_KEY_CONFIRMATION_FAILED");
        }

        let cli_kc_mac = compute_wire_key_confirm_mac(&tx_key, &rx_key, &bound_transcript, b"HPQC-KC-CLIENT-V113");
        let client_sig = local_id.sign_transcript(&bound_transcript);
        let mut auth_ack_blob = Zeroizing::new(Vec::new());
        push_len_prefixed(&mut auth_ack_blob, &client_sig.ed25519_sig);
        push_len_prefixed(&mut auth_ack_blob, &client_sig.mldsa_sig);
        push_len_prefixed(&mut auth_ack_blob, &cli_kc_mac);

        let ack_frags = fragment_obfuscated_blob(obfuscator, SUB_CLIENT_AUTH_ACK, session_id, &auth_ack_blob)?;
        for _ in 0..2 {
            for frag in &ack_frags {
                socket.send_to(frag, server_addr).await.map_err(|_| "ERR_SEND_CLIENT_ACK")?;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        Ok(AeadEngine::initialize(tx_key, rx_key))
    }
    pub async fn accept_over_udp(
        socket: &UdpSocket,
        local_id: &HybridNodeIdentity,
        cookie_mgr: &StatelessCookieManager,
        replay_cache: &HandshakeReplayCache,
        authorized_peers: &HashSet<[u8; 48]>,
        obfuscator: &WireObfuscator,
    ) -> Result<(SocketAddr, [u8; 48], AeadEngine), &'static str> {
        const MAX_GLOBAL_UNAUTH_SESSIONS: usize = 16;
        const UNAUTH_ASSEMBLY_TTL: Duration = Duration::from_millis(1_500);

        let rng = SystemRandom::new();
        let mut wire_buf = [0u8; WIRE_MTU];
        let mut frags: BTreeMap<(SocketAddr, u32, u16), Zeroizing<Vec<u8>>> = BTreeMap::new();
        let mut meta: HashMap<(SocketAddr, u32), (u16, u16, Instant)> = HashMap::new();
        let mut ip_limiter = crate::anti_dos_guard::TokenBucketPeerLimiter::new(16, 4);
        let start_inst = Instant::now();
        let deadline = start_inst + Duration::from_secs(10);

        let (peer_addr, session_id, client_blob) = loop {
            let rem = deadline.checked_duration_since(Instant::now()).ok_or("ERR_HANDSHAKE_TIMEOUT")?;
            let (n, addr) = timeout(rem, socket.recv_from(&mut wire_buf))
                .await
                .map_err(|_| "ERR_HANDSHAKE_TIMEOUT")?
                .map_err(|_| "ERR_SOCKET_RECV")?;
            if n != WIRE_MTU { continue; }
            let Ok(inner) = obfuscator.uncloak_packet(&wire_buf) else { continue; };

            let ip_hash = match addr.ip() {
                std::net::IpAddr::V4(v4) => u32::from_be_bytes(v4.octets()),
                std::net::IpAddr::V6(v6) => {
                    let b = v6.octets();
                    u32::from_be_bytes([b[12], b[13], b[14], b[15]])
                }
            };
            let tick_sec = start_inst.elapsed().as_secs();

            if inner.first() == Some(&MSG_CLIENT_HELLO) {
                if ip_limiter.try_consume(ip_hash, tick_sec).is_err() {
                    continue;
                }
                let hello_sid = u32::from_be_bytes(inner.get(1..5).unwrap().try_into().unwrap());
                let mut c_nonce = [0u8; 16];
                c_nonce.copy_from_slice(inner.get(5..21).unwrap());
                let hello_x25519 = inner.get(21..53).unwrap();
                let mut s_nonce = [0u8; 16];
                rng.fill(&mut s_nonce).map_err(|_| "ERR_RNG")?;
                let cookie = cookie_mgr.generate_cookie_bound(addr, hello_sid, &c_nonce, &s_nonce, hello_x25519);
                let mut retry = Zeroizing::new([0u8; OBFUSCATED_INNER_MTU]);
                rng.fill(&mut *retry).map_err(|_| "ERR_RNG")?;
                *retry.get_mut(0).unwrap() = MSG_SERVER_RETRY;
                retry.get_mut(1..17).unwrap().copy_from_slice(&s_nonce);
                retry.get_mut(17..73).unwrap().copy_from_slice(&cookie);
                let cloaked = obfuscator.cloak_packet(&retry)?;
                let _ = socket.send_to(&cloaked, addr).await;
                continue;
            }

            if inner.first() != Some(&MSG_HANDSHAKE_FRAG) || inner.get(1) != Some(&SUB_CLIENT_AUTH_KEM) {
                continue;
            }
            let sid = u32::from_be_bytes(inner.get(2..6).unwrap().try_into().unwrap());
            let idx = u16::from_be_bytes(inner.get(6..8).unwrap().try_into().unwrap());
            let d_tot = u16::from_be_bytes(inner.get(8..10).unwrap().try_into().unwrap());
            let f_tot = u16::from_be_bytes(inner.get(10..12).unwrap().try_into().unwrap());
            if d_tot == 0 || d_tot > 16 || f_tot < d_tot || f_tot > 18 || idx >= f_tot { continue; }

            let now = Instant::now();
            meta.retain(|_, (_, _, t)| now.duration_since(*t) <= UNAUTH_ASSEMBLY_TTL);
            frags.retain(|(a, s, _), _| meta.contains_key(&(*a, *s)));

            let key = (addr, sid);
            if !meta.contains_key(&key) {
                if idx != 0 || ip_limiter.try_consume(ip_hash, tick_sec).is_err() {
                    continue;
                }
                if meta.keys().any(|(a, _)| a.ip() == addr.ip()) {
                    continue;
                }
                if meta.len() >= MAX_GLOBAL_UNAUTH_SESSIONS {
                    if let Some((&oldest_k, _)) = meta.iter().min_by_key(|(_, (_, _, t))| *t) {
                        meta.remove(&oldest_k);
                        frags.retain(|(a, s, _), _| (*a, *s) != oldest_k);
                    }
                }
                meta.insert(key, (d_tot, f_tot, now));
            }
            let Some(&(ed, ef, _)) = meta.get(&key) else { continue; };
            if ed != d_tot || ef != f_tot { continue; }

            frags.insert((addr, sid, idx), Zeroizing::new(inner.get(HANDSHAKE_FRAG_HEADER..).unwrap().to_vec()));
            let mut local_map: BTreeMap<u16, Zeroizing<Vec<u8>>> = BTreeMap::new();
            for i in 0..f_tot {
                if let Some(v) = frags.get(&(addr, sid, i)) {
                    local_map.insert(i, v.clone());
                }
            }
            if (local_map.len() as u16) >= d_tot {
                if let Some(full) = try_fec_reconstruct(&mut local_map, d_tot) {
                    meta.remove(&key);
                    frags.retain(|(a, s, _), _| (*a, *s) != key);
                    break (addr, sid, full);
                }
            }
        };

        let mut cur = 0;
        let client_nonce_slice = read_len_prefixed(&client_blob, &mut cur)?;
        let srv_nonce_slice = read_len_prefixed(&client_blob, &mut cur)?;
        let cookie = read_len_prefixed(&client_blob, &mut cur)?;
        let cli_ed_pk = read_len_prefixed(&client_blob, &mut cur)?;
        let cli_mldsa_pk = read_len_prefixed(&client_blob, &mut cur)?;
        let cli_x25519_pk = read_len_prefixed(&client_blob, &mut cur)?;
        let cli_mlkem_pk = read_len_prefixed(&client_blob, &mut cur)?;

        let client_nonce: [u8; 16] = client_nonce_slice.try_into().map_err(|_| "ERR_INVALID_NONCE_LEN")?;
        let server_nonce: [u8; 16] = srv_nonce_slice.try_into().map_err(|_| "ERR_SRV_NONCE")?;
        if !cookie_mgr.verify_cookie_bound(peer_addr, session_id, &client_nonce, &server_nonce, cli_x25519_pk, cookie) {
            return Err("ERR_INVALID_OR_EXPIRED_COOKIE");
        }
        if !replay_cache.check_and_insert(client_nonce) {
            return Err("ERR_HANDSHAKE_NONCE_REPLAY_DETECTED");
        }
        let peer_node_id = HybridNodeIdentity::compute_node_id(cli_ed_pk, cli_mldsa_pk);
        if !authorized_peers.contains(&peer_node_id) {
            return Err("ERR_UNAUTHORIZED_PEER_IDENTITY");
        }
        crate::hybrid_downgrade_guard::enforce_strict_hybrid_kem_offer(cli_x25519_pk, cli_mlkem_pk)?;

        let (resp_x25519_pk, mlkem_ct, ss_cl, ss_pq) =
            HybridResponderSession::respond(cli_x25519_pk, cli_mlkem_pk)?;

        let bound_transcript = build_session_bound_transcript(
            session_id,
            &client_nonce,
            &server_nonce,
            cli_ed_pk,
            cli_mldsa_pk,
            &local_id.ed25519_pk_bytes,
            &local_id.mldsa_pk_bytes,
            cli_x25519_pk,
            cli_mlkem_pk,
            &resp_x25519_pk,
            &mlkem_ct,
        );

        let (tx_key, rx_key) =
            HybridResponderSession::finalize_keys(&ss_cl, &ss_pq, &bound_transcript)?;

        // En el servidor: rx_key == i2r del cliente, tx_key == r2i del cliente
        let srv_kc_mac = compute_wire_key_confirm_mac(&rx_key, &tx_key, &bound_transcript, b"HPQC-KC-SERVER-V113");
        let srv_sig = local_id.sign_transcript(&bound_transcript);
        let mut server_blob = Zeroizing::new(Vec::new());
        push_len_prefixed(&mut server_blob, &resp_x25519_pk);
        push_len_prefixed(&mut server_blob, &mlkem_ct);
        push_len_prefixed(&mut server_blob, &srv_sig.ed25519_sig);
        push_len_prefixed(&mut server_blob, &srv_sig.mldsa_sig);
        push_len_prefixed(&mut server_blob, &srv_kc_mac);

        let server_frags = fragment_obfuscated_blob(obfuscator, SUB_SERVER_AUTH_CONFIRM, session_id, &server_blob)?;
        for frag in &server_frags {
            socket.send_to(frag, peer_addr).await.map_err(|_| "ERR_SEND_SERVER_CONFIRM")?;
        }

        let (addr3, ack_blob) = receive_assembled_obfuscated_blob_with_timeout(
            socket,
            obfuscator,
            SUB_CLIENT_AUTH_ACK,
            session_id,
            Duration::from_millis(1_200),
        )
        .await?;
        if addr3 != peer_addr {
            return Err("ERR_PEER_IP_CHANGED");
        }

        let mut ack_cur = 0;
        let cli_ed_sig = read_len_prefixed(&ack_blob, &mut ack_cur)?;
        let cli_mldsa_sig = read_len_prefixed(&ack_blob, &mut ack_cur)?;
        let cli_kc_mac = read_len_prefixed(&ack_blob, &mut ack_cur)?;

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

        // Key Confirmation explícita del cliente (Vuelo 5)
        let expected_cli_kc = compute_wire_key_confirm_mac(&rx_key, &tx_key, &bound_transcript, b"HPQC-KC-CLIENT-V113");
        if cli_kc_mac.len() != 32 || cli_kc_mac.ct_eq(&expected_cli_kc).unwrap_u8() != 1 {
            return Err("ERR_CLIENT_KEY_CONFIRMATION_FAILED");
        }

        Ok((peer_addr, peer_node_id, AeadEngine::initialize(tx_key, rx_key)))
    }
}
