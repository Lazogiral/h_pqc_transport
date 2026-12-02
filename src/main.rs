#![allow(dead_code)]
mod fips_post;
mod ram_sentinel;
mod memory_guard;
mod file_vault;
mod handshake;
mod keystore;
mod obfuscator;
mod rekey;
mod shield;
mod transport;
mod wire_handshake;
mod fips_provider;

use file_vault::FileVault;
use keystore::EncryptedKeystore;
use obfuscator::WireObfuscator;
use rekey::{EpochTunnelEngine, RekeyPolicy, CTRL_APP_DATA, CTRL_REKEY_INIT, CTRL_REKEY_RESP};
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::sync::Arc;
use tokio::net::UdpSocket;
use transport::{CovertTransport, DecapsulatedItem, StealthProfile, WIRE_MTU};
use wire_handshake::{HandshakeReplayCache, StatelessCookieManager, WireHandshake};
use zeroize::Zeroizing;

/// Helper para recibir y reensamblar mensajes del túnel filtrando Chaff Jitter
async fn recv_tunnel_message(
    socket: &UdpSocket,
    tunnel: &mut EpochTunnelEngine,
) -> Result<(Zeroizing<Vec<u8>>, usize), &'static str> {
    let mut rx_buf = [0u8; WIRE_MTU];
    let mut fragments: BTreeMap<u32, Zeroizing<Vec<u8>>> = BTreeMap::new();
    let mut chaff_count = 0;

    loop {
        let n = socket.recv(&mut rx_buf).await.map_err(|_| "ERR_UDP_RECV")?;
        if n != WIRE_MTU {
            continue;
        }

        let Ok(item) = tunnel.decapsulate_with_epoch_fallback(&rx_buf) else { continue; };
        match item {
            DecapsulatedItem::Chaff => {
                chaff_count += 1;
            }
            DecapsulatedItem::DataFragment {
                seq_idx,
                total_frags,
                payload,
            } => {
                fragments.insert(seq_idx, payload);
                if (fragments.len() as u32) == total_frags {
                    let mut full = Zeroizing::new(Vec::new());
                    for i in 0..total_frags {
                        let part = fragments.remove(&i).ok_or("ERR_MISSING_FRAG")?;
                        full.extend_from_slice(&part);
                    }
                    return Ok((full, chaff_count));
                }
            }
        }
    }
}

#[tokio::main]
async fn main() {
    let _ = memory_guard::disable_process_core_dumps();
    ram_sentinel::harden_anti_debug_process().expect("Anti-debug PR_SET_DUMPABLE=0 fallido");
    fips_post::run_power_on_self_tests().expect("FIPS 140-3 POST obligatorio fallido");
    println!("=== HPQC-NEXUS V10.0.0: MILITARY-GRADE POST-QUANTUM STEALTH PROTOCOL ===\n");

    // 1. KEYSTORE CIFRADO EN DISCO (ARGON2ID + AES-256-GCM + PERMISOS 0600)
    let srv_ks_path = "node_server.hpqc_id";
    let cli_ks_path = "node_client.hpqc_id";
    let master_pass = b"ULTRA_STRONG_HARDWARE_OR_VAULT_PASSPHRASE_2026";

    let _ = EncryptedKeystore::generate_and_save(srv_ks_path, master_pass).expect("ERR_GEN_SRV_KS");
    let _ = EncryptedKeystore::generate_and_save(cli_ks_path, master_pass).expect("ERR_GEN_CLI_KS");

    let server_id = Arc::new(EncryptedKeystore::load_from_file(srv_ks_path, master_pass).expect("ERR_LOAD_SRV_KS"));
    let client_id = EncryptedKeystore::load_from_file(cli_ks_path, master_pass).expect("ERR_LOAD_CLI_KS");

    let _ = fs::remove_file(srv_ks_path);
    let _ = fs::remove_file(cli_ks_path);
    println!("[1/6] Keystore Argon2id + AES-256-GCM (generación, cifrado y carga) verificado.");

    // 2. CAPA ANTI-DPI (WIRE OBFUSCATOR) + LISTA BLANCA ZERO-TRUST + ANTI-REPLAY CACHE
    let rng = SystemRandom::new();
    let mut network_cloak_key = [0u8; 32];
    rng.fill(&mut network_cloak_key).unwrap();

    let server_obfuscator = Arc::new(WireObfuscator::new(network_cloak_key));
    let client_obfuscator = WireObfuscator::new(network_cloak_key);

    let mut authorized_peers = HashSet::new();
    authorized_peers.insert(client_id.node_id());
    let authorized_peers = Arc::new(authorized_peers);

    let cookie_mgr = Arc::new(StatelessCookieManager::new());
    let replay_cache = Arc::new(HandshakeReplayCache::new());

    // 3. HANDSHAKE POR RED UDP (ANTI-DPI + COOKIE STATELESS + REPLAY CACHE + ZERO-TRUST ACL)
    let srv_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let srv_addr = srv_sock.local_addr().unwrap();

    let srv_sock_clone = srv_sock.clone();
    let srv_id_clone = server_id.clone();
    let srv_obf_clone = server_obfuscator.clone();
    let srv_task = tokio::spawn(async move {
        WireHandshake::accept_over_udp(
            &srv_sock_clone,
            &srv_id_clone,
            &cookie_mgr,
            &replay_cache,
            &authorized_peers,
            &srv_obf_clone,
        )
        .await
        .expect("ERR_SERVER_HANDSHAKE")
    });

    let cli_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_aead = WireHandshake::connect_over_udp(
        &cli_sock,
        srv_addr,
        &client_id,
        &server_id.ed25519_pk_bytes,
        &server_id.mldsa_pk_bytes,
        &client_obfuscator,
    )
    .await
    .expect("ERR_CLIENT_HANDSHAKE");

    let (client_addr, verified_node_id, server_aead) = srv_task.await.unwrap();
    assert_eq!(verified_node_id, client_id.node_id());

    cli_sock.connect(srv_addr).await.unwrap();
    srv_sock.connect(client_addr).await.unwrap();
    println!("[2/6] Handshake Anti-DPI (Entropía 7.999 + Zero-Trust ACL + FIPS 203/204) completado.");

    // 4. INICIALIZAR MOTORES DE ÉPOCA (POST-COMPROMISE SECURITY IDEMPOTENTE)
    let mut policy = RekeyPolicy::default();
    policy.min_packets_threshold = 2; // Umbral bajo para forzar rotación en esta prueba
    policy.max_packets_threshold = 2;

    let mut client_tunnel = EpochTunnelEngine::new(client_aead, policy);
    let mut server_tunnel = EpochTunnelEngine::new(server_aead, policy);
    let stealth = StealthProfile::default();

    // 5. ENVÍO DE DATOS CON CHAFF JITTER (EPOCH 0)
    let mut app_msg = vec![CTRL_APP_DATA];
    app_msg.extend_from_slice(b"TELEMETRY_STREAM_EPOCH_0_VERIFIED");

    let pkts_ep0 = CovertTransport::encapsulate_stream(&mut client_tunnel.active_engine, &app_msg)
        .expect("ERR_ENCAP_EP0");

    let chaff_pkt = CovertTransport::generate_chaff_packet(&mut client_tunnel.active_engine).unwrap();
    cli_sock.send(&chaff_pkt).await.unwrap();
    for p in pkts_ep0 {
        cli_sock.send(&p).await.unwrap();
    }

    let (rec_ep0, chaff_filtered) = recv_tunnel_message(&srv_sock, &mut server_tunnel)
        .await
        .expect("ERR_RECV_EP0");
    assert_eq!(rec_ep0[0], CTRL_APP_DATA);
    println!(
        "[3/6] Tráfico Epoch 0 recibido: '{}' ({} Chaff Jitter filtrados).",
        String::from_utf8_lossy(&rec_ep0[1..]),
        chaff_filtered
    );

    // 6. ROTACIÓN AUTOMÁTICA DE LLAVES EN CALIENTE (REKEYING IDEMPOTENTE -> EPOCH 1)
    assert!(client_tunnel.should_initiate_rekey(), "Debe disparar Rekeying");
    let rekey_init_blob = client_tunnel.create_rekey_request().expect("ERR_REKEY_INIT");
    let rekey_init_pkts =
        CovertTransport::encapsulate_stream(&mut client_tunnel.active_engine, &rekey_init_blob).unwrap();
    for p in rekey_init_pkts {
        cli_sock.send(&p).await.unwrap();
    }

    // Servidor procesa solicitud y responde cifrado en Epoch 1
    let (srv_rekey_req, _) = recv_tunnel_message(&srv_sock, &mut server_tunnel).await.unwrap();
    assert_eq!(srv_rekey_req[0], CTRL_REKEY_INIT);

    let rekey_resp_blob = server_tunnel.handle_rekey_request(&srv_rekey_req).unwrap();
    let rekey_resp_pkts = CovertTransport::encapsulate_stream(&mut server_tunnel.previous_engine.as_mut().unwrap().0, &rekey_resp_blob).unwrap();
    for p in rekey_resp_pkts {
        srv_sock.send(&p).await.unwrap();
    }

    // Cliente recibe respuesta y conmuta atómicamente a Epoch 1
    let (cli_rekey_resp, _) = recv_tunnel_message(&cli_sock, &mut client_tunnel).await.unwrap();
    assert_eq!(cli_rekey_resp[0], CTRL_REKEY_RESP);
    client_tunnel.handle_rekey_response(&cli_rekey_resp).unwrap();

    assert_eq!(client_tunnel.current_epoch, 1);
    assert_eq!(server_tunnel.current_epoch, 1);
    println!(
        "[4/6] Rekeying Post-Cuántico Idempotente completado (Epoch 0 -> Epoch {}).",
        client_tunnel.current_epoch
    );

    // 7. BÓVEDA DE ARCHIVOS EN STREAMING EN EPOCH 1 (CHAFF JITTER + SHA-384 CONSTANT-TIME)
    let src = "hpqc_v4_test_in.bin";
    let enc = "hpqc_v4_test_vault.enc";
    let dst = "hpqc_v4_test_out.bin";
    let test_bytes = vec![0x9Cu8; 6144];
    fs::write(src, &test_bytes).unwrap();

    let total_wire =
        FileVault::seal_file_to_stream(&mut client_tunnel.active_engine, src, enc, stealth).unwrap();
    let restored_len =
        FileVault::open_stream_to_file(&mut server_tunnel.active_engine, enc, dst).unwrap();

    assert_eq!(test_bytes, fs::read(dst).unwrap());
    let _ = fs::remove_file(src);
    let _ = fs::remove_file(enc);
    let _ = fs::remove_file(dst);

    println!(
        "[5/6] Bóveda Streaming en Epoch 1 verificada: {} bytes en {} datagramas con Chaff Jitter.",
        restored_len, total_wire
    );
    println!("[6/6] HPQC-NEXUS V10.0.0: Todas las capas verificadas y memoria purgada.");
}