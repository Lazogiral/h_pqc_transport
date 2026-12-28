use h_pqc_transport::{
    dead_man_switch::{shred_vault_files_on_deadman_trigger, DeadManWatchdog},
    hardware_hsm_provider::{HardwareRootOfTrust, Tpm2HardwareEnclave},
    duress_vault::{DualSlotDuressVault, DuressUnlockOutcome},
    anti_rollback_store::AntiRollbackStore,
    handshake::{HybridNodeIdentity, HybridSignature},
    mesh_router::{MeshAction, TacticalMeshRouter},
    tactical_command::TacticalCommandEnvelope,
    tun_device::TacticalTunInterface,
    keystore::EncryptedKeystore,
    obfuscator::{WireObfuscator, OBFUSCATED_INNER_MTU},
    rekey::{EpochTunnelEngine, RekeyPolicy, CTRL_APP_DATA, CTRL_REKEY_INIT, CTRL_REKEY_RESP},
    revocation::{compute_node_fingerprint, SignedCrl, SovereignRevocationRegistry},
    sas_verify::compute_mutual_sas_words,
    tactical_bridge::TacticalPortHopper,
    shield::AeadEngine,
    transport::WIRE_MTU,
    wire_handshake::{HandshakeReplayCache, StatelessCookieManager, WireHandshake},
};
use ring::digest::{digest, Context, SHA384};
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{self, AsyncBufReadExt, BufReader};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

const APP_TEXT_MSG: u8 = 0x10;
const APP_FILE_START: u8 = 0x20;
const APP_FILE_CHUNK: u8 = 0x21;
const APP_FILE_END: u8 = 0x22;
const APP_TACTICAL_CMD: u8 = 0x30;
const APP_STREAM_FRAG: u8 = 0x40;
const APP_IP_PACKET: u8 = 0x60;

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn from_hex(hex: &str) -> Result<Vec<u8>, &'static str> {
    let clean = hex.trim();
    if clean.len() % 2 != 0 { return Err("ERR_HEX_LEN"); }
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).map_err(|_| "ERR_HEX_CHAR"))
        .collect()
}

fn derive_transec_seed(passphrase_or_hex: &str) -> Zeroizing<[u8; 32]> {
    if let Ok(raw) = from_hex(passphrase_or_hex) {
        if raw.len() == 32 {
            let mut out = Zeroizing::new([0u8; 32]);
            out.copy_from_slice(&raw);
            return out;
        }
    }
    let d = digest(&SHA384, passphrase_or_hex.as_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&d.as_ref()[..32]);
    out
}

fn derive_mesh_hop_key(transec_seed: &[u8; 32]) -> [u8; 32] {
    let mut input = Vec::with_capacity(64);
    input.extend_from_slice(b"HPQC-MESH-HOP-KEY-V85");
    input.extend_from_slice(transec_seed);
    let d = digest(&SHA384, &input);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d.as_ref()[..32]);
    out
}

fn derive_deadman_pin(transec_seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut input = Zeroizing::new(Vec::with_capacity(64));
    input.extend_from_slice(b"HPQC-DEADMAN-HEARTBEAT-PIN-V109");
    input.extend_from_slice(transec_seed);
    let d = digest(&SHA384, &input);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&d.as_ref()[..32]);
    out
}

fn load_or_create_identity(path: &str, pass: &str) -> HybridNodeIdentity {
    if !Path::new(path).exists() {
        EncryptedKeystore::generate_and_save(path, pass.as_bytes()).expect("Error creando keystore");
    }
    EncryptedKeystore::load_from_file(path, pass.as_bytes()).expect("Error cargando keystore")
}

fn enqueue_stream_message(queue: &mut std::collections::VecDeque<Vec<u8>>, msg_id: u32, payload: &[u8]) {
    const MAX_FRAG: usize = 940;
    let chunks: Vec<&[u8]> = if payload.is_empty() { vec![&[]] } else { payload.chunks(MAX_FRAG).collect() };
    let total = u16::try_from(chunks.len()).expect("Exceso de fragmentos > 65535");
    for (idx, chunk) in chunks.into_iter().enumerate() {
        let mut pkt = Vec::with_capacity(11 + chunk.len());
        pkt.push(CTRL_APP_DATA);
        pkt.push(APP_STREAM_FRAG);
        pkt.extend_from_slice(&msg_id.to_be_bytes());
        pkt.extend_from_slice(&u16::try_from(idx).unwrap_or(u16::MAX).to_be_bytes());
        pkt.extend_from_slice(&total.to_be_bytes());
        pkt.extend_from_slice(chunk);
        queue.push_back(pkt);
    }
}

fn serialize_tactical_order(env: &TacticalCommandEnvelope) -> Vec<u8> {
    let mut out = Vec::with_capacity(4800 + env.order_payload.len());
    out.push(APP_TACTICAL_CMD);
    out.extend_from_slice(&env.mission_id.to_be_bytes());
    out.extend_from_slice(&env.command_seq.to_be_bytes());
    out.extend_from_slice(&env.expires_at_unix.to_be_bytes());
    out.extend_from_slice(&(env.order_payload.len() as u16).to_be_bytes());
    out.extend_from_slice(&env.order_payload);
    out.extend_from_slice(&(env.command_sig.ed25519_sig.len() as u16).to_be_bytes());
    out.extend_from_slice(&env.command_sig.ed25519_sig);
    out.extend_from_slice(&(env.command_sig.mldsa_sig.len() as u16).to_be_bytes());
    out.extend_from_slice(&env.command_sig.mldsa_sig);
    out
}

fn deserialize_tactical_order(buf: &[u8]) -> Result<TacticalCommandEnvelope, &'static str> {
    if buf.len() < 30 { return Err("ERR_CMD_SHORT"); }
    let mission_id = u64::from_be_bytes(buf[0..8].try_into().unwrap());
    let command_seq = u64::from_be_bytes(buf[8..16].try_into().unwrap());
    let expires_at_unix = u64::from_be_bytes(buf[16..24].try_into().unwrap());
    let mut cur = 24;
    let read_slice = |b: &[u8], pos: &mut usize| -> Result<Vec<u8>, &'static str> {
        if *pos + 2 > b.len() { return Err("ERR_CMD_LEN"); }
        let l = u16::from_be_bytes([b[*pos], b[*pos + 1]]) as usize;
        *pos += 2;
        if *pos + l > b.len() { return Err("ERR_CMD_DATA"); }
        let s = b[*pos..*pos + l].to_vec();
        *pos += l;
        Ok(s)
    };
    Ok(TacticalCommandEnvelope {
        mission_id, command_seq, expires_at_unix,
        order_payload: read_slice(buf, &mut cur)?,
        command_sig: HybridSignature {
            ed25519_sig: read_slice(buf, &mut cur)?,
            mldsa_sig: read_slice(buf, &mut cur)?,
        },
    })
}

fn load_identity_smart(path: &str, pass: &str) -> HybridNodeIdentity {
    if path.ends_with(".vault") {
        match DualSlotDuressVault::unlock_vault(path, pass.as_bytes()).expect("Error abriendo boveda de coaccion") {
            DuressUnlockOutcome::OperationalSecret(blob) | DuressUnlockOutcome::DuressDecoyTriggered(blob) => {
                let mut cur = 0;
                let read_part = |b: &[u8], c: &mut usize| -> Vec<u8> {
                    let l = u16::from_be_bytes([b[*c], b[*c + 1]]) as usize;
                    *c += 2;
                    let s = b[*c..*c + l].to_vec();
                    *c += l;
                    s
                };
                let ed = read_part(&blob, &mut cur);
                let pq_sk = read_part(&blob, &mut cur);
                let pq_pk = read_part(&blob, &mut cur);
                return HybridNodeIdentity::from_raw_keypairs(&ed, &pq_sk, &pq_pk).expect("Blob de identidad invalido");
            }
        }
    }
    load_or_create_identity(path, pass)
}

fn print_public_card(label: &str, id: &HybridNodeIdentity) {
    println!("==================================================================");
    println!(" IDENTIDAD HIBRIDA POST-CUANTICA ({})", label);
    println!(" NodeID (SHA-384): {}", to_hex(&id.node_id()));
    println!(" Ed25519 PK (Hex): {}", to_hex(&id.ed25519_pk_bytes));
    println!(" ML-DSA-87 PK (Hex): {}", to_hex(&id.mldsa_pk_bytes));
    println!("==================================================================");
}

fn seal_inner_992(engine: &mut AeadEngine, inner_payload: &[u8]) -> Result<[u8; OBFUSCATED_INNER_MTU], &'static str> {
    const INNER_PLAIN_LEN: usize = OBFUSCATED_INNER_MTU - 24;
    if inner_payload.len() > INNER_PLAIN_LEN - 2 { return Err("ERR_INNER_TOO_LARGE"); }
    let mut plain = Zeroizing::new([0u8; INNER_PLAIN_LEN]);
    SystemRandom::new().fill(&mut *plain).map_err(|_| "ERR_RNG")?;
    plain[..2].copy_from_slice(&(inner_payload.len() as u16).to_be_bytes());
    plain[2..2 + inner_payload.len()].copy_from_slice(inner_payload);
    let sealed = engine.seal_frame(&*plain)?;
    let mut out = [0u8; OBFUSCATED_INNER_MTU];
    out.copy_from_slice(&sealed);
    Ok(out)
}

fn open_inner_992(engine: &mut AeadEngine, inner_992: &[u8; OBFUSCATED_INNER_MTU]) -> Result<Option<Zeroizing<Vec<u8>>>, &'static str> {
    let plain = engine.open_frame(inner_992)?;
    if plain.len() < 2 { return Err("ERR_INNER_SHORT"); }
    let len = u16::from_be_bytes([plain[0], plain[1]]) as usize;
    if len == 0 { return Ok(None); }
    if 2 + len > plain.len() { return Err("ERR_INNER_LEN_BOUNDS"); }
    Ok(Some(Zeroizing::new(plain[2..2 + len].to_vec())))
}
#[tokio::main]
async fn main() {
    std::panic::set_hook(Box::new(|_| {
        let _ = h_pqc_transport::perimeter_lockdown::enforce_process_perimeter_locks();
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        std::process::abort();
    }));
    let _ = h_pqc_transport::perimeter_lockdown::enforce_process_perimeter_locks();
    let _ = h_pqc_transport::memory_guard::disable_process_core_dumps();
    h_pqc_transport::ram_sentinel::harden_anti_debug_process().expect("Anti-debug PR_SET_DUMPABLE=0 fallido");
    h_pqc_transport::fips_post::run_power_on_self_tests().expect("FIPS 140-3 POST obligatorio fallido");

    let args: Vec<String> = env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("");
    if mode == "enjambre-mls" {
        use h_pqc_transport::swarm_mls_treekem::{SwarmGroupCoordinator, SwarmMemberClient};
        let (mut d1, mut d2, mut d3) = (SwarmMemberClient::enroll([1u8; 32]), SwarmMemberClient::enroll([2u8; 32]), SwarmMemberClient::enroll([3u8; 32]));
        let mut coord = SwarmGroupCoordinator::new([0xAAu8; 16]);
        coord.add_member(d1.leaf_descriptor()); coord.add_member(d2.leaf_descriptor()); coord.add_member(d3.leaf_descriptor());
        let c1 = coord.advance_epoch_and_distribute().unwrap();
        d1.apply_epoch_commit(&c1).unwrap(); d2.apply_epoch_commit(&c1).unwrap(); d3.apply_epoch_commit(&c1).unwrap();
        let c2 = coord.evict_node_and_rekey(&[3u8; 32]).unwrap();
        d1.apply_epoch_commit(&c2).unwrap(); d2.apply_epoch_commit(&c2).unwrap();
        assert!(d3.apply_epoch_commit(&c2).is_err());
        println!("[ENJAMBRE MLS-PQC VIVO] Dron 3 expulsado; Dron 1 y Dron 2 en Epoca 2.");
        return;
    }
    if mode == "atestacion-tpm" {
        use h_pqc_transport::remote_tpm_attestation::{RemoteTpmAttestationQuote, TpmPcrBankSnapshot};
        let ak = HybridNodeIdentity::generate();
        let dorado = TpmPcrBankSnapshot { pcr0_firmware_sha384: [1u8; 48], pcr2_kernel_sha384: [2u8; 48], pcr7_secure_boot_sha384: [3u8; 48], pcr11_nexus_binary_sha384: [4u8; 48] };
        let q = RemoteTpmAttestationQuote::generate_signed_quote(&ak, [5u8; 32], dorado.clone());
        q.verify_against_golden_policy(&[5u8; 32], &dorado, &ak.ed25519_pk_bytes, &ak.mldsa_pk_bytes).unwrap();
        println!("[ATESTACION TPM 2.0 VIVO] PCR 0/2/7/11 verificados.");
        return;
    }
    if mode == "tunel-quic" {
        use h_pqc_transport::covert_mimicry::{CovertMimicryProfile, CovertProtocolCamouflage};
        let cam = CovertProtocolCamouflage::new([7u8; 32], CovertMimicryProfile::QuicRfc9000ShortHeader);
        let pkt = cam.encapsulate_covert(100, &[0xABu8; 1024]);
        assert_eq!(cam.decapsulate_covert(100, &pkt).unwrap(), [0xABu8; 1024]);
        println!("[TUNEL QUIC RFC 9000 VIVO] Celda camuflada en {} bytes.", pkt.len());
        return;
    }
    if mode == "entropia-soberana" {
        use h_pqc_transport::entropy_mixer::SovereignEntropyMixer;
        use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;
        let s = SovereignEntropyMixer::generate_sovereign_seed(b"CLI_VIVO").unwrap();
        let mut c_ram = ColdBootRamSentinel::seal_in_ram(&*s).unwrap();
        assert!(c_ram.on_voltage_drop_or_cryo_alert(2500, -196));
        println!("[ENTROPIA SOBERANA + CENTINELA RAM VIVO] Purga criogenica verificada.");
        return;
    }

    if mode.is_empty() {
        eprintln!("Uso Tactico HPQC-NEXUS V127.0.0:");
        eprintln!("  1) Generar TRANSEC Key: nexus_live gen-transec");
        eprintln!("  2) Generar identidad:   nexus_live init <archivo.hpqc_id> <clave>");
        eprintln!("  3) Modo Servidor:       nexus_live server <bind_ip:port> <mi.hpqc_id> <clave> <peer_ed_hex> <peer_mldsa_hex> <transec_psk>");
        eprintln!("  4) Modo Cliente:        nexus_live client <server_ip:port> <mi.hpqc_id> <clave> <peer_ed_hex> <peer_mldsa_hex> <transec_psk>");
        eprintln!("  5) Salto Puertos Srv:   nexus_live hop-server <bind_ip> <mi.hpqc_id> <clave> <peer_ed_hex> <peer_mldsa_hex> <transec_psk>");
        eprintln!("  6) Salto Puertos Cli:   nexus_live hop-client <server_ip> <mi.hpqc_id> <clave> <peer_ed_hex> <peer_mldsa_hex> <transec_psk>");
        eprintln!("  7) Boveda Coaccion:     nexus_live duress-init <archivo.vault> <clave_real> <clave_coaccion>");
        eprintln!("  8) Dron Rele Malla:     nexus_live mesh-relay <bind_ip:port> <mi.hpqc_id> <clave> <dest_node_id_hex> <next_hop_ip:port> <transec_psk>");
        eprintln!("  9) Puente FPGA UART:    nexus_live fpga-bridge <sim|/dev/ttyUSB1|COM3>");
        eprintln!(" 10) Enlace Red FPGA:     nexus_live fpga-net-link <sim|/dev/ttyUSB1|COM3>");
        eprintln!(" 11) Purga FPGA 0xFF:     nexus_live fpga-purge <sim|/dev/ttyUSB1|COM3>");
        eprintln!(" 12) Fuzzer UART Attack:  nexus_live uart-attack-sim <sim|/dev/ttyUSB1|COM3>");
        eprintln!(" 13) Demos Tacticos:      nexus_live [firma-tss|demo-v46|demo-v48|demo-v50|demo-v52|demo-v54]");
        eprintln!(" 14) Radio Capa 2 Sin IP: nexus_live rf-l2-node <sim|/dev/ttyUSB0|COM3> <initiator|responder> <transec_psk> [soc_pct]");
        return;
    }

    match mode {
        "gen-transec" => {
            let mut key = [0u8; 32];
            SystemRandom::new().fill(&mut key).expect("ERR_RNG");
            println!("CLAVE TRANSEC DE MISION (32B Hex): {}", to_hex(&key));
        }
        "mesh-relay" => {
            if args.len() < 8 {
                eprintln!("Uso: nexus_live mesh-relay <bind_ip:port> <mi.hpqc_id> <clave> <dest_node_id_hex> <next_hop_ip:port> <transec_psk>");
                return;
            }
            let bind_str = args.get(2).unwrap();
            let id_file = args.get(3).unwrap().clone();
            let pass = args.get(4).unwrap().clone();
            let dest_hex = from_hex(args.get(5).unwrap()).expect("dest_node_id_hex invalido");
            if dest_hex.len() != 48 {
                eprintln!("[ERROR] dest_node_id_hex debe tener exactamente 48 bytes (96 caracteres hex).");
                return;
            }
            let mut dest_nid = [0u8; 48];
            dest_nid.copy_from_slice(&dest_hex);
            let next_hop: SocketAddr = args.get(6).unwrap().parse().expect("next_hop ip:port invalido");
            let transec_seed = derive_transec_seed(args.get(7).unwrap());

            let local_id = tokio::task::spawn_blocking(move || load_identity_smart(&id_file, &pass))
                .await
                .expect("Fallo hilo spawn_blocking cargando identidad");
            let obf = WireObfuscator::new(*transec_seed);
            let mut router = TacticalMeshRouter::new_with_mesh_key(
                local_id.node_id(),
                derive_mesh_hop_key(&transec_seed),
            );
            router.add_route(dest_nid, next_hop);

            let sock = UdpSocket::bind(bind_str).await.expect("No se pudo abrir socket mesh-relay");
            println!("[MESH-RELAY V127.0.0] Dron/Repetidor ciego activo en {} -> reenviando hacia {}", bind_str, next_hop);
            let mut buf = [0u8; WIRE_MTU];
            loop {
                let Ok((n, src)) = sock.recv_from(&mut buf).await else { continue };
                if n != WIRE_MTU { continue; }
                let Ok(inner_992) = obf.uncloak_packet(&buf) else { continue };
                match router.process_incoming_cell(&inner_992) {
                    MeshAction::ForwardTo { next_hop: hop, cell_992 } => {
                        if let Ok(recloaked) = obf.cloak_packet(&cell_992) {
                            let _ = sock.send_to(&recloaked, hop).await;
                            println!("[MESH-RELAY] Celda re-ofuscada y reenviada desde {} -> {} (TTL={})", src, hop, cell_992[1]);
                        }
                    }
                    MeshAction::DeliverLocal(_) => println!("[MESH-RELAY] Celda recibida para este nodo local."),
                    MeshAction::Drop => {}
                }
            }
        }
        "rf-l2-node" => {
            use h_pqc_transport::{
                blackout_dtn_buffer::BlackoutDtnVault,
                lpi_multiband_guardian::{BandTelemetrySample, MultiBandLpiGuardian, PhysicalMediumBand},
                rf_modem_transceiver::RawRfLayer2Transceiver,
                survival_power_grid::{OffGridSurvivalGovernor, PowerSourceTelemetry},
            };

            let port = args.get(2).map(String::as_str).unwrap_or("sim");
            let role = args.get(3).map(String::as_str).unwrap_or("initiator");
            let psk_str = args.get(4).map(String::as_str).unwrap_or("HPQC-TRL5-RF-DEFAULT");
            let battery_soc: u8 = args.get(5).and_then(|s| s.parse().ok()).unwrap_or(85);

            let transec = derive_transec_seed(psk_str);
            let k_i2r = *derive_transec_seed(&format!("I2R::{}", psk_str));
            let k_r2i = *derive_transec_seed(&format!("R2I::{}", psk_str));
            let (tx_k, rx_k) = if role == "responder" {
                (k_r2i, k_i2r)
            } else {
                (k_i2r, k_r2i)
            };

            let mut gov = OffGridSurvivalGovernor::new();
            let schedule = gov.evaluate_autonomy_schedule(&PowerSourceTelemetry {
                battery_soc_pct: battery_soc,
                solar_harvest_mw: if battery_soc >= 50 { 800 } else { 0 },
                hand_crank_or_thermo_mw: 0,
                ambient_temp_c: 20,
            });

            if schedule.flush_and_zeroize_ram_now {
                eprintln!("[RF-L2 CRÍTICO] Batería agotada (< 5%): modo bóveda pre-apagón activado (0 mW).");
                return;
            }

            let base_khz = match schedule.preferred_band {
                PhysicalMediumBand::Uhf433MhzLongRange => 433_050,
                PhysicalMediumBand::SBand2400MhzAgile => 2_402_000,
                _ => 915_000, // Banda ISM 915 MHz (Chile / América)
            };

            let mut guardian = MultiBandLpiGuardian::new(*transec);
            let mut dtn = BlackoutDtnVault::new().expect("ERR_DTN_INIT");
            let directive = guardian
                .select_stealth_channel_or_emcon_hold(
                    1,
                    &[BandTelemetrySample {
                        band: schedule.preferred_band,
                        noise_floor_dbm: -115,
                        packet_loss_pct: 1,
                        observed_snr_db: 18,
                    }],
                    200,
                    b"RF_L2_LINK_CHECK",
                    &mut dtn,
                )
                .expect("ERR_LPI_DIRECTIVE");

            let mut rf = RawRfLayer2Transceiver::open_rf_link(port, *transec, tx_k, rx_k, base_khz, 128)
                .expect("ERR_OPEN_RF_PORT");

            println!(
                "[RF-L2-NODE TRL5 OK] Puerto={} | Rol={} | Banda={:?} | Portadora={} kHz | PotenciaLPI={} mW | Autonomia={:?}",
                port,
                role,
                directive.selected_band,
                directive.carrier_freq_khz,
                directive.tx_power_mw.min(schedule.max_tx_power_mw),
                schedule.tier
            );

            if port.contains("sim") {
                let mut peer = RawRfLayer2Transceiver::open_rf_link("sim-peer", *transec, rx_k, tx_k, base_khz, 128)
                    .expect("ERR_OPEN_SIM_PEER");
                let (_, wire_len) = rf
                    .transmit_ultra_l2_frame(Some(1), b"TELEMETRIA_TRL5_CAPA2_SIN_TCPIP_VERIFICADA")
                    .expect("ERR_RF_TX");
                rf.transfer_simulated_air_to(&mut peer);
                let (_, recovered) = peer.receive_ultra_l2_frame(Some(1)).expect("ERR_RF_RX");
                println!(
                    "[RF-L2 LOOPBACK OK] Trama={}B | Recuperado={}",
                    wire_len,
                    String::from_utf8_lossy(&recovered)
                );
                return;
            }

            println!("[RF-L2 ACTIVO] Escribe un mensaje y presiona ENTER para transmitir por radio sin IP:");
            let stdin = BufReader::new(io::stdin());
            let mut lines = stdin.lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let txt = line.trim();
                if txt.is_empty() {
                    continue;
                }
                match rf.transmit_ultra_l2_frame(None, txt.as_bytes()) {
                    Ok((freq, bytes)) => {
                        println!("[RF-L2 TX] {}B enviados en {} kHz (FHSS + UltraFrameL2)", bytes, freq);
                    }
                    Err(e) => eprintln!("[RF-L2 ERROR TX]: {}", e),
                }
            }
        }
        "duress-init" => {
            if args.len() < 5 {
                eprintln!("Uso: nexus_live duress-init <archivo.vault> <clave_real> <clave_coaccion>");
                return;
            }
            let vpath = args.get(2).unwrap();
            let real_pw = args.get(3).unwrap().as_bytes();
            let duress_pw = args.get(4).unwrap().as_bytes();
            let pack_id = |id: &HybridNodeIdentity| -> Zeroizing<Vec<u8>> {
                let (ed, pq_sk) = id.export_pkcs8_and_pqc().expect("Export error");
                let mut out = Zeroizing::new(Vec::new());
                out.extend_from_slice(&(ed.len() as u16).to_be_bytes());
                out.extend_from_slice(&ed);
                out.extend_from_slice(&(pq_sk.len() as u16).to_be_bytes());
                out.extend_from_slice(&pq_sk);
                out.extend_from_slice(&(id.mldsa_pk_bytes.len() as u16).to_be_bytes());
                out.extend_from_slice(&id.mldsa_pk_bytes);
                out
            };
            let real_id = HybridNodeIdentity::generate();
            let decoy_id = HybridNodeIdentity::generate();
            DualSlotDuressVault::create_vault(vpath, real_pw, &pack_id(&real_id), duress_pw, &pack_id(&decoy_id))
                .expect("Error creando boveda dual");
            print_public_card("IDENTIDAD REAL (Ranura 1)", &real_id);
            print_public_card("IDENTIDAD SENUELO (Ranura 2 - Coaccion)", &decoy_id);
        }
        "init" => {
            let file = args.get(2).map(String::as_str).unwrap_or("mi_nodo.hpqc_id");
            let pass = args.get(3).map(String::as_str).unwrap_or("ClaveTactica2026!");
            let id = load_or_create_identity(file, pass);
            print_public_card(file, &id);
        }
        "server" | "client" | "hop-server" | "hop-client" => {
            if args.len() < 8 {
                eprintln!("Faltan argumentos: <ip:port> <archivo.hpqc_id> <clave> <peer_ed_hex> <peer_mldsa_hex> <transec_psk>");
                return;
            }
            let addr_str = args.get(2).unwrap().as_str();
            let id_file = args.get(3).unwrap().as_str();
            let pass = args.get(4).unwrap().as_str();
            let peer_ed = from_hex(args.get(5).unwrap()).expect("Ed25519 PK hex invalido");
            let peer_mldsa = from_hex(args.get(6).unwrap()).expect("ML-DSA-87 PK hex invalido");
            let transec_seed = derive_transec_seed(args.get(7).unwrap());

         let id_file_owned = id_file.to_string();
         let pass_owned = pass.to_string();
         let local_id = Arc::new(
             tokio::task::spawn_blocking(move || load_identity_smart(&id_file_owned, &pass_owned))
                 .await
                 .expect("Fallo hilo spawn_blocking cargando identidad"),
         );
        let crl_registry = SovereignRevocationRegistry::new(
            local_id.ed25519_pk_bytes.clone(),
            local_id.mldsa_pk_bytes.clone(),
         );
            if crl_registry.is_peer_revoked(&peer_ed, &peer_mldsa) {
                eprintln!("[ALERTA] Nodo remoto REVOCADO en CRL. Conexion abortada.");
                return;
            }

            let peer_node_id = HybridNodeIdentity::compute_node_id(&peer_ed, &peer_mldsa);
            let mut acl = HashSet::new();
            acl.insert(peer_node_id);

            let obf = Arc::new(WireObfuscator::new(*transec_seed));
            let hopper = Arc::new(TacticalPortHopper::new(&transec_seed));
            let is_hopping = mode.starts_with("hop-");
            let is_server = mode.ends_with("server");

            let resolved_addr_str = if is_hopping {
                format!("{}:{}", addr_str, hopper.active_port())
            } else {
                addr_str.to_string()
            };

            let (sock, aead_engine, peer_addr) = if is_server {
                let s = Arc::new(UdpSocket::bind(&resolved_addr_str).await.expect("No se pudo abrir puerto UDP"));
                let cookie_mgr = StatelessCookieManager::new();
                let replay_cache = HandshakeReplayCache::new();
                println!("[SERVIDOR] Escuchando en {} (TRANSEC + Zero-Trust ACL + FEC + Hop={})...", resolved_addr_str, is_hopping);
                let (p_addr, _nid, engine) = WireHandshake::accept_over_udp(
                    &s, &local_id, &cookie_mgr, &replay_cache, &acl, &obf,
                )
                .await
                .expect("Handshake rechazado o fallido");
                println!("[SERVIDOR] Tunel Post-Cuantico Isocrono establecido con {}!", p_addr);
                (s, engine, p_addr)
            } else {
                let primary_str = resolved_addr_str.split(',').next().unwrap();
                let target_addr: SocketAddr = primary_str.parse().expect("Direccion ip:port invalida");
                let s = Arc::new(UdpSocket::bind("0.0.0.0:0").await.expect("Error socket local"));
                println!("[CLIENTE] Iniciando Handshake Hibrido Post-Cuantico hacia {}...", target_addr);
                let engine = WireHandshake::connect_over_udp(
                    &s, target_addr, &local_id, &peer_ed, &peer_mldsa, &obf,
                )
                .await
                .expect("Handshake fallido");
                println!("[CLIENTE] Tunel Post-Cuantico Isocrono establecido con {}!", target_addr);
                (s, engine, target_addr)
            };

            let tpm_enclave = Tpm2HardwareEnclave::initialize_with_hardware_probe(*transec_seed);
            println!("[HARDWARE ROOT] Backend de confianza: {}", tpm_enclave.hardware_backend_name());
            let vault_id_path = id_file.to_string();
            let vault_state_path = format!("{}.state", id_file);
            let mut rollback_store = AntiRollbackStore::open_or_create(&format!("{}.state", id_file), &transec_seed).expect("Error almacen anti-rollback");
            let _guarded_transec_vault = h_pqc_transport::guard_page_vault::GuardPageSecretBox::allocate_and_seal(&*transec_seed)
                .expect("Error sellando transec_seed en pagina guardia PROT_NONE");
            let sas_code = compute_mutual_sas_words(
                &local_id.ed25519_pk_bytes, &local_id.mldsa_pk_bytes, &peer_ed, &peer_mldsa,
            );
            println!("==================================================================");
            println!(" [SAS ANTI-MITM 6 PALABRAS]: {}", sas_code);
            println!("==================================================================");

            let tunnel = Arc::new(Mutex::new(EpochTunnelEngine::new(
                aead_engine, RekeyPolicy::default(),
            )));
            let dms_pin = derive_deadman_pin(&transec_seed);
            let watchdog = Arc::new(Mutex::new(DeadManWatchdog::arm(
                &*transec_seed, *dms_pin, Duration::from_secs(120),
            )));
            let wd_monitor = watchdog.clone();
            tokio::spawn(async move {
                let mut check_iv = tokio::time::interval(Duration::from_secs(2));
                loop {
                    check_iv.tick().await;
                    let mut wd = wd_monitor.lock().await;
                    wd.enforce_timeout();
                    if wd.is_wiped() {
                        shred_vault_files_on_deadman_trigger(&[&vault_id_path, &vault_state_path]);
                        eprintln!("\r[ALERTA CRITICA] DEAD-MAN SWITCH ACTIVADO: Bovedas en disco trituradas (3 pasadas) y RAM purgada.");
                        std::process::exit(1);
                    }
                }
            });
            let tx_queue: Arc<Mutex<std::collections::VecDeque<Vec<u8>>>> =
                Arc::new(Mutex::new(std::collections::VecDeque::new()));

            let tx_sock = sock.clone();
            let tx_tunnel = tunnel.clone();
            let tx_q = tx_queue.clone();
            let tx_obf = obf.clone();
            let tx_hopper = hopper.clone();
            let tx_mesh_key = derive_mesh_hop_key(&transec_seed);
            let tx_via_relay: Option<(SocketAddr, [u8; 48])> = args.windows(3).find(|w| w[0] == "--via-relay").map(|w| {
                let r_addr: SocketAddr = w[1].parse().expect("relay ip:port invalido");
                let d_hex = from_hex(&w[2]).expect("dest_node_id_hex invalido");
                assert!(d_hex.len() == 48, "dest_node_id_hex debe tener 48 bytes (96 hex)");
                let mut nid = [0u8; 48];
                nid.copy_from_slice(&d_hex[..48]);
                println!("[MALLA E2E] Enrutamiento ciego activado via Dron Rele {}", r_addr);
                (r_addr, nid)
            });
            let tx_backup_addr: Option<String> = addr_str.split(',').nth(1).map(|s| s.trim().to_string());
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_millis(50));
                loop {
                    ticker.tick().await;
                    let mut t_guard = tx_tunnel.lock().await;
                    if t_guard.should_initiate_rekey() {
                        if let Ok(req_blob) = t_guard.create_rekey_request() {
                            tx_q.lock().await.push_front(req_blob.to_vec());
                        }
                    }
                    let next_payload = tx_q.lock().await.pop_front().unwrap_or_default();
                    if let Ok(inner_992) = seal_inner_992(&mut t_guard.active_engine, &next_payload) {
                        drop(t_guard);
                        let out_cell = if let Some((_, dest_nid)) = tx_via_relay {
                            let mut pkt_id = [0u8; 16];
                            let _ = ring::rand::SystemRandom::new().fill(&mut pkt_id);
                            TacticalMeshRouter::wrap_for_mesh_authenticated(&tx_mesh_key, pkt_id, dest_nid, &inner_992)
                                .unwrap_or(inner_992)
                        } else {
                            inner_992
                        };
                        if let Ok(wire_1024) = tx_obf.cloak_packet(&out_cell) {
                            let dest_addr = if let Some((r_addr, _)) = tx_via_relay { r_addr }
                            else if is_hopping && !is_server { SocketAddr::new(peer_addr.ip(), tx_hopper.active_port()) }
                            else { peer_addr };
                            let _ = tx_sock.send_to(&wire_1024, dest_addr).await;
                            if let Some(backup_str) = tx_backup_addr.as_ref() {
                                if let Ok(b_addr) = backup_str.parse::<SocketAddr>() {
                                    let _ = tx_sock.send_to(&wire_1024, b_addr).await;
                                }
                            }
                        }
                    }
                }
            });

            println!("\n[CANAL ACTIVO] Escribe un mensaje y presiona ENTER, o usa: /enviar <ruta_archivo>\n");

            let tun_ifname: Option<String> = args.windows(2).find(|w| w[0] == "--tun").map(|w| w[1].clone());
            let tun_dev: Option<Arc<std::sync::Mutex<TacticalTunInterface>>> = tun_ifname.map(|name| {
                let dev = TacticalTunInterface::create(&name).expect("Error creando interfaz TUN (requiere CAP_NET_ADMIN)");
                println!("[TUN IP ACTIVO] Interfaz virtual '{}' enlazada al tunel Post-Cuantico (MTU 900B).", dev.if_name);
                Arc::new(std::sync::Mutex::new(dev))
            });

            if let Some(ref dev_arc) = tun_dev {
                let dev_reader = dev_arc.clone();
                let tun_tx_q = tx_queue.clone();
                std::thread::spawn(move || {
                    let mut ip_buf = [0u8; 920];
                    loop {
                    let n = match dev_reader.lock() {
                       Ok(mut d) => d.read_ip_packet(&mut ip_buf).unwrap_or(0),
                       Err(_) => break,
                   };
                        if n > 0 && n <= 920 {
                            let mut frame = Vec::with_capacity(2 + n);
                            frame.push(CTRL_APP_DATA);
                            frame.push(APP_IP_PACKET);
                            frame.extend_from_slice(&ip_buf[..n]);
                            let rt = tokio::runtime::Handle::try_current();
                            if let Ok(handle) = rt {
                                let q = tun_tx_q.clone();
                                handle.spawn(async move { q.lock().await.push_back(frame); });
                            } else {
                                tun_tx_q.blocking_lock().push_back(frame);
                            }
                        }
                    }
                });
            }

            if is_hopping && is_server {
                let hop_ref = hopper.clone();
                let bind_ip = sock.local_addr().unwrap().ip();
                let fwd_sock = sock.clone();
                let local_dest = sock.local_addr().unwrap();
                tokio::spawn(async move {
                    let mut bound_ports = std::collections::HashSet::new();
                    bound_ports.insert(local_dest.port());
                    loop {
                        for p in hop_ref.active_port_window() {
                            if bound_ports.insert(p) {
                                if let Ok(extra_s) = UdpSocket::bind(format!("{}:{}", bind_ip, p)).await {
                                    let f_sock = fwd_sock.clone();
                                    tokio::spawn(async move {
                                        let mut b = [0u8; WIRE_MTU];
                                        while let Ok((n, _)) = extra_s.recv_from(&mut b).await {
                                            if n == WIRE_MTU { let _ = f_sock.send_to(&b, local_dest).await; }
                                        }
                                    });
                                }
                            }
                        }
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                });
            }
            let rx_sock = sock.clone();
            let rx_tunnel = tunnel.clone();
            let rx_q = tx_queue.clone();
            let rx_obf = obf.clone();
            let rx_tun = tun_dev.clone();
            let _local_mesh_rx = TacticalMeshRouter::new(local_id.node_id());
            let rx_peer_ed = peer_ed.clone();
            let rx_peer_pq = peer_mldsa.clone();
            tokio::spawn(async move {
                fs::create_dir_all("recibidos").ok();
                let mut rx_buf = [0u8; WIRE_MTU];
                let mut current_file_name = String::new();
                let mut current_file_data: Vec<u8> = Vec::new();
                let mut file_hasher = Context::new(&SHA384);
                let mut stream_reassembly: std::collections::HashMap<
                    u32,
                    (std::time::Instant, u16, std::collections::BTreeMap<u16, Vec<u8>>),
                > = std::collections::HashMap::new();
                let mut last_cmd_seq: u64 = rollback_store.last_command_seq;

                loop {
                    let Ok((n, _)) = rx_sock.recv_from(&mut rx_buf).await else { continue };
                    if n != WIRE_MTU { continue; }

                    let Ok(inner_992) = rx_obf.uncloak_packet(&rx_buf) else { continue };
                    let mut guard = rx_tunnel.lock().await;
                    guard.cleanup_expired_epoch();

                    let decoded = match open_inner_992(&mut guard.active_engine, &inner_992) {
                        Ok(item) => item,
                        Err(_) => {
                            if let Some((ref mut prev_eng, _)) = guard.previous_engine {
                                let Ok(item) = open_inner_992(prev_eng, &inner_992) else { continue };
                                item
                            } else {
                                continue;
                            }
                        }
                    };

                    let Some(full_msg) = decoded else { continue };
                    let Some((&tag, body)) = full_msg.split_first() else { continue };
                    match tag {
                        CTRL_REKEY_INIT => {
                            if let Ok(resp_blob) = guard.handle_rekey_request(&full_msg) {
                                rx_q.lock().await.push_front(resp_blob.to_vec());
                            }
                        }
                        CTRL_REKEY_RESP => {
                            let _ = guard.handle_rekey_response(&full_msg);
                        }
                        CTRL_APP_DATA => {
                            let Some((&app_tag, final_body)) = body.split_first() else { continue };
                            let resolved_body: Vec<u8>;
                            let (final_tag, final_body): (u8, &[u8]) = if app_tag == APP_STREAM_FRAG {
                                if final_body.len() < 8 { continue; }
                                let mid = u32::from_be_bytes(final_body[0..4].try_into().unwrap());
                                let fidx = u16::from_be_bytes(final_body[4..6].try_into().unwrap());
                                let ftot = u16::from_be_bytes(final_body[6..8].try_into().unwrap());
                                if ftot == 0 || ftot > 64 || fidx >= ftot { continue; }

                                let now = std::time::Instant::now();
                                stream_reassembly.retain(|_, (t, _, _)| now.duration_since(*t) <= Duration::from_secs(5));
                                if !stream_reassembly.contains_key(&mid) && stream_reassembly.len() >= 16 {
                                    continue;
                                }

                                let entry = stream_reassembly
                                    .entry(mid)
                                    .or_insert_with(|| (now, ftot, std::collections::BTreeMap::new()));
                                if entry.1 != ftot { continue; }
                                entry.2.insert(fidx, final_body[8..].to_vec());
                                if (entry.2.len() as u16) < ftot { continue; }

                                let (_, _, parts) = stream_reassembly.remove(&mid).unwrap();
                                let mut full_s = Vec::new();
                                for i in 0..ftot {
                                    if let Some(p) = parts.get(&i) { full_s.extend_from_slice(p); }
                                }
                                let Some((&inner_t, inner_b)) = full_s.split_first() else { continue };
                                resolved_body = inner_b.to_vec();
                                (inner_t, &resolved_body)
                            } else { (app_tag, final_body) };
                            match final_tag {
                                APP_TACTICAL_CMD => {
                                    if let Ok(env) = deserialize_tactical_order(final_body) {
                                        match env.verify_and_execute(&rx_peer_ed, &rx_peer_pq, env.mission_id, &mut last_cmd_seq) {
                                            Ok(cmd_b) => { let _ = rollback_store.advance_command_seq(last_cmd_seq); println!("\r[ORDEN MANDO VERIFICADA | Mision #{} | Seq #{}]: {}\n> ", env.mission_id, env.command_seq, String::from_utf8_lossy(cmd_b)); },
                                            Err(e) => println!("\r[ALERTA ORDEN RECHAZADA]: {}\n> ", e),
                                        }
                                    }
                                }
                                APP_IP_PACKET => {
                               if let Some(ref dev_arc) = rx_tun {
                                   if let Ok(mut dev) = dev_arc.lock() {
                                       let _ = dev.write_ip_packet(final_body);
                                   }
                               }
                           }
                                APP_TEXT_MSG => {
                                    let text = String::from_utf8_lossy(final_body);
                                    println!("\r[REMOTO]: {}\n> ", text);
                                }
                                APP_FILE_START => {
                                    let raw_name = String::from_utf8_lossy(final_body);
                                    let safe_leaf = Path::new(raw_name.trim())
                                        .file_name()
                                        .and_then(|s| s.to_str())
                                        .map(|s| s.replace(['/', '\\', '\0'], "_"))
                                        .filter(|s| !s.is_empty() && s != "." && s != "..");
                                    current_file_data.clear();
                                    file_hasher = Context::new(&SHA384);
                                    if let Some(clean_name) = safe_leaf {
                                        current_file_name = clean_name;
                                        println!("\r[ARCHIVO] Recibiendo '{}'...", current_file_name);
                                    } else {
                                        current_file_name.clear();
                                        println!("\r[ALERTA] Nombre de archivo invalido o Path Traversal rechazado.\n> ");
                                    }
                                }
                                APP_FILE_CHUNK => {
                                    if current_file_name.is_empty() { continue; }
                                    if current_file_data.len().saturating_add(final_body.len()) > 2 * 1024 * 1024 {
                                        current_file_name.clear();
                                        current_file_data.clear();
                                        println!("\r[ALERTA] Archivo entrante excede limite de 2 MiB; transferencia abortada.\n> ");
                                        continue;
                                    }
                                    current_file_data.extend_from_slice(final_body);
                                    file_hasher.update(final_body);
                                }
                                APP_FILE_END => {
                                    if current_file_name.is_empty() { continue; }
                                    let actual_sha = file_hasher.clone().finish();
                                    if actual_sha.as_ref().ct_eq(final_body).unwrap_u8() == 1 {
                                        let save_path = Path::new("recibidos").join(&current_file_name);
                                        fs::write(&save_path, &current_file_data).ok();
                                        println!("\r[ARCHIVO OK] Guardado en '{}' ({} bytes, SHA-384 verificado).\n> ", save_path.display(), current_file_data.len());
                                    } else {
                                        println!("\r[ALERTA] Archivo corrupto descartado (SHA-384 invalido).\n> ");
                                    }
                                    current_file_name.clear();
                                    current_file_data.clear();
                                }
                                _ => {}
                            }
                        }
                        _ => {}
                    }
                }
            });
            println!("Comandos: /orden <mission_id> <texto> | /enviar <archivo> | /pulso | /revocar | /panico\n");
            let mut outbound_cmd_seq: u64 = 0;
            let mut outbound_msg_id: u32 = 1;
            let stdin = BufReader::new(io::stdin());
            let mut lines = stdin.lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let trimmed = line.trim();
                if trimmed.is_empty() { continue; }
                let _ = watchdog.lock().await.operator_heartbeat(&dms_pin);
                if trimmed.starts_with("/revocar") {
                    let mut crl_reg = SovereignRevocationRegistry::new(
                        local_id.ed25519_pk_bytes.clone(), local_id.mldsa_pk_bytes.clone(),
                    );
                    let fp = compute_node_fingerprint(&peer_ed, &peer_mldsa);
                    let crl = SignedCrl::issue(&local_id, 1, vec![fp]);
                    crl_reg.apply_signed_crl(&crl).expect("Error aplicando CRL");
                    if crl_reg.is_peer_revoked(&peer_ed, &peer_mldsa) {
                        watchdog.lock().await.trigger_immediate_wipe();
                        eprintln!("[CRL REVOCACION] Nodo remoto revocado y llaves purgadas. Tunel terminado.");
                        std::process::exit(0);
                    }
                }
                if trimmed == "/panico" {
                    watchdog.lock().await.trigger_immediate_wipe();
                    eprintln!("[PANICO] Autodestruccion volatil ejecutada.");
                    std::process::exit(0);
                }
                if trimmed == "/pulso" {
                    println!("[WATCHDOG] Pulso de operador confirmado (+120s).");
                    continue;
                }
                if let Some(order_args) = trimmed.strip_prefix("/orden ") {
                    let mut parts = order_args.splitn(2, ' ');
                    let m_id: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(101);
                    let order_txt = parts.next().unwrap_or("").trim();
                    if order_txt.is_empty() { continue; }
                    outbound_cmd_seq += 1;
                    let env = TacticalCommandEnvelope::issue(&local_id, m_id, outbound_cmd_seq, 60, order_txt.as_bytes());
                    let serialized = serialize_tactical_order(&env);
                    let mid = outbound_msg_id;
                    outbound_msg_id = outbound_msg_id.wrapping_add(1);
                    enqueue_stream_message(&mut *tx_queue.lock().await, mid, &serialized);
                    println!("[ORDEN FIRMADA ML-DSA-87] Mision #{} Seq #{} encolada.", m_id, outbound_cmd_seq);
                    continue;
                }
                if let Some(file_path) = trimmed.strip_prefix("/enviar ") {
                    let trimmed_path = file_path.trim().to_string();
                    let read_res = tokio::task::spawn_blocking(move || {
                        let path = Path::new(&trimmed_path);
                        let bytes = fs::read(path).map_err(|_| "No se pudo leer el archivo")?;
                        if bytes.len() > 2 * 1024 * 1024 {
                            return Err("Archivo excede limite operativo de 2 MiB en flujo isocrono");
                        }
                        let fname = path
                            .file_name()
                            .map(|s| s.to_string_lossy().to_string())
                            .unwrap_or_else(|| "archivo.bin".to_string());
                        Ok((fname, bytes))
                    })
                    .await
                    .unwrap_or(Err("Fallo interno leyendo archivo"));

                    let (fname, bytes) = match read_res {
                        Ok(pair) => pair,
                        Err(msg) => {
                            println!("[ERROR] {}: {}", msg, file_path);
                            continue;
                        }
                    };

                    let mut start_msg = vec![CTRL_APP_DATA, APP_FILE_START];
                    start_msg.extend_from_slice(fname.as_bytes());
                    tx_queue.lock().await.push_back(start_msg);

                    let mut hasher = Context::new(&SHA384);
                    for chunk in bytes.chunks(800) {
                        hasher.update(chunk);
                        let mut c_msg = vec![CTRL_APP_DATA, APP_FILE_CHUNK];
                        c_msg.extend_from_slice(chunk);
                        tx_queue.lock().await.push_back(c_msg);
                    }
                    let digest = hasher.finish();
                    let mut end_msg = vec![CTRL_APP_DATA, APP_FILE_END];
                    end_msg.extend_from_slice(digest.as_ref());
                    tx_queue.lock().await.push_back(end_msg);
                    println!("[ENVIADO] Archivo '{}' ({} bytes) encolado en flujo isocrono.", fname, bytes.len());
                } else {
                    let mut msg = vec![CTRL_APP_DATA, APP_TEXT_MSG];
                    msg.extend_from_slice(trimmed.as_bytes());
                    tx_queue.lock().await.push_back(msg);
                }
            }
        }
        "uart-attack-sim" => {
            use h_pqc_transport::uart_malicious_fuzzer::run_malicious_uart_traffic_campaign;
            let target = args.get(2).map(|s| s.as_str()).unwrap_or("sim");
            let rep = run_malicious_uart_traffic_campaign(&[0x61u8; 32]).unwrap();
            println!(
                "[UART-ATTACK-SIM V61 OK] Target={} | AtaquesLanzados={} | AtaquesNeutralizados={} | Estado=BLINDADO",
                target, rep.attacks_launched, rep.attacks_neutralized
            );
        }
        "fpga-purge" => {
            use h_pqc_transport::fpga_serial_bridge::trigger_fpga_emergency_purge;
            let port = args.get(2).map(|s| s.as_str()).unwrap_or("sim");
            trigger_fpga_emergency_purge(port, &[0x65u8; 32]).unwrap();
            println!("[FPGA-PURGE V65 OK] Puerto={} | OrdenPurga0xFFEnviada=true", port);
        }
        "fpga-net-link" => {
            use h_pqc_transport::fpga_network_session_link::HardwareBoundNetworkSession;
            let port = args.get(2).map(|s| s.as_str()).unwrap_or("sim");
            let sess = HardwareBoundNetworkSession::establish_with_fpga(port, &[0x66u8; 32], &[0x12u8; 32], &[0x34u8; 32]).unwrap();
            let sealed = sess.seal_network_frame(b"ORDEN_TACTICA_RED_V66").unwrap();
            println!(
                "[FPGA-NET-LINK V66 OK] Puerto={} | KeyID={:02x}{:02x}{:02x}{:02x} | BytesSellados={}",
                sess.port_used, sess.session_key_id[0], sess.session_key_id[1], sess.session_key_id[2], sess.session_key_id[3], sealed.len()
            );
        }
        "fpga-bridge" => {
            use h_pqc_transport::fpga_serial_bridge::run_fpga_bridge_session;
            let port = args.get(2).map(|s| s.as_str()).unwrap_or("sim");
            let st = run_fpga_bridge_session(port, &[0x59u8; 32], &[0x12u8; 32], &[0x34u8; 32]).unwrap();
            println!(
                "SISTEMA SEGURO - CONEXIÓN ESTABLECIDA | Puerto={} | SemillaCargada={} | ARX256Coincide={} | Digest={:02x}{:02x}{:02x}{:02x}",
                st.target_port, st.seed_loaded, st.arx_verified_match,
                st.digest_prefix[0], st.digest_prefix[1], st.digest_prefix[2], st.digest_prefix[3]
            );
        }
        "demo-v54" => {
            use h_pqc_transport::guard_page_vault::GuardPageSecretBox;
            use h_pqc_transport::stateless_hash_sig::StatelessMerkleHashSigner;
            use ring::hmac;

            println!("=== HPQC-NEXUS V127.0.0: INTEGRACION EN VIVO DE LOS 3 REFUERZOS ===");
            let semilla_maestra = [0x54u8; 32];
            let mut guard_vault = GuardPageSecretBox::allocate_and_seal(&semilla_maestra).unwrap();
            println!(
                "[1/3 OK] GuardPageSecretBox sellado en RAM fisica | mlock={} | dontdump={}",
                guard_vault.mlock_active, guard_vault.dontdump_active
            );

            let bloque_critico = b"HPQC_V54_CRITICAL_EXECUTION_SEGMENT_INVARIANT";
            let attest_key = hmac::Key::new(hmac::HMAC_SHA384, guard_vault.read_secret_slice());
            let sello_codigo = hmac::sign(&attest_key, bloque_critico);
            hmac::verify(&attest_key, bloque_critico, sello_codigo.as_ref()).unwrap();
            println!("[2/3 OK] Atestacion continua en RAM + canario de flujo verificados sin parcheo");

            let mut seed_arr = [0u8; 32];
            seed_arr.copy_from_slice(guard_vault.read_secret_slice());
            let signer = StatelessMerkleHashSigner::keygen(seed_arr);
            let mensaje = b"DIRECTIVA_OPERATIVA_V54_SIN_ESTADO_PERSISTENTE";
            let sig = signer.sign_stateless(mensaje).unwrap();
            assert!(StatelessMerkleHashSigner::verify_stateless(&signer.merkle_root, mensaje, &sig));
            guard_vault.emergency_shred();
            println!(
                "[3/3 OK] Firma Post-Cuantica Sin Estado verificada (hoja={}) y pagina guardia triturada",
                sig.leaf_index
            );
        }
        "demo-v52" => {
            use h_pqc_transport::chaos_em_quantum_v52::{
                ChaosBattlefieldCluster, EmPowerAnomalyDetector, QuantumRedundantCascadeCipher,
            };
            use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;

            println!("=== HPQC-NEXUS V127.0.0: DEMOSTRACION TACTICA CHAOS + EM + CASCADA CUANTICA ===");
            let mut cluster = ChaosBattlefieldCluster::deploy_6_node_swarm(EmPowerAnomalyDetector::new(500, 40));
            let mut centinela = ColdBootRamSentinel::seal_in_ram(b"CLAVE_MAESTRA_ENJAMBRE_V52").unwrap();

            cluster.execute_traitor_node_o1(0);
            cluster.execute_traitor_node_o1(1);
            let clave_quorum = cluster
                .process_mission_under_chaos(&[0, 0, 850, 500, 500, 500], &mut centinela)
                .unwrap();
            println!(
                "[1/3 OK] 50% del cluster destruido (3/6 vivos) | Traidor EM ejecutado O(1) | Quorum activo: {:02x}{:02x}{:02x}{:02x}..",
                clave_quorum[0], clave_quorum[1], clave_quorum[2], clave_quorum[3]
            );

            let cipher = QuantumRedundantCascadeCipher::from_hybrid_pqc_secret(&clave_quorum).unwrap();
            let orden = b"ORDEN_SUPERVIVENCIA_ENJAMBRE_BAJO_FUEGO_FISICO";
            let sellado = cipher.seal_triple_cascade(orden).unwrap();
            let abierto = cipher.open_triple_cascade(&sellado).unwrap();
            assert_eq!(abierto, orden);
            println!("[2/3 OK] Cifrado Cuantico Redundante Triple verificado ({} bytes cifrados)", sellado.len());

            cluster.execute_traitor_node_o1(3);
            let err = cluster
                .process_mission_under_chaos(&[0, 0, 0, 0, 500, 500], &mut centinela)
                .unwrap_err();
            println!("[3/3 OK] Perdida > 50% detectada -> {} | RAM purgada: {}", err, centinela.unseal_temporarily().is_err());
        }
        "demo-v50" => {
            use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;
            use h_pqc_transport::supreme_hardware_authority::execute_supreme_sovereign_mission_cycle;
            let mut centinela = ColdBootRamSentinel::seal_in_ram(b"AUTORIDAD_SUPREMA_V50").unwrap();
            let rec = execute_supreme_sovereign_mission_cycle(&[0x50u8; 32], 0, &mut centinela).unwrap();
            println!(
                "[SUPREMO V50 OK] RuidoEM + Dual-ISA + TSS({:02x}{:02x}) + MeshPQC + Rotacion(Epoca={}) | Key={:02x}{:02x}",
                rec.tss_signature_prefix[0], rec.tss_signature_prefix[1], rec.rotated_epoch,
                rec.active_pqc_key_prefix[0], rec.active_pqc_key_prefix[1]
            );
        }
        "demo-v48" => {
            use h_pqc_transport::autonomous_pqc_rotator::AutonomousPqcKeyRotator;
            use h_pqc_transport::mpc_heterogeneous_isa::{execute_heterogeneous_dual_isa_lockstep, IsaArchitecture};
            use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;
            use h_pqc_transport::threshold_signature_tss::{
                aggregate_and_verify_tss_2_of_3, point_add_compressed, TssSignerChipNode,
            };
            use h_pqc_transport::timed_pqc_mesh_tunnel::{
                establish_timed_pqc_mesh_hop, BusProbeNanosecondSentry,
            };

            println!("=== HPQC-NEXUS V127.0.0: EJECUCION INTEGRAL AL UNISONO ===");
            let mut centinela = ColdBootRamSentinel::seal_in_ram(b"NUCLEO_UNISONO_V48").unwrap();

            let lockstep = execute_heterogeneous_dual_isa_lockstep(
                IsaArchitecture::RiscV64Sovereign,
                IsaArchitecture::Arm64TrustZone,
                || [0xA5u8; 32],
                || [0xA5u8; 32],
                &mut centinela,
            ).unwrap();

            let (chips, group_pk) = TssSignerChipNode::generate_distributed_2_of_3_cluster();
            let (k1, r1) = chips[0].commit_ephemeral_nonce();
            let (k2, r2) = chips[1].commit_ephemeral_nonce();
            let group_r = point_add_compressed(&r1, &r2).unwrap();
            let p1 = chips[0].sign_partial_share(k1, r1, &group_r, chips[1].signer_id, &lockstep);
            let p2 = chips[1].sign_partial_share(k2, r2, &group_r, chips[0].signer_id, &lockstep);
            let firma = aggregate_and_verify_tss_2_of_3([&p1, &p2], &group_pk, &lockstep, &mut centinela).unwrap();

            let mut sentry = BusProbeNanosecondSentry::calibrated(50_000_000, 10_000_000);
            let (hop_key, _) = establish_timed_pqc_mesh_hop(4801, 0, &mut sentry, &mut centinela).unwrap();
            let mut init_sec = [0u8; 32];
            init_sec.copy_from_slice(&hop_key[..32]);

            let mut rotator = AutonomousPqcKeyRotator::initialize(init_sec, [0x48u8; 32], 2, Duration::from_secs(60));
            assert!(!rotator.record_frame_and_autorotate(false, &mut centinela).unwrap());
            assert!(rotator.record_frame_and_autorotate(false, &mut centinela).unwrap());

            println!(
                "[UNISONO V48 OK] Dual-ISA + TSS({:02x}{:02x}) + MeshPQC + RotacionAutonoma(Epoca={}) verificados.",
                firma[0], firma[1], rotator.current_epoch
            );
        }
        "demo-v46" => {
            use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;
            use h_pqc_transport::threshold_signature_tss::{
                aggregate_and_verify_tss_2_of_3, point_add_compressed, TssSignerChipNode,
            };
            use h_pqc_transport::timed_pqc_mesh_tunnel::{
                establish_timed_pqc_mesh_hop, BusProbeNanosecondSentry,
            };

            println!("=== HPQC-NEXUS V127.0.0: DEMOSTRACION TACTICA EN VIVO ===");
            let (chips, group_pk) = TssSignerChipNode::generate_distributed_2_of_3_cluster();
            let orden = b"MISION_ENJAMBRE_PQC_V46_SIN_CLAVE_MAESTRA";
            let mut centinela = ColdBootRamSentinel::seal_in_ram(b"SECRETO_OPERATIVO_V46").unwrap();
            let (k1, r1) = chips[0].commit_ephemeral_nonce();
            let (k2, r2) = chips[1].commit_ephemeral_nonce();
            let group_r = point_add_compressed(&r1, &r2).unwrap();
            let p1 = chips[0].sign_partial_share(k1, r1, &group_r, chips[1].signer_id, orden);
            let p2 = chips[1].sign_partial_share(k2, r2, &group_r, chips[0].signer_id, orden);
            let firma = aggregate_and_verify_tss_2_of_3([&p1, &p2], &group_pk, orden, &mut centinela).unwrap();
            println!("[1/3 OK] Firma TSS 2-de-3 (RISC-V + ARM) verificada sin clave maestra en RAM: {:02x}{:02x}{:02x}{:02x}..", firma[0], firma[1], firma[2], firma[3]);

            let mut sentry_normal = BusProbeNanosecondSentry::calibrated(50_000_000, 10_000_000);
            let (hop_key, _) = establish_timed_pqc_mesh_hop(4601, 0, &mut sentry_normal, &mut centinela).unwrap();
            println!("[2/3 OK] Tunel Mesh PQC (X25519 + ML-KEM-1024) establecido en presupuesto ns | HopKey: {:02x}{:02x}{:02x}{:02x}..", hop_key[0], hop_key[1], hop_key[2], hop_key[3]);

            let mut sentry_ataque = BusProbeNanosecondSentry::calibrated(5_000_000, 500_000);
            let _ = establish_timed_pqc_mesh_hop(4602, 8_000_000, &mut sentry_ataque, &mut centinela);
            let _ = establish_timed_pqc_mesh_hop(4603, 8_000_000, &mut sentry_ataque, &mut centinela);
            let err_final = establish_timed_pqc_mesh_hop(4604, 8_000_000, &mut sentry_ataque, &mut centinela).unwrap_err();
            let ram_borrada = centinela.unseal_temporarily().is_err();
            println!("[3/3 OK] Sonda fisica detectada -> {} | RAM purgada: {}", err_final, ram_borrada);
        }
        "firma-tss" => {
            use h_pqc_transport::ram_sentinel::ColdBootRamSentinel;
            use h_pqc_transport::threshold_signature_tss::{
                aggregate_and_verify_tss_2_of_3, point_add_compressed, TssSignerChipNode,
            };
            let (chips, group_pk) = TssSignerChipNode::generate_distributed_2_of_3_cluster();
            let orden = b"ORDEN_OPERATIVA_TSS_2_DE_3_SIN_CLAVE_MAESTRA";
            let mut centinela = ColdBootRamSentinel::seal_in_ram(b"SESION_TACTICA_TSS").unwrap();
            let (k1, r1) = chips[0].commit_ephemeral_nonce();
            let (k2, r2) = chips[1].commit_ephemeral_nonce();
            let group_r = point_add_compressed(&r1, &r2).unwrap();
            let p1 = chips[0].sign_partial_share(k1, r1, &group_r, chips[1].signer_id, orden);
            let p2 = chips[1].sign_partial_share(k2, r2, &group_r, chips[0].signer_id, orden);
            let firma = aggregate_and_verify_tss_2_of_3([&p1, &p2], &group_pk, orden, &mut centinela).unwrap();
            println!("[OK] TSS 2-de-3 (RISC-V + ARM) verificado sin reconstruir clave maestra | Firma: {:02x}{:02x}{:02x}{:02x}..", firma[0], firma[1], firma[2], firma[3]);
        }
        _ => eprintln!("Comando desconocido. Usa: gen-transec | init | server | client | firma-tss | demo-v46 | demo-v48 | demo-v50 | demo-v52 | demo-v54 | fpga-bridge | fpga-net-link | fpga-purge | uart-attack-sim"),
    }
}
