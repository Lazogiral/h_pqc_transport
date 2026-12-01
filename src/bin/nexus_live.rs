use h_pqc_transport::{
    handshake::HybridNodeIdentity,
    keystore::EncryptedKeystore,
    obfuscator::{WireObfuscator, OBFUSCATED_INNER_MTU},
    rekey::{EpochTunnelEngine, RekeyPolicy, CTRL_APP_DATA, CTRL_REKEY_INIT, CTRL_REKEY_RESP},
    revocation::SovereignRevocationRegistry,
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
use tokio::io::{self, AsyncBufReadExt, BufReader};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

const APP_TEXT_MSG: u8 = 0x10;
const APP_FILE_START: u8 = 0x20;
const APP_FILE_CHUNK: u8 = 0x21;
const APP_FILE_END: u8 = 0x22;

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

fn derive_transec_seed(passphrase_or_hex: &str) -> [u8; 32] {
    if let Ok(raw) = from_hex(passphrase_or_hex) {
        if raw.len() == 32 {
            let mut out = [0u8; 32];
            out.copy_from_slice(&raw);
            return out;
        }
    }
    let d = digest(&SHA384, passphrase_or_hex.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&d.as_ref()[..32]);
    out
}

fn load_or_create_identity(path: &str, pass: &str) -> HybridNodeIdentity {
    if !Path::new(path).exists() {
        EncryptedKeystore::generate_and_save(path, pass.as_bytes()).expect("Error creando keystore");
    }
    EncryptedKeystore::load_from_file(path, pass.as_bytes()).expect("Error cargando keystore")
}

fn print_public_card(label: &str, id: &HybridNodeIdentity) {
    println!("==================================================================");
    println!(" IDENTIDAD HIBRIDA POST-CUANTICA ({})", label);
    println!(" NodeID (SHA-384): {}", to_hex(&id.node_id()));
    println!(" Ed25519 PK (Hex): {}", to_hex(&id.ed25519_pk_bytes));
    println!(" ML-DSA-87 PK (Hex): {}", to_hex(&id.mldsa_pk_bytes));
    println!("==================================================================");
}

/// Sella un frame interno de exactamente 992B para luego ofuscarlo a 1,024B sin truncar el Tag GCM
fn seal_inner_992(engine: &mut AeadEngine, inner_payload: &[u8]) -> Result<[u8; OBFUSCATED_INNER_MTU], &'static str> {
    // 992B = 8B seq + 968B bloque plano + 16B GCM tag
    const INNER_PLAIN_LEN: usize = OBFUSCATED_INNER_MTU - 24; // 968B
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
    if len == 0 { return Ok(None); } // Chaff isócrono
    if 2 + len > plain.len() { return Err("ERR_INNER_LEN_BOUNDS"); }
    Ok(Some(Zeroizing::new(plain[2..2 + len].to_vec())))
}

#[tokio::main]
async fn main() {
    let _ = h_pqc_transport::memory_guard::disable_process_core_dumps();
    h_pqc_transport::ram_sentinel::harden_anti_debug_process().expect("Anti-debug PR_SET_DUMPABLE=0 fallido");
    h_pqc_transport::fips_post::run_power_on_self_tests().expect("FIPS 140-3 POST obligatorio fallido");

    let args: Vec<String> = env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("");
    if mode.is_empty() {
        eprintln!("Uso Tactico HPQC-NEXUS V7.1:");
        eprintln!("  1) Generar TRANSEC Key: nexus_live gen-transec");
        eprintln!("  2) Generar identidad:   nexus_live init <archivo.hpqc_id> <clave>");
        eprintln!("  3) Modo Servidor:       nexus_live server <bind_ip:port> <mi.hpqc_id> <clave> <peer_ed_hex> <peer_mldsa_hex> <transec_psk>");
        eprintln!("  4) Modo Cliente:        nexus_live client <server_ip:port> <mi.hpqc_id> <clave> <peer_ed_hex> <peer_mldsa_hex> <transec_psk>");
        return;
    }

    match mode {
        "gen-transec" => {
            let mut key = [0u8; 32];
            SystemRandom::new().fill(&mut key).expect("ERR_RNG");
            println!("CLAVE TRANSEC DE MISION (32B Hex): {}", to_hex(&key));
        }
        "init" => {
            let file = args.get(2).map(String::as_str).unwrap_or("mi_nodo.hpqc_id");
            let pass = args.get(3).map(String::as_str).unwrap_or("ClaveTactica2026!");
            let id = load_or_create_identity(file, pass);
            print_public_card(file, &id);
        }
        "server" | "client" => {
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

            let local_id = load_or_create_identity(id_file, pass);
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

            let obf = Arc::new(WireObfuscator::new(transec_seed));

            let (sock, aead_engine, peer_addr) = if mode == "server" {
                let s = Arc::new(UdpSocket::bind(addr_str).await.expect("No se pudo abrir puerto UDP"));
                let cookie_mgr = StatelessCookieManager::new();
                let replay_cache = HandshakeReplayCache::new();
                println!("[SERVIDOR] Escuchando en {} (TRANSEC + Zero-Trust ACL + FEC)...", addr_str);
                let (p_addr, _nid, engine) = WireHandshake::accept_over_udp(
                    &s, &local_id, &cookie_mgr, &replay_cache, &acl, &obf,
                )
                .await
                .expect("Handshake rechazado o fallido");
                println!("[SERVIDOR] Tunel Post-Cuantico Isocrono establecido con {}!", p_addr);
                (s, engine, p_addr)
            } else {
                let target_addr: SocketAddr = addr_str.parse().expect("Direccion ip:port invalida");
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

            let tunnel = Arc::new(Mutex::new(EpochTunnelEngine::new(
                aead_engine, RekeyPolicy::default(),
            )));
            let tx_queue: Arc<Mutex<std::collections::VecDeque<Vec<u8>>>> =
                Arc::new(Mutex::new(std::collections::VecDeque::new()));

            // TAREA 1: Emisor Isocrono CBR (1 celda 1024B cada 50ms -> 992B AEAD + 32B TRANSEC Cloak)
            let tx_sock = sock.clone();
            let tx_tunnel = tunnel.clone();
            let tx_q = tx_queue.clone();
            let tx_obf = obf.clone();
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
                        if let Ok(wire_1024) = tx_obf.cloak_packet(&inner_992) {
                            let _ = tx_sock.send_to(&wire_1024, peer_addr).await;
                        }
                    }
                }
            });

            println!("\n[CANAL ACTIVO] Escribe un mensaje y presiona ENTER, o usa: /enviar <ruta_archivo>\n");

            // TAREA 2: Receptor con desenmascarado TRANSEC, Rekeying automático y validación SHA-384
            let rx_sock = sock.clone();
            let rx_tunnel = tunnel.clone();
            let rx_q = tx_queue.clone();
            let rx_obf = obf.clone();
            tokio::spawn(async move {
                fs::create_dir_all("recibidos").ok();
                let mut rx_buf = [0u8; WIRE_MTU];
                let mut current_file_name = String::new();
                let mut current_file_data: Vec<u8> = Vec::new();
                let mut file_hasher = Context::new(&SHA384);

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

                    let Some(full_msg) = decoded else { continue }; // Chaff isócrono descartado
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
                            let Some((&app_tag, app_body)) = body.split_first() else { continue };
                            match app_tag {
                                APP_TEXT_MSG => {
                                    let text = String::from_utf8_lossy(app_body);
                                    println!("\r[REMOTO]: {}\n> ", text);
                                }
                                APP_FILE_START => {
                                    current_file_name = String::from_utf8_lossy(app_body).to_string();
                                    current_file_data.clear();
                                    file_hasher = Context::new(&SHA384);
                                    println!("\r[ARCHIVO] Recibiendo '{}'...", current_file_name);
                                }
                                APP_FILE_CHUNK => {
                                    current_file_data.extend_from_slice(app_body);
                                    file_hasher.update(app_body);
                                }
                                APP_FILE_END => {
                                    let actual_sha = file_hasher.clone().finish();
                                    if actual_sha.as_ref() == app_body {
                                        let save_path = format!("recibidos/{}", current_file_name);
                                        fs::write(&save_path, &current_file_data).ok();
                                        println!("\r[ARCHIVO OK] Guardado en '{}' ({} bytes, SHA-384 verificado).\n> ", save_path, current_file_data.len());
                                    } else {
                                        println!("\r[ALERTA] Archivo corrupto descartado (SHA-384 invalido).\n> ");
                                    }
                                }
                                _ => {}
                            }
                        }
                        _ => {}
                    }
                }
            });

            // TAREA 3: Entrada del operador encolada al flujo isócrono CBR
            let stdin = BufReader::new(io::stdin());
            let mut lines = stdin.lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let trimmed = line.trim();
                if trimmed.is_empty() { continue; }
                if let Some(file_path) = trimmed.strip_prefix("/enviar ") {
                    let path = Path::new(file_path.trim());
                    let Ok(bytes) = fs::read(path) else {
                        println!("[ERROR] No se pudo leer el archivo: {}", file_path);
                        continue;
                    };
                    let fname = path.file_name().unwrap().to_string_lossy().to_string();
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
        _ => eprintln!("Comando desconocido. Usa: gen-transec | init | server | client"),
    }
}
