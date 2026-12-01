use h_pqc_transport::{
    handshake::HybridNodeIdentity,
    keystore::EncryptedKeystore,
    obfuscator::WireObfuscator,
    rekey::{EpochTunnelEngine, RekeyPolicy},
    transport::{CovertTransport, DecapsulatedItem, WIRE_MTU},
    wire_handshake::{HandshakeReplayCache, StatelessCookieManager, WireHandshake},
};
use ring::digest::{Context, SHA384};
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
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
    if !clean.len().is_multiple_of(2) {
        return Err("ERR_HEX_LEN");
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).map_err(|_| "ERR_HEX_CHAR"))
        .collect()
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

#[tokio::main]
async fn main() {
    let _ = h_pqc_transport::memory_guard::disable_process_core_dumps();
    h_pqc_transport::ram_sentinel::harden_anti_debug_process().expect("Anti-debug PR_SET_DUMPABLE=0 fallido");
    h_pqc_transport::fips_post::run_power_on_self_tests().expect("FIPS 140-3 POST obligatorio fallido");
    let args: Vec<String> = env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("");
    if mode.is_empty() {
        eprintln!("Uso:");
        eprintln!("  1) Generar identidad: nexus_live init <archivo.hpqc_id> <clave>");
        eprintln!("  2) Modo Servidor:     nexus_live server <bind_ip:port> <mi.hpqc_id> <clave> <peer_ed_hex> <peer_mldsa_hex>");
        eprintln!("  3) Modo Cliente:      nexus_live client <server_ip:port> <mi.hpqc_id> <clave> <peer_ed_hex> <peer_mldsa_hex>");
        return;
    }

    let cloak_seed = [0x5Au8; 32];

    match mode {
        "init" => {
            let file = args.get(2).map(String::as_str).unwrap_or("mi_nodo.hpqc_id");
            let pass = args.get(3).map(String::as_str).unwrap_or("ClaveTactica2026!");
            let id = load_or_create_identity(file, pass);
            print_public_card(file, &id);
            println!("Comparte tu Ed25519 PK y ML-DSA-87 PK con tu familiar.");
        }
        "server" | "client" => {
            if args.len() < 7 {
                eprintln!("Faltan argumentos: <ip:port> <archivo.hpqc_id> <clave> <peer_ed_hex> <peer_mldsa_hex>");
                return;
            }
            let addr_str = args.get(2).unwrap().as_str();
            let id_file = args.get(3).unwrap().as_str();
            let pass = args.get(4).unwrap().as_str();
            let peer_ed = from_hex(args.get(5).unwrap()).expect("Ed25519 PK hex invalido");
            let peer_mldsa = from_hex(args.get(6).unwrap()).expect("ML-DSA-87 PK hex invalido");

            let local_id = load_or_create_identity(id_file, pass);
            let peer_node_id = HybridNodeIdentity::compute_node_id(&peer_ed, &peer_mldsa);
            let mut acl = HashSet::new();
            acl.insert(peer_node_id);

            let (sock, aead_engine, peer_addr) = if mode == "server" {
                let s = Arc::new(UdpSocket::bind(addr_str).await.expect("No se pudo abrir puerto UDP"));
                let obf = WireObfuscator::new(cloak_seed);
                let cookie_mgr = StatelessCookieManager::new();
                let replay_cache = HandshakeReplayCache::new();
                println!("[SERVIDOR] Escuchando en {} (Zero-Trust ACL activo)...", addr_str);
                let (p_addr, _nid, engine) = WireHandshake::accept_over_udp(
                    &s, &local_id, &cookie_mgr, &replay_cache, &acl, &obf,
                )
                .await
                .expect("Handshake rechazado o fallido");
                println!("[SERVIDOR] Tunel Post-Cuantico establecido con {}!", p_addr);
                (s, engine, p_addr)
            } else {
                let target_addr: SocketAddr = addr_str.parse().expect("Direccion ip:port invalida");
                let s = Arc::new(UdpSocket::bind("0.0.0.0:0").await.expect("Error socket local"));
                let obf = WireObfuscator::new(cloak_seed);
                println!("[CLIENTE] Iniciando Handshake Hibrido Post-Cuantico hacia {}...", target_addr);
                let engine = WireHandshake::connect_over_udp(
                    &s, target_addr, &local_id, &peer_ed, &peer_mldsa, &obf,
                )
                .await
                .expect("Handshake fallido");
                println!("[CLIENTE] Tunel Post-Cuantico establecido con {}!", target_addr);
                (s, engine, target_addr)
            };

            let tunnel = Arc::new(Mutex::new(EpochTunnelEngine::new(
                aead_engine, RekeyPolicy::default(),
            )));
            println!("\nEscribe un mensaje y presiona ENTER, o usa: /enviar <ruta_archivo>\n");

            let rx_sock = sock.clone();
            let rx_tunnel = tunnel.clone();
            tokio::spawn(async move {
                fs::create_dir_all("recibidos").ok();
                let mut rx_buf = [0u8; WIRE_MTU];
                let mut frag_pool: BTreeMap<u32, Zeroizing<Vec<u8>>> = BTreeMap::new();
                let mut current_file_name = String::new();
                let mut current_file_data: Vec<u8> = Vec::new();
                let mut file_hasher = Context::new(&SHA384);

                loop {
                    let Ok((n, _)) = rx_sock.recv_from(&mut rx_buf).await else { continue };
                    if n != WIRE_MTU { continue; }
                    let mut guard = rx_tunnel.lock().await;
                    let Ok(item) = guard.decapsulate_with_epoch_fallback(&rx_buf) else { continue };
                    drop(guard);

                    let full_msg = match item {
                        DecapsulatedItem::Chaff => continue,
                        DecapsulatedItem::DataFragment { seq_idx, total_frags, payload } => {
                            frag_pool.insert(seq_idx, payload);
                            if (frag_pool.len() as u32) < total_frags { continue; }
                            let mut assembled = Vec::new();
                            for idx in 0..total_frags {
                                if let Some(p) = frag_pool.remove(&idx) {
                                    assembled.extend_from_slice(&p);
                                }
                            }
                            assembled
                        }
                    };

                    let Some((&tag, body)) = full_msg.split_first() else { continue };
                    match tag {
                        APP_TEXT_MSG => {
                            let text = String::from_utf8_lossy(body);
                            println!("\r[REMOTO]: {}\n> ", text);
                        }
                        APP_FILE_START => {
                            current_file_name = String::from_utf8_lossy(body).to_string();
                            current_file_data.clear();
                            file_hasher = Context::new(&SHA384);
                            println!("\r[ARCHIVO] Recibiendo '{}'...", current_file_name);
                        }
                        APP_FILE_CHUNK => {
                            current_file_data.extend_from_slice(body);
                            file_hasher.update(body);
                        }
                        APP_FILE_END => {
                            let actual_sha = file_hasher.clone().finish();
                            if actual_sha.as_ref() == body {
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
            });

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
                    let mut start_msg = vec![APP_FILE_START];
                    start_msg.extend_from_slice(fname.as_bytes());
                    send_encrypted(&sock, peer_addr, &tunnel, &start_msg).await;

                    let mut hasher = Context::new(&SHA384);
                    for chunk in bytes.chunks(800) {
                        hasher.update(chunk);
                        let mut c_msg = vec![APP_FILE_CHUNK];
                        c_msg.extend_from_slice(chunk);
                        send_encrypted(&sock, peer_addr, &tunnel, &c_msg).await;
                    }
                    let digest = hasher.finish();
                    let mut end_msg = vec![APP_FILE_END];
                    end_msg.extend_from_slice(digest.as_ref());
                    send_encrypted(&sock, peer_addr, &tunnel, &end_msg).await;
                    println!("[ENVIADO] Archivo '{}' ({} bytes) transmitido cifrado.", fname, bytes.len());
                } else {
                    let mut msg = vec![APP_TEXT_MSG];
                    msg.extend_from_slice(trimmed.as_bytes());
                    send_encrypted(&sock, peer_addr, &tunnel, &msg).await;
                }
            }
        }
        _ => eprintln!("Comando desconocido. Usa: init | server | client"),
    }
}

async fn send_encrypted(
    sock: &UdpSocket,
    peer_addr: SocketAddr,
    tunnel: &Arc<Mutex<EpochTunnelEngine>>,
    plaintext: &[u8],
) {
    let mut guard = tunnel.lock().await;
    let pkts = CovertTransport::encapsulate_stream(&mut guard.active_engine, plaintext)
        .expect("Error encapsulando");
    drop(guard);

    for p in pkts {
        let _ = sock.send_to(&p, peer_addr).await;
    }
}
