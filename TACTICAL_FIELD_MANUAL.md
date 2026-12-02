# HPQC-NEXUS V10.0.0 — Manual Operacional de Campo y Despliegue Multidominio

## 1. Preparación e Instalación en Nodo Linux (`deploy_tactical_node.sh`)
```bash
./deploy_tactical_node.sh
```
Instala `/opt/hpqc-nexus/bin/nexus_live`, configura `CAP_IPC_LOCK` + `CAP_NET_ADMIN` y bloquea volcados de memoria (`fs.suid_dumpable=0`, `kernel.yama.ptrace_scope=2`).

## 2. Generación de Clave TRANSEC e Identidades Post-Cuánticas
* **Clave TRANSEC de misión (256 bits):**
  `nexus_live gen-transec`
* **Identidad estándar (Argon2id + AES-256-GCM):**
  `nexus_live init nodo.hpqc_id "ClaveOperacional2026!"`
* **Bóveda de Coacción (ranura operacional + ranura señuelo con borrado de 3 pasadas):**
  `nexus_live duress-init nodo.vault "ClaveReal2026!" "ClaveCoaccion2026!"`

## 3. Modos de Operación en Combate
* **Estación Base / Puesto de Mando (Estático):**
  `nexus_live server 0.0.0.0:19443 hq.hpqc_id "Clave" <peer_ed_hex> <peer_mldsa_hex> <transec_psk>`
* **Unidad Móvil / Patrulla (Con Redundancia Multipath Radio + Satélite):**
  `nexus_live client 10.10.1.1:19443,10.20.1.1:19443 patrol.hpqc_id "Clave" <hq_ed_hex> <hq_mldsa_hex> <transec_psk>`
* **Guerra Electrónica — Salto Dinámico de Puertos (30s monotónico):**
  `nexus_live hop-server 0.0.0.0 hq.hpqc_id "Clave" <peer_ed_hex> <peer_mldsa_hex> <transec_psk>`
  `nexus_live hop-client 10.10.1.1 patrol.hpqc_id "Clave" <hq_ed_hex> <hq_mldsa_hex> <transec_psk>`
* **Dron Relé / Nodo Repetidor Ciego Multi-Salto:**
  `nexus_live mesh-relay 0.0.0.0:19600 drone.hpqc_id "Clave" <dest_node_id_hex> <next_hop_ip:port> <transec_psk>`
* **Túnel Transparente de Red IPv4/IPv6 (`--tun hpqc0`):**
  Añadir `--tun hpqc0` al final de `server` o `client` para enrutar video RTSP, MAVLink, VoIP o SSH cifrados en celdas de `1,024B`.

## 4. Comandos Tácticos en Sesión Activa
* `/orden <mission_id> <texto>`: Emite orden firmada con `Ed25519 + ML-DSA-87` (no-repudio y anti-replay).
* `/enviar <ruta_archivo>`: Transfiere archivos verificados con integridad `SHA-384`.
* `/pulso`: Reinicia el Watchdog de Hombre Muerto (`120s`).
* `/revocar`: Aplica CRL firmada y purga las llaves si el par fue comprometido.
* `/panico`: Ejecuta autodestrucción volátil inmediata en RAM (`write_volatile`).

## 5. Integración Embebida C-ABI (Satélites, Drones y Radios SDR)
Compilar librería estática `#![no_std]` (`crates/hpqc-core/include/hpqc_hsm.h`):
```bash
cargo rustc --manifest-path crates/hpqc-core/Cargo.toml --release --features c-abi --crate-type=staticlib
```
