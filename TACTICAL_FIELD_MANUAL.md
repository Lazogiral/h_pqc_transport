# HPQC-NEXUS V14.0.0 — Manual Operacional de Campo y Despliegue Multidominio

## 1. Instalación y Endurecimiento de Nodo Linux (`deploy_tactical_node.sh`)
`./deploy_tactical_node.sh`
Instala `/opt/hpqc-nexus/bin/nexus_live`, asigna `CAP_IPC_LOCK` + `CAP_NET_ADMIN` y bloquea volcados de memoria (`fs.suid_dumpable=0`, `kernel.yama.ptrace_scope=2`).

## 2. Generación de Clave TRANSEC e Identidades
* **Clave TRANSEC de misión:** `nexus_live gen-transec`
* **Identidad estándar (Argon2id + AES-256-GCM):** `nexus_live init nodo.hpqc_id "Clave2026!"`
* **Bóveda de Coacción (ranura real + señuelo):** `nexus_live duress-init nodo.vault "ClaveReal!" "ClaveCoaccion!"`

## 3. Modos de Operación en Combate
* **Estación Base / Puesto de Mando:**
  `nexus_live server 0.0.0.0:19443 hq.hpqc_id "Clave" <peer_ed_hex> <peer_mldsa_hex> <transec_psk>`
* **Unidad Móvil con Redundancia Multipath (Radio + Satélite):**
  `nexus_live client 10.10.1.1:19443,10.20.1.1:19443 patrol.hpqc_id "Clave" <hq_ed_hex> <hq_mldsa_hex> <transec_psk>`
* **Guerra Electrónica — Salto Rotativo de Puertos (30s monotónico):**
  `nexus_live hop-server 0.0.0.0 hq.hpqc_id "Clave" <peer_ed_hex> <peer_mldsa_hex> <transec_psk>`
  `nexus_live hop-client 10.10.1.1 patrol.hpqc_id "Clave" <hq_ed_hex> <hq_mldsa_hex> <transec_psk>`
* **Red Malla Multi-Salto Ciega (Patrulla -> Dron Relé -> HQ):**
  * Dron Relé: `nexus_live mesh-relay 0.0.0.0:19600 drone.hpqc_id "Clave" <hq_node_id_hex> 10.10.1.1:19443 <transec_psk>`
  * Patrulla: `nexus_live client 10.10.1.1:19443 patrol.hpqc_id "Clave" <hq_ed_hex> <hq_mldsa_hex> <transec_psk> --via-relay 10.10.1.5:19600 <hq_node_id_hex>`
* **Túnel Transparente IPv4/IPv6 (`--tun hpqc0`):** Añadir `--tun hpqc0` al final de `server` o `client`.

## 4. Comandos Tácticos en Vivo
`/orden <mission_id> <texto>` | `/enviar <archivo>` | `/pulso` | `/revocar` | `/panico`
