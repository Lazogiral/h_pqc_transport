# HPQC-NEXUS V6.0 (`h_pqc_transport` + `hpqc-core` + `nexus_live`)
[![HPQC-NEXUS V6.0 Institutional Security Assurance Gate](https://github.com)](https://github.com)

**Protocolo Soberano de Transporte Post-Cuántico Híbrido, Anti-DPI y Enclave Aislado `#![no_std]`** alineado con **NSA CNSA 2.0**, **NIST FIPS 203 (ML-KEM-1024)**, **NIST FIPS 204 (ML-DSA-87)** y los criterios de aseguramiento **FIPS 140-3 / Common Criteria (EAL4+/EAL5+)**.

## Arquitectura del Repositorio
- `src/`: Protocolo de transporte UDP híbrido (`X25519 + ML-KEM-1024` y `Ed25519 + ML-DSA-87`), ofuscación Anti-DPI de longitud constante (`1,024B`), *Stateless Cookies* anti-DDoS, *Zero-Trust ACL* y *Rekeying* post-cuántico en caliente.
- `crates/hpqc-core/`: Núcleo criptográfico aislado `#![no_std]` y `#![forbid(unsafe_code)]` con inmunidad contra *Stack/Buffer Overflow*, contramedida Bellcore contra fallos térmicos/energéticos y purga universal de RAM (`0x00`).
- `src/bin/nexus_live.rs`: Aplicativo CLI operacional extremo a extremo para mensajería clasificada en tiempo real y transferencia de archivos verificados con `SHA-384` sobre el túnel post-cuántico.
- `PROTOCOL_SPECIFICATION_RFC.md`: Especificación normativa formal estilo IETF (`RFC-HPQC-NEXUS-001`).
- `lean_proofs/HpqcNexusSpec.lean`: Demostración mecanizada de teoremas estructurales en **Lean 4** (`5/5` teoremas probados sin axiomas pendientes).
- `formal_verification/hpqc_nexus.vp`: Modelo simbólico verificado exhaustivamente con **Verifpal 1.6.8** (`7/7` teoremas aprobados frente a adversario activo Dolev-Yao).
- `SECURITY_ASSURANCE_DOSSIER.md`: Dossier técnico institucional de certificación y evaluación.

## Uso Operacional (`nexus_live`)
1. **Generar Identidad Híbrida Post-Cuántica (Keystore Argon2id + AES-256-GCM):**
   `cargo run --release --bin nexus_live -- init mi_nodo.hpqc_id <CONTRASEÑA>`
2. **Iniciar Nodo Receptor (Servidor Zero-Trust):**
   `cargo run --release --bin nexus_live -- server <IP:PUERTO> mi_nodo.hpqc_id <CONTRASEÑA> <PEER_ED25519_HEX> <PEER_MLDSA87_HEX>`
3. **Conectar Nodo Emisor (Cliente):**
   `cargo run --release --bin nexus_live -- client <IP_SERVIDOR:PUERTO> mi_nodo.hpqc_id <CONTRASEÑA> <PEER_ED25519_HEX> <PEER_MLDSA87_HEX>`
4. **Comandos en Sesión Activa:**
   - Escribir texto y presionar **Enter** para chat cifrado en tiempo real.
   - Escribir `/enviar <ruta_archivo>` para transmitir archivos íntegros verificados con `SHA-384` hacia la carpeta `recibidos/`.
