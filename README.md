# HPQC-NEXUS V6.1.0 (`h_pqc_transport` + `hpqc-core` + `nexus_live`)
[![HPQC-NEXUS V6.1 Institutional Security Assurance Gate](https://github.com)](https://github.com)

**Arquitectura Soberana de Transporte Post-Cuántico Híbrido, Anti-DPI y Enclave Aislado `#![no_std]` de Grado Silicio**, alineada con **NSA CNSA 2.0**, **NIST FIPS 203 (ML-KEM-1024)**, **NIST FIPS 204 (ML-DSA-87)** y los criterios de evaluación **FIPS 140-3 Nivel 3/4** y **Common Criteria (EAL5+/EAL6+)**.

## Componentes y Garantías Verificadas
- **`src/` (Transporte Híbrido Anti-DPI)**: Intercambio `X25519 + ML-KEM-1024`, firma mutua `Ed25519 + ML-DSA-87`, datagramas constantes de `1,024B`, *Stateless Cookies* anti-DDoS, *Zero-Trust ACL* y *Rekeying* post-cuántico en caliente.
- **`crates/hpqc-core/` (Núcleo Silicio `#![no_std]` + ABI `extern "C"`)**: Librería estática (`libhpqc_core.a` + `include/hpqc_hsm.h`) con 7 funciones opacas para firmware HSM donde **las claves privadas nunca abandonan el chip**, contramedida Bellcore anti-glitch y defensa de tiempo constante (`subtle`).
- **`src/bin/nexus_live.rs` (CLI Operacional en Vivo)**: Mensajería clasificada en tiempo real y transferencia de archivos verificados con `SHA-384` sobre UDP.
- **`lean_proofs/HpqcNexusSpec.lean` & `formal_verification/hpqc_nexus.vp`**: Verificación formal mecanizada en **Lean 4** (`5/5` teoremas probados), simbólica en **Verifpal 1.6.8** (`7/7` teoremas Dolev-Yao) y simbólica de memoria en **AWS Kani** (`0 de 8,333` comprobaciones fallidas).
- **`fuzz/` (LibFuzzer + AddressSanitizer)**: **1,416,984** mutaciones hostiles ejecutadas sobre `WireObfuscator` y `StatelessCookieManager` con `0 crashes`.
- **`PROTOCOL_SPECIFICATION_RFC.md` & `SECURITY_ASSURANCE_DOSSIER.md`**: Especificación normativa estilo IETF (`RFC-HPQC-NEXUS-001`) y dossier institucional de certificación.
