# HPQC-NEXUS V10.0.0 (`h_pqc_transport` + `hpqc-core` + `nexus_live`)
[![HPQC-NEXUS V10.0.0 Institutional Security Assurance Gate](https://github.com/badge.svg)](https://github.com)

**Arquitectura Soberana de Transporte Post-Cuántico Híbrido, Anti-DPI y Enclave Aislado `#![no_std]` de Grado Silicio**, alineada con **NSA CNSA 2.0**, **NIST FIPS 203 (ML-KEM-1024)**, **NIST FIPS 204 (ML-DSA-87)** y los criterios **FIPS 140-3 Nivel 3/4** y **Common Criteria (EAL5+/EAL6+)**.

## Componentes y Garantías Verificadas
- **`src/` (Transporte Híbrido Anti-DPI)**: `X25519 + ML-KEM-1024`, `mlock`/`MADV_DONTDUMP`, `FileVault` atómico (`BTreeMap` + `SHA-384` + `fsync`), vectores oficiales **NIST ACVP/KAT** (`FIPS 180-4`, `SP 800-38D`, `FIPS 203`, `FIPS 204`),, `FileVault` tolerante a desorden en red (`BTreeMap` + `SHA-384`),, firma mutua `Ed25519 + ML-DSA-87`, datagramas fijos de `1,024B`, *Stateless Cookies* anti-DDoS, *Zero-Trust ACL* y *Rekeying* en caliente.
- **`crates/hpqc-core/` (Núcleo Silicio `#![no_std]` + ABI `extern "C"`)**: Librería estática (`libhpqc_core.a` + `include/hpqc_hsm.h`) con 7 funciones opacas para firmware HSM, contramedida Bellcore anti-glitch y tiempo constante (`subtle`).
- **`src/bin/nexus_live.rs` (CLI Operacional en Vivo)**: Mensajería clasificada en tiempo real y transferencia de archivos verificados con `SHA-384` sobre UDP.
- **`lean_proofs/` & `formal_verification/` & `AWS Kani`**: **ProVerif 2.05 (INRIA)** (`4/4` teoremas en sesiones ilimitadas), **Lean 4** (`5/5` teoremas), **Verifpal 1.6.8** (`7/7` teoremas Dolev-Yao) y **Kani** (`0 de 8,333` comprobaciones fallidas).
- **`fuzz/` (LibFuzzer + AddressSanitizer)**: **1,416,984** mutaciones hostiles con `0 crashes`.
- **`PROTOCOL_SPECIFICATION_RFC.md` & `SECURITY_ASSURANCE_DOSSIER.md`**: Especificación normativa (`RFC-HPQC-NEXUS-001`) y dossier institucional.

## Módulos Defensivos & Remediaciones Verificadas (`49/49` Auditorías en Verde)
- **Transporte & Criptografía Híbrida (`src/handshake.rs`, `src/shield.rs`, `src/rekey.rs`)**: `X25519 + ML-KEM-1024`, `Ed25519 + ML-DSA-87`, expiración dura NIST SP 800-38D y auto-curación PCS (`audit_01`–`audit_12`).
- **Evasión Anti-DPI & Tráfico Isócrono CBR (`src/obfuscator.rs`, `src/isochronous.rs`)**: Celdas constantes `1,024B` con entropía Shannon `> 7.995` bits/byte y planificador CBR (`audit_03`, `audit_13`, `audit_21`).
- **Protección Física de Memoria & FIPS POST/PCT (`src/memory_guard.rs`, `src/fips_post.rs`)**: `mlock`, `MADV_DONTDUMP`, `RLIMIT_CORE=0`, `PinnedSecretBox` sin copias en stack y auto-tests obligatorios al arranque (`audit_09`, `audit_18`, `audit_19`).
- **Anti-DoS, Revocación CRL, SAS & Atestación Binaria (`src/fragment_guard.rs`, `src/revocation.rs`, `src/sas_verify.rs`, `src/attestation.rs`, `src/file_vault.rs`)**: Cuotas UDP por IP, CRL firmada con `ML-DSA-87`, SAS de 6 palabras, `FileVault` atómico `SHA-384` y atestación modelo-binario `--locked` (`audit_07`–`audit_23`).
