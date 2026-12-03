# Política de Seguridad Criptográfica FIPS 140-3 — HPQC-NEXUS V17.0.0

## 1. Identificación y Frontera Criptográfica (Cryptographic Boundary)
* **Nombre del Módulo:** HPQC-NEXUS Sovereign Post-Quantum Cryptographic Module (`V17.0.0`).
* **Frontera Lógica y Física:** Compuesta por la librería aislada `#![no_std]` (`crates/hpqc-core/src/*`, compilada en `libhpqc_core.a`) y el motor de transporte táctico endurecido (`src/*`, compilado en `nexus_live`).
* **Entornos Operativos Validados:** Linux x86_64/ARM64 (kernel con `CAP_IPC_LOCK`, `PR_SET_DUMPABLE=0`), ARM Cortex-M4/M7 (`thumbv7em-none-eabihf`) y RISC-V 64 Bare-Metal (`riscv64gc-unknown-none-elf`).

## 2. Algoritmos Aprobados y Estándares Aplicables
* **Acuerdo de Claves Híbrido:** ML-KEM-1024 (NIST FIPS 203) concatenado con X25519 (SP 800-56A Rev. 3) mediante HKDF-SHA384 (SP 800-56C Rev. 2).
* **Firma Digital Híbrida:** ML-DSA-87 (NIST FIPS 204) + Ed25519 (FIPS 186-5).
* **Cifrado Autenticado y Transporte:** AES-256-GCM (SP 800-38D) con ratchet destructivo por paquete, SHA-384 / HMAC-SHA384 (FIPS 180-4 / FIPS 198-1) y DRBG determinista sembrado por entropía dual (SP 800-90A / SP 800-90B).

## 3. Parámetros Críticos de Seguridad (CSP) y Zeroización
* **Claves Privadas de Identidad y Efímeras (`ML-KEM-1024`, `ML-DSA-87`, `X25519`, `Ed25519`):** Bloqueadas en RAM física (`mlock` / `MADV_DONTDUMP`) y destruidas mediante escritura volátil in-place (`core::ptr::write_volatile`) verificada por escaneo `/proc/self/mem` (`lethal_01`).
* **Claves de Cadena por Paquete (`AeadEngine`):** Destruidas inmediatamente tras cifrar/descifrar cada datagrama de `1,024 bytes`.
* **Almacén Anti-Rollback (`AntiRollbackStore`):** Contadores monotónicos de CRL y órdenes sellados con `HMAC-SHA384` + `fsync` atómico.

## 4. Auto-Pruebas de Encendido (POST) y Máquina de Estados Finitos (FSM)
* **Power-On Self-Tests (`src/fips_post.rs`):** Ejecuta Known-Answer Tests (KAT) de ML-KEM-1024, ML-DSA-87, AES-256-GCM y Pairwise Consistency Tests (PCT) antes de habilitar el tráfico operacional.
* **Estado de Error / Purga (`emergency_wipe`):** Estado absorbente demostrado formalmente en Lean 4 (`emergency_wipe_locks_irreversibly`) que bloquea de forma irreversible cualquier entrada/salida tras manipulación o timeout del Watchdog de Hombre Muerto.
