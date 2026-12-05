# Política de Seguridad Criptográfica FIPS 140-3 Nivel 4 (`HPQC-NEXUS V31.0.0`)

## 1. Límites del Módulo Criptográfico
* **Límite de Software:** `crates/hpqc-core` (`#![no_std]`, `#![deny(unsafe_code)]`) y `h_pqc_transport` compilados con `--locked` y SBOM congelado (`SBOM_LOCK_SHA384.json`).
* **Límite de Hardware:** Enclave TPM 2.0 (`Tpm2EncryptedBusSession` sobre bus SPI cifrado), jaula de Faraday aterrizada y filtros EMI de línea (`TEMPEST_HARDWARE_BLUEPRINT.md`).

## 2. Algoritmos Aprobados y Híbridos Post-Cuánticos
* **Establecimiento de Claves:** `ML-KEM-1024` (NIST FIPS 203) combinado con `X25519` mediante `HKDF-SHA384`.
* **Firmas Digitales:** `ML-DSA-87` (NIST FIPS 204) + `Ed25519` + `WOTS-SHA384`.
* **Cifrado Simétrico y MAC:** `AES-256-GCM`, `ChaCha20-Poly1305` y `HMAC-SHA384`.

## 3. Mitigación de Canales Laterales y Autopruebas
* Cegado booleano `BlindedSecret32`, operaciones sin saltos condicionales (`asm_constant_time.rs`), *Active Power Masking* multi-hilo y autopruebas `run_power_on_self_tests()` obligatorias antes de procesar tráfico.
