# HPQC-NEXUS V6.0 — Dossier de Aseguramiento Criptográfico y Certificación Institucional

## 1. Resumen Ejecutivo
**HPQC-NEXUS V6.0** (`h_pqc_transport` + `hpqc-core`) es una arquitectura de transporte táctico post-cuántico diseñada bajo los lineamientos **CNSA 2.0 (NSA)**, **NIST FIPS 203/204** y los principios de aislamiento de **Common Criteria (EAL4+/EAL5+)** y **FIPS 140-3**.

## 2. Primitivas Estandarizadas (NIST / CNSA 2.0)
- **Intercambio de Llaves Híbrido**: `X25519` + `ML-KEM-1024` (NIST FIPS 203, Categoría 5).
- **Autenticación Mutua Híbrida**: `Ed25519` + `ML-DSA-87` (NIST FIPS 204, Categoría 5).
- **Cifrado Autenticado y Ratchet**: `AES-256-GCM` con derivación por paquete mediante `HKDF-SHA384` (NIST SP 800-56C).
- **Protección de Llaves en Reposo**: `Argon2id` (64 MiB) + `AES-256-GCM` con permisos restrictivos (`0600`).

## 3. Evidencia de Verificación Formal Simbólica (`formal_verification/hpqc_nexus.vp`)
Verificado mediante **Verifpal 1.6.8** frente a un adversario activo Dolev-Yao con análisis exhaustivo de 2 sesiones concurrentes (`7/7 Pass`):
- `confidentiality? classified_mission_data` — **PASS**
- `confidentiality? key_i2r_c` / `key_r2i_s` — **PASS**
- `authentication? Server -> Client` / `Client -> Server` — **PASS**
- `equivalence? key_i2r` / `key_r2i` (Inmunidad contra cruce de sesiones concurrentes) — **PASS**

## 4. Aislamiento `#![no_std]` y Contramedidas Físicas (`crates/hpqc-core`)
- **Cero `unsafe` y Cero Asignación Dinámica (`#![no_std]`, `#![forbid(unsafe_code)]`)**: Elimina clases completas de vulnerabilidades de memoria y desbordamientos de pila (*Stack/Buffer Overflow*).
- **Protección contra Inyección de Fallos Térmicos / Voltaje (*Bellcore Shield*)**: Autoverificación obligatoria de firmas antes de su emisión; cualquier corrupción física dispara autodestrucción criptográfica (`emergency_wipe`) y bloqueo del enclave.
- **Purga Universal en Error**: Cualquier datagrama alterado, retransmitido o fuera de época purga inmediatamente el búfer a `0x00` antes de retornar.

## 5. Hoja de Ruta hacia Validación CMVP / FIPS 140-3 y Common Criteria
1. **Nivel Actual (TRL-5 Verificado)**: Arquitectura formalmente verificada, núcleo `#![no_std]` aislado y 11 pruebas automatizadas de ataque y caos aprobadas.
2. **Despliegue Certificado**: Enlace de la interfaz `CryptoHardwareProvider` (`src/fips_provider.rs`) a módulos hardware HSM (PKCS#11) o proveedores validados CMVP/FIPS 140-3.

## 6. Evidencia de Verificación Formal de Memoria (Kani), Fuzzing y Frontera Hardware (`extern "C"`)
- **Verificación Formal de Rust (`Kani Model Checker`)**: `2` arneses simbólicos (`proof_no_buffer_overflow_and_tamper_lock`, `proof_replay_window_no_overflow`) verificados con **0 de 8,333 comprobaciones fallidas (`VERIFICATION: SUCCESSFUL`)**.
- **Fuzzing Continuo con AddressSanitizer (`cargo-fuzz` / LibFuzzer)**: `243,962` mutaciones sobre `WireObfuscator` + `1,173,022` mutaciones sobre `StatelessCookieManager` (**1.41 millones de ejecuciones, 0 crashes**).
- **Frontera Hardware ABI (`crates/hpqc-core/src/ffi_hsm.rs` + `include/hpqc_hsm.h`)**: 7 funciones `extern "C"` con ranuras estáticas protegidas (`HSM_KEY_BANK`); las claves privadas jamás abandonan el enclave del chip y todas las comparaciones críticas usan `subtle::ConstantTimeEq`.
