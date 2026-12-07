# Política Técnica de Seguridad Criptográfica (`HPQC-NEXUS V42.0.0` — Alineación de Diseño FIPS 140-3)

**Nota:** Esta política documenta los controles criptográficos, autopruebas de arranque (*Power-On Self-Tests*) y mecanismos de puesta a cero (*zeroization*) implementados en el repositorio. **El módulo no cuenta con validación oficial CMVP / FIPS 140-3 emitida por NIST.**

## 1. Primitivas y Controles Implementados
* **Intercambio de Claves:** `X25519` + `ML-KEM-1024` mezclados mediante `HKDF-SHA384`.
* **Autenticación:** `Ed25519` + `ML-DSA-87` + firma basada en *hash* `WOTS-SHA384`.
* **Cifrado Simétrico, MAC y MPC:** `AES-256-GCM`, `ChaCha20-Poly1305`, `HMAC-SHA384` y evaluación distribuida MPC aditiva de 3 partes (`MpcDistributedVault`, `audit_90`).
* **Autopruebas y Borrado:** Ejecución obligatoria de `run_power_on_self_tests()` (`audit_18`), borrado volátil `ZeroizeOnDrop` y sobrescritura forense de 7 pasadas (`forensic_7pass_ram_shred` en `lab_03`).
