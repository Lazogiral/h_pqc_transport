# Política Técnica de Seguridad Criptográfica (`HPQC-NEXUS V59.0.0` — Alineación de Diseño FIPS 140-3)

**Nota:** Esta política documenta los controles criptográficos, autopruebas de arranque (*Power-On Self-Tests*) y mecanismos de puesta a cero (*zeroization*) implementados en el repositorio. **El módulo no cuenta con validación oficial CMVP / FIPS 140-3 emitida por NIST.**

## 1. Primitivas y Controles Implementados
* **Intercambio de Claves:** `X25519` + `ML-KEM-1024` mezclados mediante `HKDF-SHA384`.
* **Autenticación:** `Ed25519` + `ML-DSA-87` + firma basada en *hash* `WOTS-SHA384`.
* **Cifrado Simétrico, MAC y MPC:** `AES-256-GCM`, `ChaCha20-Poly1305`, `HMAC-SHA384` y evaluación distribuida MPC aditiva de 3 partes (`MpcDistributedVault`, `audit_90`).
* **Autopruebas y Borrado por Caída de Voltaje:** Ejecución obligatoria de `run_power_on_self_tests()` (`audit_18`), borrado selectivo ante *brownout* (`2900–3134 mV`), quema total ante corte *Cold-Boot* (`< 2900 mV`, `chaos_29`) y sobrescritura forense de 7 pasadas (`lab_03`).
