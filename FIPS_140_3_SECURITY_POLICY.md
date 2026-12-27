# Política Técnica de Seguridad Criptográfica (`HPQC-NEXUS V116.0.0` — Alineación de Diseño FIPS 146-3)

**Nota:** Esta política documenta los controles criptográficos, autopruebas de arranque (*Power-On Self-Tests*) y mecanismos de puesta a cero (*zeroization*) implementados en el repositorio. **El módulo no cuenta con validación oficial CMVP / FIPS 146-3 emitida por NIST.**

## 1. Primitivas y Controles Implementados
* **Intercambio de Claves:** `X25519` + `ML-KEM-1024` mezclados mediante `HKDF-SHA384`.
* **Autenticación:** `Ed25519` + `ML-DSA-87` + firma basada en *hash* `WOTS-SHA384`.
* **Cifrado Simétrico, MAC y MPC:** `AES-256-GCM`, `ChaCha20-Poly1305`, `HMAC-SHA384` y evaluación distribuida MPC aditiva de 3 partes (`MpcDistributedVault`, `audit_90`).
* **Autopruebas y Borrado por Caída de Voltaje:** Ejecución obligatoria de `run_power_on_self_tests()` (`audit_18`), borrado selectivo ante *brownout* (`2900–3146 mV`), quema total ante corte *Cold-Boot* (`< 2900 mV`, `chaos_29`) y sobrescritura forense de 7 pasadas (`lab_03`).


### Registro Automático de Cambios (`V116.0.0`)
**Archivos modificados:** `.github/workflows/auto_sync.yml`, `rtl_silicon/hpqc_fpga_top.v`

* `8e9fda0`: fix(rtl): separar reset asincrono rst_n de global_zeroize para sintesis Yosys
* `614c922`: ci: condicionar auto_sync al exito del pipeline y rama activa
* `6c4f0ca`: fix(rtl): restaurar modulo completo hpqc_fpga_top con signed_auth_latch
* `b19b604`: security(rtl): agregar autenticacion MAC hardware ARX-64 en parser UART y bloqueo de trigger no autenticado
* `ef21cb6`: ci: conectar auto_sync.yml con sync.py en la raiz
