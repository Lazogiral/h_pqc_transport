# Dossier Técnico de Pruebas, Simulaciones de Ataque y Verificación Formal (`HPQC-NEXUS V43.0.0`)

**Aviso:** Este documento recoge las pruebas internas, simulaciones adversarias y demostraciones matemáticas ejecutadas sobre `HPQC-NEXUS V43.0.0`. **No constituye ni sustituye una certificación formal emitida por una autoridad evaluadora acreditada.**

## 1. Resumen de Baterías Ejecutadas
* **Suite Automatizada Total:** `149` pruebas ejecutadas (`workspace` + `hpqc-core`).
* **Demostraciones Formales en Lean 4:** `73/73` teoremas verificados mecánicamente con `lake build`.
* **Verificación Simbólica:** `Kani` (`#[kani::proof]`), `ProVerif` (`.pv`) y `Verifpal` (`.vp`).
* **Pruebas de Mutación y Fuzzing:** `LibFuzzer` (`fuzz/fuzz_targets/`) + inyección de fallos en laboratorio (`tests/laboratory_fault_injection_warfare.rs`).
* **Control de Cadena de Suministro:** Manifiesto `SBOM_LOCK_SHA384.json` verificado mediante `vendor_lockdown_sbom.sh`.

## 2. Matriz de Simulaciones de Ataque y Resultados Observados

| Simulación de Ataque / Fallo | Módulo Evaluado | Prueba y Teorema Asociado |
| :--- | :--- | :--- |
| Cómputo Multipartito (MPC) 3-partes sin clave completa | `mpc_heterogeneous_isa.rs` | `audit_90`, Teorema 63 |
| Troyano de fundición en Dual-ISA (RISC-V vs ARM) | `mpc_heterogeneous_isa.rs` | `audit_91`, Teoremas 64–66 |
| Chip traidor y pre-blinding SW (Shamir 2-de-3) | `silicon_traitor_shield.rs` | `audit_88`, Teoremas 59–61 |
| Sonda física en bus HSM ("Soplón" latencia ns) | `silicon_traitor_shield.rs` | `audit_89`, Teorema 62 |
| Monocultivo HSM y captura fuera de geo-cerca GNSS | `heterogeneous_hsm_quorum.rs` + `crypto_geofence_seal.rs` | `audit_86`, `audit_87`, Teoremas 57–58 |
| Inyección de fallos EMFI / *Rowhammer* y SCA Dual-Rail | `tme_ram_encryption.rs` + `dual_rail_sca_mask.rs` | `lab_01`, `chaos_25`, `chaos_27`, Teoremas 52 y 56 |
| *Voltage Glitching* (salto de instrucción `if`) | `laboratory_fault_injection_warfare.rs` | `lab_02` (Doble validación simétrica) |
| Volcado *Cold Boot* (`-196 °C`) y escaneo `/proc/self/mem` | `ram_sentinel.rs` (purga ×7 pasadas) | `lab_03`, `black_team_02`, Teoremas 21 y 39 |
| Apertura de chasis / sensor fotónico multi-hilo | `photonic_canary.rs` + `hpqc_photonic_canary_efuse.v` | `lab_04`, `chaos_24`, `chaos_26`, Teoremas 49 y 53 |
| Interferencia SDR selectiva (*Jamming*) y pérdida 2-de-4 | `pqc_fhss_coordinator.rs` + `silent_fec_reed_solomon.rs` | `lab_05`, `audit_80`, `audit_84`, Teoremas 45, 50 y 54 |
| *Replay* RF y análisis estadístico gaussiano de tráfico | `organic_ip_less_mesh.rs` + `traffic_morphing.rs` | `lab_06`, `audit_76`, `audit_81`, Teoremas 36, 38 y 46 |
| Fuzzing PQC, flood de 15,000 *cookies* y carreras C-ABI | `pqc_kem_core.rs` + `wire_handshake.rs` + `ffi_hsm.rs` | `lab_07`, `chaos_20` |
