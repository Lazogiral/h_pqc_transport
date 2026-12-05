# Dossier de Aseguramiento de Seguridad y Certificación (`HPQC-NEXUS V34.0.0`)

## 1. Resumen Ejecutivo de Certificación
* **Versión Auditada:** `HPQC-NEXUS V34.0.0` (Workspace `h_pqc_transport` + `hpqc-core` `#![no_std]` + `#![deny(unsafe_code)]`)
* **Cobertura de Pruebas:** `118/118` controles verificados en modo Debug y Release.
* **Verificación Formal:** `39/39` teoremas demostrados en **Lean 4** (`lean_proofs/HpqcNexusSpec.lean`), verificación simbólica **Kani**, y 8 especificaciones **ProVerif / Verifpal**.
* **Cadena de Suministro:** Congelada mediante `vendor_lockdown_sbom.sh` y manifiesto `SBOM_LOCK_SHA384.json` (110 crates auditados con compilación `--offline`).

## 2. Catálogo de Amenazas Mitigadas (`V22` – `V31`)

| Vector de Ataque | Módulo de Defensa | Verificación Automatizada y Formal |
| :--- | :--- | :--- |
| Análisis Diferencial de Energía (SCA / DPA) | `crypto_blinding.rs` + `asm_constant_time.rs` | `chaos_18`, `chaos_19`, Teoremas 20 y 33, Kani |
| Snooping Físico en Bus SPI CPU↔TPM 2.0 | `tpm2_encrypted_session.rs` | `audit_59`, `black_team_01`, Teorema 22 |
| Congelación Criogénica RAM (`-196 °C` Cold Boot) | `ram_sentinel.rs` (`ColdBootRamSentinel`) | `audit_58`, `black_team_02`, Teorema 21 |
| Desbordamiento / Secuestro Puntero en Puente C | `compile_hardened_c_bridge.sh` (LLVM CFI `ud1`) | `audit_60`, Teoremas 27 y 34 |
| Compromiso de Dron en Enjambre | `swarm_mls_treekem.rs` | `audit_55`, Teorema 17 |
| Rootkit en Kernel / Binario Alterado | `remote_tpm_attestation.rs` | `audit_56`, `red_team_04`, Teorema 18 |
| Bloqueo por Cortafuegos DPI / Análisis de Ritmo | `covert_mimicry.rs` + `traffic_morphing.rs` | `audit_57`, `audit_67`, Teoremas 19 y 29 |
| Fugas Electromagnéticas TEMPEST (NATO SDIP-27 A) | `tempest_shield.rs` + `tempest_physical_compliance.rs` | `audit_61`, `audit_66`, Teoremas 23 y 28 |
| Saturación Total RF (*Barrage Jamming*) | `blackout_dtn_buffer.rs` | `audit_63`, `black_team_04`, Teorema 25 |
| Coacción al Operador / Debugger / Volcado RAM | `operator_presence.rs` + `anti_analysis_sentinel.rs` | `audit_65`, `audit_69`, Teoremas 26 y 31 |
| Colapso Parcial o Pérdida de Comando Central | `fail_safe_policy.rs` + `logical_deadman_heartbeat.rs` | `audit_71`, `audit_73`, Teoremas 32 y 35 |
| Troyano en Dependencias de Terceros | `vendor_lockdown_sbom.sh` + `SBOM_LOCK_SHA384.json` | `audit_72` |
