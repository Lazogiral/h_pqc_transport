# Especificación de Objetivos de Seguridad Inspirada en Common Criteria (`HPQC-NEXUS V62.0.0`)

**Nota:** Este documento organiza los objetivos de diseño del proyecto siguiendo la estructura metodológica de *Common Criteria (ISO/IEC 15408)* como guía de ingeniería interna. **Este software no ha sido sometido a evaluación formal ante un laboratorio ITSEF ni posee sello EAL.**

## 1. Objeto de Evaluación (TOE)
* **Componentes:** Librería embebida `crates/hpqc-core` (`#![no_std]`, `#![deny(unsafe_code)]`), transporte y orquestador anti-silicio `h_pqc_transport`, especificaciones formales en `lean_proofs/HpqcNexusSpec.lean` (`140` teoremas) y modelos RTL Verilog en `rtl_silicon/`.

## 2. Objetivos Funcionales Implementados y Probados
* **Acuerdo de Claves y Firmas Híbridas:** Combinación `X25519 + ML-KEM-1024` y `Ed25519 + ML-DSA-87 + WOTS-SHA384` (`audit_01`, `audit_11`, `audit_47`, `red_team_03`).
* **Control Plane Anti-Silicio, MPC y Redundancia Dual-ISA:** Borrado selectivo por caída de voltaje y disparadores firmados (`voltage_drop_cold_boot.rs`), histéresis 3-de-5 (`resilient_snitch_quorum.rs`), evaluación distribuida MPC 3-partes y lockstep RISC-V vs ARM (`mpc_heterogeneous_isa.rs`), Shamir 2-de-3 multi-marca con pre-blinding SW (`silicon_traitor_shield.rs`).
* **Verificación Formal Interna:** `140` teoremas demostrados en Lean 4, verificación simbólica Kani y modelos ProVerif/Verifpal.
