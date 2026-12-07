# Especificación de Objetivos de Seguridad Inspirada en Common Criteria (`HPQC-NEXUS V42.0.0`)

**Nota:** Este documento organiza los objetivos de diseño del proyecto siguiendo la estructura metodológica de *Common Criteria (ISO/IEC 15408)* como guía de ingeniería interna. **Este software no ha sido sometido a evaluación formal ante un laboratorio ITSEF ni posee certificado EAL.**

## 1. Objeto de Evaluación (TOE)
* **Componentes:** Librería embebida `crates/hpqc-core` (`#![no_std]`, `#![deny(unsafe_code)]`), transporte y orquestador anti-silicio `h_pqc_transport`, especificaciones formales en `lean_proofs/HpqcNexusSpec.lean` (`69` teoremas) y modelos RTL Verilog en `rtl_silicon/`.

## 2. Objetivos Funcionales Implementados y Probados
* **Acuerdo de Claves y Firmas Híbridas:** Combinación `X25519 + ML-KEM-1024` y `Ed25519 + ML-DSA-87 + WOTS-SHA384` (`audit_01`, `audit_11`, `audit_47`, `red_team_03`).
* **Confianza Cero en el Silicio, MPC y Redundancia Dual-ISA:** Evaluación distribuida MPC 3-partes (`mpc_heterogeneous_isa.rs`), ejecución paralela RISC-V vs ARM con comparación bit a bit (`audit_91`), Shamir 2-de-3 multi-marca con pre-blinding SW y testigo matemático (`silicon_traitor_shield.rs`).
* **Verificación Formal Interna:** `69` teoremas demostrados en Lean 4, verificación simbólica Kani y modelos ProVerif/Verifpal.
