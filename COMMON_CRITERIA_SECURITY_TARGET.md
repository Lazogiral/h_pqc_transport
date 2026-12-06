# Especificación de Objetivos de Seguridad Inspirada en Common Criteria (`HPQC-NEXUS V40.0.0`)

**Nota:** Este documento organiza los objetivos de diseño del proyecto siguiendo la estructura metodológica de *Common Criteria (ISO/IEC 15408)* como guía de ingeniería interna. **Este software no ha sido sometido a evaluación formal ante un laboratorio ITSEF ni posee certificado EAL.**

## 1. Objeto de Evaluación (TOE)
* **Componentes:** Librería embebida `crates/hpqc-core` (`#![no_std]`, `#![deny(unsafe_code)]`), transporte `h_pqc_transport`, especificaciones formales en `lean_proofs/HpqcNexusSpec.lean` (`62` teoremas) y modelos RTL Verilog en `rtl_silicon/`.

## 2. Objetivos Funcionales Implementados y Probados
* **Acuerdo de Claves y Firmas Híbridas:** Combinación `X25519 + ML-KEM-1024` y `Ed25519 + ML-DSA-87 + WOTS-SHA384` verificada en `audit_01`, `audit_11`, `audit_47` y `red_team_03`.
* **Protección contra Canales Laterales y Fallos Físicos:** Cegado booleano (`crypto_blinding.rs`), enmascaramiento *dual-rail* (`dual_rail_sca_mask.rs`), cifrado de línea de memoria TME (`tme_ram_encryption.rs`), canario fotónico (`photonic_canary.rs`) y matriz de fallo seguro *Limp Mode* (`fail_safe_policy.rs`).
* **Verificación Formal Interna:** `62` teoremas demostrados en Lean 4, verificación simbólica Kani y modelos ProVerif/Verifpal.
