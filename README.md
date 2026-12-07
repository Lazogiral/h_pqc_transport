# HPQC-NEXUS V44.0.0 — Arquitectura Experimental de Transporte Post-Cuántico, MPC y Control Plane Anti-Silicio

**Nota de Transparencia Técnica:** Este proyecto es una arquitectura de ingeniería y verificación formal desarrollada y auditada internamente. **No posee validación ni sello oficial emitido por ningún organismo externo (NIST, NIAP, Common Criteria ni OTAN).** Toda garantía descrita en este repositorio corresponde exclusivamente a pruebas automatizadas, simulaciones de ataque en laboratorio y demostraciones formales ejecutadas sobre el código fuente.

## Evidencia Técnica y Verificaciones Ejecutadas (`V44.0.0`)
* **150 Pruebas Automatizadas en Verde (`cargo test --locked --workspace`):** `91` en `tests/security_audit.rs`, `29` en `crates/hpqc-core/tests/chaos_and_fault_audit.rs` (`#![no_std]`), `8` en `tests/red_black_torture_warfare.rs`, `7` en `tests/laboratory_fault_injection_warfare.rs`, `6` en `tests/red_team_warfare.rs`, `5` en `tests/lethal_leakage_audit.rs` y `4` en `tests/channel_interception_warfare.rs`.
* **Verificación Formal y Simbólica:** **77 teoremas demostrados en Lean 4** (`lean_proofs/HpqcNexusSpec.lean`), pruebas simbólicas `Kani` (`#[kani::proof]`), 8 modelos `ProVerif` / `Verifpal` (`formal_verification/`), 3 objetivos `LibFuzzer` (`fuzz/`) y puente C-ABI con LLVM CFI (`compile_hardened_c_bridge.sh`).
