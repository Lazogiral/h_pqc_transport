# HPQC-NEXUS V40.0.0 — Arquitectura Experimental de Transporte Post-Cuántico y Defensa Física

**Nota de Transparencia Técnica:** Este proyecto es una arquitectura de ingeniería y verificación formal desarrollada y auditada internamente. **No cuenta con certificación oficial de ningún organismo externo (NIST, NIAP, Common Criteria ni OTAN).** Toda garantía descrita en este repositorio corresponde exclusivamente a pruebas automatizadas, simulaciones de ataque en laboratorio y demostraciones formales ejecutadas sobre el código fuente.

## Evidencia Técnica y Verificaciones Ejecutadas (`V40.0.0`)
* **144 Pruebas Automatizadas en Verde (`cargo test --locked --workspace`):**
  * `73` pruebas de seguridad criptográfica, anti-replay, *downgrade* y políticas de fallo (`tests/security_audit.rs`).
  * `27` pruebas de caos y resiliencia embebida `#![no_std]` en `hpqc-core` (`crates/hpqc-core/tests/chaos_and_fault_audit.rs`).
  * `8` simulaciones ofensivas Red Team y Black Team (`tests/red_black_torture_warfare.rs`).
  * `7` simulaciones de inyección de fallos en laboratorio: *EMFI/Rowhammer*, *Voltage Glitching*, escaneo `/proc/self/mem`, canario fotónico multi-hilo y carreras C-ABI (`tests/laboratory_fault_injection_warfare.rs`).
  * `6` pruebas de guerra cibernética y DDoS (`tests/red_team_warfare.rs`).
  * `5` auditorías de fuga letal y *Welch t-test* (`tests/lethal_leakage_audit.rs`).
  * `4` pruebas de interceptación de canal (`tests/channel_interception_warfare.rs`).
* **Verificación Formal y Simbólica:**
  * **Lean 4 (`lean_proofs/HpqcNexusSpec.lean`):** **62 teoremas matemáticos demostrados** sin `sorry` sobre los invariantes del protocolo.
  * **Kani Model Checker (`crates/hpqc-core/src/asm_constant_time.rs`):** Pruebas simbólicas bit a bit (`#[kani::proof]`) bajo `#![deny(unsafe_code)]`.
  * **ProVerif y Verifpal (`formal_verification/`):** 8 modelos simbólicos Dolev-Yao activos.
  * **Fuzzing (`fuzz/`):** 3 objetivos para `LibFuzzer` (`fuzz_handshake_cookie`, `fuzz_obfuscator` y `fuzz_covert_and_honey_onion`).
  * **Auditoría de Ensamblador LLVM (`audit_llvm_asm.sh`) y Puente C-ABI con LLVM CFI (`compile_hardened_c_bridge.sh`):** Verificación de trampa física `ud1` y ausencia de saltos condicionales dependientes de secretos.
