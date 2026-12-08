# HPQC-NEXUS V63.0.0 — Arquitectura Experimental de Transporte Post-Cuántico, Chaos Engineering, Subordinación del Silicio y Gobernanza Anti-Suicidio

**Nota de Transparencia Técnica:** Este proyecto es una arquitectura de ingeniería y verificación formal desarrollada y auditada internamente. **No posee validación ni sello oficial emitido por ningún organismo externo (NIST, NIAP, Common Criteria ni OTAN).** Toda garantía descrita en este repositorio corresponde exclusivamente a pruebas automatizadas, simulaciones adversarias en laboratorio, verificación continua en GitHub Actions y demostraciones formales ejecutadas sobre el código fuente.

## Evidencia Técnica y Verificaciones Ejecutadas (`V63.0.0` — 100% Verde en CI)
* **192 Pruebas Automatizadas en Verde (`cargo test --locked --workspace`):**
  * `119` pruebas de seguridad criptográfica, firmas de umbral TSS 2-de-3, Chaos Engineering al 50% de destrucción física (`Zeroize + Drop`), detección de anomalías EM con doble validación algebraica, cifrado redundante post-cuántico triple, rotación autónoma PQC, páginas guardia `PROT_NONE`/`mlock`/`MADV_DONTDUMP` y firma *hash* sin estado (`tests/security_audit.rs`).
  * `35` pruebas de caos y resiliencia embebida `#![no_std]` en `hpqc-core`: gobernador anti-suicidio con TMR `2-de-3` contra rayos cósmicos (*SEU*), ventana de gracia *brownout*, contraofensiva con *Honeytokens* anti-glitch, integridad continua de código en RAM y esponja ARX libre de caché (`crates/hpqc-core/tests/chaos_and_fault_audit.rs`).
  * `8` simulaciones ofensivas Red Team y Black Team (`tests/red_black_torture_warfare.rs`).
  * `7` simulaciones de inyección de fallos en laboratorio (`tests/laboratory_fault_injection_warfare.rs`).
  * `6` pruebas de guerra cibernética y DDoS (`tests/red_team_warfare.rs`).
  * `5` simulaciones adversarias de los 5 vectores físicos y *Trusting Trust* (`tests/v51_five_vectors_warfare_sim.rs`).
  * `5` auditorías de fuga letal y *Welch t-test* (`tests/lethal_leakage_audit.rs`).
  * `3` pruebas de interceptación de canal (`tests/channel_interception_warfare.rs`).
* **Verificación Formal y Compilación Multi-Arquitectura (`GitHub Actions ✓`):**
  * **Lean 4 `v4.14.0` (`lean_proofs/HpqcNexusSpec.lean`):** **143/143 teoremas formales demostrados** sin `sorry`, auditados con `leanchecker`, `nanoda` y `axiom-audit`.
  * **Targets Embebidos y C-ABI:** Compilación cruzada verificada para **ARM Cortex-M4/M7** (`thumbv7em-none-eabihf`), **RISC-V 64 Bare-Metal** (`riscv64gc-unknown-none-elf`), puente **C-ABI con LLVM CFI** y auditoría ensamblador de tiempo constante.
