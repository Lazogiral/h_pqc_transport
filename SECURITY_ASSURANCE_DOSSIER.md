# Dossier Técnico de Pruebas, Simulaciones Adversarias y Verificación Formal (`HPQC-NEXUS V57.0.0`)

**Aviso:** Este documento recoge las pruebas internas, simulaciones adversarias, verificaciones de GitHub Actions y demostraciones matemáticas ejecutadas sobre `HPQC-NEXUS V57.0.0`. **No constituye ni sustituye una evaluación oficial emitida por una autoridad externa acreditada.**

## Resumen de Baterías Verificadas en Local y CI
* **Suite Automatizada Total:** `184/184` pruebas en verde (`workspace` + `hpqc-core`).
* **Demostraciones Formales en Lean 4:** `128/128` teoremas verificados mecánicamente en `leanprover/lean-action@v1`.
* **Verificación Simbólica, Fuzzing y Binario:** `Kani`, `ProVerif`, `Verifpal`, `LibFuzzer`, LLVM Assembly Constant-Time Audit, C-ABI con CFI/Stack Protector y laboratorio de inyección de fallos.
* **Control de Cadena de Suministro:** `110` crates congelados en `SBOM_LOCK_SHA384.json` + verificación *Diverse Double-Compiling* (`toolchain_ddc_verifier.rs`).
