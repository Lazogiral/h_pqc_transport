# Dossier Técnico de Pruebas, Simulaciones de Ataque y Verificación Formal (`HPQC-NEXUS V55.0.0`)

**Aviso:** Este documento recoge las pruebas internas, simulaciones adversarias y demostraciones matemáticas ejecutadas sobre `HPQC-NEXUS V55.0.0`. **No constituye ni sustituye una evaluación oficial emitida por una autoridad externa acreditada.**

## Resumen de Baterías Ejecutadas
* **Suite Automatizada Total:** `180` pruebas ejecutadas (`workspace` + `hpqc-core`).
* **Demostraciones Formales en Lean 4:** `122/122` teoremas verificados mecánicamente con `lake build`.
* **Verificación Simbólica y Fuzzing:** `Kani`, `ProVerif`, `Verifpal`, `LibFuzzer`, simulación de 5 vectores (`v51_five_vectors_warfare_sim.rs`) y laboratorio de fallos (`laboratory_fault_injection_warfare.rs`).
* **Control de Cadena de Suministro:** `122` crates congelados en `SBOM_LOCK_SHA384.json` + verificación *Diverse Double-Compiling* (`toolchain_ddc_verifier.rs`).
