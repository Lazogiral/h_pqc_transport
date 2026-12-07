# Dossier Técnico de Pruebas, Simulaciones de Ataque y Verificación Formal (`HPQC-NEXUS V52.0.0`)

**Aviso:** Este documento recoge las pruebas internas, simulaciones adversarias y demostraciones matemáticas ejecutadas sobre `HPQC-NEXUS V52.0.0`. **No constituye ni sustituye una evaluación oficial emitida por una autoridad externa acreditada.**

## Resumen de Baterías Ejecutadas
* **Suite Automatizada Total:** `174` pruebas ejecutadas (`workspace` + `hpqc-core`).
* **Demostraciones Formales en Lean 4:** `110/110` teoremas verificados mecánicamente con `lake build`.
* **Verificación Simbólica y Fuzzing:** `Kani`, `ProVerif`, `Verifpal`, `LibFuzzer` y laboratorio de inyección de fallos (`laboratory_fault_injection_warfare.rs`).
* **Control de Cadena de Suministro:** `110` crates congelados en `SBOM_LOCK_SHA384.json` mediante `vendor_lockdown_sbom.sh`.
