# Dossier Técnico de Pruebas, Simulaciones de Ataque y Verificación Formal (`HPQC-NEXUS V44.0.0`)

**Aviso:** Este documento recoge las pruebas internas, simulaciones adversarias y demostraciones matemáticas ejecutadas sobre `HPQC-NEXUS V44.0.0`. **No constituye ni sustituye una evaluación oficial emitida por una autoridad externa acreditada.**

## Resumen de Baterías Ejecutadas
* **Suite Automatizada Total:** `150` pruebas ejecutadas (`workspace` + `hpqc-core`).
* **Demostraciones Formales en Lean 4:** `77/77` teoremas verificados mecánicamente con `lake build`.
* **Verificación Simbólica y Fuzzing:** `Kani`, `ProVerif`, `Verifpal`, `LibFuzzer` y laboratorio de inyección de fallos (`laboratory_fault_injection_warfare.rs`: *EMFI/Rowhammer*, *Voltage Glitching*, `/proc/self/mem`, canario fotónico multi-hilo, *SDR Jamming*, *Replay RF*, fuzzing PQC y carreras C-ABI).
* **Control de Cadena de Suministro:** `110` crates congelados en `SBOM_LOCK_SHA384.json` mediante `vendor_lockdown_sbom.sh`.
