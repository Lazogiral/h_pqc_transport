# Dossier Técnico de Pruebas, Hardware FPGA y Verificación Formal (`HPQC-NEXUS V67.0.0`)

**Aviso:** Este documento recoge las pruebas internas, simulaciones RTL, síntesis de bitstreams FPGA, verificaciones de GitHub Actions y demostraciones matemáticas ejecutadas sobre `HPQC-NEXUS V67.0.0`. **No constituye ni sustituye una evaluación oficial emitida por una autoridad externa acreditada.**

## Resumen de Baterías Verificadas en Local y CI
* **Suite Automatizada Total:** `195/195` pruebas en verde (`workspace` + `hpqc-core`).
* **Demostraciones Formales en Lean 4:** `146/146` teoremas verificados mecánicamente en `leanprover/lean-action@v1`.
* **Simulación y Síntesis Real de FPGA:** `Icarus Verilog` (`tb_hpqc_fpga_sovereign.v`) + síntesis y ruteo real con `Yosys + nextpnr-ice40 + icepack` generando los 3 binarios listos para grabar (`hpqc_icebreaker.bin`, `hpqc_upduino3.bin`, `hpqc_hx8k.bin`).
* **Control de Cadena de Suministro:** `110` crates congelados en `SBOM_LOCK_SHA384.json` + verificación *Diverse Double-Compiling* (`toolchain_ddc_verifier.rs`).
