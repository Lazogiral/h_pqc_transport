# Dossier Técnico de Pruebas, Hardware FPGA y Verificación Formal (`HPQC-NEXUS V128.0.0`)

**Aviso:** Este documento recoge las pruebas internas, simulaciones RTL, síntesis de bitstreams FPGA, verificaciones de GitHub Actions y demostraciones matemáticas ejecutadas sobre `HPQC-NEXUS V128.0.0`. **No constituye ni sustituye una evaluación oficial emitida por una autoridad externa acreditada.**

## Resumen de Baterías Verificadas en Local y CI
* **Suite Automatizada Total:** `236/236` pruebas en verde (`workspace` + `hpqc-core`).
* **Demostraciones Formales en Lean 4:** `158/158` teoremas verificados mecánicamente en `leanprover/lean-action@v1`.
* **Simulación y Síntesis Real de FPGA:** `Icarus Verilog` (`tb_hpqc_fpga_sovereign.v`) + síntesis y ruteo real con `Yosys + nextpnr-ice40 + icepack` generando los 3 binarios listos para grabar (`hpqc_icebreaker.bin`, `hpqc_upduino3.bin`, `hpqc_hx8k.bin`).
* **Control de Cadena de Suministro:** `110` crates congelados en `SBOM_LOCK_SHA384.json` + verificación *Diverse Double-Compiling* (`toolchain_ddc_verifier.rs`).


### Registro Automático de Cambios (`V128.0.0`)
**Archivos modificados:** `.github/workflows/auto_sync.yml`, `rtl_silicon/hpqc_fpga_top.v`

* `8e9fda0`: fix(rtl): separar reset asincrono rst_n de global_zeroize para sintesis Yosys
* `614c922`: ci: condicionar auto_sync al exito del pipeline y rama activa
* `6c4f0ca`: fix(rtl): restaurar modulo completo hpqc_fpga_top con signed_auth_latch
* `b19b604`: security(rtl): agregar autenticacion MAC hardware ARX-64 en parser UART y bloqueo de trigger no autenticado
* `ef21cb6`: ci: conectar auto_sync.yml con sync.py en la raiz
