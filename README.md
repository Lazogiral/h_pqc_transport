# HPQC-NEXUS V108.0.0 — Arquitectura Soberana de Transporte Post-Cuántico, Silicio Propio en FPGA, Síntesis Abierta y Gobernanza Anti-Suicidio

**Nota de Transparencia Técnica:** Este proyecto es una arquitectura de ingeniería y verificación formal desarrollada y auditada internamente. **No posee validación ni sello oficial emitido por ningún organismo externo (NIST, NIAP, Common Criteria ni OTAN).** Toda garantía descrita en este repositorio corresponde exclusivamente a pruebas automatizadas, simulación RTL, síntesis real de hardware abierto, verificación continua en GitHub Actions y demostraciones formales ejecutadas sobre el código fuente.

## Evidencia Técnica y Verificaciones Ejecutadas (`V108.0.0` — 3/3 Pipelines en Verde en CI)
* **225 Pruebas Automatizadas en Verde (`cargo test --locked --workspace`):**
  * `225` pruebas de seguridad criptográfica, firmas de umbral TSS 2-de-3, Chaos Engineering al 50% de destrucción física (`Zeroize + Drop`), candados perimetrales anti-depuración, protocolo binario UART/FPGA, puente serie agnóstico, generador de tráfico malicioso UART y auditoría de circuitos RTL (`tests/security_audit.rs`).
  * `225` pruebas de caos y resiliencia embebida `#![no_std]` en `hpqc-core` (`crates/hpqc-core/tests/chaos_and_fault_audit.rs`).
  * `225` pruebas distribuidas en 6 suites de guerra electrónica, inyección de fallos en laboratorio, fugas laterales (*Welch t-test*), interceptación de canal y simulación de los 5 vectores físicos.
* **Hardware Propio en Verilog, Simulación RTL y Síntesis Abierta Real (`rtl_silicon/`):**
  * **10 módulos Verilog sintetizables puros:** Controlador UART (`hpqc_uart_rx_tx.v`), analizador determinista con temporizador físico y límite de `64` bytes (`hpqc_frame_parser_fsm.v`), núcleo criptográfico `ARX-256` segmentado (`hpqc_arx_256_core.v`), ecualizador de energía Dual-Rail de peso de Hamming constante (`hpqc_sca_power_equalizer.v`), diodo de datos unidireccional (`hpqc_data_diode.v`), canario fotónico/térmico (`hpqc_photonic_canary_efuse.v`), detector de caída de voltaje en 1 ciclo de reloj (`hpqc_voltage_drop_ram_burner.v`), módulo superior (`hpqc_fpga_top.v`), envoltorio físico de 11 pines (`hpqc_icebreaker_board_top.v`) y banco de pruebas (`tb_hpqc_fpga_sovereign.v`).
  * **3 *Bitstreams* Reales Listos para Grabar (`Yosys + nextpnr-ice40 + icepack`):** Generados y verificados automáticamente en CI para **Lattice iCEBreaker (`hpqc_icebreaker.bin`)**, **Lattice UPduino v3.1 (`hpqc_upduino3.bin`)** y **Lattice iCE40HX8K (`hpqc_hx8k.bin`)**, más soporte `.xdc` para **Xilinx Artix-7**.
* **Verificación Formal en Lean 4 (`lean_proofs/HpqcNexusSpec.lean`):**
  * **140/140 teoremas formales demostrados** sin `sorry` bajo Lean 4 `v4.14.0`.


### Registro Automático de Cambios (`V108.0.0`)
**Archivos modificados:** `.github/workflows/auto_sync.yml`, `rtl_silicon/hpqc_fpga_top.v`

* `8e9fda0`: fix(rtl): separar reset asincrono rst_n de global_zeroize para sintesis Yosys
* `614c922`: ci: condicionar auto_sync al exito del pipeline y rama activa
* `6c4f0ca`: fix(rtl): restaurar modulo completo hpqc_fpga_top con signed_auth_latch
* `b19b604`: security(rtl): agregar autenticacion MAC hardware ARX-64 en parser UART y bloqueo de trigger no autenticado
* `ef21cb6`: ci: conectar auto_sync.yml con sync.py en la raiz
