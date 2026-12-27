# Manual Operacional, Puente FPGA y Pruebas de Campo (`HPQC-NEXUS V127.0.0`)

## Subcomandos Ejecutables en `nexus_live`
* `nexus_live fpga-bridge [sim|/dev/ttyUSB0]`: Inicia sesión autenticada sobre UART contra la placa FPGA (o simulador), carga semilla, verifica coincidencia bit a bit del núcleo `ARX-256` y confirma `SISTEMA SEGURO - CONEXIÓN ESTABLECIDA`.
* `nexus_live uart-attack-sim [sim|/dev/ttyUSB0]`: Lanza los 4 vectores de ataque por puerto serie (trama gigante `> 64 B`, trama truncada por *timeout*, repetición y adulteración de bit) y verifica su neutralización.
* `nexus_live demo-v54` / `demo-v52` / `demo-v50` / `demo-v48` / `demo-v46`: Ejecución integral de defensas en memoria, caos al 50%, anomalías EM, TSS 2-de-3 y rotación autónoma PQC.

## Síntesis de Bitstreams FPGA y Auditoría Local
* `./build_fpga_bitstream.sh [all-lattice|icebreaker|upduino|hx8k|xilinx]`: Compila y rutea los archivos `.bin` listos para flashear con `iceprog`.
* `cargo test --locked --workspace`: Ejecuta las `235` pruebas automatizadas del espacio de trabajo.
