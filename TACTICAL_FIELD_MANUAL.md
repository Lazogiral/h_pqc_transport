# Manual Operacional y de Pruebas de Campo (`HPQC-NEXUS V53.0.0`)

## Subcomandos Ejecutables en `nexus_live`
* `nexus_live demo-v52`: Demostración en vivo de Chaos Engineering (50% destrucción), ejecución O(1) por anomalía EM y cifrado cuántico redundante triple.
* `nexus_live demo-v50`: Ejecución soberana integral en 5 capas (Ruido EM + Dual-ISA + TSS 2-de-3 + Mesh PQC + Rotación Autónoma).
* `nexus_live demo-v48`: Ejecución integral al unísono de transporte, TSS y rotación PQC.
* `nexus_live demo-v46`: Túnel Mesh PQC cronometrado en nanosegundos + detección de sonda física en bus.
* `nexus_live firma-tss`: Firma distribuida de umbral TSS 2-de-3 sin reconstrucción de clave maestra.
* `nexus_live gen-transec` / `init` / `server` / `client`: Operación táctica de red isócrona.

## Auditoría Local
* `cargo test --locked --workspace`: Ejecuta las `175` pruebas automatizadas del espacio de trabajo.
* `./vendor_lockdown_sbom.sh`: Verifica compilación `--offline` y actualiza `SBOM_LOCK_SHA384.json`.
