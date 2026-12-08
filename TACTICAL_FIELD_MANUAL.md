# Manual Operacional y de Pruebas de Campo (`HPQC-NEXUS V53.0.0`)

## Subcomandos Ejecutables en `nexus_live`
* `nexus_live gen-transec`: Genera semilla simétrica TRANSEC de 32 bytes.
* `nexus_live init <archivo.hpqc_id> <clave>`: Crea almacén de identidad híbrida cifrado.
* `nexus_live firma-tss`: Ejecuta firma distribuida de umbral **TSS 2-de-3** (RISC-V + ARM) sin reconstruir jamás la clave privada maestra.
* `nexus_live enjambre-mls`: Ejecuta demostración en vivo de grupo `MLS-PQC` con expulsión de nodo.
* `nexus_live atestacion-tpm`: Ejecuta verificación de registros `PCR 0/2/7/11` con identidad híbrida.
* `nexus_live tunel-quic`: Prueba encapsulado `QUIC RFC 9000` (`1,033` bytes).
* `nexus_live entropia-soberana`: Prueba mezcla de entropía física y alerta criogénica en RAM.
