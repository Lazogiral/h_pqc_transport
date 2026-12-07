# Manual Operacional y de Pruebas de Campo (`HPQC-NEXUS V41.0.0`)

## 1. Subcomandos Ejecutables en `nexus_live`
* `nexus_live gen-transec`: Genera semilla simétrica TRANSEC de 32 bytes.
* `nexus_live init <archivo.hpqc_id> <clave>`: Crea almacén de identidad híbrida cifrado.
* `nexus_live enjambre-mls`: Ejecuta demostración en vivo de grupo `MLS-PQC` con expulsión de nodo.
* `nexus_live atestacion-tpm`: Ejecuta verificación de registros `PCR 0/2/7/11` con identidad híbrida.
* `nexus_live tunel-quic`: Prueba encapsulado `QUIC RFC 9000` (`1,033` bytes).
* `nexus_live entropia-soberana`: Prueba mezcla de entropía física y alerta criogénica en RAM.

## 2. Scripts de Auditoría y Simulaciones Locales
* `cargo test --locked --workspace`: Ejecuta las `146` pruebas automatizadas del espacio de trabajo.
* `cargo test --release --test laboratory_fault_injection_warfare`: Ejecuta las `7` simulaciones de inyección de fallos en laboratorio.
* `cargo test --release --test red_black_torture_warfare`: Ejecuta las `8` simulaciones Red Team y Black Team.
* `./vendor_lockdown_sbom.sh`: Verifica compilación `--offline` y genera `SBOM_LOCK_SHA384.json`.
* `./compile_hardened_c_bridge.sh` y `./audit_llvm_asm.sh`: Compilan y auditan el puente C-ABI con LLVM CFI.
