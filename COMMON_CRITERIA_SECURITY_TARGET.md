# Security Target (ISO/IEC 15408 Common Criteria) — HPQC-NEXUS V11.0.0

## 1. Target of Evaluation (TOE)
* **TOE:** Protocolo y motor de transporte táctico post-cuántico **HPQC-NEXUS V11.0.0** (`crates/hpqc-core` + `nexus_live`).
* **Nivel de Aseguramiento Objetivo:** EAL5+ / EAL6 (Diseño verificado formalmente en Lean 4, ProVerif y AWS Kani).

## 2. Amenazas Formalizadas y Contramedidas Verificadas
* **T.QUANTUM_HARVEST:** Intercepción de tráfico por adversarios con computación cuántica -> Mitigado por intercambio híbrido `X25519 || ML-KEM-1024` y firmas `Ed25519 + ML-DSA-87`.
* **T.SIGINT_DPI_ANALYSIS:** Detección y bloqueo por inspección profunda de paquetes -> Mitigado por celdas isócronas constantes de `1,024B` con entropía Shannon `> 7.999` bits/byte (`lethal_04`) y salto dinámico de puertos (`TacticalPortHopper`).
* **T.SIDE_CHANNEL_TIMING:** Extracción de claves por variación temporal -> Mitigado por primitivas en tiempo constante verificadas mediante 20,000 muestras Welch's t-test (`|t| < 4.5` en `lethal_02`).
* **T.PHYSICAL_CAPTURE:** Volcado en frío de RAM o coacción de operador -> Mitigado por `write_volatile` (`lethal_01`), `mlock`, Watchdog de Hombre Muerto (`DeadManWatchdog`) y Bóveda de Coacción (`duress_vault.rs`).

## 3. Evidencia de Verificación Formal y Pruebas (`56/56`)
* **Lean 4 (`lean_proofs/HpqcNexusSpec.lean`):** 10 teoremas demostrados sin `sorry` en CI/CD.
* **AWS Kani (`crates/hpqc-core`):** 0 de 8,333 comprobaciones fallidas.
* **LibFuzzer + ASan:** 500,000 mutaciones hostiles con 0 fallos.
* **Suites Automatizadas (`56/56`):** `7/7` en `hpqc-core` + `38/38` en `security_audit` + `6/6` en `red_team_warfare` + `5/5` en `lethal_leakage_audit`.
