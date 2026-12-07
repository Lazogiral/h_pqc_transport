# Especificación Técnica del Protocolo (`HPQC-NEXUS V43.0.0`)

## 1. Transporte Isócrono, Morfismo Gaussiano y Camuflaje Espectral
* **Celda Base (`WIRE_MTU`):** `1,024` bytes con entropía uniforme verificada (`audit_03`, `lethal_04`).
* **Morfismo Camaleón (`GhostTrafficMorpher`):** Emisión continua de tráfico fantasma con distribución gaussiana de longitudes (`520B – 1,380B`) y retardos en microsegundos (`audit_74`, `audit_76`, `lab_06`).
* **Encapsulado Covert QUIC (`CovertProtocolCamouflage`):** Cabecera `0x43` + `ConnectionID` rotativo + celda cifrada (`1,033` bytes, `audit_57`).

## 2. Malla Orgánica sin IP, FHSS, MPC y Confianza Cero en el Silicio
* **Enrutamiento por Acertijos Efímeros (`EphemeralPuzzleRatchet`):** Etiquetas `HMAC-SHA384` rotativas por paquete sin direcciones IP (`audit_79`, `audit_81`).
* **Salto de Frecuencia (`PqcFhssFrequencyHopper`) y FEC 2-de-4 (`SilentFecEncodedGroup`):** Evasión de *jamming* SDR y recuperación sin NACK (`audit_78`, `audit_80`, `audit_84`, `lab_05`).
* **Confianza Cero en el Silicio (`silicon_traitor_shield.rs` + `mpc_heterogeneous_isa.rs`):** Pre-blinding SW, MPC 3-partes, testigo matemático, soplón de latencia en nanosegundos y lockstep heterogéneo RISC-V vs ARM (`audit_88`–`audit_91`).
