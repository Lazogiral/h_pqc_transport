# Especificación Técnica del Protocolo (`HPQC-NEXUS V109.0.0`)

## 1. Transporte Isócrono, Morfismo Gaussiano y Camuflaje Espectral
* **Celda Base (`WIRE_MTU`):** `1,024` bytes con entropía uniforme verificada (`audit_03`, `lethal_04`).
* **Morfismo Camaleón (`GhostTrafficMorpher`):** Emisión continua de tráfico fantasma con distribución gaussiana de longitudes (`520B – 1,380B`) y retardos en microsegundos (`audit_74`, `audit_76`, `lab_06`).
* **Encapsulado Covert QUIC (`CovertProtocolCamouflage`):** Cabecera `0x43` + `ConnectionID` rotativo + celda cifrada (`1,033` bytes, `audit_57`).

## 2. Malla Orgánica sin IP, FHSS, MPC y Control Plane Anti-Silicio
* **Enrutamiento por Acertijos Efímeros (`EphemeralPuzzleRatchet`):** Etiquetas `HMAC-SHA384` rotativas por paquete sin direcciones IP (`audit_79`, `audit_81`).
* **Salto de Frecuencia (`PqcFhssFrequencyHopper`) y FEC 2-de-4 (`SilentFecEncodedGroup`):** Evasión de *jamming* SDR y recuperación sin NACK (`audit_78`, `audit_80`, `audit_84`, `lab_05`).
* **Control Plane Soberano (`voltage_drop_cold_boot.rs` + `resilient_snitch_quorum.rs` + `mpc_heterogeneous_isa.rs`):** Disparadores firmados, borrado selectivo por caída de voltaje, histéresis 3-de-5, MPC 3-partes y lockstep heterogéneo RISC-V vs ARM (`audit_88`–`audit_93`, `chaos_28`, `chaos_29`).


### Registro Automático de Cambios (`V109.0.0`)
**Archivos modificados:** `.github/workflows/auto_sync.yml`, `rtl_silicon/hpqc_fpga_top.v`

* `8e9fda0`: fix(rtl): separar reset asincrono rst_n de global_zeroize para sintesis Yosys
* `614c922`: ci: condicionar auto_sync al exito del pipeline y rama activa
* `6c4f0ca`: fix(rtl): restaurar modulo completo hpqc_fpga_top con signed_auth_latch
* `b19b604`: security(rtl): agregar autenticacion MAC hardware ARX-64 en parser UART y bloqueo de trigger no autenticado
* `ef21cb6`: ci: conectar auto_sync.yml con sync.py en la raiz
