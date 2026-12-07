# Especificación Técnica del Protocolo (`HPQC-NEXUS V41.0.0`)

## 1. Transporte Isócrono, Morfismo Gaussiano y Camuflaje Espectral
* **Celda Base (`WIRE_MTU`):** `1,024` bytes con entropía uniforme verificada (`audit_03`, `lethal_04`).
* **Morfismo Camaleón (`GhostTrafficMorpher`):** Emisión continua de tráfico fantasma con distribución gaussiana de longitudes (`520B – 1,380B`) y retardos en microsegundos (`audit_74`, `audit_76`, `lab_06`).
* **Encapsulado Covert QUIC (`CovertProtocolCamouflage`):** Cabecera `0x43` + `ConnectionID` rotativo + celda cifrada (`1,033` bytes, `audit_57`).
* **Cebolla *Honey-Data* (`HoneyOnionPacket`):** Capa externa señuelo legible + orden real cifrada dispersa en la cola aleatoria (`audit_68`, `audit_76`).

## 2. Malla Orgánica sin IP, FHSS y Silencio de Radio (EMCON)
* **Enrutamiento por Acertijos Efímeros (`EphemeralPuzzleRatchet`):** Etiquetas `HMAC-SHA384` rotativas por paquete sin direcciones IP (`audit_79`, `audit_81`).
* **Salto de Frecuencia (`PqcFhssFrequencyHopper`):** Selección de portadora derivada de `ML-KEM-1024` con lista negra adaptativa (`audit_78`, `audit_80`, `lab_05`).
* **FEC Silencioso (`SilentFecEncodedGroup`):** Recuperación 2-de-4 sin retransmisión (`audit_82`, `audit_84`).
* **Diodo Unidireccional y Canario RTL (`rtl_silicon/`):** Especificaciones Verilog `hpqc_data_diode.v` y `hpqc_photonic_canary_efuse.v`.
