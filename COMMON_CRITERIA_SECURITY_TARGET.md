# Perfil de Protección Common Criteria (`HPQC-NEXUS V38.0.0` — EAL6+ / EAL7 Formal)

## 1. Identificación del Objeto de Evaluación (TOE)
* **Nombre del TOE:** `HPQC-NEXUS V38.0.0` (Núcleo embebido `hpqc-core` `#![no_std]` + Transporte Soberano `h_pqc_transport`).
* **Nivel de Aseguramiento Objetivo:** EAL6+ aumentado con **ALC_FLR.3** (remediación sistemática) y **ADV_SPM.1 / ADV_FSP.6** (modelo formal completo de política de seguridad verificado mecánicamente en **Lean 4 — 55/55 teoremas**).

## 2. Requisitos Funcionales de Seguridad (SFR)
* **FCS_CKM.1 / FCS_CKM.4:** Generación híbrida `X25519 + ML-KEM-1024`, cegado booleano `BlindedSecret32`, y destrucción criptográfica instantánea `O(1)` en NV del TPM 2.0 y RAM volátil (`ZeroizeOnDrop`).
* **FCS_COP.1:** Cifrado autenticado `AES-256-GCM` / `ChaCha20-Poly1305` con rotación destructiva por paquete y firmas híbridas `Ed25519 + ML-DSA-87 + WOTS-SHA384`.
* **FPT_PHP.3 / FPT_FLS.1:** Resistencia activa contra manipulación física (bus SPI cifrado, detección criogénica `< 5 °C`, *Active Power Masking* multi-hilo) y matriz determinística de fallo seguro *Limp Mode* (Tier 1, Tier 2, Tier 3).
* **FPT_TST.1:** Autopruebas obligatorias en el arranque (`FIPS 140-3 POST`) y atestación remota de registros `PCR 0/2/7/11`.
