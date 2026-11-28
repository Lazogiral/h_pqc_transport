# Especificación Técnica Normativa: Protocolo de Transporte Post-Cuántico HPQC-NEXUS (V6.0)
**Identificador:** `RFC-HPQC-NEXUS-001` | **Categoría:** Estándar Institucional / Seguridad Nacional  
**Alineación:** NSA CNSA 2.0, NIST FIPS 203 (ML-KEM-1024), NIST FIPS 204 (ML-DSA-87), NIST SP 800-56C

---

## 1. Introducción y Propósito
El protocolo **HPQC-NEXUS** define una capa de transporte datagrama orientada a sesión sobre UDP diseñada para operar bajo adversarios con capacidad cuántica (*Cryptographically Relevant Quantum Computer - CRQC*), inspección profunda de paquetes (DPI) e inyección activa de fallos.

Las palabras clave **"DEBE" (MUST)**, **"NO DEBE" (MUST NOT)** y **"DEBERÍA" (SHOULD)** en este documento se interpretan según el RFC 2119.

## 2. Primitivas Criptográficas Normativas
Toda implementación conforme **DEBE** utilizar exclusivamente las siguientes primitivas estandarizadas:
1. **KEM Clásico:** `X25519` (RFC 7748, 32 bytes).
2. **KEM Post-Cuántico:** `ML-KEM-1024` (NIST FIPS 203, pk: 1,568B, ct: 1,568B, ss: 32B).
3. **Firma Clásica:** `Ed25519` (RFC 8032, pk: 32B, sig: 64B).
4. **Firma Post-Cuántica:** `ML-DSA-87` (NIST FIPS 204, pk: 2,592B, sig: 4,627B).
5. **Cifrado Autenticado (AEAD):** `AES-256-GCM` (NIST SP 800-38D, llave 256 bits, nonce 96 bits, tag 128 bits).
6. **Derivación y Hashing:** `HKDF-SHA384` (RFC 5869) y `SHA-384` (FIPS 180-4).

## 3. Formato de Datagrama en el Cable (Wire Format — 1,024 Bytes)
Para neutralizar el análisis de tráfico y DPI:
- Todo datagrama transmitido **DEBE** tener una longitud exacta de **1,024 bytes** (`WIRE_MTU = 1024`).
- **Modo Handshake (Ofuscado):** `[Salt (16B)] || [Ciphertext AEAD (992B)] || [Tag GCM (16B)]`. La clave de enmascaramiento se deriva diariamente mediante `HKDF-SHA384(NetworkCloakSeed, Salt || UTC_Day)`.
- **Modo Túnel de Datos:** `[Epoch (4B BE)] || [Seq (8B BE)] || [Ciphertext AEAD + Padding CSPRNG (996B)] || [Tag GCM (16B)]`.

## 4. Máquina de Estados del Handshake Híbrido (5 Vuelos)
1. **Vuelo 1 (`ClientHello`):** El Iniciador envía `ClientNonce (16B)` y su clave efímera `X25519`.
2. **Vuelo 2 (`ServerRetry`):** El Respondedor genera `ServerNonce (16B)` y calcula una *Stateless Cookie* mediante `HMAC-SHA384(SecretRotativo, PeerIP || ClientNonce || ServerNonce)` con rotación cada 60 segundos.
3. **Vuelo 3 (`ClientAuthKEM`):** El Iniciador devuelve la *Cookie*, sus identidades públicas (`Ed25519`, `ML-DSA-87`) y sus llaves efímeras (`X25519`, `ML-KEM-1024`) fragmentadas en datagramas de 1,024B.
4. **Vuelo 4 (`ServerAuthConfirm`):** El Respondedor valida la *Cookie* y la lista blanca *Zero-Trust* (`SHA-384(Ed25519_PK || MLDSA87_PK)`), ejecuta ambos KEMs, construye el `BoundTranscript` vinculado a `ClientNonce || ServerNonce` y firma con `Ed25519` y `ML-DSA-87`.
5. **Vuelo 5 (`ClientAuthAck`):** El Iniciador verifica ambas firmas, desencapsula ambos secretos compartidos, deriva las llaves direccionales (`KEY_I2R`, `KEY_R2I`) con `HKDF-SHA384` y envía su firma híbrida mutua.

## 5. Ratchet por Paquete, Rekeying y Contramedidas Físicas
- **Ratchet por Paquete:** Cada datagrama deriva una subllave efímera única mediante `HKDF-SHA384(RootKey, Epoch || Seq)`.
- **Ventana Anti-Replay:** El receptor **DEBE** mantener una ventana deslizante de **128 paquetes** (`u128` bitmap).
- **Rotación en Caliente (*Rekeying*):** Al alcanzar el umbral estocástico de paquetes o tiempo, ambos nodos ejecutan un nuevo intercambio híbrido `X25519 + ML-KEM-1024` encadenado con `tx_root_key XOR rx_root_key`, manteniendo una ventana de gracia para paquetes en tránsito.
- **Contramedida Bellcore y Zeroización:** Toda firma **DEBE** ser autoverificada antes de transmitirse. Ante cualquier fallo de integridad o anomalía física, el enclave **DEBE** purgar los buffers a `0x00` y bloquear la sesión.

## 6. Verificación Formal Asociada
- **Modelo Simbólico (`formal_verification/hpqc_nexus.vp`):** Verificado en Verifpal 1.6.8 (`7/7` teoremas aprobados).
- **Demostración Mecanizada (`lean_proofs/HpqcNexusSpec.lean`):** Verificada en Lean 4 (`5/5` teoremas estructurales probados sin axiomas pendientes).
