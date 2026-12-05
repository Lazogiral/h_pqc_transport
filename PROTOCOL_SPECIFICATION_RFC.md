# Especificación Técnica del Protocolo `HPQC-NEXUS V31.0.0`

## 1. Formato de Celda Isócrona y Camuflaje Espectral
* **Celda Base (`WIRE_MTU`):** Exactamente `1,024` bytes con entropía uniforme (`> 7.99 bits/byte`).
* **Morfismo de Tráfico Fantasma (`GhostTrafficMorpher`):** Emisión continua de celdas de `1,024` bytes tanto en silencio como en transmisión activa.
* **Encapsulado Covert QUIC RFC 9000 (`CovertProtocolCamouflage`):** `1B cabecera (0x43) + 8B ConnectionID rotativo + 1024B celda = 1,033 bytes exactos`.
* **Cebolla *Honey-Data* (`HoneyOnionPacket`):** Capa externa señuelo cifrada con clave trampa + portadora de ruido esteganográfico con la orden real cifrada bajo clave de misión.

## 2. Acuerdo de Claves, Enjambres y Atestación
* **Handshake Punto a Punto:** Intercambio híbrido `X25519 + ML-KEM-1024` autenticado con `Ed25519 + ML-DSA-87` y protección sin estado contra inundación UDP.
* **Enjambres Dinámicos (`SwarmGroupCoordinator`):** Árbol `MLS-PQC TreeKEM` con expulsión de nodos comprometidos en `O(log N)` y rotación inmediata de época.
* **Atestación Remota (`RemoteTpmAttestationQuote`):** Verificación criptográfica de `PCR 0/2/7/11` con desafío *nonce* fresco de 32 bytes.
