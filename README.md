# HPQC-NEXUS V6.0 (`h_pqc_transport` + `hpqc-core`)
[![HPQC-NEXUS V6.0 Institutional Security Assurance Gate](https://github.com)](https://github.com)

**Arquitectura Soberana de Transporte Post-Cuántico Híbrido, Anti-DPI y Enclave Aislado `#![no_std]`** alineada con **CNSA 2.0 (NSA)**, **NIST FIPS 203 / FIPS 204** y los criterios de aseguramiento **FIPS 140-3 / Common Criteria (EAL4+/EAL5+)**.

## Componentes del Repositorio
- `src/`: Protocolo de transporte UDP híbrido (`X25519 + ML-KEM-1024` y `Ed25519 + ML-DSA-87`), ofuscación Anti-DPI con rotación diaria (`1,024B`), *Stateless Cookies* anti-DDoS, *Zero-Trust ACL* y *Rekeying* post-cuántico en caliente.
- `crates/hpqc-core/`: Núcleo criptográfico aislado `#![no_std]` y `#![forbid(unsafe_code)]` con inmunidad contra *Stack/Buffer Overflow*, contramedida Bellcore contra fallos térmicos/energéticos y purga universal de RAM (`0x00`).
- `formal_verification/hpqc_nexus.vp`: Modelo simbólico verificado exhaustivamente con **Verifpal 1.6.8** (`7/7` teoremas aprobados contra atacante activo Dolev-Yao).
- `tests/security_audit.rs` & `crates/hpqc-core/tests/chaos_and_fault_audit.rs`: Suite automatizada de 11 pruebas negativas de ataque, bit-flips térmicos y fuzzing hostil.
- `SECURITY_ASSURANCE_DOSSIER.md`: Dossier técnico formal para comités de evaluación y certificación.
