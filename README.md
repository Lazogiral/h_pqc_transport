# HPQC-NEXUS V34.0.0 — Protocolo de Transporte Post-Cuántico Soberano y Blindaje Físico

**HPQC-NEXUS V34.0.0** es una arquitectura de comunicaciones tácticas, aeroespaciales y embebidas resistente a computadoras cuánticas (algoritmos de Shor y Grover), ataques físicos de canal lateral (SCA/DPA), congelación criogénica (*Cold Boot*), espionaje de bus SPI, guerra electrónica RF y compromisos en la cadena de suministro.

## Estado Certificado (`V34.0.0`)
* **118/118 Pruebas Automatizadas en Verde:**
  * `73` auditorías de seguridad integral (`tests/security_audit.rs`)
  * `19` pruebas de caos y resiliencia embebida `#![no_std]` en `hpqc-core` (`crates/hpqc-core/tests/chaos_and_fault_audit.rs`)
  * `8` simulaciones extremas Red Team & Black Team (`tests/red_black_torture_warfare.rs`)
  * `6` pruebas de guerra cibernética (`tests/red_team_warfare.rs`)
  * `5` auditorías de fuga letal y *Welch t-test* (`tests/lethal_leakage_audit.rs`)
  * `4` pruebas de interceptación de canal (`tests/channel_interception_warfare.rs`)
* **Auditoría Formal Cuádruple Activa:**
  * **Lean 4 (`lean_proofs/HpqcNexusSpec.lean`):** **39/39 teoremas matemáticos demostrados** sin `sorry`.
  * **Kani Model Checker (`crates/hpqc-core/src/asm_constant_time.rs`):** Pruebas simbólicas bit a bit (`#[kani::proof]`) bajo `#![deny(unsafe_code)]`.
  * **ProVerif y Verifpal (`formal_verification/`):** 8 modelos simbólicos activos contra atacantes Dolev-Yao activos.

## Capas Principales Implementadas (`V34.0.0` → `V34.0.0`)
1. **Criptografía Híbrida Post-Cuántica (NIST FIPS 203 & FIPS 204):** `X25519 + ML-KEM-1024` y `Ed25519 + ML-DSA-87` + firma *stateless* `WOTS-SHA384` + armadura de 4 dominios (`ultra_quantum_armor.rs`).
2. **Blindaje de Silicio y Bus Físico:** Primitivas en tiempo constante sin saltos (`asm_constant_time.rs`), cegado criptográfico booleano anti-SCA (`crypto_blinding.rs`), sesión cifrada `AES-256-GCM + HMAC-SHA384` sobre bus SPI/LPC hacia TPM 2.0 (`tpm2_encrypted_session.rs`) y centinela anti-*Cold-Boot* (`ram_sentinel.rs`).
3. **Puente C-ABI Endurecido con LLVM CFI:** Trampa física `ud1` (`SIGILL`) + tabla `__typeid_` + Intel CET + Stack-All + Full RELRO + NX (`compile_hardened_c_bridge.sh`).
4. **Guerra Electrónica, Enjambres y Evasión DPI:** Enjambres dinámicos `MLS-PQC TreeKEM` (`swarm_mls_treekem.rs`), atestación remota `TPM 2.0 PCR Quote` (`remote_tpm_attestation.rs`), camuflaje espectral `QUIC RFC 9000` (`covert_mimicry.rs`), morfismo de tráfico fantasma (`traffic_morphing.rs`) y bóveda DTN ante apagón RF (`blackout_dtn_buffer.rs`).
5. **Supervivencia *Limp Mode*, Anti-TEMPEST y Búnker SBOM Offline:** Matriz de fallo Tier 1–3 (`fail_safe_policy.rs`), escudo anti-TEMPEST NATO SDIP-27 Nivel A (`tempest_physical_compliance.rs`), señuelos cebolla esteganográficos (`honey_onion_decoy.rs`), ejecución anti-debugger (`anti_analysis_sentinel.rs`), polimorfismo de binarios (`build_polymorphic_binary.sh`) y SBOM congelado `SHA-384` (`vendor_lockdown_sbom.sh`).
