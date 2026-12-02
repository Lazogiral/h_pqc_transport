# RFC-HPQC-NEXUS-001: Hybrid Post-Quantum Anti-DPI Transport & Hardware Enclave Protocol (V10.0.0)
- **Protocol ID**: HPQC-NEXUS V10.0.0 (`h_pqc_transport` + `hpqc-core` + `nexus_live`)
- **Status**: Institutional Engineering Standard (CNSA 2.0 / FIPS 203 / FIPS 204 / FIPS 140-3 L3-L4)

## 1. Cryptographic Primitives & Hybrid Combiner
- **Hybrid KEM**: `X25519 || ML-KEM-1024` combined via `HKDF-SHA384` (`HPQC-NEXUS-V6.1`).
- **Mutual Hybrid Authentication**: `Ed25519 + ML-DSA-87` over canonical transcript hashes (`SHA-384`).
- **AEAD Transport**: `AES-256-GCM` with 96-bit monotonic sequence nonces (`u64`) and strict anti-replay window.

## 2. Wire Format & Anti-DPI Obfuscation (1,024-Byte Constant Datagram)
- Every datagram on the wire is padded and obfuscated to an exact **1,024 bytes** (`HPQC_MTU_SIZE = 1024`).
- **Header Layout**: `[4B Obfuscated Magic] [8B Sequence/Nonce] [2B Payload Len] [994B Ciphertext + CSPRNG Padding] [16B AES-GCM Tag]`.
- **Stateless Anti-DDoS Cookies**: `HMAC-SHA384` stateless cookie validation prior to allocating `ML-KEM-1024` or `ML-DSA-87` state.

## 3. Hardware Silicon Boundary (`hpqc-core` `#![no_std]` + `extern "C"` ABI)
- **Zero-Key-Export Guarantee**: Private key material resides exclusively inside static slot registers (`MAX_ENCLAVE_SLOTS = 4`) in `crates/hpqc-core/src/ffi_hsm.rs`.
- **C-ABI Header (`crates/hpqc-core/include/hpqc_hsm.h`)**: Exports 7 opaque functions (`hpqc_hsm_init_slot`, `hpqc_hsm_seal_frame`, `hpqc_hsm_open_frame`, `hpqc_hsm_sign_bellcore`, `hpqc_hsm_ct_equal`, `hpqc_hsm_sha384`, `hpqc_hsm_emergency_wipe`) compiled via `--features c-abi --crate-type=staticlib`.
- **Side-Channel & Fault Countermeasures**: Constant-time verification (`subtle::ConstantTimeEq`), Bellcore double-sign verification against voltage/laser glitching, and `Zeroize` on drop/tamper.

## 4. Reliable Out-of-Order File Stream Recovery (`FileVault`)
- Large files are framed with big-endian `u64` chunk sequence IDs, reassembled in strict monotonic order via `BTreeMap`, and verified end-to-end against `EOF_SHA3 || SHA-384` in constant time (`subtle::ConstantTimeEq`) prior to writing to disk.

## 5. OS Physical Memory Hardening & NIST SP 800-38D Hard Epoch Limits
- Process core dumps are disabled (`RLIMIT_CORE = 0`), sensitive key pages are pinned in physical RAM (`mlock` + `MADV_DONTDUMP`) with volatile zeroization (`src/memory_guard.rs`), and `AeadEngine` enforces a hard monotonic packet ceiling (`DEFAULT_HARD_PACKET_LIMIT = 1,048,576`) requiring post-quantum epoch rekeying.

## 6. Formal Verification Alignment
- The protocol state machine, hybrid `X25519 || ML-KEM-1024` key exchange, and `Ed25519 + ML-DSA-87` mutual authentication are mechanically verified across **ProVerif 2.05 (INRIA)** (unbounded sessions & injective agreement), **Verifpal 1.6.8**, **Lean 4**, and **AWS Kani**.

## 7. Architectural Hardening & Attestation Modules
- Includes bounded UDP fragment reassembly (`fragment_guard`), mandatory FIPS 140-3 POST/PCT startup checks (`fips_post`), heap-pinned `mlock` secret containers (`PinnedSecretBox`), `ML-DSA-87` signed CRL revocation (`revocation`), isochronous CBR cell pacing (`isochronous`), 6-word mutual SAS verification (`sas_verify`), and `SHA-384` binary-to-formal-spec attestation (`attestation`).

## 8. V8.0 Combat & Electronic Warfare Hardening Extensions
- **Interleaved FEC Handshake (`wire_handshake.rs`)**: Even/Odd XOR parity blocks (`P_even`, `P_odd`) recover up to 2 consecutive lost fragments under RF jamming without retransmission.
- **In-Place Volatile Zeroization (`handshake.rs`)**: Direct `write_volatile` + `compiler_fence` overwrite on `ML-DSA-87` and `ML-KEM-1024` private key memory upon drop.
- **Out-of-Order Destructive Ratchet (`packet_ratchet.rs`)**: Bounded skipped-key window (`MAX_SKIP_AHEAD = 64`, 5s TTL) tolerating UDP packet loss/reordering while preserving per-packet forward secrecy.
- **Monotonic Anti-Spoofing TRANSEC & Sliding Port Hopping (`obfuscator.rs`, `tactical_bridge.rs`)**: Uses `CLOCK_MONOTONIC` (`Instant`) immune to GPS/GNSS/NTP clock spoofing, paired with 30s `HMAC-SHA384` port hopping and multipath dual-link deduplication.
