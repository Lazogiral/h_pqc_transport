# Manual Operacional de Campo (`HPQC-NEXUS V39.0.0`)

## 1. Comandos en Vivo del Binario Táctico (`nexus_live`)
* **Generar semilla TRANSEC:** `nexus_live gen-transec`
* **Inicializar identidad híbrida:** `nexus_live init nodo.hpqc_id <clave>`
* **Enjambre MLS-PQC en vivo:** `nexus_live enjambre-mls`
* **Atestación remota TPM 2.0:** `nexus_live atestacion-tpm`
* **Túnel camuflado QUIC RFC 9000:** `nexus_live tunel-quic`
* **Entropía soberana y centinela RAM:** `nexus_live entropia-soberana`

## 2. Matriz de Supervivencia y Respuesta ante Emergencias (*Limp Mode*)
* **Tier 1 (Fallo de atestación TPM):** El nodo bloquea llaves maestras y opera únicamente en canal restringido de supervivencia.

```bash
cat << 'EOF' > fuzz/Cargo.toml
[package]
name = "hpqc-nexus-fuzz"
version = "31.0.0"
edition = "2021"
publish = false

[package.metadata]
cargo-fuzz = true

[dependencies]
libfuzzer-sys = "0.4"
h_pqc_transport = { path = ".." }

[[bin]]
name = "fuzz_handshake_cookie"
path = "fuzz_targets/fuzz_handshake_cookie.rs"
test = false
doc = false

[[bin]]
name = "fuzz_obfuscator"
path = "fuzz_targets/fuzz_obfuscator.rs"
test = false
doc = false

[[bin]]
name = "fuzz_covert_and_honey_onion"
path = "fuzz_targets/fuzz_covert_and_honey_onion.rs"
test = false
doc = false
