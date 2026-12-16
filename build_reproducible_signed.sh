#!/usr/bin/env bash
set -euo pipefail
cargo build --release --bin nexus_live
sha384sum target/release/nexus_live > target/release/nexus_live.sha384
echo "[OK] Compilacion reproducible SHA-384 generada."
