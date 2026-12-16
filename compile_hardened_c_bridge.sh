#!/usr/bin/env bash
set -euo pipefail
cargo rustc --manifest-path crates/hpqc-core/Cargo.toml --release --features c-abi --crate-type=staticlib
CC_BIN="gcc"
if command -v clang >/dev/null 2>&1; then CC_BIN="clang"; fi
"$CC_BIN" -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
  crates/hpqc-core/examples/embedded_avionics_demo.c \
  crates/hpqc-core/target/release/libhpqc_core.a \
  -lpthread -ldl -lm -o /tmp/avionics_demo_hardened
/tmp/avionics_demo_hardened
echo "[OK] Puente C-ABI endurecido compilado y ejecutado."
