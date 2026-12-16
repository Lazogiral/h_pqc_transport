#!/usr/bin/env bash
set -euo pipefail
cargo rustc --manifest-path crates/hpqc-core/Cargo.toml --release --features c-abi --crate-type=staticlib
if command -v clang >/dev/null 2>&1; then
  clang -O2 -flto -fvisibility=hidden -fsanitize=cfi -fsanitize-trap=cfi \
    -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
    crates/hpqc-core/examples/embedded_avionics_demo.c \
    crates/hpqc-core/target/release/libhpqc_core.a \
    -lpthread -ldl -lm -o /tmp/avionics_demo_hardened
  echo "[OK] Puente C-ABI endurecido compilado con LLVM CFI (ud1/ud2 trap) + Stack Protector."
else
  gcc -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
    crates/hpqc-core/examples/embedded_avionics_demo.c \
    crates/hpqc-core/target/release/libhpqc_core.a \
    -lpthread -ldl -lm -o /tmp/avionics_demo_hardened
  echo "[OK] Puente C-ABI endurecido compilado con GCC Stack Protector."
fi
/tmp/avionics_demo_hardened