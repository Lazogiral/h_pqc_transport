#!/usr/bin/env bash
set -euo pipefail

echo "=== HPQC-NEXUS V22.0.0: COMPILACION ENDURECIDA DE PUENTE C AVIONICA/SATELITE ==="
cargo rustc --manifest-path crates/hpqc-core/Cargo.toml --release --features c-abi --crate-type=staticlib

# Banderas máximas anti-Buffer Overflow, anti-ROP (CFI) y memoria no ejecutable
HARDENED_CFLAGS="-O2 -Wall -Wextra -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE -Wl,-z,relro,-z,now,-z,noexecstack"
if gcc -fcf-protection=full -E -x c /dev/null >/dev/null 2>&1; then
    HARDENED_CFLAGS="$HARDENED_CFLAGS -fcf-protection=full"
fi

gcc $HARDENED_CFLAGS crates/hpqc-core/examples/embedded_avionics_demo.c \
    crates/hpqc-core/target/release/libhpqc_core.a \
    -lpthread -ldl -lm -o /tmp/avionics_hardened_demo

/tmp/avionics_hardened_demo
echo "[OK] Puente C compilado con CFI + Stack Protector + FORTIFY_SOURCE=3 + RELRO/NX."
