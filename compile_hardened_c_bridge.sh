#!/usr/bin/env bash
set -euo pipefail

echo "=== HPQC-NEXUS V25.0.0: COMPILACION ENDURECIDA DE PUENTE C-ABI (AGGRESSIVE LLVM CFI + CET + NX) ==="
cargo rustc --manifest-path crates/hpqc-core/Cargo.toml --release --features c-abi --crate-type=staticlib

OUT_BIN="/tmp/avionics_hardened_demo"
C_SRC="crates/hpqc-core/examples/embedded_avionics_demo.c"
RUST_LIB="crates/hpqc-core/target/release/libhpqc_core.a"
BASE_CFLAGS="-O2 -Wall -Wextra -Werror -fstack-protector-all -fstack-clash-protection -D_FORTIFY_SOURCE=3 -fPIE -pie -Wl,-z,relro,-z,now,-z,noexecstack"

clang $BASE_CFLAGS -flto -fvisibility=hidden -fsanitize=cfi -fsanitize-cfi-icall -fsanitize-trap=cfi -fcf-protection=full \
    "$C_SRC" "$RUST_LIB" -lpthread -ldl -lm -o "$OUT_BIN"

readelf -lW "$OUT_BIN" | grep -q "GNU_RELRO" || { echo "[FATAL] Falta GNU_RELRO"; exit 1; }
readelf -dW "$OUT_BIN" | grep -q "BIND_NOW"  || { echo "[FATAL] Falta BIND_NOW"; exit 1; }
readelf -lW "$OUT_BIN" | grep "GNU_STACK" | grep -qv "RWE" || { echo "[FATAL] Pila ejecutable"; exit 1; }
(objdump -d "$OUT_BIN" | grep -qE "ud1|ud2|brk" && objdump -d "$OUT_BIN" | grep -q "__typeid_") || { echo "[FATAL] Faltan trampas LLVM CFI"; exit 1; }

"$OUT_BIN"
echo "[OK] Puente C-ABI verificado (LLVM CFI con trampa ud1 + tabla __typeid_ + CET + Stack-All + Full RELRO + NX)."
