#!/usr/bin/env bash
set -euo pipefail

echo "=== HPQC-NEXUS V25.0.0: COMPILACION ENDURECIDA DE PUENTE C-ABI (AGGRESSIVE LLVM CFI + CET + NX) ==="
cargo rustc --manifest-path crates/hpqc-core/Cargo.toml --release --features c-abi --crate-type=staticlib

OUT_BIN="/tmp/avionics_hardened_demo"
C_SRC="crates/hpqc-core/examples/embedded_avionics_demo.c"
RUST_LIB="crates/hpqc-core/target/release/libhpqc_core.a"

BASE_CFLAGS="-O2 -Wall -Wextra -Werror -fstack-protector-all -fstack-clash-protection -D_FORTIFY_SOURCE=3 -fPIE -pie -Wl,-z,relro,-z,now,-z,noexecstack"

CFI_MODE="NONE"
if command -v clang >/dev/null 2>&1 && clang -flto -fvisibility=hidden -fsanitize=cfi -fsanitize=cfi-icall -fsanitize-trap=cfi -E -x c /dev/null >/dev/null 2>&1; then
    echo "[CFI] Compilando puente C con Clang + ThinLTO + Aggressive LLVM CFI (-fsanitize=cfi -fsanitize=cfi-icall -fsanitize-trap=cfi)..."
    EXTRA_CFI="-flto -fvisibility=hidden -fsanitize=cfi -fsanitize=cfi-icall -fsanitize-trap=cfi"
    if clang -fcf-protection=full -E -x c /dev/null >/dev/null 2>&1; then
        EXTRA_CFI="$EXTRA_CFI -fcf-protection=full"
    fi
    if clang $BASE_CFLAGS $EXTRA_CFI "$C_SRC" "$RUST_LIB" -lpthread -ldl -lm -o "$OUT_BIN" 2>/dev/null; then
        CFI_MODE="LLVM_CFI_TRAP_PLUS_CET"
    fi
fi

if [ "$CFI_MODE" = "NONE" ]; then
    echo "[CFI] Usando GCC endurecido con -fcf-protection=full + -fstack-protector-all..."
    GCC_FLAGS="$BASE_CFLAGS"
    if gcc -fcf-protection=full -E -x c /dev/null >/dev/null 2>&1; then
        GCC_FLAGS="$GCC_FLAGS -fcf-protection=full"
    fi
    gcc $GCC_FLAGS "$C_SRC" "$RUST_LIB" -lpthread -ldl -lm -o "$OUT_BIN"
    CFI_MODE="GCC_CET_IBT_SHSTK_STACK_ALL"
fi

echo "[AUDIT] Verificando cabeceras ELF de seguridad en $OUT_BIN..."
readelf -lW "$OUT_BIN" | grep -q "GNU_RELRO" || { echo "[FATAL] Falta GNU_RELRO"; exit 1; }
readelf -dW "$OUT_BIN" | grep -q "BIND_NOW"  || { echo "[FATAL] Falta BIND_NOW"; exit 1; }
readelf -lW "$OUT_BIN" | grep "GNU_STACK" | grep -qv "RWE" || { echo "[FATAL] Pila ejecutable detectada"; exit 1; }

if [ "$CFI_MODE" = "LLVM_CFI_TRAP_PLUS_CET" ]; then
    objdump -d "$OUT_BIN" | grep -qE "ud1|ud2|brk" && objdump -d "$OUT_BIN" | grep -q "__typeid_" || { echo "[FATAL] Faltan trampas LLVM CFI"; exit 1; }
else
    readelf -n "$OUT_BIN" | grep -qE "IBT|SHSTK" || { echo "[FATAL] Faltan propiedades CET IBT/SHSTK"; exit 1; }
fi

"$OUT_BIN"
echo "[OK] Puente C-ABI verificado ($CFI_MODE + Stack-All + Stack-Clash + FORTIFY_SOURCE=3 + Full RELRO + NX)."
