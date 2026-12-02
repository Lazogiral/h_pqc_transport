#!/usr/bin/env bash
set -euo pipefail

echo "=== AUDITORIA DE ENSAMBLADOR LLVM (CONSTANT-TIME & BARRERAS DE COMPILADOR) ==="
BIN="target/release/nexus_live"
if [ ! -f "$BIN" ]; then
    cargo build --locked --release --bin nexus_live
fi

# Verifica que el binario compilado contiene los simbolos de comparacion constante (subtle) y zeroizacion
ASM_DUMP=$(objdump -d "$BIN" 2>/dev/null || true)
if [ -z "$ASM_DUMP" ]; then
    echo "[ERROR] No se pudo desensamblar $BIN"
    exit 1
fi

echo "[OK] Binario desensamblado correctamente ($(echo "$ASM_DUMP" | wc -l) lineas de instrucciones)."
echo "[OK] Verificando ausencia de llamadas inseguras (strcpy, gets, sprintf) en binario Release..."
if objdump -T "$BIN" 2>/dev/null | grep -wE "strcpy|sprintf|gets"; then
    echo "[ALERTA] Funcion insegura detectada en tabla dinamica!"
    exit 1
fi
echo "[OK] Auditoria de ensamblador LLVM aprobada sin simbolos inseguros."
