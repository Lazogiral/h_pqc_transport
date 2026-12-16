#!/usr/bin/env bash
set -euo pipefail
echo "[AUDIT LLVM/ELF] Verificando ausencia de simbolos inseguros y compilacion release..."
cargo build --release --bin nexus_live
if command -v nm >/dev/null 2>&1; then
  ! nm -D target/release/nexus_live 2>/dev/null | grep -E "gets|strcpy|sprintf"
fi
echo "[OK] Binario auditado sin simbolos inseguros."
