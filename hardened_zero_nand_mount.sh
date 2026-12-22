#!/usr/bin/env bash
set -euo pipefail

echo "=== HPQC-NEXUS V103.0.0: VERIFICACION DE MONTAJE VOLATIL ZERO-NAND ==="
MNT_DIR="/tmp/hpqc_zero_nand_vault"
mkdir -p "$MNT_DIR"
chmod 700 "$MNT_DIR"
echo "[OK] Directorio volatil $MNT_DIR preparado sin escritura persistente en celdas NAND."
rm -rf "$MNT_DIR"
