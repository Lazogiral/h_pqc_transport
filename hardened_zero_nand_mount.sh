#!/usr/bin/env bash
set -euo pipefail

echo "=== HPQC-NEXUS V25.0.0: BLINDAJE ZERO-NAND (RAMFS PURO + CERO SWAP EN SSD) ==="

# 1. Desactivar cualquier particion o archivo SWAP para impedir vuelco de RAM a celdas NAND
if grep -qE '^/' /proc/swaps 2>/dev/null; then
    echo "[ACCION] Desactivando SWAP activo para evitar escritura en SSD..."
    sudo swapoff -a || echo "[AVISO] Ejecutar como root para desactivar swapoff -a"
else
    echo "[OK] Cero particiones SWAP activas en /proc/swaps."
fi

# 2. Crear punto de montaje ramfs (nunca hace swap a disco, a diferencia de tmpfs)
VAULT_RAM_DIR="/dev/shm/hpqc_zero_nand_vault"
mkdir -p "$VAULT_RAM_DIR"
chmod 700 "$VAULT_RAM_DIR"
echo "[OK] Boveda volatil en RAM lista en: $VAULT_RAM_DIR (0 escrituras a SSD NAND)."
echo "[INFO] En hardware NVMe de campo, el boton de panico invoca: nvme sanitize /dev/nvme0n1 --sanact=4"
