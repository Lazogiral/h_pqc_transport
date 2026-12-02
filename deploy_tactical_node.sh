#!/usr/bin/env bash
set -euo pipefail

echo "=================================================================="
echo " HPQC-NEXUS V10.0.0 - DESPLIEGUE Y ENDURECIMIENTO DE NODO TACTICO"
echo "=================================================================="

BIN_SRC="./target/release/nexus_live"
INSTALL_DIR="/opt/hpqc-nexus"

if [ ! -f "$BIN_SRC" ]; then
    echo "[1/4] Compilando binario Release endurecido (LTO + Strip)..."
    cargo build --release --bin nexus_live
fi

echo "[2/4] Instalando binario y cabecera C-ABI en $INSTALL_DIR..."
sudo mkdir -p "$INSTALL_DIR/bin" "$INSTALL_DIR/keys" "$INSTALL_DIR/recibidos"
sudo cp "$BIN_SRC" "$INSTALL_DIR/bin/nexus_live"
sudo cp crates/hpqc-core/include/hpqc_hsm.h "$INSTALL_DIR/"
sudo chmod 700 "$INSTALL_DIR/keys"
sudo chmod 755 "$INSTALL_DIR/bin/nexus_live"

echo "[3/4] Asignando capacidad CAP_IPC_LOCK (mlock en RAM fisica sin root)..."
if command -v setcap >/dev/null 2>&1; then
    sudo setcap cap_ipc_lock,cap_net_admin=+ep "$INSTALL_DIR/bin/nexus_live" || true
fi

echo "[4/4] Endureciendo parametros de kernel contra ptrace y core dumps..."
sudo sysctl -w fs.suid_dumpable=0 >/dev/null 2>&1 || true
sudo sysctl -w kernel.yama.ptrace_scope=2 >/dev/null 2>&1 || true

echo "=================================================================="
echo " NODO TACTICO LISTO EN: $INSTALL_DIR/bin/nexus_live"
echo "=================================================================="
