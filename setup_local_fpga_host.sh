#!/usr/bin/env bash
set -euo pipefail
PLACA="${1:-icebreaker}"
PUERTO_UART="${2:-/dev/ttyUSB1}"

echo "=== HPQC-NEXUS V117.0.0: PREPARACION DE ESTACION LOCAL PARA PLACA FPGA ==="
if command -v apt-get >/dev/null 2>&1; then
  sudo apt-get update && sudo apt-get install -y fpga-icestorm yosys nextpnr-ice40
fi

if [ -d /etc/udev/rules.d ]; then
  echo 'ATTRS{idVendor}=="0403", ATTRS{idProduct}=="6010", MODE="0660", GROUP="plugdev", TAG+="uaccess"' | sudo tee /etc/udev/rules.d/53-lattice-ftdi.rules >/dev/null
  sudo udevadm control --reload-rules && sudo udevadm trigger || true
  sudo usermod -aG dialout,plugdev "$USER" || true
fi

./build_fpga_bitstream.sh "$PLACA"
BITSTREAM="target/fpga_bitstream/hpqc_${PLACA}.bin"
if [ -f "$BITSTREAM" ] && command -v iceprog >/dev/null 2>&1; then
  echo "[GRABANDO SILICIO] Ejecutando iceprog $BITSTREAM ..."
  iceprog "$BITSTREAM"
  cargo run --locked --release --bin nexus_live -- fpga-bridge "$PUERTO_UART"
else
  echo "[LISTO] Entorno local configurado. Conecta tu placa por USB y ejecuta: iceprog $BITSTREAM"
fi
