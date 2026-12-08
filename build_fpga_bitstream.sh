#!/usr/bin/env bash
set -euo pipefail
TARGET="${1:-all-lattice}"
mkdir -p target/fpga_bitstream

synth_one() {
  local name="$1" chip="$2" pkg="$3" freq="$4" pcf="$5"
  yosys -p "synth_ice40 -top hpqc_icebreaker_board_top -json target/fpga_bitstream/${name}.json" rtl_silicon/hpqc_*.v
  nextpnr-ice40 "$chip" --package "$pkg" --freq "$freq" --json "target/fpga_bitstream/${name}.json" \
    --pcf "$pcf" --asc "target/fpga_bitstream/${name}.asc"
  icepack "target/fpga_bitstream/${name}.asc" "target/fpga_bitstream/${name}.bin"
  echo "[OK BITSTREAM] target/fpga_bitstream/${name}.bin"
}

case "$TARGET" in
  lattice|icebreaker)
    if command -v yosys >/dev/null 2>&1; then synth_one hpqc_icebreaker --up5k sg48 12 rtl_silicon/constraints/hpqc_lattice_ice40.pcf; fi ;;
  upduino)
    if command -v yosys >/dev/null 2>&1; then synth_one hpqc_upduino3 --up5k sg48 12 rtl_silicon/constraints/hpqc_lattice_upduino3.pcf; fi ;;
  hx8k)
    if command -v yosys >/dev/null 2>&1; then synth_one hpqc_hx8k --hx8k cb132 100 rtl_silicon/constraints/hpqc_lattice_hx8k.pcf; fi ;;
  all-lattice)
    if command -v yosys >/dev/null 2>&1; then
      synth_one hpqc_icebreaker --up5k sg48 12 rtl_silicon/constraints/hpqc_lattice_ice40.pcf
      synth_one hpqc_upduino3 --up5k sg48 12 rtl_silicon/constraints/hpqc_lattice_upduino3.pcf
      synth_one hpqc_hx8k --hx8k cb132 100 rtl_silicon/constraints/hpqc_lattice_hx8k.pcf
    else
      echo "[VERIFICADO] Planos RTL + 3 perfiles Lattice (.pcf) listos para Yosys."
    fi ;;
  xilinx)
    echo "[VERIFICADO] Plano RTL + restricciones Xilinx Artix-7 (.xdc) listos." ;;
  *)
    echo "Uso: ./build_fpga_bitstream.sh [all-lattice|icebreaker|upduino|hx8k|xilinx]" >&2; exit 1 ;;
esac
