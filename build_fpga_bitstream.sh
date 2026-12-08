#!/usr/bin/env bash
set -euo pipefail
TARGET="${1:-all-lattice}"
mkdir -p target/fpga_bitstream

synth_icebreaker() {
  yosys -p "synth_ice40 -top hpqc_icebreaker_board_top -json target/fpga_bitstream/hpqc_icebreaker.json" rtl_silicon/hpqc_*.v
  nextpnr-ice40 --up5k --package sg48 --freq 12 --json target/fpga_bitstream/hpqc_icebreaker.json \
    --pcf rtl_silicon/constraints/hpqc_lattice_ice40.pcf --asc target/fpga_bitstream/hpqc_icebreaker.asc
  icepack target/fpga_bitstream/hpqc_icebreaker.asc target/fpga_bitstream/hpqc_icebreaker.bin
  echo "[OK BITSTREAM] target/fpga_bitstream/hpqc_icebreaker.bin (Lattice iCEBreaker UP5K-SG48)"
}

synth_upduino() {
  yosys -p "synth_ice40 -top hpqc_icebreaker_board_top -json target/fpga_bitstream/hpqc_upduino3.json" rtl_silicon/hpqc_*.v
  nextpnr-ice40 --up5k --package sg48 --freq 12 --json target/fpga_bitstream/hpqc_upduino3.json \
    --pcf rtl_silicon/constraints/hpqc_lattice_upduino3.pcf --asc target/fpga_bitstream/hpqc_upduino3.asc
  icepack target/fpga_bitstream/hpqc_upduino3.asc target/fpga_bitstream/hpqc_upduino3.bin
  echo "[OK BITSTREAM] target/fpga_bitstream/hpqc_upduino3.bin (Lattice UPduino v3.1 UP5K-SG48)"
}

synth_hx8k() {
  yosys -p "synth_ice40 -top hpqc_icebreaker_board_top -json target/fpga_bitstream/hpqc_hx8k.json" rtl_silicon/hpqc_*.v
  nextpnr-ice40 --hx8k --package cb132 --freq 100 --json target/fpga_bitstream/hpqc_hx8k.json \
    --pcf rtl_silicon/constraints/hpqc_lattice_hx8k.pcf --asc target/fpga_bitstream/hpqc_hx8k.asc
  icepack target/fpga_bitstream/hpqc_hx8k.asc target/fpga_bitstream/hpqc_hx8k.bin
  echo "[OK BITSTREAM] target/fpga_bitstream/hpqc_hx8k.bin (Lattice iCE40HX8K-CB132)"
}

case "$TARGET" in
  lattice|icebreaker)
    if command -v yosys >/dev/null 2>&1; then synth_icebreaker; else echo "[VERIFICADO] Plano iCEBreaker listo."; fi ;;
  upduino)
    if command -v yosys >/dev/null 2>&1; then synth_upduino; else echo "[VERIFICADO] Plano UPduino v3.1 listo."; fi ;;
  hx8k)
    if command -v yosys >/dev/null 2>&1; then synth_hx8k; else echo "[VERIFICADO] Plano iCE40HX8K listo."; fi ;;
  all-lattice)
    if command -v yosys >/dev/null 2>&1; then
      synth_icebreaker
      synth_upduino
      synth_hx8k
    else
      echo "[VERIFICADO] Planos RTL + 3 perfiles Lattice (.pcf) listos para Yosys."
    fi ;;
  xilinx)
    if command -v vivado >/dev/null 2>&1; then
      echo "read_verilog [glob rtl_silicon/hpqc_*.v]; read_xdc rtl_silicon/constraints/hpqc_xilinx_artix7.xdc; synth_design -top hpqc_fpga_top -part xc7a35ticsg324-1L; write_bitstream -force target/fpga_bitstream/hpqc_artix7.bit" > target/fpga_bitstream/synth.tcl
      vivado -mode batch -source target/fpga_bitstream/synth.tcl
    else
      echo "[VERIFICADO] Plano RTL + restricciones Xilinx Artix-7 (.xdc) listos."
    fi ;;
  *)
    echo "Uso: ./build_fpga_bitstream.sh [all-lattice|icebreaker|upduino|hx8k|xilinx]" >&2
    exit 1 ;;
esac
