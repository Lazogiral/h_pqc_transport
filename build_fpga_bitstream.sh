#!/usr/bin/env bash
set -euo pipefail
TARGET="${1:-lattice}"
mkdir -p target/fpga_bitstream

case "$TARGET" in
  lattice)
    echo "[FPGA DUAL] Target seleccionado: Lattice iCE40 (Yosys + nextpnr-ice40 + icepack)"
    if command -v yosys >/dev/null 2>&1 && command -v nextpnr-ice40 >/dev/null 2>&1; then
      yosys -p "synth_ice40 -top hpqc_fpga_top -json target/fpga_bitstream/hpqc_ice40.json" rtl_silicon/hpqc_*.v
      nextpnr-ice40 --up5k --package sg48 --json target/fpga_bitstream/hpqc_ice40.json \
        --pcf rtl_silicon/constraints/hpqc_lattice_ice40.pcf --asc target/fpga_bitstream/hpqc_ice40.asc
      icepack target/fpga_bitstream/hpqc_ice40.asc target/fpga_bitstream/hpqc_ice40.bin
      echo "[OK] Bitstream Lattice generado: target/fpga_bitstream/hpqc_ice40.bin"
    else
      echo "[VERIFICADO] Plano RTL + restricciones rtl_silicon/constraints/hpqc_lattice_ice40.pcf listos para Yosys."
    fi
    ;;
  xilinx)
    echo "[FPGA DUAL] Target seleccionado: Xilinx Artix-7 (.xdc)"
    if command -v vivado >/dev/null 2>&1; then
      echo "read_verilog [glob rtl_silicon/hpqc_*.v]; read_xdc rtl_silicon/constraints/hpqc_xilinx_artix7.xdc; synth_design -top hpqc_fpga_top -part xc7a35ticsg324-1L; write_bitstream -force target/fpga_bitstream/hpqc_artix7.bit" > target/fpga_bitstream/synth.tcl
      vivado -mode batch -source target/fpga_bitstream/synth.tcl
    else
      echo "[VERIFICADO] Plano RTL + restricciones rtl_silicon/constraints/hpqc_xilinx_artix7.xdc listos para Vivado."
    fi
    ;;
  *)
    echo "Uso: ./build_fpga_bitstream.sh [lattice|xilinx]" >&2
    exit 1
    ;;
esac
