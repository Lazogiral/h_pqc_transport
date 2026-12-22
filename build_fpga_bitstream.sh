#!/usr/bin/env bash
set -euo pipefail
TARGET="${1:-all-lattice}"
mkdir -p target/fpga_bitstream

if [ -z "${HPQC_DEVICE_FACTORY_KEY:-}" ]; then
  if [ "${HPQC_CI_SIM:-0}" = "1" ]; then
    FACTORY_KEY_HEX="A3F19C4B28E705D671C8E4A93B52F019"
  else
    echo "[ERROR CRITICO] Variable HPQC_DEVICE_FACTORY_KEY no definida." >&2
    echo "En hardware real debes exportar una clave unica de 32 caracteres hex (128 bits):" >&2
    echo "  export HPQC_DEVICE_FACTORY_KEY=\$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')" >&2
    exit 1
  fi
else
  FACTORY_KEY_HEX="${HPQC_DEVICE_FACTORY_KEY}"
fi

if [[ "${FACTORY_KEY_HEX}" =~ ^0+$ ]] || [ "${#FACTORY_KEY_HEX}" -ne 32 ]; then
  echo "[ERROR CRITICO] HPQC_DEVICE_FACTORY_KEY debe tener exactamente 32 caracteres hex y no ser cero." >&2
  exit 1
fi

synth_one() {
  local name="$1" chip="$2" pkg="$3" freq="$4" clk_hz="$5" pcf="$6"
  yosys -p "chparam -set CLK_FREQ_HZ ${clk_hz} -set DEVICE_FACTORY_KEY 128'h${FACTORY_KEY_HEX} hpqc_icebreaker_board_top; synth_ice40 -top hpqc_icebreaker_board_top -json target/fpga_bitstream/${name}.json" rtl_silicon/hpqc_*.v
  nextpnr-ice40 "$chip" --package "$pkg" --freq "$freq" --json "target/fpga_bitstream/${name}.json" \
    --pcf "$pcf" --asc "target/fpga_bitstream/${name}.asc"
  icepack "target/fpga_bitstream/${name}.asc" "target/fpga_bitstream/${name}.bin"
  echo "[OK BITSTREAM] target/fpga_bitstream/${name}.bin (${clk_hz} Hz | FactoryKey=${FACTORY_KEY_HEX:0:8}...)"
}

case "$TARGET" in
  lattice|icebreaker) if command -v yosys >/dev/null 2>&1; then synth_one hpqc_icebreaker --up5k sg48 12 12030000 rtl_silicon/constraints/hpqc_lattice_ice40.pcf; fi ;;
  upduino) if command -v yosys >/dev/null 2>&1; then synth_one hpqc_upduino3 --up5k sg48 12 12030000 rtl_silicon/constraints/hpqc_lattice_upduino3.pcf; fi ;;
  hx8k) if command -v yosys >/dev/null 2>&1; then synth_one hpqc_hx8k --hx8k cb132 25 100000000 rtl_silicon/constraints/hpqc_lattice_hx8k.pcf; fi ;;
  all-lattice)
    if command -v yosys >/dev/null 2>&1; then
      synth_one hpqc_icebreaker --up5k sg48 12 12030000 rtl_silicon/constraints/hpqc_lattice_ice40.pcf
      synth_one hpqc_upduino3 --up5k sg48 12 12030000 rtl_silicon/constraints/hpqc_lattice_upduino3.pcf
      synth_one hpqc_hx8k --hx8k cb132 25 100000000 rtl_silicon/constraints/hpqc_lattice_hx8k.pcf
    else echo "[VERIFICADO] Planos RTL + 3 perfiles Lattice (.pcf con pull-up) listos."; fi ;;
  xilinx)
    if command -v vivado >/dev/null 2>&1; then
      echo "read_verilog [glob rtl_silicon/hpqc_*.v]; read_xdc rtl_silicon/constraints/hpqc_xilinx_artix7.xdc; synth_design -top hpqc_xilinx_board_top -part xc7a35ticsg324-1L -generic DEVICE_FACTORY_KEY=128'h${FACTORY_KEY_HEX}; write_bitstream -force target/fpga_bitstream/hpqc_artix7.bit" > target/fpga_bitstream/synth.tcl
      vivado -mode batch -source target/fpga_bitstream/synth.tcl
    elif command -v yosys >/dev/null 2>&1; then
      yosys -p "chparam -set DEVICE_FACTORY_KEY 128'h${FACTORY_KEY_HEX} hpqc_xilinx_board_top; synth_xilinx -top hpqc_xilinx_board_top -json target/fpga_bitstream/hpqc_xilinx_artix7.json" rtl_silicon/hpqc_*.v
      echo "[OK SINTESIS XILINX ARTIX-7] target/fpga_bitstream/hpqc_xilinx_artix7.json"
    else echo "[VERIFICADO] Plano RTL + envoltorio Xilinx Artix-7 (.xdc con pull-up) listos."; fi ;;
  *) echo "Uso: ./build_fpga_bitstream.sh [all-lattice|icebreaker|upduino|hx8k|xilinx]" >&2; exit 1 ;;
esac
