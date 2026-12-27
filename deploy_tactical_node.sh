#!/usr/bin/env bash
set -euo pipefail

echo "=== HPQC-NEXUS V115.0.0: DESPLIEGUE DE NODO TACTICO SOBERANO ==="
./vendor_lockdown_sbom.sh
./hardened_zero_nand_mount.sh
./compile_hardened_c_bridge.sh
./audit_llvm_asm.sh
cargo build --locked --release --bin nexus_live
echo "[OK] Nodo tactico HPQC-NEXUS V115.0.0 listo para despliegue operacional."
