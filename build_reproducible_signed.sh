#!/usr/bin/env bash
set -euo pipefail

echo "=== HPQC-NEXUS V24.0.0: COMPILACION REPRODUCIBLE Y FIRMA DE CADENA DE SUMINISTRO ==="

# 1. Opcion de vendorizacion offline si existe vendor/
VENDOR_FLAG=""
if [ -d "vendor" ]; then
    echo "[OK] Directorio vendor/ detectado: compilando 100% offline (--offline)"
    VENDOR_FLAG="--offline"
fi

# 2. Variables deterministas para Reproducible Builds (bit-a-bit identicos)
export SOURCE_DATE_EPOCH=1767225600
export CARGO_INCREMENTAL=0
export RUSTFLAGS="--remap-path-prefix=$(pwd)=/hpqc-src -C target-cpu=generic"

cargo build --locked $VENDOR_FLAG --release --bin nexus_live

BIN_PATH="target/release/nexus_live"
SHA384_HASH=$(sha384sum "$BIN_PATH" | awk '{print $1}')
echo "$SHA384_HASH  nexus_live" > "${BIN_PATH}.sha384"

echo "[OK] Binario reproducible compilado: $BIN_PATH"
echo "[OK] Manifiesto SHA-384 generado: ${BIN_PATH}.sha384 ($SHA384_HASH)"
echo "[INFO] En despliegue Linux endurecido, firmar con evmctl ima_sign --hashalgo sha384 $BIN_PATH"
