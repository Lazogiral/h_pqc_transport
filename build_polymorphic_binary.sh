#!/usr/bin/env bash
set -euo pipefail
echo "=== HPQC-NEXUS V30.0.0: MOTOR DE POLIMORFISMO Y MUTACION DE BINARIO ==="
SEMILLA=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
OUT_BIN="/tmp/nexus_polimorfico_${SEMILLA}"
RUSTFLAGS="-C opt-level=3 -C debuginfo=0 -C metadata=${SEMILLA}" cargo build --release --bin nexus_live
cp /tmp/hpqc-target/release/nexus_live "$OUT_BIN" 2>/dev/null || cp target/release/nexus_live "$OUT_BIN"
python3 -c "import os,random; f=open('$OUT_BIN','ab'); f.write(b'\nHPQC_MUT_'+bytes([0x90]*random.randint(64,256))+os.urandom(random.randint(128,512)))"
chmod +x "$OUT_BIN"
"$OUT_BIN" tunel-quic >/dev/null
SHA_MUT=$(sha384sum "$OUT_BIN" | awk '{print $1}')
echo "[OK] Binario polimorfico mutado generado | SHA-384 unico: ${SHA_MUT:0:32}..."
rm -f "$OUT_BIN"
