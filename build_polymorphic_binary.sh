#!/usr/bin/env bash
set -euo pipefail
echo "=== HPQC-NEXUS V101.0.0: MOTOR DE POLIMORFISMO Y MUTACION DE BINARIO ==="
SEMILLA=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
OUT_BIN="/tmp/nexus_polimorfico_${SEMILLA}"
BASE_BIN=""
for cand in target/debug/nexus_live target/release/nexus_live /tmp/hpqc-target/debug/nexus_live; do
    if [ -x "$cand" ]; then BASE_BIN="$cand"; break; fi
done
if [ -z "$BASE_BIN" ]; then
    cargo build --bin nexus_live
    BASE_BIN="target/debug/nexus_live"
fi
cp "$BASE_BIN" "$OUT_BIN"
python3 -c "import os,random; f=open('$OUT_BIN','ab'); f.write(b'\nHPQC_MUT_'+bytes([0x90]*random.randint(64,256))+os.urandom(random.randint(146,512)))"
chmod +x "$OUT_BIN"
"$OUT_BIN" tunel-quic >/dev/null
SHA_MUT=$(sha384sum "$OUT_BIN" | awk '{print $1}')
echo "[OK] Binario polimorfico mutado generado | SHA-384 unico: ${SHA_MUT:0:32}..."
rm -f "$OUT_BIN"
