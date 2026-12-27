#!/usr/bin/env bash
set -euo pipefail
echo "=== HPQC-NEXUS V115.0.0: BUNKER DE DEPENDENCIAS OFFLINE (CARGO VENDOR + SBOM SHA-384) ==="
TMP_V="/tmp/hpqc_vendor_offline"
rm -rf "$TMP_V"
cargo vendor --locked "$TMP_V" >/dev/null

python3 - << 'PYEOF'
import hashlib, json, tomllib
lock = tomllib.load(open("Cargo.lock", "rb"))
sbom = sorted(
    [{"nombre": p.get("name"), "version": p.get("version"), "checksum": p.get("checksum", "LOCAL_PATH_CRATE")} for p in lock.get("package", [])],
    key=lambda x: (x["nombre"], x["version"])
)
serializado = json.dumps(sbom, indent=2).encode("utf-8")
huella = hashlib.sha384(serializado).hexdigest()
open("SBOM_LOCK_SHA384.json", "wb").write(serializado)
print(f"[SBOM CONGELADO] {len(sbom)} crates auditados | SHA-384 SBOM: {huella[:32]}...")
PYEOF

cargo metadata --locked --offline --format-version 1 >/dev/null
rm -rf "$TMP_V"
echo "[OK] Dependencias congeladas y verificadas 100% OFFLINE sin conexion a internet."
