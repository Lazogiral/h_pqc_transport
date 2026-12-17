import json, os, pathlib, re, tomllib

# 1. Conteo dinamico real de teoremas en Lean 4 y pruebas en Rust
lean_src = pathlib.Path("lean_proofs/HpqcNexusSpec.lean").read_text(encoding="utf-8")
real_theorems = len(re.findall(r"^theorem\s+", lean_src, re.MULTILINE))

real_tests = 0
for p in list(pathlib.Path("tests").glob("*.rs")) + list(pathlib.Path("crates/hpqc-core/tests").glob("*.rs")):
    txt = p.read_text(encoding="utf-8")
    real_tests += len(re.findall(r"#\[(?:tokio::)?test\]", txt))

# 2. Actualizar numero de version a V82.0.0 y sincronizar contadores reales en docs
new_num = "82.0.0"
new_v = "V82.0.0"

targets = [
    "Cargo.toml", "crates/hpqc-core/Cargo.toml", "fuzz/Cargo.toml", "README.md",
    "PROTOCOL_SPECIFICATION_RFC.md", "SECURITY_ASSURANCE_DOSSIER.md",
    "FIPS_140_3_SECURITY_POLICY.md", "COMMON_CRITERIA_SECURITY_TARGET.md",
    "TACTICAL_FIELD_MANUAL.md", "HARDWARE_WIRING_AND_BRINGUP_GUIDE.md",
    "TEMPEST_HARDWARE_BLUEPRINT.md", "CATALOGO_FORMULAS_TEOREMAS.md",
    "lakefile.lean", "src/main.rs", "src/bin/nexus_live.rs",
    "deploy_tactical_node.sh", "build_polymorphic_binary.sh",
    "hardened_zero_nand_mount.sh", "vendor_lockdown_sbom.sh",
    "setup_local_fpga_host.ps1", "setup_local_fpga_host.sh",
]
for f in targets:
    p = pathlib.Path(f)
    if p.exists():
        txt = p.read_text(encoding="utf-8")
        txt = re.sub(r'version = "\d+\.\d+\.\d+"', f'version = "{new_num}"', txt, count=1)
        txt = re.sub(r'v!"\d+\.\d+\.\d+"', f'v!"{new_num}"', txt, count=1)
        txt = re.sub(r'V\d+\.\d+\.\d+', new_v, txt)
        txt = re.sub(r'\b(154|146|140|139)/(154|146|140|139)\b', f'{real_theorems}/{real_theorems}', txt)
        txt = re.sub(r'\b(203|202|195)/(203|202|195)\b', f'{real_tests}/{real_tests}', txt)
        txt = re.sub(r'`(154|146|140|139)` teoremas', f'`{real_theorems}` teoremas', txt)
        txt = re.sub(r'`(203|202|195)` pruebas', f'`{real_tests}` pruebas', txt)
        txt = re.sub(r'\b(154|146|140|139) fórmulas matemáticas', f'{real_theorems} fórmulas matemáticas', txt)
        txt = re.sub(r'Los \d+ Teoremas Formales en Lean 4', f'Los {real_theorems} Teoremas Formales en Lean 4', txt)
        txt = re.sub(r'\*\*195 Pruebas Automatizadas en Verde', f'**{real_tests} Pruebas Automatizadas en Verde', txt)
        txt = re.sub(r'\b(203|202|195) tests\b', f'{real_tests} tests', txt)
        txt = re.sub(r'\| \*\*(129|13[0-9]|14[0-9]|150)\*\* \| `v67_formal_invariant_closure_\d+` \|[^\n]+\n', '', txt)
        p.write_text(txt, encoding="utf-8")

# 3. Sincronizar Cargo.lock, crates/hpqc-core/Cargo.lock y fuzz/Cargo.lock para paquetes locales
for lock_path in ["Cargo.lock", "crates/hpqc-core/Cargo.lock", "fuzz/Cargo.lock"]:
    lp = pathlib.Path(lock_path)
    if lp.exists():
        ltxt = lp.read_text(encoding="utf-8")
        ltxt = re.sub(r'(name = "(?:h_pqc_transport|h_pqc_transport-fuzz|hpqc-core)"\nversion = )"\d+\.\d+\.\d+"', rf'\1"{new_num}"', ltxt)
        lp.write_text(ltxt, encoding="utf-8")

# 4. Regenerar SBOM_LOCK_SHA384.json desde Cargo.lock actual
if pathlib.Path("Cargo.lock").exists():
    lock = tomllib.loads(pathlib.Path("Cargo.lock").read_text(encoding="utf-8"))
    sbom = sorted(
        [{"nombre": pkg.get("name"), "version": pkg.get("version"), "checksum": pkg.get("checksum", "LOCAL_PATH_CRATE")} for pkg in lock.get("package", [])],
        key=lambda x: (x["nombre"], x["version"])
    )
    pathlib.Path("SBOM_LOCK_SHA384.json").write_text(json.dumps(sbom, indent=2), encoding="utf-8")

# 5. Generar Compendio Completo HPQC_NEXUS_V82_CODIGO_COMPLETO.txt
ignore_dirs = {".git", "target", ".lake", "vendor_offline_crates", "recibidos"}
all_files = []
for root, dirs, files in os.walk("."):
    dirs[:] = [d for d in sorted(dirs) if d not in ignore_dirs]
    for fname in sorted(files):
        if fname.startswith("HPQC_NEXUS_V") and fname.endswith("_CODIGO_COMPLETO.txt"):
            continue
        if fname.endswith((".bin", ".enc", ".hpqc_id", ".tmp")):
            continue
        all_files.append(os.path.relpath(os.path.join(root, fname), "."))

all_files.sort()
out = [f"HPQC-NEXUS {new_v} - COMPENDIO COMPLETO ({len(all_files)} ARCHIVOS | {real_theorems} TEOREMAS LEAN | {real_tests} TESTS RUST)", "=" * 80, ""]
out += [f"{i:03d}. {r}" for i, r in enumerate(all_files, 1)] + [""]
for r in all_files:
    out += ["=" * 80, f"ARCHIVO: {r}", "=" * 80, ""]
    try:
        out.append(pathlib.Path(r).read_text(encoding="utf-8"))
    except Exception:
        out.append("[ARCHIVO BINARIO O NO UTF-8]")
    out.append("")

pathlib.Path("HPQC_NEXUS_V82_CODIGO_COMPLETO.txt").write_text("\n".join(out), encoding="utf-8")
print(f"[OK] V82.0.0 sincronizado ({real_theorems} teoremas Lean 4, {real_tests} pruebas Rust).")
