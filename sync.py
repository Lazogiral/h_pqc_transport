import os, pathlib, re, subprocess

# 1. Detectar version actual en Cargo.toml y subirla +1 automaticamente (ej. 71.0.0 -> 72.0.0)
cargo_txt = pathlib.Path("Cargo.toml").read_text(encoding="utf-8")
m = re.search(r'version = "(\d+)\.(\d+)\.(\d+)"', cargo_txt)
major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
new_num = f"{major + 1}.0.0"
new_v = f"V{new_num}"

# 2. Leer automaticamente los ultimos mensajes de commit y archivos modificados desde Git
git_log = subprocess.check_output(
    ["git", "log", "-n", "5", "--pretty=format:* `%h`: %s"], text=True
).strip()
changed_files = subprocess.check_output(
    ["git", "diff", "--name-only", "HEAD~3..HEAD"], text=True
).strip().splitlines()
files_md = ", ".join(f"`{f}`" for f in changed_files[:8]) or "`Núcleo actualizado`"

# 3. Actualizar numero de version en todos los archivos del proyecto
targets = [
    "Cargo.toml", "crates/hpqc-core/Cargo.toml", "README.md",
    "PROTOCOL_SPECIFICATION_RFC.md", "SECURITY_ASSURANCE_DOSSIER.md",
    "FIPS_140_3_SECURITY_POLICY.md", "COMMON_CRITERIA_SECURITY_TARGET.md",
    "TACTICAL_FIELD_MANUAL.md", "HARDWARE_WIRING_AND_BRINGUP_GUIDE.md",
    "TEMPEST_HARDWARE_BLUEPRINT.md", "CATALOGO_FORMULAS_TEOREMAS.md",
    "lakefile.lean", "src/main.rs",
    "deploy_tactical_node.sh", "build_polymorphic_binary.sh",
    "hardened_zero_nand_mount.sh", "vendor_lockdown_sbom.sh",
    "setup_local_fpga_host.ps1", "setup_local_fpga_host.sh",
]
for f in targets:
    p = pathlib.Path(f)
    if p.exists():
        txt = p.read_text(encoding="utf-8")
        # count=1 asegura que SOLO cambie la version de [package] y no las dependencias
        txt = re.sub(r'version = "\d+\.\d+\.\d+"', f'version = "{new_num}"', txt, count=1)
        txt = re.sub(r'v!"\d+\.\d+\.\d+"', f'v!"{new_num}"', txt, count=1)
        txt = re.sub(r'V\d+\.\d+\.\d+', new_v, txt)
        p.write_text(txt, encoding="utf-8")

# 4. Agregar automaticamente el resumen de cambios detectados en los documentos
section = (
    f"\n\n### Registro Automático de Cambios (`{new_v}`)\n"
    f"**Archivos modificados:** {files_md}\n\n"
    f"{git_log}\n"
)
for doc in [
    "README.md", "PROTOCOL_SPECIFICATION_RFC.md", "SECURITY_ASSURANCE_DOSSIER.md",
    "FIPS_140_3_SECURITY_POLICY.md", "COMMON_CRITERIA_SECURITY_TARGET.md"
]:
    dp = pathlib.Path(doc)
    if dp.exists():
        dtxt = dp.read_text(encoding="utf-8")
        if f"Registro Automático de Cambios (`{new_v}`)" not in dtxt:
            dp.write_text(dtxt + section, encoding="utf-8")

# 5. Generar el Compendio Completo actualizado (HPQC_NEXUS_VXX_CODIGO_COMPLETO.txt)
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
out = [f"HPQC-NEXUS {new_v} - COMPENDIO COMPLETO ({len(all_files)} ARCHIVOS)", "=" * 80, ""]
out += [f"{i:03d}. {r}" for i, r in enumerate(all_files, 1)] + [""]
for r in all_files:
    out += ["=" * 80, f"ARCHIVO: {r}", "=" * 80, ""]
    try:
        out.append(pathlib.Path(r).read_text(encoding="utf-8"))
    except Exception:
        out.append("[ARCHIVO BINARIO O NO UTF-8]")
    out.append("")

comp_name = f"HPQC_NEXUS_V{major + 1}_CODIGO_COMPLETO.txt"
pathlib.Path(comp_name).write_text("\n".join(out), encoding="utf-8")
print(f"[OK] Todo actualizado automaticamente a {new_v} -> {comp_name}")
