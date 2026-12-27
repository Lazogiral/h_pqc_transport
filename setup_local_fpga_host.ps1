# HPQC-NEXUS V124.0.0 - Guion de Preparacion y Grabacion FPGA en Windows (PowerShell)
param(
    [string]$Placa = "icebreaker",
    [string]$PuertoCOM = "COM3"
)

$ErrorActionPreference = "Stop"
Write-Host "=== HPQC-NEXUS V124.0.0: PREPARACION DE ESTACION WINDOWS PARA PLACA FPGA ===" -ForegroundColor Cyan

if (-not (Get-Command rustc -ErrorAction SilentlyContinue)) {
    Write-Host "[AVISO] Instala Rustup (MSVC) desde https://rustup.rs antes de compilar." -ForegroundColor Yellow
}

if (Get-Command pip -ErrorAction SilentlyContinue) {
    pip install --upgrade apio
    apio install oss-cad-suite
}

$Bitstream = "target\fpga_bitstream\hpqc_$Placa.bin"
if ((Test-Path $Bitstream) -and (Get-Command iceprog -ErrorAction SilentlyContinue)) {
    Write-Host "[GRABANDO SILICIO] Ejecutando iceprog $Bitstream ..." -ForegroundColor Green
    iceprog $Bitstream
} else {
    Write-Host "[INFO] Descarga $Bitstream desde GitHub Actions y grabalo con: iceprog $Bitstream" -ForegroundColor Yellow
}

Write-Host "[COMPILANDO PUENTE WINDOWS] cargo build --locked --release --bin nexus_live" -ForegroundColor Cyan
cargo build --locked --release --bin nexus_live
Write-Host "[LISTO] Ejecuta para enlazar tu placa por puerto serie Windows:" -ForegroundColor Green
Write-Host "  .\target\release\nexus_live.exe fpga-bridge $PuertoCOM"
Write-Host "  .\target\release\nexus_live.exe fpga-net-link $PuertoCOM"
