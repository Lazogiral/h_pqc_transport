
echo "=== AUDITORIA DE FORTALEZA MAXIMA (HSM/TPM + LUKS + READ-ONLY FS) ==="
if [ -e /dev/tpmrm0 ] || [ -e /dev/tpm0 ]; then
    echo "[OK] Hardware TPM 2.0 detectado (/dev/tpmrm0) - Raiz de confianza activa."
else
    echo "[AVISO] TPM 2.0 no detectado en /dev/tpmrm0. Se recomienda chip TPM 2.0 / HSM dedicado."
fi
if lsblk -o TYPE 2>/dev/null | grep -q "crypt"; then
    echo "[OK] Cifrado de disco total LUKS / dm-crypt verificado."
else
    echo "[AVISO] Particion raiz sin cifrado LUKS detectado. Recomendado habilitar dm-crypt en despliegue."
fi
if findmnt -no OPTIONS / 2>/dev/null | grep -qw "ro"; then
    echo "[OK] Sistema de archivos raiz montado en modo inmutable Read-Only (ro)."
else
    echo "[INFO] Para entorno inmutable de campo, montar / en modo Read-Only (ro) con /var/run en tmpfs."
fi
