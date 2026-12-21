//! Bloqueo físico de páginas en RAM (mlock / MADV_DONTDUMP) y prohibición de Core Dumps (FIPS 140-3 L3/L4).

use std::sync::atomic::{compiler_fence, Ordering};

/// Desactiva globalmente los core dumps del proceso (RLIMIT_CORE = 0) para evitar fugas post-mortem.
pub fn disable_process_core_dumps() -> Result<(), &'static str> {
    #[cfg(unix)]
    unsafe {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0 {
            return Err("ERR_SET_RLIMIT_CORE_FAILED");
        }
    }
    Ok(())
}

/// Bloquea un buffer secreto en RAM física (mlock) y lo excluye de volcados (MADV_DONTDUMP).
pub fn lock_secret_slice(buf: &[u8]) -> Result<(), &'static str> {
    if buf.is_empty() {
        return Ok(());
    }
    #[cfg(unix)]
    unsafe {
        let ptr = buf.as_ptr() as *const libc::c_void;
        let len = buf.len();
        if libc::mlock(ptr, len) != 0 {
            return Err("ERR_MLOCK_FAILED");
        }
        #[cfg(target_os = "linux")]
        {
            let _ = libc::madvise(buf.as_ptr() as *mut libc::c_void, len, libc::MADV_DONTDUMP);
        }
    }
    Ok(())
}

/// Sobrescribe el buffer secreto con ceros volátiles y desbloquea la página física (munlock).
pub fn wipe_and_unlock_secret_slice(buf: &mut [u8]) {
    if buf.is_empty() {
        return;
    }
    for byte in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(byte, 0x00);
        }
    }
    compiler_fence(Ordering::SeqCst);

    #[cfg(unix)]
    unsafe {
        let ptr = buf.as_ptr() as *const libc::c_void;
        let _ = libc::munlock(ptr, buf.len());
    }
}

/// Contenedor de material secreto alojado en dirección fija de Heap (sin copias en Stack al moverse),
/// bloqueado automáticamente con mlock/MADV_DONTDUMP y borrado volátilmente en Drop.
pub struct PinnedSecretBox {
    data: Box<[u8]>,
    locked: bool,
}

impl PinnedSecretBox {
    pub fn from_slice(secret: &[u8]) -> Self {
        let boxed = secret.to_vec().into_boxed_slice();
        let locked = lock_secret_slice(&boxed).is_ok();
        Self { data: boxed, locked }
    }

    /// Constructor estricto: exige que la pagina quede fijada con mlock O que el sistema
    /// tenga cero swap activo en SSD (/proc/swaps vacio), impidiendo fugas por paginacion.
    pub fn try_from_slice_strict(secret: &[u8]) -> Result<Self, &'static str> {
        let boxed = secret.to_vec().into_boxed_slice();
        let locked = lock_secret_slice(&boxed).is_ok();
        if !locked {
            crate::nvme_sanitize_purge::verify_zero_swap_to_ssd()
                .map_err(|_| "ERR_MLOCK_FAILED_WITH_ACTIVE_SSD_SWAP_RISK")?;
        }
        Ok(Self { data: boxed, locked })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    pub fn is_physically_locked(&self) -> bool {
        self.locked
    }
}

impl Drop for PinnedSecretBox {
    fn drop(&mut self) {
        wipe_and_unlock_secret_slice(&mut self.data);
    }
}
