//! Bloqueo fisico de paginas alineadas en RAM (mmap 4096B + mlock + MADV_DONTDUMP) y RLIMIT_CORE=0.

use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};

const PAGE_ALIGN_BYTES: usize = 4096;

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

/// Bloquea un buffer secreto en RAM fisica (mlock) y aplica MADV_DONTDUMP sobre paginas alineadas.
pub fn lock_secret_slice(buf: &[u8]) -> Result<(), &'static str> {
    if buf.is_empty() {
        return Ok(());
    }
    #[cfg(unix)]
    unsafe {
        let addr = buf.as_ptr() as usize;
        let aligned_addr = addr & !(PAGE_ALIGN_BYTES - 1);
        let offset = addr - aligned_addr;
        let aligned_len = (buf.len() + offset + PAGE_ALIGN_BYTES - 1) & !(PAGE_ALIGN_BYTES - 1);

        if libc::mlock(aligned_addr as *const libc::c_void, aligned_len) != 0 {
            return Err("ERR_MLOCK_FAILED");
        }
        #[cfg(target_os = "linux")]
        {
            let _ = libc::madvise(
                aligned_addr as *mut libc::c_void,
                aligned_len,
                libc::MADV_DONTDUMP,
            );
        }
    }
    Ok(())
}

/// Sobrescribe el buffer secreto con ceros volatiles y desbloquea la pagina fisica (munlock).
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
        let addr = buf.as_ptr() as usize;
        let aligned_addr = addr & !(PAGE_ALIGN_BYTES - 1);
        let offset = addr - aligned_addr;
        let aligned_len = (buf.len() + offset + PAGE_ALIGN_BYTES - 1) & !(PAGE_ALIGN_BYTES - 1);
        let _ = libc::munlock(aligned_addr as *const libc::c_void, aligned_len);
    }
}

/// Contenedor de material secreto alojado en memoria alineada a pagina (4096B) via mmap,
/// fijado fisicamente con mlock + MADV_DONTDUMP y borrado volatilmente en Drop.
pub struct PinnedSecretBox {
    ptr: *mut u8,
    alloc_len: usize,
    secret_len: usize,
    locked: bool,
    dontdump_ok: bool,
}

unsafe impl Send for PinnedSecretBox {}
unsafe impl Sync for PinnedSecretBox {}

impl PinnedSecretBox {
    fn allocate_aligned_internal(secret: &[u8]) -> Self {
        let secret_len = secret.len();
        let alloc_len = secret_len.max(1).div_ceil(PAGE_ALIGN_BYTES) * PAGE_ALIGN_BYTES;

        #[cfg(unix)]
        unsafe {
            let raw = libc::mmap(
                ptr::null_mut(),
                alloc_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            if raw != libc::MAP_FAILED {
                let ptr = raw as *mut u8;
                if secret_len > 0 {
                    ptr::copy_nonoverlapping(secret.as_ptr(), ptr, secret_len);
                }
                let locked = libc::mlock(raw, alloc_len) == 0;
                #[cfg(target_os = "linux")]
                let dontdump_ok = libc::madvise(raw, alloc_len, libc::MADV_DONTDUMP) == 0;
                #[cfg(not(target_os = "linux"))]
                let dontdump_ok = false;

                return Self {
                    ptr,
                    alloc_len,
                    secret_len,
                    locked,
                    dontdump_ok,
                };
            }
        }

        let mut fallback = secret.to_vec().into_boxed_slice();
        let ptr = fallback.as_mut_ptr();
        std::mem::forget(fallback);
        Self {
            ptr,
            alloc_len: 0,
            secret_len,
            locked: false,
            dontdump_ok: false,
        }
    }

    pub fn try_from_slice_strict(secret: &[u8]) -> Result<Self, &'static str> {
        let box_inst = Self::allocate_aligned_internal(secret);
        if !box_inst.locked {
            crate::nvme_sanitize_purge::verify_zero_swap_to_ssd()
                .map_err(|_| "ERR_MLOCK_FAILED_WITH_ACTIVE_SSD_SWAP_RISK")?;
        }
        Ok(box_inst)
    }

    pub fn from_slice(secret: &[u8]) -> Self {
        Self::try_from_slice_strict(secret)
            .expect("ERR_PINNED_SECRET_BOX_MLOCK_AND_SWAP_GUARD_FAILED")
    }

    pub fn as_bytes(&self) -> &[u8] {
        if self.secret_len == 0 {
            return &[];
        }
        unsafe { std::slice::from_raw_parts(self.ptr, self.secret_len) }
    }

    pub fn is_physically_locked(&self) -> bool {
        self.locked
    }

    pub fn is_dontdump_aligned(&self) -> bool {
        self.dontdump_ok
    }
}

impl Drop for PinnedSecretBox {
    fn drop(&mut self) {
        if self.secret_len > 0 {
            unsafe {
                let slice = std::slice::from_raw_parts_mut(self.ptr, self.secret_len);
                for byte in slice.iter_mut() {
                    std::ptr::write_volatile(byte, 0x00);
                }
            }
            compiler_fence(Ordering::SeqCst);
        }

        #[cfg(unix)]
        if self.alloc_len > 0 {
            unsafe {
                let _ = libc::munlock(self.ptr as *const libc::c_void, self.alloc_len);
                let _ = libc::munmap(self.ptr as *mut libc::c_void, self.alloc_len);
            }
            return;
        }

        if self.secret_len > 0 {
            unsafe {
                drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
                    self.ptr,
                    self.secret_len,
                )));
            }
        }
    }
}
