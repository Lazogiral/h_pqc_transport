//! Refuerzo #2 (V54.0.0): Contenedor de Memoria con Paginas Guardia (PROT_NONE),
//! Fijacion Fisica en RAM (mlock) y Exclusion de Volcados Core Dump (MADV_DONTDUMP).

use std::ptr;
use std::sync::atomic::{fence, Ordering};
use zeroize::Zeroize;

pub struct GuardPageSecretBox {
    base_ptr: *mut libc::c_void,
    page_size: usize,
    secret_len: usize,
    pub mlock_active: bool,
    pub dontdump_active: bool,
}

impl GuardPageSecretBox {
    pub fn allocate_and_seal(secret: &[u8]) -> Result<Self, &'static str> {
        let page_size = 4096usize;
        if secret.is_empty() || secret.len() > page_size {
            return Err("ERR_INVALID_GUARD_PAGE_SECRET_SIZE");
        }
        let total_len = page_size * 3;
        unsafe {
            let base = libc::mmap(
                ptr::null_mut(),
                total_len,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            if base == libc::MAP_FAILED {
                return Err("ERR_MMAP_GUARD_PAGES_FAILED");
            }
            let data_ptr = (base as *mut u8).add(page_size) as *mut libc::c_void;
            if libc::mprotect(data_ptr, page_size, libc::PROT_READ | libc::PROT_WRITE) != 0 {
                libc::munmap(base, total_len);
                return Err("ERR_MPROTECT_DATA_PAGE_FAILED");
            }
            let mlock_active = libc::mlock(data_ptr, page_size) == 0;
            #[cfg(target_os = "linux")]
            let dontdump_active = libc::madvise(data_ptr, page_size, libc::MADV_DONTDUMP) == 0;
            #[cfg(not(target_os = "linux"))]
            let dontdump_active = false;

            ptr::copy_nonoverlapping(secret.as_ptr(), data_ptr as *mut u8, secret.len());
            fence(Ordering::SeqCst);

            Ok(Self {
                base_ptr: base,
                page_size,
                secret_len: secret.len(),
                mlock_active,
                dontdump_active,
            })
        }
    }

    pub fn read_secret_slice(&self) -> &[u8] {
        unsafe {
            let data_ptr = (self.base_ptr as *const u8).add(self.page_size);
            std::slice::from_raw_parts(data_ptr, self.secret_len)
        }
    }

    pub fn emergency_shred(&mut self) {
        unsafe {
            let data_ptr = (self.base_ptr as *mut u8).add(self.page_size);
            let slice = std::slice::from_raw_parts_mut(data_ptr, self.page_size);
            slice.zeroize();
            fence(Ordering::SeqCst);
        }
    }
}

impl Drop for GuardPageSecretBox {
    fn drop(&mut self) {
        self.emergency_shred();
        unsafe {
            let data_ptr = (self.base_ptr as *mut u8).add(self.page_size) as *mut libc::c_void;
            libc::munlock(data_ptr, self.page_size);
            libc::munmap(self.base_ptr, self.page_size * 3);
        }
    }
}
