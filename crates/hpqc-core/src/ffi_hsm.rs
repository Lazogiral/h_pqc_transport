#![allow(unsafe_code)]

use crate::dual_rail_sca_mask::DualRailConstantHamming32;
use crate::ffi_guard::validate_disjoint_c_buffers;
use crate::{hash_sha384_static, sign_with_fault_shield, IsolatedEnclaveCore, CORE_MTU};
use core::slice;
use core::sync::atomic::{AtomicBool, Ordering};
use ed25519_dalek::SigningKey;
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;

const MAX_HSM_SLOTS: usize = 8;

struct HardwareSlot {
    active: bool,
    enclave: IsolatedEnclaveCore,
    signing_key_dual_rail: DualRailConstantHamming32,
}

static HSM_BANK_LOCK: AtomicBool = AtomicBool::new(false);
struct HsmSpinGuard;
impl HsmSpinGuard {
    #[inline(always)]
    fn acquire() -> Self {
        while HSM_BANK_LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        Self
    }
}
impl Drop for HsmSpinGuard {
    #[inline(always)]
    fn drop(&mut self) {
        HSM_BANK_LOCK.store(false, Ordering::Release);
    }
}

static mut HSM_KEY_BANK: [Option<HardwareSlot>; MAX_HSM_SLOTS] = [
    None, None, None, None, None, None, None, None,
];

#[inline]
fn validate_c_slice_bounds(ptr: *const u8, len: usize) -> bool {
    if ptr.is_null() {
        return false;
    }
    if len > isize::MAX as usize {
        return false;
    }
    (ptr as usize).checked_add(len).is_some()
}

#[no_mangle]
pub extern "C" fn hpqc_hsm_init_slot(
    slot_id: u32,
    epoch: u32,
    tx_ptr: *const u8,
    rx_ptr: *const u8,
    sign_ptr: *const u8,
) -> i32 {
    let _lock = HsmSpinGuard::acquire();
    if (slot_id as usize) >= MAX_HSM_SLOTS
        || validate_disjoint_c_buffers(tx_ptr as usize, 32, rx_ptr as usize, 32, 32).is_err()
        || validate_disjoint_c_buffers(rx_ptr as usize, 32, sign_ptr as usize, 32, 32).is_err()
        || validate_disjoint_c_buffers(tx_ptr as usize, 32, sign_ptr as usize, 32, 32).is_err()
    {
        return -1;
    }
    let (mut tx_k, mut rx_k, mut sk_seed) = ([0u8; 32], [0u8; 32], [0u8; 32]);
    unsafe {
        tx_k.copy_from_slice(slice::from_raw_parts(tx_ptr, 32));
        rx_k.copy_from_slice(slice::from_raw_parts(rx_ptr, 32));
        sk_seed.copy_from_slice(slice::from_raw_parts(sign_ptr, 32));
        HSM_KEY_BANK[slot_id as usize] = Some(HardwareSlot {
            active: true,
            enclave: IsolatedEnclaveCore::new(epoch, tx_k, rx_k),
            signing_key_dual_rail: DualRailConstantHamming32::encode(&sk_seed),
        });
    }
    tx_k.zeroize();
    rx_k.zeroize();
    sk_seed.zeroize();
    0
}

#[no_mangle]
pub extern "C" fn hpqc_hsm_seal_frame(
    slot_id: u32,
    plain_ptr: *const u8,
    plain_len: usize,
    out_wire_ptr: *mut u8,
) -> i32 {
    let _lock = HsmSpinGuard::acquire();
    if (slot_id as usize) >= MAX_HSM_SLOTS
        || plain_len > crate::CORE_MAX_PAYLOAD
        || validate_disjoint_c_buffers(plain_ptr as usize, plain_len, out_wire_ptr as usize, CORE_MTU, 1)
            .is_err()
    {
        return -1;
    }
    unsafe {
        let Some(ref mut slot) = HSM_KEY_BANK[slot_id as usize] else {
            return -2;
        };
        if !slot.active || slot.signing_key_dual_rail.constant_hamming_weight() != 256 {
            slot.active = false;
            slot.enclave.emergency_wipe();
            return -2;
        }
        let plain = slice::from_raw_parts(plain_ptr, plain_len);
        let Ok(out_wire): Result<&mut [u8; CORE_MTU], _> =
            slice::from_raw_parts_mut(out_wire_ptr, CORE_MTU).try_into()
        else {
            return -1;
        };
        if slot.enclave.seal_static_frame(plain, out_wire).is_ok() {
            0
        } else {
            -3
        }
    }
}

#[no_mangle]
pub extern "C" fn hpqc_hsm_open_frame(
    slot_id: u32,
    wire_ptr: *mut u8,
    plain_len: usize,
) -> i32 {
    let _lock = HsmSpinGuard::acquire();
    if (slot_id as usize) >= MAX_HSM_SLOTS
        || plain_len > crate::CORE_MAX_PAYLOAD
        || !validate_c_slice_bounds(wire_ptr as *const u8, CORE_MTU)
    {
        return -1;
    }
    unsafe {
        let Some(ref mut slot) = HSM_KEY_BANK[slot_id as usize] else {
            return -2;
        };
        if !slot.active || slot.signing_key_dual_rail.constant_hamming_weight() != 256 {
            slot.active = false;
            slot.enclave.emergency_wipe();
            return -2;
        }
        let Ok(wire): Result<&mut [u8; CORE_MTU], _> =
            slice::from_raw_parts_mut(wire_ptr, CORE_MTU).try_into()
        else {
            return -1;
        };
        if slot.enclave.open_static_frame(wire, plain_len).is_ok() {
            0
        } else {
            -3
        }
    }
}

#[no_mangle]
pub extern "C" fn hpqc_hsm_sign_bellcore(
    slot_id: u32,
    msg_ptr: *const u8,
    msg_len: usize,
    out_sig_ptr: *mut u8,
) -> i32 {
    let _lock = HsmSpinGuard::acquire();
    if (slot_id as usize) >= MAX_HSM_SLOTS
        || msg_len > isize::MAX as usize
        || validate_disjoint_c_buffers(msg_ptr as usize, msg_len, out_sig_ptr as usize, 64, 1)
            .is_err()
    {
        return -1;
    }
    unsafe {
        let Some(ref mut slot) = HSM_KEY_BANK[slot_id as usize] else {
            return -2;
        };
        if !slot.active {
            return -2;
        }
        let Ok(mut raw_seed) = slot.signing_key_dual_rail.decode_verified() else {
            slot.active = false;
            slot.enclave.emergency_wipe();
            return -4;
        };
        let mut sk = SigningKey::from_bytes(&raw_seed);
        raw_seed.zeroize();
        let msg = slice::from_raw_parts(msg_ptr, msg_len);
        let res = match sign_with_fault_shield(&mut sk, msg) {
            Ok(sig) => {
                slice::from_raw_parts_mut(out_sig_ptr, 64).copy_from_slice(&sig);
                0
            }
            Err(_) => {
                slot.active = false;
                slot.enclave.emergency_wipe();
                -4
            }
        };
        let mut z = [0u8; 32];
        sk = SigningKey::from_bytes(&z);
        z.zeroize();
        let _ = sk;
        res
    }
}

#[no_mangle]
pub extern "C" fn hpqc_hsm_ct_equal(a_ptr: *const u8, b_ptr: *const u8, len: usize) -> i32 {
    if len == 0 {
        return if !a_ptr.is_null() && !b_ptr.is_null() {
            1
        } else {
            -1
        };
    }
    if !validate_c_slice_bounds(a_ptr, len) || !validate_c_slice_bounds(b_ptr, len) {
        return -1;
    }
    unsafe {
        let eq: Choice =
            slice::from_raw_parts(a_ptr, len).ct_eq(slice::from_raw_parts(b_ptr, len));
        eq.unwrap_u8() as i32
    }
}

#[no_mangle]
pub extern "C" fn hpqc_hsm_sha384(msg_ptr: *const u8, msg_len: usize, out_48_ptr: *mut u8) -> i32 {
    if msg_len > isize::MAX as usize
        || validate_disjoint_c_buffers(msg_ptr as usize, msg_len, out_48_ptr as usize, 48, 1)
            .is_err()
    {
        return -1;
    }
    unsafe {
        let d = hash_sha384_static(slice::from_raw_parts(msg_ptr, msg_len));
        slice::from_raw_parts_mut(out_48_ptr, 48).copy_from_slice(&d);
        0
    }
}

#[no_mangle]
pub extern "C" fn hpqc_hsm_emergency_wipe(slot_id: u32) -> i32 {
    let _lock = HsmSpinGuard::acquire();
    if (slot_id as usize) >= MAX_HSM_SLOTS {
        return -1;
    }
    unsafe {
        if let Some(ref mut slot) = HSM_KEY_BANK[slot_id as usize] {
            slot.enclave.emergency_wipe();
            slot.signing_key_dual_rail = DualRailConstantHamming32::encode(&[0u8; 32]);
            slot.active = false;
        }
        HSM_KEY_BANK[slot_id as usize] = None;
    }
    0
}

pub type HpqcPhyTxFn = Option<
    unsafe extern "C" fn(ctx: *mut core::ffi::c_void, wire_1024: *const u8, len: usize) -> i32,
>;
pub type HpqcPhyRxFn = Option<
    unsafe extern "C" fn(
        ctx: *mut core::ffi::c_void,
        wire_1024_out: *mut u8,
        max_len: usize,
    ) -> i32,
>;

#[no_mangle]
pub unsafe extern "C" fn hpqc_hsm_tx_hal(
    slot_id: u32,
    plain_ptr: *const u8,
    plain_len: usize,
    tx_cb: HpqcPhyTxFn,
    phy_ctx: *mut core::ffi::c_void,
) -> i32 {
    if plain_len == 0 || plain_len > crate::CORE_MAX_PAYLOAD || !validate_c_slice_bounds(plain_ptr, plain_len) {
        return -1;
    }
    let Some(send_fn) = tx_cb else {
        return -1;
    };
    let mut wire = [0u8; CORE_MTU];
    let res = hpqc_hsm_seal_frame(slot_id, plain_ptr, plain_len, wire.as_mut_ptr());
    if res != 0 {
        wire.zeroize();
        return res;
    }
    let io_res = send_fn(phy_ctx, wire.as_ptr(), CORE_MTU);
    wire.zeroize();
    if io_res == 0 {
        0
    } else {
        -5
    }
}

#[no_mangle]
pub unsafe extern "C" fn hpqc_hsm_rx_hal(
    slot_id: u32,
    out_plain_ptr: *mut u8,
    expected_plain_len: usize,
    rx_cb: HpqcPhyRxFn,
    phy_ctx: *mut core::ffi::c_void,
) -> i32 {
    if expected_plain_len == 0
        || expected_plain_len > crate::CORE_MAX_PAYLOAD
        || !validate_c_slice_bounds(out_plain_ptr as *const u8, expected_plain_len)
    {
        return -1;
    }
    let Some(recv_fn) = rx_cb else {
        return -1;
    };
    let mut wire = [0u8; CORE_MTU];
    if recv_fn(phy_ctx, wire.as_mut_ptr(), CORE_MTU) != 0 {
        wire.zeroize();
        return -5;
    }
    let res = hpqc_hsm_open_frame(slot_id, wire.as_mut_ptr(), expected_plain_len);
    if res != 0 {
        wire.zeroize();
        return res;
    }
    slice::from_raw_parts_mut(out_plain_ptr, expected_plain_len)
        .copy_from_slice(&wire[12..12 + expected_plain_len]);
    wire.zeroize();
    0
}

#[cfg(feature = "c-abi")]
#[no_mangle]
pub extern "C" fn rust_eh_personality() {}
