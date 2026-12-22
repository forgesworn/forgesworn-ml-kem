//! Standalone zero-dependency `#![no_std]` WASM module for ML-KEM-768.
//! Uses a fixed scratch buffer in linear memory so JS can call synchronously
//! with zero heap allocator (`wasm-bindgen` not required).

#![no_std]

use core::panic::PanicInfo;
use forgesworn_ml_kem::{ml_kem_768, zeroize_bytes};

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

/// Fixed scratch buffer laid out at known offsets:
/// - `[0..32]`     : seed `d` or message `m` (32 B)
/// - `[32..64]`    : seed `z` or shared secret `ss` (32 B)
/// - `[64..1248]`  : `ek` (1,184 B)
/// - `[1248..3648]`: `dk` (2,400 B)
/// - `[3648..4736]`: `ct` (1,088 B)
const SCRATCH_LEN: usize = 4736;
static mut SCRATCH: [u8; SCRATCH_LEN] = [0u8; SCRATCH_LEN];

#[inline(always)]
unsafe fn scratch_buf() -> &'static mut [u8; SCRATCH_LEN] {
    &mut *core::ptr::addr_of_mut!(SCRATCH)
}

#[no_mangle]
pub extern "C" fn scratch_ptr() -> *mut u8 {
    core::ptr::addr_of_mut!(SCRATCH) as *mut u8
}

#[no_mangle]
pub extern "C" fn ml_kem_768_check_ek() -> i32 {
    unsafe {
        let ek = &scratch_buf()[64..1248];
        match ml_kem_768::check_ek(ek) {
            Ok(()) => 0,
            Err(_) => -2,
        }
    }
}

#[no_mangle]
pub extern "C" fn ml_kem_768_keygen() -> i32 {
    unsafe {
        let buf = scratch_buf();
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        d.copy_from_slice(&buf[0..32]);
        z.copy_from_slice(&buf[32..64]);
        let (ek_part, dk_part) = buf[64..3648].split_at_mut(1184);
        let ek_out: &mut [u8; 1184] = ek_part.try_into().unwrap_unchecked();
        let dk_out: &mut [u8; 2400] = dk_part.try_into().unwrap_unchecked();
        ml_kem_768::keygen_into(&d, &z, ek_out, dk_out);
        zeroize_bytes(&mut buf[0..64]);
        zeroize_bytes(&mut d);
        zeroize_bytes(&mut z);
        0
    }
}

#[no_mangle]
pub extern "C" fn ml_kem_768_encaps() -> i32 {
    unsafe {
        let buf = scratch_buf();
        let mut m = [0u8; 32];
        m.copy_from_slice(&buf[0..32]);
        let (before, after) = buf.split_at_mut(3648);
        let (ss_region, ek_region) = before.split_at_mut(64);
        let ek = &ek_region[0..1184];
        let ct_out: &mut [u8; 1088] = (&mut after[0..1088]).try_into().unwrap_unchecked();
        let ss_out: &mut [u8; 32] = (&mut ss_region[32..64]).try_into().unwrap_unchecked();
        let res = ml_kem_768::encaps_into(ek, &m, ct_out, ss_out);
        zeroize_bytes(&mut buf[0..32]);
        zeroize_bytes(&mut m);
        match res {
            Ok(()) => 0,
            Err(_) => -2,
        }
    }
}

#[no_mangle]
pub extern "C" fn ml_kem_768_decaps() -> i32 {
    unsafe {
        let buf = scratch_buf();
        let mut ss = match ml_kem_768::decaps(&buf[1248..3648], &buf[3648..4736]) {
            Ok(s) => s,
            Err(_) => {
                zeroize_bytes(&mut buf[1248..3648]);
                return -3;
            }
        };
        buf[32..64].copy_from_slice(&ss);
        zeroize_bytes(&mut ss);
        zeroize_bytes(&mut buf[1248..3648]);
        0
    }
}

#[no_mangle]
pub extern "C" fn ml_kem_768_decaps_from_seed() -> i32 {
    unsafe {
        let buf = scratch_buf();
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        d.copy_from_slice(&buf[0..32]);
        z.copy_from_slice(&buf[32..64]);
        let res = ml_kem_768::decaps_from_seed(&d, &z, &buf[3648..4736]);
        zeroize_bytes(&mut d);
        zeroize_bytes(&mut z);
        zeroize_bytes(&mut buf[0..64]);
        match res {
            Ok(mut ss) => {
                buf[32..64].copy_from_slice(&ss);
                zeroize_bytes(&mut ss);
                0
            }
            Err(_) => -3,
        }
    }
}
