//! C ABI and zero-dependency JNI bindings for `forgesworn-ml-kem`.

use core::ffi::c_void;
use forgesworn_ml_kem::{ml_kem_1024, ml_kem_512, ml_kem_768, zeroize_bytes, Error};

const OK: i32 = 0;
const ERR_INVALID_ARG: i32 = -1;
const ERR_INVALID_EK: i32 = -2;
const ERR_INVALID_DK: i32 = -3;

fn map_err(e: Error) -> i32 {
    match e {
        Error::InvalidLength => ERR_INVALID_ARG,
        Error::InvalidEncapsulationKey => ERR_INVALID_EK,
        Error::InvalidDecapsulationKey => ERR_INVALID_DK,
    }
}

macro_rules! c_api_set {
    ($mod_path:path, $check_fn:ident, $keygen_fn:ident, $encaps_fn:ident, $decaps_fn:ident, $ek_len:expr, $dk_len:expr, $ct_len:expr) => {
        #[no_mangle]
        pub unsafe extern "C" fn $check_fn(ek: *const u8, ek_len: usize) -> i32 {
            if ek.is_null() || ek_len != $ek_len {
                return ERR_INVALID_ARG;
            }
            let ek_slice = core::slice::from_raw_parts(ek, ek_len);
            use $mod_path as kem;
            match kem::check_ek(ek_slice) {
                Ok(()) => OK,
                Err(e) => map_err(e),
            }
        }

        #[no_mangle]
        pub unsafe extern "C" fn $keygen_fn(
            d32: *const u8,
            z32: *const u8,
            ek_out: *mut u8,
            ek_len: usize,
            dk_out: *mut u8,
            dk_len: usize,
        ) -> i32 {
            if d32.is_null()
                || z32.is_null()
                || ek_out.is_null()
                || dk_out.is_null()
                || ek_len != $ek_len
                || dk_len != $dk_len
            {
                return ERR_INVALID_ARG;
            }
            let mut d = [0u8; 32];
            let mut z = [0u8; 32];
            d.copy_from_slice(core::slice::from_raw_parts(d32, 32));
            z.copy_from_slice(core::slice::from_raw_parts(z32, 32));
            let ek_buf: &mut [u8; $ek_len] =
                core::slice::from_raw_parts_mut(ek_out, $ek_len).try_into().unwrap();
            let dk_buf: &mut [u8; $dk_len] =
                core::slice::from_raw_parts_mut(dk_out, $dk_len).try_into().unwrap();
            use $mod_path as kem;
            kem::keygen_into(&d, &z, ek_buf, dk_buf);
            zeroize_bytes(&mut d);
            zeroize_bytes(&mut z);
            OK
        }

        #[no_mangle]
        pub unsafe extern "C" fn $encaps_fn(
            ek: *const u8,
            ek_len: usize,
            m32: *const u8,
            ct_out: *mut u8,
            ct_len: usize,
            ss_out32: *mut u8,
        ) -> i32 {
            if ek.is_null()
                || m32.is_null()
                || ct_out.is_null()
                || ss_out32.is_null()
                || ek_len != $ek_len
                || ct_len != $ct_len
            {
                return ERR_INVALID_ARG;
            }
            let ek_slice = core::slice::from_raw_parts(ek, ek_len);
            let mut m = [0u8; 32];
            m.copy_from_slice(core::slice::from_raw_parts(m32, 32));
            let ct_buf: &mut [u8; $ct_len] =
                core::slice::from_raw_parts_mut(ct_out, $ct_len).try_into().unwrap();
            let ss_buf: &mut [u8; 32] =
                core::slice::from_raw_parts_mut(ss_out32, 32).try_into().unwrap();
            use $mod_path as kem;
            let res = kem::encaps_into(ek_slice, &m, ct_buf, ss_buf);
            zeroize_bytes(&mut m);
            match res {
                Ok(()) => OK,
                Err(e) => map_err(e),
            }
        }

        #[no_mangle]
        pub unsafe extern "C" fn $decaps_fn(
            dk: *const u8,
            dk_len: usize,
            ct: *const u8,
            ct_len: usize,
            ss_out32: *mut u8,
        ) -> i32 {
            if dk.is_null()
                || ct.is_null()
                || ss_out32.is_null()
                || dk_len != $dk_len
                || ct_len != $ct_len
            {
                return ERR_INVALID_ARG;
            }
            let dk_slice = core::slice::from_raw_parts(dk, dk_len);
            let ct_slice = core::slice::from_raw_parts(ct, ct_len);
            let ss_buf = core::slice::from_raw_parts_mut(ss_out32, 32);
            use $mod_path as kem;
            match kem::decaps(dk_slice, ct_slice) {
                Ok(mut ss) => {
                    ss_buf.copy_from_slice(&ss);
                    zeroize_bytes(&mut ss);
                    OK
                }
                Err(e) => map_err(e),
            }
        }
    };
}

c_api_set!(
    ml_kem_512,
    forgesworn_ml_kem_512_check_ek,
    forgesworn_ml_kem_512_keygen,
    forgesworn_ml_kem_512_encaps,
    forgesworn_ml_kem_512_decaps,
    800,
    1632,
    768
);
c_api_set!(
    ml_kem_768,
    forgesworn_ml_kem_768_check_ek,
    forgesworn_ml_kem_768_keygen,
    forgesworn_ml_kem_768_encaps,
    forgesworn_ml_kem_768_decaps,
    1184,
    2400,
    1088
);
c_api_set!(
    ml_kem_1024,
    forgesworn_ml_kem_1024_check_ek,
    forgesworn_ml_kem_1024_keygen,
    forgesworn_ml_kem_1024_encaps,
    forgesworn_ml_kem_1024_decaps,
    1568,
    3168,
    1568
);

// --- Zero-dependency JNI layer for `dev.forgesworn.kithmoot.crypto.NativeMlKem768` ---
// Verified JNINativeInterface vtable indices (both Android NDK r27 & OpenJDK 21):
//   [171] GetArrayLength
//   [200] GetByteArrayRegion
//   [208] SetByteArrayRegion

type JniEnv = *const *const *const c_void;
type JClass = *mut c_void;
type JByteArray = *mut c_void;
type JSize = i32;

type FnGetArrayLength = unsafe extern "C" fn(env: JniEnv, arr: JByteArray) -> JSize;
type FnGetByteArrayRegion =
    unsafe extern "C" fn(env: JniEnv, arr: JByteArray, start: JSize, len: JSize, buf: *mut i8);
type FnSetByteArrayRegion =
    unsafe extern "C" fn(env: JniEnv, arr: JByteArray, start: JSize, len: JSize, buf: *const i8);

#[inline]
unsafe fn jni_len(env: JniEnv, arr: JByteArray) -> Option<usize> {
    if env.is_null() || arr.is_null() {
        return None;
    }
    let vtable = *env;
    let f: FnGetArrayLength = core::mem::transmute(*vtable.add(171));
    let n = f(env, arr);
    if n < 0 { None } else { Some(n as usize) }
}

#[inline]
unsafe fn jni_read_exact<const N: usize>(
    env: JniEnv,
    arr: JByteArray,
    out: &mut [u8; N],
) -> bool {
    if jni_len(env, arr) != Some(N) {
        return false;
    }
    let vtable = *env;
    let f: FnGetByteArrayRegion = core::mem::transmute(*vtable.add(200));
    f(env, arr, 0, N as JSize, out.as_mut_ptr() as *mut i8);
    true
}

#[inline]
unsafe fn jni_write_exact<const N: usize>(
    env: JniEnv,
    arr: JByteArray,
    src: &[u8; N],
) -> bool {
    if jni_len(env, arr) != Some(N) {
        return false;
    }
    let vtable = *env;
    let f: FnSetByteArrayRegion = core::mem::transmute(*vtable.add(208));
    f(env, arr, 0, N as JSize, src.as_ptr() as *const i8);
    true
}

#[no_mangle]
pub unsafe extern "C" fn Java_dev_forgesworn_kithmoot_crypto_NativeMlKem768_nativeCheckEk(
    env: JniEnv,
    _cls: JClass,
    ek_arr: JByteArray,
) -> i32 {
    let mut ek = [0u8; ml_kem_768::EK_LEN];
    if !jni_read_exact(env, ek_arr, &mut ek) {
        return ERR_INVALID_ARG;
    }
    match ml_kem_768::check_ek(&ek) {
        Ok(()) => OK,
        Err(e) => map_err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn Java_dev_forgesworn_kithmoot_crypto_NativeMlKem768_nativeKeygen(
    env: JniEnv,
    _cls: JClass,
    d_arr: JByteArray,
    z_arr: JByteArray,
    ek_out_arr: JByteArray,
    dk_out_arr: JByteArray,
) -> i32 {
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    if !jni_read_exact(env, d_arr, &mut d)
        || !jni_read_exact(env, z_arr, &mut z)
        || jni_len(env, ek_out_arr) != Some(ml_kem_768::EK_LEN)
        || jni_len(env, dk_out_arr) != Some(ml_kem_768::DK_LEN)
    {
        zeroize_bytes(&mut d);
        zeroize_bytes(&mut z);
        return ERR_INVALID_ARG;
    }
    let mut ek = [0u8; ml_kem_768::EK_LEN];
    let mut dk = [0u8; ml_kem_768::DK_LEN];
    ml_kem_768::keygen_into(&d, &z, &mut ek, &mut dk);
    zeroize_bytes(&mut d);
    zeroize_bytes(&mut z);
    let ok = jni_write_exact(env, ek_out_arr, &ek) && jni_write_exact(env, dk_out_arr, &dk);
    zeroize_bytes(&mut dk);
    if ok { OK } else { ERR_INVALID_ARG }
}

#[no_mangle]
pub unsafe extern "C" fn Java_dev_forgesworn_kithmoot_crypto_NativeMlKem768_nativeEncaps(
    env: JniEnv,
    _cls: JClass,
    ek_arr: JByteArray,
    m_arr: JByteArray,
    ct_out_arr: JByteArray,
    ss_out_arr: JByteArray,
) -> i32 {
    let mut ek = [0u8; ml_kem_768::EK_LEN];
    let mut m = [0u8; 32];
    if !jni_read_exact(env, ek_arr, &mut ek)
        || !jni_read_exact(env, m_arr, &mut m)
        || jni_len(env, ct_out_arr) != Some(ml_kem_768::CT_LEN)
        || jni_len(env, ss_out_arr) != Some(ml_kem_768::SS_LEN)
    {
        zeroize_bytes(&mut m);
        return ERR_INVALID_ARG;
    }
    let mut ct = [0u8; ml_kem_768::CT_LEN];
    let mut ss = [0u8; ml_kem_768::SS_LEN];
    let res = ml_kem_768::encaps_into(&ek, &m, &mut ct, &mut ss);
    zeroize_bytes(&mut m);
    let code = match res {
        Ok(()) => {
            if jni_write_exact(env, ct_out_arr, &ct) && jni_write_exact(env, ss_out_arr, &ss) {
                OK
            } else {
                ERR_INVALID_ARG
            }
        }
        Err(e) => map_err(e),
    };
    zeroize_bytes(&mut ss);
    code
}

#[no_mangle]
pub unsafe extern "C" fn Java_dev_forgesworn_kithmoot_crypto_NativeMlKem768_nativeDecaps(
    env: JniEnv,
    _cls: JClass,
    dk_arr: JByteArray,
    ct_arr: JByteArray,
    ss_out_arr: JByteArray,
) -> i32 {
    let mut dk = [0u8; ml_kem_768::DK_LEN];
    let mut ct = [0u8; ml_kem_768::CT_LEN];
    if !jni_read_exact(env, dk_arr, &mut dk)
        || !jni_read_exact(env, ct_arr, &mut ct)
        || jni_len(env, ss_out_arr) != Some(ml_kem_768::SS_LEN)
    {
        zeroize_bytes(&mut dk);
        return ERR_INVALID_ARG;
    }
    let res = ml_kem_768::decaps(&dk, &ct);
    zeroize_bytes(&mut dk);
    match res {
        Ok(mut ss) => {
            let ok = jni_write_exact(env, ss_out_arr, &ss);
            zeroize_bytes(&mut ss);
            if ok { OK } else { ERR_INVALID_ARG }
        }
        Err(e) => map_err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn Java_dev_forgesworn_kithmoot_crypto_NativeMlKem768_nativeDecapsFromSeed(
    env: JniEnv,
    _cls: JClass,
    d_arr: JByteArray,
    z_arr: JByteArray,
    ct_arr: JByteArray,
    ss_out_arr: JByteArray,
) -> i32 {
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    let mut ct = [0u8; ml_kem_768::CT_LEN];
    if !jni_read_exact(env, d_arr, &mut d)
        || !jni_read_exact(env, z_arr, &mut z)
        || !jni_read_exact(env, ct_arr, &mut ct)
        || jni_len(env, ss_out_arr) != Some(ml_kem_768::SS_LEN)
    {
        zeroize_bytes(&mut d);
        zeroize_bytes(&mut z);
        return ERR_INVALID_ARG;
    }
    let res = ml_kem_768::decaps_from_seed(&d, &z, &ct);
    zeroize_bytes(&mut d);
    zeroize_bytes(&mut z);
    match res {
        Ok(mut ss) => {
            let ok = jni_write_exact(env, ss_out_arr, &ss);
            zeroize_bytes(&mut ss);
            if ok { OK } else { ERR_INVALID_ARG }
        }
        Err(e) => map_err(e),
    }
}
