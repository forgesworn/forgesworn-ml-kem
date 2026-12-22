//! Arithmetic over `Z_q` (`q = 3329`), constant-time compression/decompression,
//! and volatile secret erasure.

use core::ptr::write_volatile;
use core::sync::atomic::{compiler_fence, Ordering};

pub const Q: i16 = 3329;
pub const Q_U16: u16 = 3329;
pub const N: usize = 256;

/// `-q^{-1} mod 2^16`? Specifically `3329 * (-3327) = -11075583 = 1 - 169 * 65536`.
const QINV: i16 = -3327;

/// `floor(2^26 / 3329 + 0.5) = 20159` for Barrett reduction.
const BARRETT_V: i32 = 20159;

/// Exact constant-time multiplier for `((x << d) + 1664) / 3329` over `0..3329`
/// and `d in {1, 4, 5, 10, 11}`: `ceil(2^32 / 3329) = 1_290_168`.
const COMPRESS_MUL: u64 = 1_290_168;

/// Montgomery reduction: computes `a * R^{-1} mod q` where `R = 2^16`.
/// Result lies in `(-q, q)` for `|a| <= 2^15 * q`.
#[inline(always)]
pub(crate) fn montgomery_reduce(a: i32) -> i16 {
    let t = (a as i16).wrapping_mul(QINV);
    ((a - (t as i32) * (Q as i32)) >> 16) as i16
}

/// Barrett reduction: brings `a` near `[0, q)` (actually `[-q/2, q]` -> `cond_sub_q` or canonical).
#[inline(always)]
pub(crate) fn barrett_reduce(a: i16) -> i16 {
    let t = ((BARRETT_V * (a as i32) + (1 << 25)) >> 26) * (Q as i32);
    a.wrapping_sub(t as i16)
}

/// Map `a in (-q, 2*q)` to canonical `[0, q)` in constant time.
#[inline(always)]
pub(crate) fn canonical(a: i16) -> u16 {
    let r = barrett_reduce(a);
    // r is in (-q/2 - 1, q/2 + 1); add q if negative.
    let mask = r >> 15;
    let nonneg = r + (mask & Q);
    let sub = nonneg - Q;
    let mask2 = sub >> 15;
    (sub + (mask2 & Q)) as u16
}

/// Constant-time `Compress_d(x) = round((2^d / q) * x) mod 2^d` for `x in [0, q)`.
#[inline(always)]
pub(crate) fn compress(x: u16, d: u32) -> u16 {
    debug_assert!(x < Q_U16);
    debug_assert!(matches!(d, 1 | 4 | 5 | 10 | 11));
    let num = ((x as u64) << d) + 1664;
    let q = ((num * COMPRESS_MUL) >> 32) as u16;
    q & ((1u16 << d) - 1)
}

/// Constant-time `Decompress_d(y) = round((q / 2^d) * y)`.
#[inline(always)]
pub(crate) fn decompress(y: u16, d: u32) -> i16 {
    debug_assert!(y < (1u16 << d));
    (((y as u32) * (Q_U16 as u32) + (1u32 << (d - 1))) >> d) as i16
}

/// Constant-time byte-slice equality.
#[inline]
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    // Map diff == 0 -> 1, diff != 0 -> 0 without branching.
    let d = diff as u16;
    ((d.wrapping_sub(1)) >> 8) == 0xff
}

/// Constant-time copy: `if cond == 1 { dst.copy_from_slice(a) } else { dst.copy_from_slice(b) }`.
/// `cond` must be `0` or `1`.
#[inline]
pub(crate) fn ct_select_32(cond: u8, a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    debug_assert!(cond <= 1);
    let mask = 0u8.wrapping_sub(cond); // 0xff if cond == 1, 0x00 if cond == 0
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = (a[i] & mask) | (b[i] & !mask);
    }
    out
}

/// Volatile zeroisation of a byte slice.
#[inline(never)]
pub(crate) fn zeroize(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        unsafe { write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Volatile zeroisation of an `i16` slice.
#[inline(never)]
pub(crate) fn zeroize_i16(words: &mut [i16]) {
    for w in words.iter_mut() {
        unsafe { write_volatile(w, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compress_exact_all_inputs() {
        for d in [1u32, 4, 5, 10, 11] {
            let mask = (1u32 << d) - 1;
            for x in 0..Q_U16 {
                let reference = ((((x as u32) << d) + 1664) / (Q_U16 as u32)) & mask;
                assert_eq!(compress(x, d) as u32, reference, "d={d}, x={x}");
            }
        }
    }

    #[test]
    fn canonical_all_signed_range() {
        for a in (-2 * Q)..(2 * Q) {
            let got = canonical(a);
            let want = a.rem_euclid(Q) as u16;
            assert_eq!(got, want, "a={a}");
        }
    }

    #[test]
    fn ct_eq_and_select() {
        assert!(ct_eq(b"hello", b"hello"));
        assert!(!ct_eq(b"hello", b"hellp"));
        assert!(!ct_eq(b"hello", b"hell"));
        let a = [0x11u8; 32];
        let b = [0x22u8; 32];
        assert_eq!(ct_select_32(1, &a, &b), a);
        assert_eq!(ct_select_32(0, &a, &b), b);
    }
}
