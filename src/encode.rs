//! FIPS 203 Algorithms 5–8: `ByteEncode_d`, `ByteDecode_d`, `SampleNTT`, `SamplePolyCBD_eta`.

use crate::field::{canonical, compress, decompress, zeroize, N, Q_U16};
use crate::keccak::{Shake128, Shake256};
use crate::ntt::Poly;

/// FIPS 203 Algorithm 5 (`ByteEncode_12`).
pub(crate) fn byte_encode_12(poly: &Poly, out: &mut [u8; 384]) {
    for i in 0..(N / 2) {
        let t0 = canonical(poly.coeffs[2 * i]);
        let t1 = canonical(poly.coeffs[2 * i + 1]);
        out[3 * i] = t0 as u8;
        out[3 * i + 1] = ((t0 >> 8) | (t1 << 4)) as u8;
        out[3 * i + 2] = (t1 >> 4) as u8;
    }
}

/// FIPS 203 Algorithm 6 (`ByteDecode_12`) with strict modulus check (`< q`).
/// Returns `false` if any 12-bit coefficient is `>= 3329` (Section 7.2 encapsulation key check).
pub(crate) fn byte_decode_12_checked(bytes: &[u8; 384], out: &mut Poly) -> bool {
    let mut bad = 0u16;
    for i in 0..(N / 2) {
        let b0 = bytes[3 * i] as u16;
        let b1 = bytes[3 * i + 1] as u16;
        let b2 = bytes[3 * i + 2] as u16;
        let d0 = b0 | ((b1 & 0x0f) << 8);
        let d1 = (b1 >> 4) | (b2 << 4);
        bad |= ((Q_U16 - 1).wrapping_sub(d0)) >> 15;
        bad |= ((Q_U16 - 1).wrapping_sub(d1)) >> 15;
        out.coeffs[2 * i] = d0 as i16;
        out.coeffs[2 * i + 1] = d1 as i16;
    }
    bad == 0
}

/// FIPS 203 Algorithm 6 (`ByteDecode_12`) without range check (for `dk_pke`).
pub(crate) fn byte_decode_12_unchecked(bytes: &[u8; 384], out: &mut Poly) {
    for i in 0..(N / 2) {
        let b0 = bytes[3 * i] as u16;
        let b1 = bytes[3 * i + 1] as u16;
        let b2 = bytes[3 * i + 2] as u16;
        out.coeffs[2 * i] = (b0 | ((b1 & 0x0f) << 8)) as i16;
        out.coeffs[2 * i + 1] = ((b1 >> 4) | (b2 << 4)) as i16;
    }
}

/// Encode 32-byte message `m` to `Poly` via `Decompress_1` (FIPS 203 Alg 14 line 19).
pub(crate) fn poly_from_msg(msg: &[u8; 32]) -> Poly {
    let mut r = Poly::default();
    for i in 0..32 {
        let byte = msg[i];
        for j in 0..8 {
            let bit = ((byte >> j) & 1) as i16;
            let mask = 0i16.wrapping_sub(bit);
            r.coeffs[8 * i + j] = mask & 1665;
        }
    }
    r
}

/// Decode `Poly` to 32-byte message via `Compress_1` (FIPS 203 Alg 15 line 4).
pub(crate) fn poly_to_msg(poly: &Poly) -> [u8; 32] {
    let mut msg = [0u8; 32];
    for i in 0..32 {
        let mut byte = 0u8;
        for j in 0..8 {
            let t = canonical(poly.coeffs[8 * i + j]);
            let bit = compress(t, 1) as u8;
            byte |= bit << j;
        }
        msg[i] = byte;
    }
    msg
}

/// Compress and `ByteEncode_dv` for `dv in {4, 5}`.
pub(crate) fn compress_v(poly: &Poly, dv: u32, out: &mut [u8]) {
    match dv {
        4 => {
            debug_assert_eq!(out.len(), 128);
            for i in 0..128 {
                let c0 = compress(canonical(poly.coeffs[2 * i]), 4) as u8;
                let c1 = compress(canonical(poly.coeffs[2 * i + 1]), 4) as u8;
                out[i] = c0 | (c1 << 4);
            }
        }
        5 => {
            debug_assert_eq!(out.len(), 160);
            for i in 0..32 {
                let mut t = [0u8; 8];
                for j in 0..8 {
                    t[j] = compress(canonical(poly.coeffs[8 * i + j]), 5) as u8;
                }
                out[5 * i] = t[0] | (t[1] << 5);
                out[5 * i + 1] = (t[1] >> 3) | (t[2] << 2) | (t[3] << 7);
                out[5 * i + 2] = (t[3] >> 1) | (t[4] << 4);
                out[5 * i + 3] = (t[4] >> 4) | (t[5] << 1) | (t[6] << 6);
                out[5 * i + 4] = (t[6] >> 2) | (t[7] << 3);
            }
        }
        _ => unreachable!(),
    }
}

/// `ByteDecode_dv` + `Decompress_dv` for `dv in {4, 5}`.
pub(crate) fn decompress_v(bytes: &[u8], dv: u32) -> Poly {
    let mut r = Poly::default();
    match dv {
        4 => {
            debug_assert_eq!(bytes.len(), 128);
            for i in 0..128 {
                let b = bytes[i] as u16;
                r.coeffs[2 * i] = decompress(b & 0x0f, 4);
                r.coeffs[2 * i + 1] = decompress(b >> 4, 4);
            }
        }
        5 => {
            debug_assert_eq!(bytes.len(), 160);
            for i in 0..32 {
                let b0 = bytes[5 * i] as u16;
                let b1 = bytes[5 * i + 1] as u16;
                let b2 = bytes[5 * i + 2] as u16;
                let b3 = bytes[5 * i + 3] as u16;
                let b4 = bytes[5 * i + 4] as u16;
                r.coeffs[8 * i] = decompress(b0 & 0x1f, 5);
                r.coeffs[8 * i + 1] = decompress(((b0 >> 5) | (b1 << 3)) & 0x1f, 5);
                r.coeffs[8 * i + 2] = decompress((b1 >> 2) & 0x1f, 5);
                r.coeffs[8 * i + 3] = decompress(((b1 >> 7) | (b2 << 1)) & 0x1f, 5);
                r.coeffs[8 * i + 4] = decompress(((b2 >> 4) | (b3 << 4)) & 0x1f, 5);
                r.coeffs[8 * i + 5] = decompress((b3 >> 1) & 0x1f, 5);
                r.coeffs[8 * i + 6] = decompress(((b3 >> 6) | (b4 << 2)) & 0x1f, 5);
                r.coeffs[8 * i + 7] = decompress((b4 >> 3) & 0x1f, 5);
            }
        }
        _ => unreachable!(),
    }
    r
}

/// Compress and `ByteEncode_du` for `du in {10, 11}`.
pub(crate) fn compress_u(poly: &Poly, du: u32, out: &mut [u8]) {
    match du {
        10 => {
            debug_assert_eq!(out.len(), 320);
            for i in 0..64 {
                let mut t = [0u16; 4];
                for j in 0..4 {
                    t[j] = compress(canonical(poly.coeffs[4 * i + j]), 10);
                }
                out[5 * i] = t[0] as u8;
                out[5 * i + 1] = ((t[0] >> 8) | (t[1] << 2)) as u8;
                out[5 * i + 2] = ((t[1] >> 6) | (t[2] << 4)) as u8;
                out[5 * i + 3] = ((t[2] >> 4) | (t[3] << 6)) as u8;
                out[5 * i + 4] = (t[3] >> 2) as u8;
            }
        }
        11 => {
            debug_assert_eq!(out.len(), 352);
            for i in 0..32 {
                let mut t = [0u16; 8];
                for j in 0..8 {
                    t[j] = compress(canonical(poly.coeffs[8 * i + j]), 11);
                }
                out[11 * i] = t[0] as u8;
                out[11 * i + 1] = ((t[0] >> 8) | (t[1] << 3)) as u8;
                out[11 * i + 2] = ((t[1] >> 5) | (t[2] << 6)) as u8;
                out[11 * i + 3] = (t[2] >> 2) as u8;
                out[11 * i + 4] = ((t[2] >> 10) | (t[3] << 1)) as u8;
                out[11 * i + 5] = ((t[3] >> 7) | (t[4] << 4)) as u8;
                out[11 * i + 6] = ((t[4] >> 4) | (t[5] << 7)) as u8;
                out[11 * i + 7] = (t[5] >> 1) as u8;
                out[11 * i + 8] = ((t[5] >> 9) | (t[6] << 2)) as u8;
                out[11 * i + 9] = ((t[6] >> 6) | (t[7] << 5)) as u8;
                out[11 * i + 10] = (t[7] >> 3) as u8;
            }
        }
        _ => unreachable!(),
    }
}

/// `ByteDecode_du` + `Decompress_du` for `du in {10, 11}`.
pub(crate) fn decompress_u(bytes: &[u8], du: u32) -> Poly {
    let mut r = Poly::default();
    match du {
        10 => {
            debug_assert_eq!(bytes.len(), 320);
            for i in 0..64 {
                let b0 = bytes[5 * i] as u16;
                let b1 = bytes[5 * i + 1] as u16;
                let b2 = bytes[5 * i + 2] as u16;
                let b3 = bytes[5 * i + 3] as u16;
                let b4 = bytes[5 * i + 4] as u16;
                r.coeffs[4 * i] = decompress((b0 | (b1 << 8)) & 0x3ff, 10);
                r.coeffs[4 * i + 1] = decompress(((b1 >> 2) | (b2 << 6)) & 0x3ff, 10);
                r.coeffs[4 * i + 2] = decompress(((b2 >> 4) | (b3 << 4)) & 0x3ff, 10);
                r.coeffs[4 * i + 3] = decompress(((b3 >> 6) | (b4 << 2)) & 0x3ff, 10);
            }
        }
        11 => {
            debug_assert_eq!(bytes.len(), 352);
            for i in 0..32 {
                let b0 = bytes[11 * i] as u16;
                let b1 = bytes[11 * i + 1] as u16;
                let b2 = bytes[11 * i + 2] as u16;
                let b3 = bytes[11 * i + 3] as u16;
                let b4 = bytes[11 * i + 4] as u16;
                let b5 = bytes[11 * i + 5] as u16;
                let b6 = bytes[11 * i + 6] as u16;
                let b7 = bytes[11 * i + 7] as u16;
                let b8 = bytes[11 * i + 8] as u16;
                let b9 = bytes[11 * i + 9] as u16;
                let b10 = bytes[11 * i + 10] as u16;
                r.coeffs[8 * i] = decompress((b0 | (b1 << 8)) & 0x7ff, 11);
                r.coeffs[8 * i + 1] = decompress(((b1 >> 3) | (b2 << 5)) & 0x7ff, 11);
                r.coeffs[8 * i + 2] = decompress(((b2 >> 6) | (b3 << 2) | (b4 << 10)) & 0x7ff, 11);
                r.coeffs[8 * i + 3] = decompress(((b4 >> 1) | (b5 << 7)) & 0x7ff, 11);
                r.coeffs[8 * i + 4] = decompress(((b5 >> 4) | (b6 << 4)) & 0x7ff, 11);
                r.coeffs[8 * i + 5] = decompress(((b6 >> 7) | (b7 << 1) | (b8 << 9)) & 0x7ff, 11);
                r.coeffs[8 * i + 6] = decompress(((b8 >> 2) | (b9 << 6)) & 0x7ff, 11);
                r.coeffs[8 * i + 7] = decompress(((b9 >> 5) | (b10 << 3)) & 0x7ff, 11);
            }
        }
        _ => unreachable!(),
    }
    r
}

/// FIPS 203 Algorithm 7 (`SampleNTT(rho || idx1 || idx2)`).
pub(crate) fn sample_ntt(rho: &[u8; 32], idx1: u8, idx2: u8) -> Poly {
    let mut xof = Shake128::new();
    xof.absorb(rho);
    xof.absorb(&[idx1, idx2]);

    let mut poly = Poly::default();
    let mut ctr = 0usize;
    let mut buf = [0u8; 168];
    while ctr < N {
        xof.squeeze(&mut buf);
        let mut pos = 0usize;
        while pos + 3 <= buf.len() && ctr < N {
            let b0 = buf[pos] as u16;
            let b1 = buf[pos + 1] as u16;
            let b2 = buf[pos + 2] as u16;
            pos += 3;
            let d1 = b0 | ((b1 & 0x0f) << 8);
            let d2 = (b1 >> 4) | (b2 << 4);
            if d1 < Q_U16 {
                poly.coeffs[ctr] = d1 as i16;
                ctr += 1;
            }
            if d2 < Q_U16 && ctr < N {
                poly.coeffs[ctr] = d2 as i16;
                ctr += 1;
            }
        }
    }
    poly
}

/// FIPS 203 Algorithm 8 (`SamplePolyCBD_eta(PRF_eta(sigma, N))`).
pub(crate) fn sample_cbd(sigma: &[u8; 32], nonce: u8, eta: u32) -> Poly {
    let mut prf = Shake256::new();
    prf.absorb(sigma);
    prf.absorb(&[nonce]);
    let mut poly = Poly::default();

    match eta {
        2 => {
            let mut buf = [0u8; 128];
            prf.squeeze(&mut buf);
            for i in 0..32 {
                let t = u32::from_le_bytes([
                    buf[4 * i],
                    buf[4 * i + 1],
                    buf[4 * i + 2],
                    buf[4 * i + 3],
                ]);
                let mut d = t & 0x5555_5555;
                d += (t >> 1) & 0x5555_5555;
                for j in 0..8 {
                    let a = ((d >> (4 * j)) & 0x3) as i16;
                    let b = ((d >> (4 * j + 2)) & 0x3) as i16;
                    poly.coeffs[8 * i + j] = a - b;
                }
            }
            zeroize(&mut buf);
        }
        3 => {
            let mut buf = [0u8; 192];
            prf.squeeze(&mut buf);
            for i in 0..64 {
                let t = (buf[3 * i] as u32)
                    | ((buf[3 * i + 1] as u32) << 8)
                    | ((buf[3 * i + 2] as u32) << 16);
                let mut d = t & 0x0024_9249;
                d += (t >> 1) & 0x0024_9249;
                d += (t >> 2) & 0x0024_9249;
                for j in 0..4 {
                    let a = ((d >> (6 * j)) & 0x7) as i16;
                    let b = ((d >> (6 * j + 3)) & 0x7) as i16;
                    poly.coeffs[4 * i + j] = a - b;
                }
            }
            zeroize(&mut buf);
        }
        _ => unreachable!(),
    }
    poly
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_unpack_roundtrip_10_11_4_5() {
        let mut p = Poly::default();
        for i in 0..N {
            p.coeffs[i] = ((i * 13 + 7) % (Q_U16 as usize)) as i16;
        }
        let mut buf10 = [0u8; 320];
        compress_u(&p, 10, &mut buf10);
        let p10 = decompress_u(&buf10, 10);
        let mut buf10_2 = [0u8; 320];
        compress_u(&p10, 10, &mut buf10_2);
        assert_eq!(buf10, buf10_2);

        let mut buf11 = [0u8; 352];
        compress_u(&p, 11, &mut buf11);
        let p11 = decompress_u(&buf11, 11);
        let mut buf11_2 = [0u8; 352];
        compress_u(&p11, 11, &mut buf11_2);
        assert_eq!(buf11, buf11_2);

        let mut buf4 = [0u8; 128];
        compress_v(&p, 4, &mut buf4);
        let p4 = decompress_v(&buf4, 4);
        let mut buf4_2 = [0u8; 128];
        compress_v(&p4, 4, &mut buf4_2);
        assert_eq!(buf4, buf4_2);

        let mut buf5 = [0u8; 160];
        compress_v(&p, 5, &mut buf5);
        let p5 = decompress_v(&buf5, 5);
        let mut buf5_2 = [0u8; 160];
        compress_v(&p5, 5, &mut buf5_2);
        assert_eq!(buf5, buf5_2);
    }

    #[test]
    fn decode_12_rejects_non_canonical() {
        let mut bytes = [0u8; 384];
        let mut poly = Poly::default();
        assert!(byte_decode_12_checked(&bytes, &mut poly));
        bytes[0] = 0x01;
        bytes[1] = 0x0d;
        assert!(!byte_decode_12_checked(&bytes, &mut poly));
        bytes[0] = 0x00;
        bytes[1] = 0x1d;
        bytes[2] = 0xd0;
        assert!(!byte_decode_12_checked(&bytes, &mut poly));
        bytes[0] = 0x00;
        bytes[1] = 0x0d;
        bytes[2] = 0xd0;
        assert!(byte_decode_12_checked(&bytes, &mut poly));
        assert_eq!(poly.coeffs[0], 3328);
        assert_eq!(poly.coeffs[1], 3328);
    }
}
