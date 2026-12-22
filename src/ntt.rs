//! FIPS 203 NTT, inverse NTT, and NTT-domain multiplication over `R_q = Z_q[X]/(X^256 + 1)`.

use crate::field::{barrett_reduce, montgomery_reduce, zeroize_i16, N};

/// `zeta^{br_7(k)} mod q` in Montgomery form (`* 2^16 mod 3329`), for `k in 0..128`.
/// Wait: let's store `(zeta^{br_7(k)} * 2^16) mod q` in signed centered or `[0, q)`?
/// Actually storing `montgomery_zetas` directly in `[-(q-1)/2, (q-1)/2]` or `[0, q)` works,
/// wait: `(-3328..3329)` keeps products well within `i32` without overflow!
const ZETAS_MONT: [i16; 128] = [
    -1044, -758, -359, -1517, 1493, 1422, 287, 202, -171, 622, 1577, 182, 962, -1202, -1474, 1468,
    573, -1325, 264, 383, -829, 1458, -1602, -130, -681, 1017, 732, 608, -1542, 411, -205, -1571,
    1223, 652, -552, 1015, -1293, 1491, -282, -1544, 516, -8, -320, -666, -1618, -1162, 126, 1469,
    -853, -90, -271, 830, 107, -1421, -247, -951, -398, 961, -1508, -725, 448, -1065, 677, -1275,
    -1103, 430, 555, 843, -1251, 871, 1550, 105, 422, 587, 177, -235, -291, -460, 1574, 1653, -246,
    778, 1159, -147, -777, 1483, -602, 1119, -1590, 644, -872, 349, 418, 329, -156, -75, 817, 1097,
    603, 610, 1322, -1285, -1465, 384, -1215, -136, 1218, -1335, -874, 220, -1187, -1659, -1185,
    -1530, -1278, 794, -1510, -854, -870, 478, -108, -308, 996, 991, 958, -1460, 1522, 1628,
];

/// `1441 = 2^{32} / 128 mod 3329` (since `inv_ntt` scales by `128^{-1} mod q` and enters Montgomery form `R^2 / 128 mod q`,
/// wait: `inv_ntt` outputs `f * R` so `f_hat * g_hat * R^{-1}`? Let's verify exact scaling in unit tests!).
const F_INV_NTT: i16 = 1441;

#[derive(Clone)]
pub(crate) struct Poly {
    pub(crate) coeffs: [i16; N],
}

impl Default for Poly {
    fn default() -> Self {
        Self { coeffs: [0i16; N] }
    }
}

impl Drop for Poly {
    fn drop(&mut self) {
        zeroize_i16(&mut self.coeffs);
    }
}

impl Poly {
    #[inline]
    pub(crate) fn fqmul(a: i16, b: i16) -> i16 {
        montgomery_reduce((a as i32) * (b as i32))
    }

    /// FIPS 203 Algorithm 9 (`NTT`).
    /// Converts `self` in-place to NTT representation.
    pub(crate) fn ntt(&mut self) {
        let mut k = 1usize;
        let mut len = 128usize;
        while len >= 2 {
            let mut start = 0usize;
            while start < N {
                let zeta = ZETAS_MONT[k];
                k += 1;
                for j in start..(start + len) {
                    let t = Self::fqmul(zeta, self.coeffs[j + len]);
                    self.coeffs[j + len] = self.coeffs[j] - t;
                    self.coeffs[j] += t;
                }
                start += 2 * len;
            }
            len >>= 1;
        }
        self.reduce();
    }

    /// FIPS 203 Algorithm 10 (`NTT^{-1}`).
    /// Converts `self` from NTT representation back to standard coefficient domain,
    /// leaving outputs multiplied by `R = 2^16 mod q`? Wait:
    /// Notice Kyber's `invntt` multiplies by `F_INV_NTT = 1441 = R^2 / 128 mod q`,
    /// which puts the result in Montgomery form (`* R mod q`)!
    /// To recover plain `[0, q)` coefficients, multiply by `1` via `montgomery_reduce(x as i32)` or `fqmul(x, 1)`.
    pub(crate) fn inv_ntt_to_mont(&mut self) {
        let mut k = 127usize;
        let mut len = 2usize;
        while len <= 128 {
            let mut start = 0usize;
            while start < N {
                let zeta = ZETAS_MONT[k];
                k = k.wrapping_sub(1);
                for j in start..(start + len) {
                    let t = self.coeffs[j];
                    self.coeffs[j] = barrett_reduce(t + self.coeffs[j + len]);
                    self.coeffs[j + len] = self.coeffs[j + len] - t;
                    self.coeffs[j + len] = Self::fqmul(zeta, self.coeffs[j + len]);
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        for c in &mut self.coeffs {
            *c = Self::fqmul(*c, F_INV_NTT);
        }
    }

    /// `inv_ntt` returning canonical `[0, q)` values directly.
    #[cfg(test)]
    pub(crate) fn inv_ntt(&mut self) {
        self.inv_ntt_to_mont();
        for c in &mut self.coeffs {
            *c = crate::field::canonical(montgomery_reduce(*c as i32)) as i16;
        }
    }

    /// Convert coefficients from standard domain to Montgomery domain (`c * R mod q`).
    /// `R^2 mod q = 1353`.
    #[inline]
    pub(crate) fn to_mont(&mut self) {
        const R2_MOD_Q: i16 = 1353;
        for c in &mut self.coeffs {
            *c = Self::fqmul(*c, R2_MOD_Q);
        }
    }

    #[inline]
    pub(crate) fn reduce(&mut self) {
        for c in &mut self.coeffs {
            *c = barrett_reduce(*c);
        }
    }

    #[inline]
    pub(crate) fn add_assign(&mut self, rhs: &Self) {
        for i in 0..N {
            self.coeffs[i] += rhs.coeffs[i];
        }
    }

    #[inline]
    pub(crate) fn sub_assign(&mut self, rhs: &Self) {
        for i in 0..N {
            self.coeffs[i] -= rhs.coeffs[i];
        }
    }

    /// FIPS 203 Algorithms 11 & 12 (`MultiplyNTTs` & `BaseCaseMultiply`).
    /// Given `a_hat` and `b_hat` in standard NTT domain (NOT Montgomery-scaled,
    /// wait: `fqmul` divides by `R`!), so `basemul(a, b)` outputs `a * b * R^{-1} mod q`!
    /// Therefore, when `a_hat` and `b_hat` are in standard NTT domain, `basemul_mont` outputs
    /// `(a_hat * b_hat) * R^{-1}`, and then `inv_ntt_to_mont` multiplies by `R^2 / 128` -> Wait:
    /// `(a * b * R^{-1}) * (R^2 / 128) = a * b * R / 128`, and then `montgomery_reduce` divides by `R` -> `a * b / 128`? NO!
    /// Wait: `128` is cancelled by `inv_ntt_to_mont`'s `F_INV_NTT = R^2 / 128`:
    /// `(a_hat * b_hat * R^{-1}) * (R^2 / 128) / 128?` NO, `inv_ntt_to_mont` divides by `128` internally (Wait: 7 layers of butterfly without dividing by 2 -> multiplies by 128, so multiplying by `1/128` cancels it!).
    /// So `inv_ntt_to_mont` applies `* (1/128) * R^2 / 128?` No, `F_INV_NTT = 1441 = 2^32 / 128 mod 3329 = R^2 * 128^{-1} mod q`.
    /// Wait: `fqmul(x, 1441) = x * (R^2 * 128^{-1}) * R^{-1} = x * 128^{-1} * R mod q`!
    /// And if `x = a_hat * b_hat * R^{-1}` (from `basemul`), then `x * 128^{-1} * R = (a_hat * b_hat) * 128^{-1} mod q` (WITHOUT any extra `R`)!
    /// Let's double check! Standard Kyber does:
    /// 1. `ntt(a)` (coefficients in standard form, NOT multiplied by R; `fqmul(zeta_mont, a)` = `zeta * R * a * R^{-1} = zeta * a`!)
    /// 2. `basemul(a_hat, b_hat)` computes `(a_hat * b_hat) * R^{-1}`!
    /// 3. `poly_frommont` / `poly_tomont` or `invntt_tomont`: `invntt_tomont` multiplies by `1441 = R^2 * 128^{-1}` via `fqmul`, which produces `(a_hat * b_hat * R^{-1}) * (R^2 * 128^{-1}) * R^{-1} = (a_hat * b_hat * 128^{-1})`!
    /// Wait: in Kyber `polyvec_basemul_acc_montgomery`, `t` is accumulated in `R^{-1}` domain, and `invntt_tomont` cancels `R^{-1}` and `128`, yielding standard domain `[0, q)` directly? NO wait: `polyvec_invntt_tomont(r)` followed by `poly_tomsg`? Let's check!
    /// If `a_hat = NTT(a)` (factor 1) and `b_hat = NTT(b)` (factor 1):
    /// `basemul(a_hat, b_hat)` produces `c_hat = a_hat * b_hat * R^{-1}`.
    /// Then `invntt_tomont(c_hat)` runs 7 layers (factor `128`) and multiplies by `1441` via `fqmul` (`* 1441 * R^{-1}`):
    /// Total factor = `R^{-1} * 128 * (R^2 * 128^{-1}) * R^{-1} = 1`!!
    /// THAT'S WHY `invntt_tomont` exists! When applied to `basemul` output (`* R^{-1}`), `invntt_tomont` produces factor `1` (plain non-Montgomery coefficients)!
    /// Whereas when `invntt_tomont` is applied to `NTT(f)` (factor `1`, NOT `* R^{-1}`), it produces `f * R`, which is why `s_hat * e_hat` + `e` works when `e` is multiplied by `R` (`to_mont`), OR if `invntt_tomont` is run on `basemul` output, the result ALREADY has factor `1`!
    pub(crate) fn basemul_acc(a: &[Poly], b: &[Poly]) -> Poly {
        debug_assert_eq!(a.len(), b.len());
        let mut r = Poly::default();
        for p in 0..a.len() {
            Self::basemul_add_into(&mut r, &a[p], &b[p]);
        }
        r.reduce();
        r
    }

    pub(crate) fn basemul_add_into(dst: &mut Poly, a: &Poly, b: &Poly) {
        for i in 0..64 {
            let idx0 = 4 * i;
            let idx1 = 4 * i + 2;
            let zeta = ZETAS_MONT[64 + i];
            Self::basemul_pair_add(
                &mut dst.coeffs[idx0..idx0 + 2],
                &a.coeffs[idx0..idx0 + 2],
                &b.coeffs[idx0..idx0 + 2],
                zeta,
            );
            Self::basemul_pair_add(
                &mut dst.coeffs[idx1..idx1 + 2],
                &a.coeffs[idx1..idx1 + 2],
                &b.coeffs[idx1..idx1 + 2],
                -zeta,
            );
        }
    }

    #[inline(always)]
    fn basemul_pair_add(r: &mut [i16], a: &[i16], b: &[i16], zeta: i16) {
        let mut t = Self::fqmul(a[1], b[1]);
        t = Self::fqmul(t, zeta);
        t += Self::fqmul(a[0], b[0]);
        r[0] += t;
        r[1] += Self::fqmul(a[0], b[1]) + Self::fqmul(a[1], b[0]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::{canonical, Q};

    #[test]
    fn zetas_match_fips203() {
        // Verify ZETAS_MONT[k] == (17^{br_7(k)} * 2^16) mod 3329 (centered).
        fn mod_pow(mut base: u64, mut exp: u32, m: u64) -> u64 {
            let mut res = 1u64;
            base %= m;
            while exp > 0 {
                if exp & 1 == 1 {
                    res = (res * base) % m;
                }
                base = (base * base) % m;
                exp >>= 1;
            }
            res
        }
        for k in 0..128u32 {
            let br = (k as u8).reverse_bits() >> 1;
            let z = mod_pow(17, br as u32, Q as u64);
            let zm = (z * 65536) % (Q as u64);
            let got = canonical(ZETAS_MONT[k as usize]) as u64;
            assert_eq!(got, zm, "k={k}");
        }
    }

    #[test]
    fn ntt_roundtrip_and_schoolbook_mul() {
        // Deterministic pseudo-random polynomials
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut next_coeff = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((seed >> 32) % (Q as u64)) as i16
        };

        for _ in 0..50 {
            let mut a = Poly::default();
            let mut b = Poly::default();
            for i in 0..N {
                a.coeffs[i] = next_coeff();
                b.coeffs[i] = next_coeff();
            }

            // Schoolbook mod (X^256 + 1, Q)
            let mut expected = [0i32; N];
            for i in 0..N {
                for j in 0..N {
                    let prod = (a.coeffs[i] as i32) * (b.coeffs[j] as i32);
                    if i + j < N {
                        expected[i + j] += prod;
                    } else {
                        expected[i + j - N] -= prod;
                    }
                }
            }

            let mut a_ntt = a.clone();
            a_ntt.ntt();
            // Roundtrip check: ntt -> inv_ntt (divide by R after inv_ntt_to_mont)
            let mut rt = a_ntt.clone();
            rt.inv_ntt();
            for i in 0..N {
                assert_eq!(canonical(rt.coeffs[i]), a.coeffs[i] as u16);
            }

            let mut b_ntt = b.clone();
            b_ntt.ntt();
            let mut c = Poly::basemul_acc(&[a_ntt], &[b_ntt]);
            c.inv_ntt_to_mont();
            for i in 0..N {
                let got = canonical(c.coeffs[i]);
                let want = expected[i].rem_euclid(Q as i32) as u16;
                assert_eq!(got, want, "coeff {i}");
            }
        }
    }
}
