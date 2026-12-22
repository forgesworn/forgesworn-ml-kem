//! FIPS 203 Algorithms 13–18 (`K-PKE` and `ML-KEM`) parameterised by `(K, ETA1, ETA2, DU, DV)`.

use crate::encode::{
    byte_decode_12_checked, byte_decode_12_unchecked, byte_encode_12, compress_u, compress_v,
    decompress_u, decompress_v, poly_from_msg, poly_to_msg, sample_cbd, sample_ntt,
};
use crate::field::{ct_eq, ct_select_32, zeroize};
use crate::keccak::{sha3_256, sha3_512, shake256_32};
use crate::ntt::Poly;
use crate::Error;

/// Internal `K-PKE.KeyGen(d)` (FIPS 203 Algorithm 13).
/// `ek_out` length must be `384 * K + 32`; `dk_pke_out` length must be `384 * K`.
pub(crate) fn kpke_keygen<const K: usize>(
    d: &[u8; 32],
    eta1: u32,
    ek_out: &mut [u8],
    dk_pke_out: &mut [u8],
) {
    debug_assert_eq!(ek_out.len(), 384 * K + 32);
    debug_assert_eq!(dk_pke_out.len(), 384 * K);

    let mut g_out = sha3_512(&[d, &[K as u8]]);
    let mut rho = [0u8; 32];
    let mut sigma = [0u8; 32];
    rho.copy_from_slice(&g_out[..32]);
    sigma.copy_from_slice(&g_out[32..64]);
    zeroize(&mut g_out);

    let mut s_hat: [Poly; K] = core::array::from_fn(|_| Poly::default());
    let mut e_hat: [Poly; K] = core::array::from_fn(|_| Poly::default());
    let mut nonce = 0u8;
    for i in 0..K {
        s_hat[i] = sample_cbd(&sigma, nonce, eta1);
        s_hat[i].ntt();
        nonce += 1;
    }
    for i in 0..K {
        e_hat[i] = sample_cbd(&sigma, nonce, eta1);
        e_hat[i].ntt();
        nonce += 1;
    }
    zeroize(&mut sigma);

    let mut t_hat: [Poly; K] = core::array::from_fn(|_| Poly::default());
    for i in 0..K {
        let mut row: [Poly; K] = core::array::from_fn(|j| sample_ntt(&rho, j as u8, i as u8));
        let mut acc = Poly::basemul_acc(&row, &s_hat);
        // `basemul_acc` outputs Montgomery `* R^{-1}`; bring `acc` back to standard NTT domain by
        // wait: `basemul(a_hat, s_hat)` is `a_hat * s_hat * R^{-1}`.
        // In Kyber/FIPS 203 `t_hat = A_hat * s_hat + e_hat`:
        // We convert `acc` to standard domain via `to_mont` (which multiplies by `R^2 mod q * R^{-1} = R`, cancelling `R^{-1}`!)
        acc.to_mont();
        acc.add_assign(&e_hat[i]);
        acc.reduce();
        t_hat[i] = acc;
        for p in &mut row {
            let _ = p;
        }
    }

    for i in 0..K {
        let ek_chunk: &mut [u8; 384] = (&mut ek_out[384 * i..384 * (i + 1)]).try_into().unwrap();
        byte_encode_12(&t_hat[i], ek_chunk);
        let dk_chunk: &mut [u8; 384] = (&mut dk_pke_out[384 * i..384 * (i + 1)])
            .try_into()
            .unwrap();
        byte_encode_12(&s_hat[i], dk_chunk);
    }
    ek_out[384 * K..].copy_from_slice(&rho);
}

/// Internal `K-PKE.Encrypt(ek_pke, m, r)` (FIPS 203 Algorithm 14).
/// Assumes `ek` was already validated via `check_ek` (or checked during decode).
pub(crate) fn kpke_encrypt<const K: usize>(
    ek: &[u8],
    m: &[u8; 32],
    r: &[u8; 32],
    eta1: u32,
    eta2: u32,
    du: u32,
    dv: u32,
    ct_out: &mut [u8],
) -> Result<(), Error> {
    if ek.len() != 384 * K + 32 {
        return Err(Error::InvalidLength);
    }
    let u_poly_bytes = 32 * (du as usize);
    let v_poly_bytes = 32 * (dv as usize);
    debug_assert_eq!(ct_out.len(), K * u_poly_bytes + v_poly_bytes);

    let mut t_hat: [Poly; K] = core::array::from_fn(|_| Poly::default());
    for i in 0..K {
        let chunk: &[u8; 384] = ek[384 * i..384 * (i + 1)].try_into().unwrap();
        if !byte_decode_12_checked(chunk, &mut t_hat[i]) {
            return Err(Error::InvalidEncapsulationKey);
        }
    }
    let rho: &[u8; 32] = ek[384 * K..].try_into().unwrap();

    let mut y_hat: [Poly; K] = core::array::from_fn(|_| Poly::default());
    let mut e1: [Poly; K] = core::array::from_fn(|_| Poly::default());
    let mut nonce = 0u8;
    for i in 0..K {
        y_hat[i] = sample_cbd(r, nonce, eta1);
        y_hat[i].ntt();
        nonce += 1;
    }
    for i in 0..K {
        e1[i] = sample_cbd(r, nonce, eta2);
        nonce += 1;
    }
    let e2 = sample_cbd(r, nonce, eta2);

    // u = NTT^{-1}(A_hat^T * y_hat) + e1
    for i in 0..K {
        let col: [Poly; K] = core::array::from_fn(|j| sample_ntt(rho, i as u8, j as u8));
        let mut u_i = Poly::basemul_acc(&col, &y_hat);
        u_i.inv_ntt_to_mont();
        u_i.add_assign(&e1[i]);
        u_i.reduce();
        compress_u(
            &u_i,
            du,
            &mut ct_out[i * u_poly_bytes..(i + 1) * u_poly_bytes],
        );
    }

    // v = NTT^{-1}(t_hat^T * y_hat) + e2 + Decompress_1(m)
    let mut v = Poly::basemul_acc(&t_hat, &y_hat);
    v.inv_ntt_to_mont();
    v.add_assign(&e2);
    let mu = poly_from_msg(m);
    v.add_assign(&mu);
    v.reduce();
    compress_v(&v, dv, &mut ct_out[K * u_poly_bytes..]);
    Ok(())
}

/// Internal `K-PKE.Decrypt(dk_pke, c)` (FIPS 203 Algorithm 15).
pub(crate) fn kpke_decrypt<const K: usize>(dk_pke: &[u8], ct: &[u8], du: u32, dv: u32) -> [u8; 32] {
    let u_poly_bytes = 32 * (du as usize);
    let v_poly_bytes = 32 * (dv as usize);
    debug_assert_eq!(dk_pke.len(), 384 * K);
    debug_assert_eq!(ct.len(), K * u_poly_bytes + v_poly_bytes);

    let mut u_hat: [Poly; K] = core::array::from_fn(|i| {
        let mut p = decompress_u(&ct[i * u_poly_bytes..(i + 1) * u_poly_bytes], du);
        p.ntt();
        p
    });
    let v = decompress_v(&ct[K * u_poly_bytes..], dv);

    let mut s_hat: [Poly; K] = core::array::from_fn(|_| Poly::default());
    for i in 0..K {
        let chunk: &[u8; 384] = dk_pke[384 * i..384 * (i + 1)].try_into().unwrap();
        byte_decode_12_unchecked(chunk, &mut s_hat[i]);
    }

    let mut w = Poly::basemul_acc(&s_hat, &u_hat);
    w.inv_ntt_to_mont();
    let mut diff = v;
    diff.sub_assign(&w);
    diff.reduce();
    let msg = poly_to_msg(&diff);

    // Silence unused mut warning if any
    let _ = &mut u_hat;
    msg
}

/// FIPS 203 Section 7.2 encapsulation key validation (`ByteDecode_12` modulus check).
pub(crate) fn validate_ek<const K: usize>(ek: &[u8]) -> Result<(), Error> {
    if ek.len() != 384 * K + 32 {
        return Err(Error::InvalidLength);
    }
    let mut tmp = Poly::default();
    let mut ok = true;
    for i in 0..K {
        let chunk: &[u8; 384] = ek[384 * i..384 * (i + 1)].try_into().unwrap();
        ok &= byte_decode_12_checked(chunk, &mut tmp);
    }
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidEncapsulationKey)
    }
}

/// FIPS 203 Algorithm 16 (`ML-KEM.KeyGen_internal(d, z)`).
pub(crate) fn mlkem_keygen_internal<const K: usize>(
    d: &[u8; 32],
    z: &[u8; 32],
    eta1: u32,
    ek_out: &mut [u8],
    dk_out: &mut [u8],
) {
    let ek_len = 384 * K + 32;
    let dk_pke_len = 384 * K;
    debug_assert_eq!(ek_out.len(), ek_len);
    debug_assert_eq!(dk_out.len(), dk_pke_len + ek_len + 32 + 32);

    let (dk_pke, rest) = dk_out.split_at_mut(dk_pke_len);
    kpke_keygen::<K>(d, eta1, ek_out, dk_pke);

    let h = sha3_256(&[ek_out]);
    rest[..ek_len].copy_from_slice(ek_out);
    rest[ek_len..ek_len + 32].copy_from_slice(&h);
    rest[ek_len + 32..].copy_from_slice(z);
}

/// FIPS 203 Algorithm 17 (`ML-KEM.Encaps_internal(ek, m)`).
pub(crate) fn mlkem_encaps_internal<const K: usize>(
    ek: &[u8],
    m: &[u8; 32],
    eta1: u32,
    eta2: u32,
    du: u32,
    dv: u32,
    ct_out: &mut [u8],
) -> Result<[u8; 32], Error> {
    validate_ek::<K>(ek)?;
    let h = sha3_256(&[ek]);
    let mut g_out = sha3_512(&[m, &h]);
    let mut k_ss = [0u8; 32];
    let mut r = [0u8; 32];
    k_ss.copy_from_slice(&g_out[..32]);
    r.copy_from_slice(&g_out[32..64]);
    zeroize(&mut g_out);

    let res = kpke_encrypt::<K>(ek, m, &r, eta1, eta2, du, dv, ct_out);
    zeroize(&mut r);
    res?;
    Ok(k_ss)
}

/// FIPS 203 Section 7.3 decapsulation key validation (`H(ek) == dk_h` and `check_ek(ek)`).
pub(crate) fn validate_dk<const K: usize>(dk: &[u8]) -> Result<(), Error> {
    let ek_len = 384 * K + 32;
    let dk_pke_len = 384 * K;
    if dk.len() != dk_pke_len + ek_len + 32 + 32 {
        return Err(Error::InvalidLength);
    }
    let ek_pke = &dk[dk_pke_len..dk_pke_len + ek_len];
    validate_ek::<K>(ek_pke).map_err(|_| Error::InvalidDecapsulationKey)?;
    let expected_h = &dk[dk_pke_len + ek_len..dk_pke_len + ek_len + 32];
    let actual_h = sha3_256(&[ek_pke]);
    if !ct_eq(expected_h, &actual_h) {
        return Err(Error::InvalidDecapsulationKey);
    }
    Ok(())
}

/// FIPS 203 Algorithm 18 (`ML-KEM.Decaps_internal(dk, c)`).
pub(crate) fn mlkem_decaps_internal<const K: usize, const CT_LEN: usize>(
    dk: &[u8],
    ct: &[u8],
    eta1: u32,
    eta2: u32,
    du: u32,
    dv: u32,
) -> Result<[u8; 32], Error> {
    if ct.len() != CT_LEN {
        return Err(Error::InvalidLength);
    }
    validate_dk::<K>(dk)?;

    let dk_pke_len = 384 * K;
    let ek_len = 384 * K + 32;
    let dk_pke = &dk[..dk_pke_len];
    let ek_pke = &dk[dk_pke_len..dk_pke_len + ek_len];
    let h = &dk[dk_pke_len + ek_len..dk_pke_len + ek_len + 32];
    let z = &dk[dk_pke_len + ek_len + 32..];

    let mut m_prime = kpke_decrypt::<K>(dk_pke, ct, du, dv);
    let mut g_out = sha3_512(&[&m_prime, h]);
    let mut k_prime = [0u8; 32];
    let mut r_prime = [0u8; 32];
    k_prime.copy_from_slice(&g_out[..32]);
    r_prime.copy_from_slice(&g_out[32..64]);
    zeroize(&mut g_out);

    let mut k_bar = shake256_32(&[z, ct]);

    let mut ct_prime = [0u8; CT_LEN];
    let enc_res = kpke_encrypt::<K>(
        ek_pke,
        &m_prime,
        &r_prime,
        eta1,
        eta2,
        du,
        dv,
        &mut ct_prime,
    );
    zeroize(&mut m_prime);
    zeroize(&mut r_prime);
    enc_res?;

    let match_flag = u8::from(ct_eq(ct, &ct_prime));
    zeroize(&mut ct_prime);
    let out = ct_select_32(match_flag, &k_prime, &k_bar);
    zeroize(&mut k_prime);
    zeroize(&mut k_bar);
    Ok(out)
}
