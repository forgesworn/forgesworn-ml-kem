//! ML-KEM (FIPS 203) in `#![no_std]` Rust with zero dependencies and zero heap allocation.
//!
//! Implements ML-KEM-512, ML-KEM-768, and ML-KEM-1024 deterministic internal and
//! caller-seeded interfaces matching FIPS 203 Algorithms 16–18.

#![no_std]
#![forbid(missing_docs)]

mod encode;
mod field;
mod keccak;
mod kem;
mod ntt;

/// Errors returned on malformed keys or ciphertexts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Input slice length does not match the parameter set.
    InvalidLength,
    /// Encapsulation key contains a coefficient `>= 3329` (FIPS 203 §7.2).
    InvalidEncapsulationKey,
    /// Decapsulation key failed `H(ek) == dk_h` or `ek` validation (FIPS 203 §7.3).
    InvalidDecapsulationKey,
}

macro_rules! define_parameter_set {
    (
        mod_name: $mod_name:ident,
        doc_name: $doc_name:literal,
        k: $k:expr,
        eta1: $eta1:expr,
        eta2: $eta2:expr,
        du: $du:expr,
        dv: $dv:expr,
        ek_len: $ek_len:expr,
        dk_len: $dk_len:expr,
        ct_len: $ct_len:expr
    ) => {
        #[doc = concat!($doc_name, " (FIPS 203).")]
        pub mod $mod_name {
            use crate::field::zeroize;
            use crate::kem::{
                mlkem_decaps_internal, mlkem_encaps_internal, mlkem_keygen_internal, validate_dk,
                validate_ek,
            };
            use crate::Error;

            /// Encapsulation key length in bytes.
            pub const EK_LEN: usize = $ek_len;
            /// Decapsulation key length in bytes.
            pub const DK_LEN: usize = $dk_len;
            /// Ciphertext length in bytes.
            pub const CT_LEN: usize = $ct_len;
            /// Shared secret length in bytes.
            pub const SS_LEN: usize = 32;
            /// Seed length (`d` or `z` or `m`) in bytes.
            pub const SEED_LEN: usize = 32;

            /// Validate an encapsulation key (FIPS 203 §7.2).
            pub fn check_ek(ek: &[u8]) -> Result<(), Error> {
                validate_ek::<$k>(ek)
            }

            /// Validate a decapsulation key (FIPS 203 §7.3).
            pub fn check_dk(dk: &[u8]) -> Result<(), Error> {
                validate_dk::<$k>(dk)
            }

            /// Generate a keypair from caller-supplied 32-byte random seeds `d` and `z`
            /// (FIPS 203 Algorithm 16, `ML-KEM.KeyGen_internal`).
            pub fn keygen_from_seed(d: &[u8; 32], z: &[u8; 32]) -> ([u8; EK_LEN], [u8; DK_LEN]) {
                let mut ek = [0u8; EK_LEN];
                let mut dk = [0u8; DK_LEN];
                mlkem_keygen_internal::<$k>(d, z, $eta1, &mut ek, &mut dk);
                (ek, dk)
            }

            /// Generate a keypair into caller-provided buffers (zero extra stack copy).
            pub fn keygen_into(
                d: &[u8; 32],
                z: &[u8; 32],
                ek_out: &mut [u8; EK_LEN],
                dk_out: &mut [u8; DK_LEN],
            ) {
                mlkem_keygen_internal::<$k>(d, z, $eta1, ek_out, dk_out);
            }

            /// Encapsulate deterministically using caller-supplied 32-byte randomness `m`
            /// (FIPS 203 Algorithm 17, `ML-KEM.Encaps_internal`).
            pub fn encaps_deterministic(
                ek: &[u8],
                m: &[u8; 32],
            ) -> Result<([u8; CT_LEN], [u8; SS_LEN]), Error> {
                let mut ct = [0u8; CT_LEN];
                let ss = mlkem_encaps_internal::<$k>(ek, m, $eta1, $eta2, $du, $dv, &mut ct)?;
                Ok((ct, ss))
            }

            /// Encapsulate into caller-provided output buffers.
            pub fn encaps_into(
                ek: &[u8],
                m: &[u8; 32],
                ct_out: &mut [u8; CT_LEN],
                ss_out: &mut [u8; SS_LEN],
            ) -> Result<(), Error> {
                let mut ss = mlkem_encaps_internal::<$k>(ek, m, $eta1, $eta2, $du, $dv, ct_out)?;
                ss_out.copy_from_slice(&ss);
                zeroize(&mut ss);
                Ok(())
            }

            /// Decapsulate a ciphertext using a decapsulation key
            /// (FIPS 203 Algorithm 18, `ML-KEM.Decaps_internal`).
            pub fn decaps(dk: &[u8], ct: &[u8]) -> Result<[u8; SS_LEN], Error> {
                mlkem_decaps_internal::<$k, CT_LEN>(dk, ct, $eta1, $eta2, $du, $dv)
            }

            /// Re-derive the decapsulation key from `(d, z)` and decapsulate `ct`,
            /// wiping `dk` immediately afterwards.
            pub fn decaps_from_seed(
                d: &[u8; 32],
                z: &[u8; 32],
                ct: &[u8],
            ) -> Result<[u8; SS_LEN], Error> {
                let mut ek = [0u8; EK_LEN];
                let mut dk = [0u8; DK_LEN];
                mlkem_keygen_internal::<$k>(d, z, $eta1, &mut ek, &mut dk);
                let res = mlkem_decaps_internal::<$k, CT_LEN>(&dk, ct, $eta1, $eta2, $du, $dv);
                zeroize(&mut dk);
                res
            }
        }
    };
}

define_parameter_set! {
    mod_name: ml_kem_512,
    doc_name: "ML-KEM-512",
    k: 2,
    eta1: 3,
    eta2: 2,
    du: 10,
    dv: 4,
    ek_len: 800,
    dk_len: 1632,
    ct_len: 768
}

define_parameter_set! {
    mod_name: ml_kem_768,
    doc_name: "ML-KEM-768",
    k: 3,
    eta1: 2,
    eta2: 2,
    du: 10,
    dv: 4,
    ek_len: 1184,
    dk_len: 2400,
    ct_len: 1088
}

define_parameter_set! {
    mod_name: ml_kem_1024,
    doc_name: "ML-KEM-1024",
    k: 4,
    eta1: 2,
    eta2: 2,
    du: 11,
    dv: 5,
    ek_len: 1568,
    dk_len: 3168,
    ct_len: 1568
}

/// Zeroise a mutable byte slice using volatile writes.
#[inline(never)]
pub fn zeroize_bytes(bytes: &mut [u8]) {
    field::zeroize(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_implicit_rejection_all_sets() {
        let d = [0x11u8; 32];
        let z = [0x22u8; 32];
        let m = [0x33u8; 32];

        // 512
        let (ek, dk) = ml_kem_512::keygen_from_seed(&d, &z);
        assert!(ml_kem_512::check_ek(&ek).is_ok());
        assert!(ml_kem_512::check_dk(&dk).is_ok());
        let (mut ct, ss) = ml_kem_512::encaps_deterministic(&ek, &m).unwrap();
        assert_eq!(ml_kem_512::decaps(&dk, &ct).unwrap(), ss);
        assert_eq!(ml_kem_512::decaps_from_seed(&d, &z, &ct).unwrap(), ss);
        ct[0] ^= 1;
        assert_ne!(ml_kem_512::decaps(&dk, &ct).unwrap(), ss);

        // 768
        let (ek, dk) = ml_kem_768::keygen_from_seed(&d, &z);
        assert!(ml_kem_768::check_ek(&ek).is_ok());
        assert!(ml_kem_768::check_dk(&dk).is_ok());
        let (mut ct, ss) = ml_kem_768::encaps_deterministic(&ek, &m).unwrap();
        assert_eq!(ml_kem_768::decaps(&dk, &ct).unwrap(), ss);
        assert_eq!(ml_kem_768::decaps_from_seed(&d, &z, &ct).unwrap(), ss);
        ct[500] ^= 0x80;
        assert_ne!(ml_kem_768::decaps(&dk, &ct).unwrap(), ss);

        // 1024
        let (ek, dk) = ml_kem_1024::keygen_from_seed(&d, &z);
        assert!(ml_kem_1024::check_ek(&ek).is_ok());
        assert!(ml_kem_1024::check_dk(&dk).is_ok());
        let (mut ct, ss) = ml_kem_1024::encaps_deterministic(&ek, &m).unwrap();
        assert_eq!(ml_kem_1024::decaps(&dk, &ct).unwrap(), ss);
        assert_eq!(ml_kem_1024::decaps_from_seed(&d, &z, &ct).unwrap(), ss);
        ct[1567] ^= 1;
        assert_ne!(ml_kem_1024::decaps(&dk, &ct).unwrap(), ss);
    }
}
