# forgesworn-ml-kem

ML-KEM (FIPS 203) for ML-KEM-512, ML-KEM-768 and ML-KEM-1024 in `#![no_std]` Rust with zero dependencies and zero heap allocation, alongside a 17 KiB standalone WASM build, a constant-time pure TypeScript fallback, and a hand-written C ABI + JNI + Swift header (`ffi/`).

Working name; not published.

## Interfaces

- **Core Rust crate (`src/`)**: `#![no_std]`, zero dependencies, fixed stack buffers, constant-time Montgomery/Barrett field arithmetic and multiply-shift `Compress_d`, volatile stack secret erasure, and strict §7.2/§7.3 key validation.
- **Native FFI (`ffi/`)**: C header (`ffi/include/forgesworn_ml_kem.h`), Apple modulemap (`ffi/include/module.modulemap`), and zero-dependency raw-pointer JNI entry points for `dev.forgesworn.kithmoot.crypto.NativeMlKem768` (`scripts/build-host.sh`, `scripts/build-android.sh` with 16 KiB ELF page alignment).
- **WASM (`wasm/`) + TypeScript (`js/`)**: 17,103-byte `#![no_std]` `wasm32-unknown-unknown` binary embedded into a zero-dependency ESM TypeScript module with automatic fallback to pure TypeScript (`src/ml-kem-768-pure.ts`) under strict non-WASM CSPs.

## Conformance

Verified on 22 December 2026 on Apple Silicon (M4):

- **NIST ACVP-Server `v1.1.0.44` (`ML-KEM-keyGen-FIPS203`, `ML-KEM-encapDecap-FIPS203`)**: 180 AFT/encap/decap cases and 60 `encapsulationKeyCheck` / `decapsulationKeyCheck` cases pass across ML-KEM-512, ML-KEM-768 and ML-KEM-1024.
- **3-way differential (`conformance/`)**: 300 parameter-set x random-seed trials plus mutated-ciphertext implicit rejection and non-canonical `ek` rejection match RustCrypto `ml-kem 0.3.2` and `libcrux-ml-kem 0.0.13` byte-for-byte.
- **WASM and pure TypeScript**: match all NIST ACVP ML-KEM-768 cases and random roundtrips byte-for-byte.

## Licence

MIT OR Apache-2.0, at your option. See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
