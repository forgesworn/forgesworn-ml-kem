//! Self-contained Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, and SHAKE256
//! (FIPS 202), with explicit zeroisation of state on drop.

use crate::field::zeroize;

const ROUNDS: usize = 24;

const RC: [u64; ROUNDS] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

const PI: [usize; 25] = [
    0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
];

#[inline]
pub(crate) fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &RC {
        let c0 = state[0] ^ state[5] ^ state[10] ^ state[15] ^ state[20];
        let c1 = state[1] ^ state[6] ^ state[11] ^ state[16] ^ state[21];
        let c2 = state[2] ^ state[7] ^ state[12] ^ state[17] ^ state[22];
        let c3 = state[3] ^ state[8] ^ state[13] ^ state[18] ^ state[23];
        let c4 = state[4] ^ state[9] ^ state[14] ^ state[19] ^ state[24];

        let d0 = c4 ^ c1.rotate_left(1);
        let d1 = c0 ^ c2.rotate_left(1);
        let d2 = c1 ^ c3.rotate_left(1);
        let d3 = c2 ^ c4.rotate_left(1);
        let d4 = c3 ^ c0.rotate_left(1);

        let mut b = [0u64; 25];
        for y in 0..5 {
            let base = y * 5;
            state[base] ^= d0;
            state[base + 1] ^= d1;
            state[base + 2] ^= d2;
            state[base + 3] ^= d3;
            state[base + 4] ^= d4;
        }

        for i in 0..25 {
            b[PI[i]] = state[i].rotate_left(RHO[i]);
        }

        for y in 0..5 {
            let base = y * 5;
            let b0 = b[base];
            let b1 = b[base + 1];
            let b2 = b[base + 2];
            let b3 = b[base + 3];
            let b4 = b[base + 4];
            state[base] = b0 ^ ((!b1) & b2);
            state[base + 1] = b1 ^ ((!b2) & b3);
            state[base + 2] = b2 ^ ((!b3) & b4);
            state[base + 3] = b3 ^ ((!b4) & b0);
            state[base + 4] = b4 ^ ((!b0) & b1);
        }

        state[0] ^= rc;
    }
}

#[derive(Clone)]
struct Sponge<const RATE: usize, const DELIM: u8> {
    state: [u64; 25],
    buf: [u8; RATE],
    pos: usize,
    squeezed: bool,
}

impl<const RATE: usize, const DELIM: u8> Drop for Sponge<RATE, DELIM> {
    fn drop(&mut self) {
        for word in &mut self.state {
            unsafe { core::ptr::write_volatile(word, 0) };
        }
        zeroize(&mut self.buf);
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

impl<const RATE: usize, const DELIM: u8> Sponge<RATE, DELIM> {
    #[inline]
    fn new() -> Self {
        Self {
            state: [0u64; 25],
            buf: [0u8; RATE],
            pos: 0,
            squeezed: false,
        }
    }

    #[inline]
    fn xor_block(&mut self, block: &[u8]) {
        let words = RATE / 8;
        for i in 0..words {
            let off = i * 8;
            let w = u64::from_le_bytes([
                block[off],
                block[off + 1],
                block[off + 2],
                block[off + 3],
                block[off + 4],
                block[off + 5],
                block[off + 6],
                block[off + 7],
            ]);
            self.state[i] ^= w;
        }
        keccak_f1600(&mut self.state);
    }

    fn absorb(&mut self, mut input: &[u8]) {
        debug_assert!(!self.squeezed);
        if self.pos > 0 {
            let take = core::cmp::min(RATE - self.pos, input.len());
            self.buf[self.pos..self.pos + take].copy_from_slice(&input[..take]);
            self.pos += take;
            input = &input[take..];
            if self.pos == RATE {
                let block = self.buf;
                self.xor_block(&block);
                self.pos = 0;
            }
        }
        while input.len() >= RATE {
            self.xor_block(&input[..RATE]);
            input = &input[RATE..];
        }
        if !input.is_empty() {
            self.buf[..input.len()].copy_from_slice(input);
            self.pos = input.len();
        }
    }

    fn finalize_to_squeeze(&mut self) {
        if self.squeezed {
            return;
        }
        for b in &mut self.buf[self.pos..RATE] {
            *b = 0;
        }
        self.buf[self.pos] ^= DELIM;
        self.buf[RATE - 1] ^= 0x80;
        let block = self.buf;
        self.xor_block(&block);
        self.pos = 0;
        self.squeezed = true;
    }

    fn squeeze(&mut self, mut out: &mut [u8]) {
        if !self.squeezed {
            self.finalize_to_squeeze();
        }
        let words = RATE / 8;
        while !out.is_empty() {
            if self.pos == 0 {
                for i in 0..words {
                    let bytes = self.state[i].to_le_bytes();
                    self.buf[i * 8..i * 8 + 8].copy_from_slice(&bytes);
                }
            }
            let avail = RATE - self.pos;
            let take = core::cmp::min(avail, out.len());
            out[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            out = &mut out[take..];
            if self.pos == RATE {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
    }
}

/// SHA3-256 (FIPS 202), `H` in FIPS 203.
pub(crate) fn sha3_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut s = Sponge::<136, 0x06>::new();
    for p in parts {
        s.absorb(p);
    }
    let mut out = [0u8; 32];
    s.squeeze(&mut out);
    out
}

/// SHA3-512 (FIPS 202), `G` in FIPS 203.
pub(crate) fn sha3_512(parts: &[&[u8]]) -> [u8; 64] {
    let mut s = Sponge::<72, 0x06>::new();
    for p in parts {
        s.absorb(p);
    }
    let mut out = [0u8; 64];
    s.squeeze(&mut out);
    out
}

/// Streaming SHAKE128 (FIPS 202), `XOF` in FIPS 203.
pub(crate) struct Shake128 {
    inner: Sponge<168, 0x1f>,
}

impl Shake128 {
    pub(crate) fn new() -> Self {
        Self {
            inner: Sponge::new(),
        }
    }

    pub(crate) fn absorb(&mut self, data: &[u8]) {
        self.inner.absorb(data);
    }

    pub(crate) fn squeeze(&mut self, out: &mut [u8]) {
        self.inner.squeeze(out);
    }
}

/// Streaming SHAKE256 (FIPS 202), `PRF` / `J` in FIPS 203.
pub(crate) struct Shake256 {
    inner: Sponge<136, 0x1f>,
}

impl Shake256 {
    pub(crate) fn new() -> Self {
        Self {
            inner: Sponge::new(),
        }
    }

    pub(crate) fn absorb(&mut self, data: &[u8]) {
        self.inner.absorb(data);
    }

    pub(crate) fn squeeze(&mut self, out: &mut [u8]) {
        self.inner.squeeze(out);
    }
}

/// `J(z || ct)` = SHAKE256(z || ct, 32).
pub(crate) fn shake256_32(parts: &[&[u8]]) -> [u8; 32] {
    let mut xof = Shake256::new();
    for p in parts {
        xof.absorb(p);
    }
    let mut out = [0u8; 32];
    xof.squeeze(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fips202_sha3_256_vectors() {
        assert_eq!(
            sha3_256(&[]),
            [
                0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66, 0x51, 0xc1, 0x47, 0x56, 0xa0, 0x61,
                0xd6, 0x62, 0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa, 0x82, 0xd8, 0x0a, 0x4b,
                0x80, 0xf8, 0x43, 0x4a,
            ]
        );
        assert_eq!(
            sha3_256(&[b"abc"]),
            [
                0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2, 0x04, 0x5c, 0x17, 0x2d, 0x6b, 0xd3,
                0x90, 0xbd, 0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d, 0x52, 0x5b, 0x46, 0xbf, 0xe2, 0x45,
                0x11, 0x43, 0x15, 0x32,
            ]
        );
    }

    #[test]
    fn fips202_sha3_512_vectors() {
        assert_eq!(
            sha3_512(&[]),
            [
                0xa6, 0x9f, 0x73, 0xcc, 0xa2, 0x3a, 0x9a, 0xc5, 0xc8, 0xb5, 0x67, 0xdc, 0x18, 0x5a,
                0x75, 0x6e, 0x97, 0xc9, 0x82, 0x16, 0x4f, 0xe2, 0x58, 0x59, 0xe0, 0xd1, 0xdc, 0xc1,
                0x47, 0x5c, 0x80, 0xa6, 0x15, 0xb2, 0x12, 0x3a, 0xf1, 0xf5, 0xf9, 0x4c, 0x11, 0xe3,
                0xe9, 0x40, 0x2c, 0x3a, 0xc5, 0x58, 0xf5, 0x00, 0x19, 0x9d, 0x95, 0xb6, 0xd3, 0xe3,
                0x01, 0x75, 0x85, 0x86, 0x28, 0x1d, 0xcd, 0x26,
            ]
        );
    }

    #[test]
    fn fips202_shake_vectors() {
        let mut s128 = Shake128::new();
        let mut out128 = [0u8; 32];
        s128.squeeze(&mut out128);
        assert_eq!(
            out128,
            [
                0x7f, 0x9c, 0x2b, 0xa4, 0xe8, 0x8f, 0x82, 0x7d, 0x61, 0x60, 0x45, 0x50, 0x76, 0x05,
                0x85, 0x3e, 0xd7, 0x3b, 0x80, 0x93, 0xf6, 0xef, 0xbc, 0x88, 0xeb, 0x1a, 0x6e, 0xac,
                0xfa, 0x66, 0xef, 0x26,
            ]
        );

        let mut s256 = Shake256::new();
        s256.absorb(b"abc");
        let mut out256 = [0u8; 32];
        s256.squeeze(&mut out256);
        assert_eq!(
            out256,
            [
                0x48, 0x33, 0x66, 0x60, 0x13, 0x60, 0xa8, 0x77, 0x1c, 0x68, 0x63, 0x08, 0x0c, 0xc4,
                0x11, 0x4d, 0x8d, 0xb4, 0x45, 0x30, 0xf8, 0xf1, 0xe1, 0xee, 0x4f, 0x94, 0xea, 0x37,
                0xe7, 0x8b, 0x57, 0x39,
            ]
        );

        // Streaming >168 bytes matches single-shot absorb.
        let data = [0x5au8; 400];
        let mut single = Shake128::new();
        single.absorb(&data);
        let mut a = [0u8; 200];
        single.squeeze(&mut a);

        let mut chunked = Shake128::new();
        chunked.absorb(&data[..100]);
        chunked.absorb(&data[100..275]);
        chunked.absorb(&data[275..]);
        let mut b = [0u8; 200];
        chunked.squeeze(&mut b[..70]);
        chunked.squeeze(&mut b[70..]);
        assert_eq!(a, b);
    }
}
