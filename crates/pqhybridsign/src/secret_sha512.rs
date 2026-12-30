// SPDX-License-Identifier: AGPL-3.0-or-later
//! SHA-512 for secret input. It drives the `sha2` compression function
//! directly, so this crate owns the message buffer and the chaining state and
//! can wipe them: the buffer after each block, and the whole state once the
//! digest is written. `compress512` can still leave copies of the block and
//! the state in its own stack frame, which this crate cannot reach.

use sha2::{compress256, compress512, digest::generic_array::GenericArray};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const IV256: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// SHA-256 for secret input, mirroring [`SecretSha512`] over `sha2::compress256`.
/// Wipes the message block after each compression and wipes the entire chaining
/// state on `finalize_into` and on `Drop`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(crate) struct SecretSha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    used: usize,
    len: u64,
}

impl SecretSha256 {
    pub(crate) fn new() -> Self {
        Self {
            state: IV256,
            buffer: [0; 64],
            used: 0,
            len: 0,
        }
    }

    fn compress(&mut self) {
        compress256(
            &mut self.state,
            core::slice::from_ref(GenericArray::from_slice(&self.buffer)),
        );
        self.buffer.zeroize();
        self.used = 0;
    }

    pub(crate) fn update(&mut self, mut input: &[u8]) {
        self.len = self.len.wrapping_add(input.len() as u64);
        while !input.is_empty() {
            let n = core::cmp::min(64 - self.used, input.len());
            self.buffer[self.used..self.used + n].copy_from_slice(&input[..n]);
            self.used += n;
            input = &input[n..];
            if self.used == 64 {
                self.compress();
            }
        }
    }

    /// Writes the 32-byte digest to `out` and wipes the hasher.
    pub(crate) fn finalize_into(&mut self, out: &mut [u8; 32]) {
        let bits = self.len.wrapping_mul(8);
        self.buffer[self.used] = 0x80;
        self.used += 1;
        if self.used > 56 {
            self.compress();
        }
        self.buffer[56..].copy_from_slice(&bits.to_be_bytes());
        self.compress();
        for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state.iter()) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        self.zeroize();
    }
}

/// HMAC-SHA256 (RFC 2104) over [`SecretSha256`]. Both keyed ipad/opad states,
/// the padded key block, and the inner digest are wiped after use and on `Drop`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(crate) struct SecretHmacSha256 {
    inner: SecretSha256,
    outer: SecretSha256,
}

impl SecretHmacSha256 {
    pub(crate) fn new(key: &[u8]) -> Self {
        let mut block = Zeroizing::new([0u8; 64]);
        if key.len() > block.len() {
            let mut h = SecretSha256::new();
            h.update(key);
            let mut digest = Zeroizing::new([0u8; 32]);
            h.finalize_into(&mut digest);
            block[..32].copy_from_slice(&*digest);
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let mut inner = SecretSha256::new();
        let mut outer = SecretSha256::new();
        for b in block.iter_mut() {
            *b ^= 0x36;
        }
        inner.update(&*block);
        for b in block.iter_mut() {
            *b ^= 0x36 ^ 0x5c;
        }
        outer.update(&*block);
        Self { inner, outer }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub(crate) fn finalize_into(&mut self, out: &mut [u8; 32]) {
        let mut inner_digest = Zeroizing::new([0u8; 32]);
        self.inner.finalize_into(&mut inner_digest);
        self.outer.update(&*inner_digest);
        self.outer.finalize_into(out);
    }
}

/// HKDF-SHA256 (RFC 5869) over [`SecretHmacSha256`]. Eliminates the unzeroized
/// `HmacCore` ipad/opad residual left by `hkdf::Hkdf<Sha256>`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(crate) struct SecretHkdfSha256 {
    prk_mac: SecretHmacSha256,
}

impl SecretHkdfSha256 {
    pub(crate) fn extract(salt: Option<&[u8]>, ikm: &[u8]) -> Self {
        let default_salt = [0u8; 32];
        let salt_bytes = match salt {
            Some(s) if !s.is_empty() => s,
            _ => &default_salt[..],
        };
        let mut mac = SecretHmacSha256::new(salt_bytes);
        mac.update(ikm);
        let mut prk = Zeroizing::new([0u8; 32]);
        mac.finalize_into(&mut prk);
        Self {
            prk_mac: SecretHmacSha256::new(&*prk),
        }
    }

    pub(crate) fn expand_multi_info(&self, info_parts: &[&[u8]], okm: &mut [u8]) -> Result<(), ()> {
        if okm.len() > 255 * 32 {
            return Err(());
        }
        let mut prev = Zeroizing::new([0u8; 32]);
        let mut prev_len = 0usize;
        let mut offset = 0usize;
        let mut counter: u8 = 1;
        while offset < okm.len() {
            let mut mac = self.prk_mac.clone();
            if prev_len > 0 {
                mac.update(&prev[..prev_len]);
            }
            for part in info_parts {
                mac.update(part);
            }
            mac.update(&[counter]);
            mac.finalize_into(&mut prev);
            prev_len = 32;
            let take = core::cmp::min(32, okm.len() - offset);
            okm[offset..offset + take].copy_from_slice(&prev[..take]);
            offset += take;
            counter = counter.wrapping_add(1);
        }
        Ok(())
    }

    pub(crate) fn expand(&self, info: &[u8], okm: &mut [u8]) -> Result<(), ()> {
        self.expand_multi_info(&[info], okm)
    }
}

const IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

// `Clone` lets HMAC reuse a keyed state. Every clone is wiped on drop too.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(crate) struct SecretSha512 {
    state: [u64; 8],
    buffer: [u8; 128],
    used: usize,
    len: u128,
}

impl SecretSha512 {
    pub(crate) fn new() -> Self {
        Self {
            state: IV,
            buffer: [0; 128],
            used: 0,
            len: 0,
        }
    }

    fn compress(&mut self) {
        compress512(
            &mut self.state,
            core::slice::from_ref(GenericArray::from_slice(&self.buffer)),
        );
        // Wiped now, not at drop: the hasher lives on, and `finalize_into`
        // pads on the assumption that unused buffer bytes are zero.
        self.buffer.zeroize();
        self.used = 0;
    }

    pub(crate) fn update(&mut self, mut input: &[u8]) {
        self.len = self.len.wrapping_add(input.len() as u128);
        while !input.is_empty() {
            let n = core::cmp::min(128 - self.used, input.len());
            self.buffer[self.used..self.used + n].copy_from_slice(&input[..n]);
            self.used += n;
            input = &input[n..];
            if self.used == 128 {
                self.compress();
            }
        }
    }

    /// Writes the digest to `out` and wipes the hasher. The hasher is then all
    /// zero, not reset to the IV, so it must not be used again.
    pub(crate) fn finalize_into(&mut self, out: &mut [u8; 64]) {
        let bits = self.len.wrapping_mul(8);
        self.buffer[self.used] = 0x80;
        self.used += 1;
        if self.used > 112 {
            self.compress();
        }
        self.buffer[112..].copy_from_slice(&bits.to_be_bytes());
        self.compress();
        for (chunk, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(self.state.iter()) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        // The hasher is borrowed, so its drop may be far off: wipe the
        // chaining state as soon as the digest is out.
        self.zeroize();
    }
}

/// HMAC-SHA512 (RFC 2104) over [`SecretSha512`]. `hmac` 0.12 keeps its
/// keyed ipad and opad states in types that never wipe, so a secret key, such
/// as a chain code or a PBKDF2 password, would stay in memory after use.
/// Here both keyed states, the padded key block and the inner digest are
/// wiped once used.
#[cfg(feature = "mnemonic")]
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(crate) struct SecretHmacSha512 {
    inner: SecretSha512,
    outer: SecretSha512,
}

#[cfg(feature = "mnemonic")]
impl SecretHmacSha512 {
    pub(crate) fn new(key: &[u8]) -> Self {
        let mut block = Zeroizing::new([0u8; 128]);
        if key.len() > block.len() {
            let mut h = SecretSha512::new();
            h.update(key);
            let mut digest = Zeroizing::new([0u8; 64]);
            h.finalize_into(&mut digest);
            block[..64].copy_from_slice(&*digest);
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let mut inner = SecretSha512::new();
        let mut outer = SecretSha512::new();
        for b in block.iter_mut() {
            *b ^= 0x36;
        }
        inner.update(&*block);
        for b in block.iter_mut() {
            *b ^= 0x36 ^ 0x5c;
        }
        outer.update(&*block);
        Self { inner, outer }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Writes the MAC to `out` and wipes both states. As with
    /// [`SecretSha512::finalize_into`], the value must not be used again.
    pub(crate) fn finalize_into(&mut self, out: &mut [u8; 64]) {
        let mut inner_digest = Zeroizing::new([0u8; 64]);
        self.inner.finalize_into(&mut inner_digest);
        self.outer.update(&*inner_digest);
        self.outer.finalize_into(out);
    }
}

/// PBKDF2-HMAC-SHA512 (RFC 8018) for a 64-byte output, one block. `salt` is
/// given in parts so a caller can salt with `"mnemonic" || passphrase`
/// without first copying the passphrase into a joined buffer. Every HMAC
/// state and every intermediate `U` block is wiped.
#[cfg(feature = "mnemonic")]
pub(crate) fn pbkdf2_hmac_sha512(password: &[u8], salt: &[&[u8]], rounds: u32, out: &mut [u8; 64]) {
    let keyed = SecretHmacSha512::new(password);
    let mut u = Zeroizing::new([0u8; 64]);
    let mut mac = keyed.clone();
    for part in salt {
        mac.update(part);
    }
    mac.update(&1u32.to_be_bytes());
    mac.finalize_into(&mut u);
    out.copy_from_slice(&*u);
    for _ in 1..rounds {
        let mut mac = keyed.clone();
        mac.update(&*u);
        mac.finalize_into(&mut u);
        for (o, x) in out.iter_mut().zip(u.iter()) {
            *o ^= x;
        }
    }
}

/// BLAKE2b-256 (RFC 7693, 32-byte unkeyed digest) for secret input.
/// `blake2` 0.10 keeps its internal state and 128-byte block buffer in types
/// that do not implement `Zeroize` or `Drop`. This implementation wipes the
/// block buffer after every compression and wipes the entire state on
/// `finalize_into` and on `Drop`.
#[cfg(feature = "mnemonic")]
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(crate) struct SecretBlake2b256 {
    state: [u64; 8],
    buffer: [u8; 128],
    used: usize,
    t0: u64,
    t1: u64,
}

#[cfg(feature = "mnemonic")]
impl SecretBlake2b256 {
    const SIGMA: [[usize; 16]; 12] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    ];

    pub(crate) fn new() -> Self {
        let mut state = IV;
        // Parameter block word 0: digest_len = 32, key_len = 0, fanout = 1, depth = 1.
        state[0] ^= 0x0101_0020;
        Self {
            state,
            buffer: [0; 128],
            used: 0,
            t0: 0,
            t1: 0,
        }
    }

    #[inline(always)]
    fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(32);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(24);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(63);
    }

    fn compress(&mut self, inc: u64, is_last: bool) {
        let (t0, carry) = self.t0.overflowing_add(inc);
        self.t0 = t0;
        if carry {
            self.t1 = self.t1.wrapping_add(1);
        }
        let mut m = Zeroizing::new([0u64; 16]);
        for (slot, chunk) in m.iter_mut().zip(self.buffer.as_chunks::<8>().0.iter()) {
            *slot = u64::from_le_bytes(*chunk);
        }
        let mut v = Zeroizing::new([0u64; 16]);
        v[..8].copy_from_slice(&self.state);
        v[8..16].copy_from_slice(&IV);
        v[12] ^= self.t0;
        v[13] ^= self.t1;
        if is_last {
            v[14] = !v[14];
        }
        for s in &Self::SIGMA {
            Self::g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            Self::g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            Self::g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            Self::g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            Self::g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            Self::g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            Self::g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            Self::g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            self.state[i] ^= v[i] ^ v[i + 8];
        }
        self.buffer.zeroize();
        self.used = 0;
    }

    pub(crate) fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            // BLAKE2b must know whether a full block is the final block, so
            // compress a previously full 128-byte buffer only when more input
            // arrives.
            if self.used == 128 {
                self.compress(128, false);
            }
            let n = core::cmp::min(128 - self.used, input.len());
            self.buffer[self.used..self.used + n].copy_from_slice(&input[..n]);
            self.used += n;
            input = &input[n..];
        }
    }

    /// Writes the 32-byte digest into `out` and wipes the hasher.
    pub(crate) fn finalize_into(&mut self, out: &mut [u8; 32]) {
        let final_len = self.used as u64;
        self.buffer[self.used..].zeroize();
        self.compress(final_len, true);
        for (chunk, word) in out
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(self.state[..4].iter())
        {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        self.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha512};

    #[test]
    fn matches_the_fips_180_4_abc_digest() {
        let mut h = SecretSha512::new();
        h.update(b"abc");
        let mut out = [0; 64];
        h.finalize_into(&mut out);
        assert_eq!(
            hex::encode(out),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn matches_sha512_at_block_and_padding_boundaries() {
        for len in [
            0, 1, 31, 64, 111, 112, 113, 127, 128, 129, 239, 240, 255, 256, 1025,
        ] {
            let mut storage = [0u8; 1025];
            for (n, byte) in storage.iter_mut().enumerate() {
                *byte = n.wrapping_mul(37) as u8;
            }
            let data = &storage[..len];
            for chunk_size in [1, 17, 127, 128, 257] {
                let mut h = SecretSha512::new();
                for chunk in data.chunks(chunk_size) {
                    h.update(chunk);
                }
                let mut out = [0; 64];
                h.finalize_into(&mut out);
                assert_eq!(
                    &out[..],
                    &Sha512::digest(data)[..],
                    "len={len}, chunk={chunk_size}"
                );
                assert_eq!(h.buffer, [0; 128]);
                assert_eq!(h.state, [0; 8]);
            }
        }
    }

    #[cfg(feature = "mnemonic")]
    fn hmac(key: &[u8], data: &[u8]) -> [u8; 64] {
        let mut mac = SecretHmacSha512::new(key);
        mac.update(data);
        let mut out = [0; 64];
        mac.finalize_into(&mut out);
        assert_eq!(mac.inner.state, [0; 8]);
        assert_eq!(mac.outer.state, [0; 8]);
        out
    }

    /// RFC 4231 test cases 1, 2 and 6. Case 6 has a 131-byte key, so it
    /// covers the hashed-key path.
    #[cfg(feature = "mnemonic")]
    #[test]
    fn hmac_matches_rfc_4231() {
        assert_eq!(
            hex::encode(hmac(&[0x0b; 20], b"Hi There")),
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde\
             daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
        );
        assert_eq!(
            hex::encode(hmac(b"Jefe", b"what do ya want for nothing?")),
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
             9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
        );
        assert_eq!(
            hex::encode(hmac(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352\
             6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598"
        );
    }

    /// Agrees with the `hmac` crate at every key length around the block
    /// size and for messages that cross a block boundary.
    #[cfg(feature = "mnemonic")]
    #[test]
    fn hmac_matches_the_hmac_crate() {
        use alloc::vec::Vec;
        use hmac::{Hmac, Mac};
        for key_len in [0, 1, 32, 64, 127, 128, 129, 215, 300] {
            let key: Vec<u8> = (0..key_len).map(|n| (n * 7 + 1) as u8).collect();
            for data_len in [0, 1, 111, 112, 200] {
                let data: Vec<u8> = (0..data_len).map(|n| (n * 13) as u8).collect();
                let mut reference = <Hmac<Sha512> as Mac>::new_from_slice(&key).unwrap();
                reference.update(&data);
                assert_eq!(
                    &hmac(&key, &data)[..],
                    &reference.finalize().into_bytes()[..],
                    "key={key_len}, data={data_len}"
                );
            }
        }
    }

    #[test]
    fn secret_sha256_matches_fips_180_4_and_boundaries() {
        use sha2::Sha256;
        let mut h = SecretSha256::new();
        h.update(b"abc");
        let mut out = [0u8; 32];
        h.finalize_into(&mut out);
        assert_eq!(
            hex::encode(out),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(h.state, [0; 8]);
        assert_eq!(h.buffer, [0; 64]);

        for len in [0, 1, 31, 55, 56, 57, 63, 64, 65, 119, 120, 128, 513] {
            let mut storage = [0u8; 513];
            for (n, byte) in storage.iter_mut().enumerate() {
                *byte = n.wrapping_mul(41) as u8;
            }
            let data = &storage[..len];
            for chunk_size in [1, 13, 63, 64, 129] {
                let mut h = SecretSha256::new();
                for chunk in data.chunks(chunk_size) {
                    h.update(chunk);
                }
                let mut out = [0u8; 32];
                h.finalize_into(&mut out);
                assert_eq!(
                    &out[..],
                    &Sha256::digest(data)[..],
                    "sha256 len={len}, chunk={chunk_size}"
                );
                assert_eq!(h.buffer, [0; 64]);
                assert_eq!(h.state, [0; 8]);
            }
        }
    }

    #[test]
    fn secret_hmac_sha256_matches_rfc_4231_and_wipes_state() {
        let run = |key: &[u8], data: &[u8]| -> [u8; 32] {
            let mut mac = SecretHmacSha256::new(key);
            mac.update(data);
            let mut out = [0u8; 32];
            mac.finalize_into(&mut out);
            assert_eq!(mac.inner.state, [0; 8]);
            assert_eq!(mac.outer.state, [0; 8]);
            out
        };
        assert_eq!(
            hex::encode(run(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex::encode(run(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex::encode(run(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn secret_hkdf_sha256_matches_rfc_5869_and_enforces_max_len() {
        // RFC 5869 Test Case 1
        let ikm = [0x0bu8; 22];
        let salt = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let info = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let hk = SecretHkdfSha256::extract(Some(&salt), &ikm);
        let mut okm = [0u8; 42];
        hk.expand(&info, &mut okm).expect("expand tc1");
        assert_eq!(
            hex::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
             34007208d5b887185865"
        );

        // RFC 5869 Test Case 3 (empty salt, empty info)
        let hk3 = SecretHkdfSha256::extract(None, &ikm);
        let mut okm3 = [0u8; 42];
        hk3.expand(&[], &mut okm3).expect("expand tc3");
        assert_eq!(
            hex::encode(okm3),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d\
             9d201395faa4b61a96c8"
        );

        // Exceeding 255 * 32 bytes must fail
        let mut huge = [0u8; 255 * 32 + 1];
        assert!(hk.expand(b"too-long", &mut huge).is_err());
    }

    #[cfg(feature = "mnemonic")]
    #[test]
    fn secret_blake2b256_matches_blake2_crate_and_wipes_state() {
        use blake2::{digest::consts::U32, Blake2b, Digest as Blake2Digest};
        type RefBlake2b256 = Blake2b<U32>;

        for len in [0, 1, 31, 64, 127, 128, 129, 255, 256, 257, 513] {
            let mut storage = [0u8; 513];
            for (n, byte) in storage.iter_mut().enumerate() {
                *byte = n.wrapping_mul(53).wrapping_add(7) as u8;
            }
            let data = &storage[..len];
            for chunk_size in [1, 17, 127, 128, 257] {
                let mut h = SecretBlake2b256::new();
                for chunk in data.chunks(chunk_size) {
                    h.update(chunk);
                }
                let mut out = [0u8; 32];
                h.finalize_into(&mut out);
                assert_eq!(
                    &out[..],
                    &RefBlake2b256::digest(data)[..],
                    "blake2b256 len={len}, chunk={chunk_size}"
                );
                assert_eq!(h.state, [0; 8]);
                assert_eq!(h.buffer, [0; 128]);
            }
        }
    }
}
