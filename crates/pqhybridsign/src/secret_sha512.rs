// SPDX-License-Identifier: AGPL-3.0-or-later
//! SHA-512 for secret input. It drives the `sha2` compression function
//! directly, so this crate owns the message buffer and the chaining state and
//! can wipe them: the buffer after each block, and the whole state once the
//! digest is written. `compress512` can still leave copies of the block and
//! the state in its own stack frame, which this crate cannot reach.

use sha2::{compress512, digest::generic_array::GenericArray};
#[cfg(feature = "mnemonic")]
use zeroize::Zeroizing;
use zeroize::{Zeroize, ZeroizeOnDrop};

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
}
