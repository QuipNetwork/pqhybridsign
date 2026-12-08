// SPDX-License-Identifier: AGPL-3.0-or-later
//! `M'` framing, specification section 7: the domain-separated message every
//! component signature is actually computed over.
//!
//! ```text
//! C  = SHA-256(KeyDomain || u64_be(len(Label)) || Label || u64_be(len(PK)) || PK)
//! M' = Prefix || Label || C || len(ctx) || ctx || M
//! ```
//!
//! `PK` is the complete composite public key, classical half first. Binding
//! `C` into `M'` ties both component signatures to one composite identity, so
//! a classical signature from one key and a post-quantum signature from
//! another never verify together.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::component::ClassicalScheme;
use crate::error::{Error, Result};
use sha2::{Digest, Sha256};

/// Hybrid construction prefix, the first byte of every `M'`.
pub const PREFIX: u8 = 0x02;

/// Number of bytes in the composite public-key commitment `C`.
pub const KEY_COMMITMENT_LEN: usize = 32;

// A fixed domain string. The `v2` in it is part of the bytes, not a version
// selector.
const KEY_COMMITMENT_DOMAIN: &[u8] = b"pqhybridsign/composite-public-key/v2\0";

/// Commit to the exact serialized complete public key for the given suite.
///
/// The input is the classical public key followed by the post-quantum public
/// key, using the suite's canonical public-key encoding. The caller must check
/// the key's length and validity before using the commitment for signing or
/// verification. SHA-256 is used with a distinct domain and 64-bit big-endian
/// length prefixes for both inputs.
#[must_use]
pub fn public_key_commitment(label: &[u8], public_key: &[u8]) -> [u8; KEY_COMMITMENT_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(KEY_COMMITMENT_DOMAIN);
    hasher.update((label.len() as u64).to_be_bytes());
    hasher.update(label);
    hasher.update((public_key.len() as u64).to_be_bytes());
    hasher.update(public_key);
    hasher.finalize().into()
}

/// Length in bytes of `M'` for these inputs.
///
/// Returns [`Error::ContextTooLong`] when `ctx` exceeds 255 bytes, because
/// the length field is a single byte, and [`Error::TranscriptTooLong`] when
/// the length does not fit a buffer.
pub fn m_prime_len(label: &[u8], ctx: &[u8], msg: &[u8]) -> Result<usize> {
    frame_len(label.len(), ctx.len(), msg.len())
}

/// [`m_prime_len`] from the message length alone, refusing an `M'` the
/// classical component `C` cannot take.
///
/// `M'` is one field of the component's transcript, so the limit applies to
/// the complete frame and not to the message. Callers run this before they
/// allocate or copy, so an oversized message costs nothing.
pub(crate) fn m_prime_len_for<C: ClassicalScheme>(
    label: &[u8],
    ctx: &[u8],
    msg_len: usize,
) -> Result<usize> {
    let len = frame_len(label.len(), ctx.len(), msg_len)?;
    C::check_transcript_len(len)?;
    Ok(len)
}

fn frame_len(label: usize, ctx: usize, msg: usize) -> Result<usize> {
    if ctx > 255 {
        return Err(Error::ContextTooLong);
    }
    // The prefix and the context length take one byte each. The sum can
    // overflow, and no buffer can exceed `isize::MAX` bytes, so a length past
    // either is refused here rather than left to panic in the allocator.
    (2 + KEY_COMMITMENT_LEN + ctx)
        .checked_add(label)
        .and_then(|header| header.checked_add(msg))
        .filter(|&len| len <= isize::MAX as usize)
        .ok_or(Error::TranscriptTooLong)
}

/// Write `M' = Prefix || Label || C || len(ctx) || ctx || M` into `out`.
///
/// `key_commitment` must be computed from the verified composite public key
/// and this same suite label using [`public_key_commitment`]. `label` must
/// already include its trailing null byte. Returns the number of bytes
/// written. Writes nothing when `out` is too small.
pub fn write_m_prime(
    out: &mut [u8],
    label: &[u8],
    key_commitment: &[u8; KEY_COMMITMENT_LEN],
    ctx: &[u8],
    msg: &[u8],
) -> Result<usize> {
    let needed = m_prime_len(label, ctx, msg)?;
    if out.len() < needed {
        return Err(Error::OutputBufferTooSmall {
            needed,
            actual: out.len(),
        });
    }
    let mut at = 0;
    out[at] = PREFIX;
    at += 1;
    out[at..at + label.len()].copy_from_slice(label);
    at += label.len();
    out[at..at + KEY_COMMITMENT_LEN].copy_from_slice(key_commitment);
    at += KEY_COMMITMENT_LEN;
    // The cast is exact: m_prime_len already rejected ctx longer than 255.
    out[at] = ctx.len() as u8;
    at += 1;
    out[at..at + ctx.len()].copy_from_slice(ctx);
    at += ctx.len();
    out[at..at + msg.len()].copy_from_slice(msg);
    at += msg.len();
    Ok(at)
}

/// Allocating convenience wrapper around [`write_m_prime`].
#[cfg(feature = "alloc")]
pub fn m_prime(
    label: &[u8],
    key_commitment: &[u8; KEY_COMMITMENT_LEN],
    ctx: &[u8],
    msg: &[u8],
) -> Result<Vec<u8>> {
    let needed = m_prime_len(label, ctx, msg)?;
    let mut out = alloc::vec![0u8; needed];
    write_m_prime(&mut out, label, key_commitment, ctx, msg)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transcript_lengths_are_checked_before_framing() {
        use crate::{classical::Sr25519, component::ClassicalScheme};
        assert_eq!(frame_len(26, 256, 0), Err(Error::ContextTooLong));
        assert_eq!(frame_len(26, 0, usize::MAX), Err(Error::TranscriptTooLong));
        assert_eq!(Sr25519::check_transcript_len(u32::MAX as usize), Ok(()));
        #[cfg(target_pointer_width = "64")]
        {
            let max = u32::MAX as usize;
            let payload = max - (2 + 26 + 8 + KEY_COMMITMENT_LEN);
            for (extra, expected) in [(0, Ok(())), (1, Err(Error::TranscriptTooLong))] {
                let frame = frame_len(26, 8, payload + extra).unwrap();
                assert_eq!(Sr25519::check_transcript_len(frame), expected);
            }
        }
    }

    const ED_ML44: &[u8] = b"hybrid-ed25519-mldsa44-v1\0";
    const KEY: [u8; KEY_COMMITMENT_LEN] = [0x5a; KEY_COMMITMENT_LEN];

    #[test]
    fn key_commitment_layout_is_pinned() {
        let commitment =
            public_key_commitment(ED_ML44, b"classical-public-key||post-quantum-public-key");
        assert_eq!(
            hex::encode(commitment),
            "6a11626160111212c80e9e8e07a539817bbc18a1203a06e9dd9bc6fba0b22e7a"
        );
        assert_ne!(
            public_key_commitment(b"ab", b"c"),
            public_key_commitment(b"a", b"bc")
        );
    }

    // Uses the allocating `m_prime` wrapper.
    #[cfg(feature = "alloc")]
    #[test]
    fn layout_matches_the_specification() {
        let out = m_prime(ED_ML44, &KEY, b"chain", b"hello").expect("build");
        let after_key = 1 + ED_ML44.len() + KEY_COMMITMENT_LEN;
        assert_eq!(out[0], 0x02, "prefix");
        assert_eq!(
            &out[1..1 + ED_ML44.len()],
            ED_ML44,
            "label including the null byte"
        );
        assert_eq!(&out[1 + ED_ML44.len()..after_key], &KEY, "key commitment");
        assert_eq!(out[after_key], 5, "len(ctx)");
        assert_eq!(&out[after_key + 1..after_key + 6], b"chain");
        assert_eq!(&out[after_key + 6..], b"hello");
    }

    // Uses the allocating `m_prime` wrapper.
    #[cfg(feature = "alloc")]
    #[test]
    fn empty_context_encodes_a_zero_length() {
        let out = m_prime(ED_ML44, &KEY, b"", b"m").expect("build");
        let after_key = 1 + ED_ML44.len() + KEY_COMMITMENT_LEN;
        assert_eq!(out[after_key], 0);
        assert_eq!(&out[after_key + 1..], b"m");
    }

    // Uses the allocating `m_prime` wrapper.
    #[cfg(feature = "alloc")]
    #[test]
    fn context_over_255_bytes_is_rejected() {
        let ctx = [0u8; 256];
        assert_eq!(
            m_prime(ED_ML44, &KEY, &ctx, b"m").unwrap_err(),
            Error::ContextTooLong
        );
        assert_eq!(
            m_prime_len(ED_ML44, &ctx, b"m").unwrap_err(),
            Error::ContextTooLong
        );
    }

    // Uses the allocating `m_prime` wrapper.
    #[cfg(feature = "alloc")]
    #[test]
    fn context_of_exactly_255_bytes_is_accepted() {
        let ctx = [7u8; 255];
        let out = m_prime(ED_ML44, &KEY, &ctx, b"m").expect("255 is the maximum");
        assert_eq!(out[1 + ED_ML44.len() + KEY_COMMITMENT_LEN], 255);
    }

    #[test]
    fn declared_length_matches_written_length() {
        let need = m_prime_len(ED_ML44, b"ab", b"cde").expect("len");
        let mut buf = [0u8; 96];
        let wrote = write_m_prime(&mut buf[..need], ED_ML44, &KEY, b"ab", b"cde").expect("write");
        assert_eq!(need, wrote);
        assert_eq!(need, 1 + ED_ML44.len() + KEY_COMMITMENT_LEN + 1 + 2 + 3);
    }

    #[test]
    fn a_short_buffer_is_rejected_and_not_partially_written() {
        let need = m_prime_len(ED_ML44, b"", b"m").expect("len");
        let mut storage = [0u8; 96];
        let buf = &mut storage[..need - 1];
        let err = write_m_prime(buf, ED_ML44, &KEY, b"", b"m").unwrap_err();
        assert_eq!(
            err,
            Error::OutputBufferTooSmall {
                needed: need,
                actual: need - 1
            }
        );
        assert!(buf.iter().all(|b| *b == 0), "must not partially write");
    }

    // Uses the allocating `m_prime` wrapper.
    #[cfg(feature = "alloc")]
    #[test]
    fn different_labels_give_different_bindings() {
        const SR_ML44: &[u8] = b"hybrid-sr25519-mldsa44-v1\0";
        assert_ne!(
            m_prime(ED_ML44, &KEY, b"", b"m").unwrap(),
            m_prime(SR_ML44, &KEY, b"", b"m").unwrap()
        );
    }
}
