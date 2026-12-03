// SPDX-License-Identifier: AGPL-3.0-or-later
//! `M'` framing, specification section 7: the domain-separated message every
//! component signature is actually computed over.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::component::ClassicalScheme;
use crate::error::{Error, Result};
use sha2::{Digest, Sha256};

/// Hybrid construction version prefix, specification section 7.
pub const PREFIX: u8 = 0x01;

/// Identity-bound hybrid construction prefix, distinct from [`PREFIX`].
pub const PREFIX_V2: u8 = 0x02;

/// Number of bytes in the v2 composite public-key commitment.
pub const KEY_COMMITMENT_LEN: usize = 32;

const KEY_COMMITMENT_DOMAIN: &[u8] = b"pqhybridsign/composite-public-key/v2\0";

/// Commit to the exact serialized complete public key for the given suite.
///
/// The input is the classical public key followed by the post-quantum public
/// key, using the suite's canonical public-key encoding. The caller must check
/// the key's length and validity before using the commitment for signing or
/// verification. SHA-256 is used with a distinct domain and 64-bit big-endian
/// length prefixes for both inputs.
#[must_use]
pub fn public_key_commitment_v2(label: &[u8], public_key: &[u8]) -> [u8; KEY_COMMITMENT_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(KEY_COMMITMENT_DOMAIN);
    hasher.update((label.len() as u64).to_be_bytes());
    hasher.update(label);
    hasher.update((public_key.len() as u64).to_be_bytes());
    hasher.update(public_key);
    hasher.finalize().into()
}

/// Length of an identity-bound v2 transcript.
///
/// Returns [`Error::ContextTooLong`] when `ctx` exceeds 255 bytes.
pub fn m_prime_v2_len(label: &[u8], ctx: &[u8], msg: &[u8]) -> Result<usize> {
    frame_len(label.len(), ctx.len(), msg.len(), KEY_COMMITMENT_LEN)
}

/// Write `0x02 || label || key_commitment || len(ctx) || ctx || msg`.
///
/// `key_commitment` must be computed from the verified composite public key
/// and this same suite label using [`public_key_commitment_v2`]. `label` must
/// include its trailing null byte. A short buffer is rejected without writing.
pub fn write_m_prime_v2(
    out: &mut [u8],
    label: &[u8],
    key_commitment: &[u8; KEY_COMMITMENT_LEN],
    ctx: &[u8],
    msg: &[u8],
) -> Result<usize> {
    let needed = m_prime_v2_len(label, ctx, msg)?;
    if out.len() < needed {
        return Err(Error::OutputBufferTooSmall {
            needed,
            actual: out.len(),
        });
    }
    let after_label = 1 + label.len();
    let after_key = after_label + KEY_COMMITMENT_LEN;
    out[0] = PREFIX_V2;
    out[1..after_label].copy_from_slice(label);
    out[after_label..after_key].copy_from_slice(key_commitment);
    out[after_key] = ctx.len() as u8;
    let after_ctx = after_key + 1 + ctx.len();
    out[after_key + 1..after_ctx].copy_from_slice(ctx);
    out[after_ctx..needed].copy_from_slice(msg);
    Ok(needed)
}

/// Select storage for a checked frame length and wipe the used bytes on exit.
pub(crate) fn with_frame_storage<T>(
    needed: usize,
    scratch: Option<&mut [u8]>,
    f: impl FnOnce(&mut [u8]) -> Result<T>,
) -> Result<T> {
    use zeroize::Zeroize;
    const STACK_LEN: usize = 512;

    struct WipeFrame<'a>(&'a mut [u8]);
    impl Drop for WipeFrame<'_> {
        fn drop(&mut self) {
            self.0.zeroize();
        }
    }

    let use_frame = |buf: &mut [u8]| {
        let actual = buf.len();
        let used = buf
            .get_mut(..needed)
            .ok_or(Error::OutputBufferTooSmall { needed, actual })?;
        let guard = WipeFrame(used);
        f(guard.0)
    };
    match scratch {
        Some(buf) => use_frame(buf),
        None if needed <= STACK_LEN => use_frame(&mut [0; STACK_LEN]),
        #[cfg(feature = "alloc")]
        None => use_frame(&mut alloc::vec![0; needed]),
        #[cfg(not(feature = "alloc"))]
        None => Err(Error::OutputBufferTooSmall {
            needed,
            actual: STACK_LEN,
        }),
    }
}

/// Length in bytes of `M'` for these inputs.
///
/// Returns [`Error::ContextTooLong`] when `ctx` exceeds 255 bytes, because
/// the length field is a single byte.
pub fn m_prime_len(label: &[u8], ctx: &[u8], msg: &[u8]) -> Result<usize> {
    frame_len(label.len(), ctx.len(), msg.len(), 0)
}

/// Preflight a v1 signature frame for a component before reading or allocating the payload.
pub fn m_prime_len_for<C: ClassicalScheme>(
    label: &[u8],
    ctx: &[u8],
    msg_len: usize,
) -> Result<usize> {
    let len = frame_len(label.len(), ctx.len(), msg_len, 0)?;
    C::check_transcript_len(len)?;
    Ok(len)
}

/// Preflight an identity-bound v2 frame, including its public-key commitment.
pub fn m_prime_v2_len_for<C: ClassicalScheme>(
    label: &[u8],
    ctx: &[u8],
    msg_len: usize,
) -> Result<usize> {
    let len = frame_len(label.len(), ctx.len(), msg_len, KEY_COMMITMENT_LEN)?;
    C::check_transcript_len(len)?;
    Ok(len)
}

fn frame_len(label: usize, ctx: usize, msg: usize, commitment: usize) -> Result<usize> {
    if ctx > 255 {
        return Err(Error::ContextTooLong);
    }
    // The prefix and context-length byte each occupy one byte.
    (2 + ctx + commitment)
        .checked_add(label)
        .and_then(|header| header.checked_add(msg))
        .filter(|&length| length <= isize::MAX as usize)
        .ok_or(Error::TranscriptTooLong)
}

/// Write `M' = Prefix || Label || len(ctx) || ctx || M` into `out`.
///
/// `label` must already include its trailing null byte. Returns the number
/// of bytes written. Writes nothing when `out` is too small.
pub fn write_m_prime(out: &mut [u8], label: &[u8], ctx: &[u8], msg: &[u8]) -> Result<usize> {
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
pub fn m_prime(label: &[u8], ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let needed = m_prime_len(label, ctx, msg)?;
    let mut out = alloc::vec![0u8; needed];
    write_m_prime(&mut out, label, ctx, msg)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn used_scratch_is_wiped_on_error() {
        let mut buf = [0xa5; 5];
        let outcome: Result<()> = with_frame_storage(4, Some(&mut buf), |frame| {
            frame.fill(1);
            Err(Error::ComponentFailure)
        });
        assert_eq!(outcome, Err(Error::ComponentFailure));
        assert_eq!(buf, [0, 0, 0, 0, 0xa5]);
    }

    #[test]
    fn transcript_lengths_are_checked_before_framing() {
        use crate::{classical::Sr25519, component::ClassicalScheme};
        assert_eq!(frame_len(26, 256, 0, 0), Err(Error::ContextTooLong));
        assert_eq!(
            frame_len(26, 0, usize::MAX, 0),
            Err(Error::TranscriptTooLong)
        );
        assert_eq!(Sr25519::check_transcript_len(u32::MAX as usize), Ok(()));
        #[cfg(target_pointer_width = "64")]
        for commitment in [0, KEY_COMMITMENT_LEN] {
            let max = u32::MAX as usize;
            let payload = max - (2 + 26 + 8 + commitment);
            for (extra, expected) in [(0, Ok(())), (1, Err(Error::TranscriptTooLong))] {
                let frame = frame_len(26, 8, payload + extra, commitment).unwrap();
                assert_eq!(Sr25519::check_transcript_len(frame), expected);
            }
        }
    }

    const ED_ML44: &[u8] = b"hybrid-ed25519-mldsa44-v1\0";

    #[test]
    fn v2_key_commitment_layout_is_pinned() {
        let commitment =
            public_key_commitment_v2(ED_ML44, b"classical-public-key||post-quantum-public-key");
        assert_eq!(
            hex::encode(commitment),
            "6a11626160111212c80e9e8e07a539817bbc18a1203a06e9dd9bc6fba0b22e7a"
        );
        assert_ne!(
            public_key_commitment_v2(b"ab", b"c"),
            public_key_commitment_v2(b"a", b"bc")
        );
    }

    #[test]
    fn v2_frame_binds_key_context_and_message_without_partial_writes() {
        let first_key = public_key_commitment_v2(ED_ML44, b"key A");
        let second_key = public_key_commitment_v2(ED_ML44, b"key B");
        assert_ne!(first_key, second_key);
        let len = m_prime_v2_len(ED_ML44, b"ctx", b"msg").unwrap();
        let mut output = [0u8; 100];
        assert_eq!(
            write_m_prime_v2(&mut output[..len], ED_ML44, &first_key, b"ctx", b"msg"),
            Ok(len)
        );
        assert_eq!(output[0], PREFIX_V2);
        assert_eq!(&output[1..1 + ED_ML44.len()], ED_ML44);
        assert_eq!(
            &output[1 + ED_ML44.len()..1 + ED_ML44.len() + KEY_COMMITMENT_LEN],
            &first_key
        );
        assert_eq!(&output[len - 7..len], b"\x03ctxmsg");
        let mut short = [0xa5; 100];
        assert!(
            write_m_prime_v2(&mut short[..len - 1], ED_ML44, &first_key, b"ctx", b"msg").is_err()
        );
        assert!(short.iter().all(|byte| *byte == 0xa5));
        assert_eq!(
            m_prime_v2_len(ED_ML44, &[0; 256], b""),
            Err(Error::ContextTooLong)
        );
    }

    // Uses the allocating `m_prime` wrapper.
    #[cfg(feature = "alloc")]
    #[test]
    fn layout_matches_the_specification() {
        let out = m_prime(ED_ML44, b"chain", b"hello").expect("build");
        assert_eq!(out[0], 0x01, "prefix");
        assert_eq!(
            &out[1..1 + ED_ML44.len()],
            ED_ML44,
            "label including the null byte"
        );
        assert_eq!(out[1 + ED_ML44.len()], 5, "len(ctx)");
        assert_eq!(&out[2 + ED_ML44.len()..7 + ED_ML44.len()], b"chain");
        assert_eq!(&out[7 + ED_ML44.len()..], b"hello");
    }

    // Uses the allocating `m_prime` wrapper.
    #[cfg(feature = "alloc")]
    #[test]
    fn empty_context_encodes_a_zero_length() {
        let out = m_prime(ED_ML44, b"", b"m").expect("build");
        assert_eq!(out[1 + ED_ML44.len()], 0);
        assert_eq!(&out[2 + ED_ML44.len()..], b"m");
    }

    // Uses the allocating `m_prime` wrapper.
    #[cfg(feature = "alloc")]
    #[test]
    fn context_over_255_bytes_is_rejected() {
        let ctx = [0u8; 256];
        assert_eq!(
            m_prime(ED_ML44, &ctx, b"m").unwrap_err(),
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
        let out = m_prime(ED_ML44, &ctx, b"m").expect("255 is the maximum");
        assert_eq!(out[1 + ED_ML44.len()], 255);
    }

    #[test]
    fn declared_length_matches_written_length() {
        let need = m_prime_len(ED_ML44, b"ab", b"cde").expect("len");
        let mut buf = [0u8; 64];
        let wrote = write_m_prime(&mut buf[..need], ED_ML44, b"ab", b"cde").expect("write");
        assert_eq!(need, wrote);
        assert_eq!(need, 1 + ED_ML44.len() + 1 + 2 + 3);
    }

    #[test]
    fn a_short_buffer_is_rejected_and_not_partially_written() {
        let need = m_prime_len(ED_ML44, b"", b"m").expect("len");
        let mut storage = [0u8; 64];
        let buf = &mut storage[..need - 1];
        let err = write_m_prime(buf, ED_ML44, b"", b"m").unwrap_err();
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
            m_prime(ED_ML44, b"", b"m").unwrap(),
            m_prime(SR_ML44, b"", b"m").unwrap()
        );
    }
}
