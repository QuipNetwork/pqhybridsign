// SPDX-License-Identifier: AGPL-3.0-or-later
//! The error type shared across every operation in this crate.

use core::fmt;

/// Errors from encoding, decoding and key handling.
///
/// Every variant describes public data. The `verify` functions return
/// `bool`, not a variant, so they cannot reveal which component failed.
/// [`Error::InvalidProof`] exists because `vrf::make_bytes` must refuse to
/// derive from a proof that did not verify, and it says no more than that
/// `bool` does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A byte string had the wrong length.
    BadLength {
        /// The length the encoding requires.
        expected: usize,
        /// The length actually supplied.
        actual: usize,
    },
    /// The application context exceeded 255 bytes.
    ContextTooLong,
    /// A transcript field or its framed representation exceeds the supported length.
    TranscriptTooLong,
    /// A caller-supplied output buffer was too small.
    OutputBufferTooSmall {
        /// The number of bytes the operation needed to write.
        needed: usize,
        /// The number of bytes the caller's buffer actually held.
        actual: usize,
    },
    /// A path-selected signature carried a selector other than `0x01`
    /// (stateful) or `0x02` (stateless).
    BadPathSelector {
        /// The byte actually found where `PathSelector` is expected.
        selector: u8,
    },
    /// A declared `LeafCount` was below 1 or above the `maxSignatures` the
    /// verified commitment bundle records.
    LeafCountOutOfRange {
        /// The leaf count that was rejected.
        leaf_count: u32,
        /// The declared budget for this key, from its verified commitment
        /// bundle.
        max_signatures: u32,
    },
    /// Bytes remained past the length the encoding implies.
    TrailingBytes {
        /// The length the encoding implies.
        expected: usize,
        /// The length actually supplied, greater than `expected`.
        actual: usize,
    },
    /// A component failed, including when its hedging RNG reported an error.
    ComponentFailure,
    /// A hybrid VRF proof did not verify under the public key and input it
    /// was presented with, so no output bytes were derived from it.
    ///
    /// One variant for both halves. Whether the classical proof or the
    /// post-quantum binding failed is not reported.
    InvalidProof,
    /// A rotation payload carried a `RotationKind` other than `0x01`
    /// (stateful graft) or `0x02` (full swap).
    BadRotationKind {
        /// The byte actually found where `RotationKind` is expected.
        kind: u8,
    },
    /// A delta-length-encoded post-quantum signature had a length outside
    /// `min_len..=min_len + 255`, the range the 1-byte `DeltaLen` field can
    /// represent.
    DeltaLengthOutOfRange {
        /// The post-quantum signature length that was rejected.
        actual_len: usize,
        /// The suite's `MIN_PQ_SIG_LEN`: the low end of the range the
        /// 1-byte `DeltaLen` field can represent.
        min_len: usize,
    },
    /// The few-time stateless budget for this key's stateless material is
    /// spent (specification section 21). Permanent for this material:
    /// every later stateless signature and every later rotation
    /// authorization fails the same way until a rotation actually changes
    /// `pkSeed || hypertreeRoot`. Nothing was spent on the refused attempt.
    ///
    /// This is not a quota to raise. The bound is a security assumption of
    /// the underlying few-time scheme, and signing past it degrades it.
    StatelessBudgetExhausted,
    /// The caller's [`crate::budget::StatelessBudgetStore`] could not
    /// read the count or durably record the spend, so no stateless signature
    /// was released.
    /// Nothing was recorded, so the same unit of budget is still available
    /// once the storage fault is repaired.
    BudgetStoreFailed,
    /// A phrase passed to `mnemonic::master_seed_from_mnemonic` or
    /// `quip_hd::mnemonic_to_seed` was not a valid English BIP39 mnemonic:
    /// wrong word count, an unknown word, or a bad checksum.
    #[cfg(any(feature = "mnemonic", feature = "quip-hd"))]
    InvalidMnemonic,
    /// A QUIP HD seed was shorter than `quip_hd::MIN_SEED_LEN` (16) bytes.
    #[cfg(feature = "quip-hd")]
    HdSeedTooShort {
        /// The seed length actually supplied.
        actual: usize,
    },
    /// A QUIP HD path level was `2^31` or more. Every level is hardened, so
    /// a level names the child before the `2^31` offset is added.
    #[cfg(feature = "quip-hd")]
    HdIndexOutOfRange {
        /// The level that was rejected.
        index: u32,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadLength { expected, actual } => {
                write!(f, "bad length: expected {expected} bytes, got {actual}")
            }
            Self::TranscriptTooLong => f.write_str("transcript field exceeds the supported length"),
            Self::ContextTooLong => write!(f, "context exceeds 255 bytes"),
            Self::OutputBufferTooSmall { needed, actual } => {
                write!(
                    f,
                    "output buffer too small: need {needed} bytes, got {actual}"
                )
            }
            Self::BadPathSelector { selector } => {
                write!(f, "path selector {selector:#04x} is not 0x01 or 0x02")
            }
            Self::LeafCountOutOfRange {
                leaf_count,
                max_signatures,
            } => write!(
                f,
                "leaf count {leaf_count} outside 1..={max_signatures} for this key"
            ),
            Self::TrailingBytes { expected, actual } => {
                write!(
                    f,
                    "trailing bytes: encoding implies {expected} bytes, got {actual}"
                )
            }
            Self::ComponentFailure => write!(f, "component algorithm failed"),
            Self::InvalidProof => write!(f, "hybrid VRF proof did not verify; no output derived"),
            Self::BadRotationKind { kind } => {
                write!(f, "rotation kind {kind:#04x} is not 0x01 or 0x02")
            }
            Self::DeltaLengthOutOfRange {
                actual_len,
                min_len,
            } => write!(
                f,
                "post-quantum signature length {actual_len} outside {min_len}..={} \
                 for the 1-byte delta field",
                min_len + 255
            ),
            Self::StatelessBudgetExhausted => write!(
                f,
                "few-time stateless budget exhausted for this key's stateless material"
            ),
            Self::BudgetStoreFailed => write!(
                f,
                "stateless budget store could not read or durably record; nothing consumed"
            ),
            #[cfg(any(feature = "mnemonic", feature = "quip-hd"))]
            Self::InvalidMnemonic => write!(f, "not a valid English BIP39 mnemonic phrase"),
            #[cfg(feature = "quip-hd")]
            Self::HdSeedTooShort { actual } => {
                write!(f, "QUIP HD seed must be at least 16 bytes, got {actual}")
            }
            #[cfg(feature = "quip-hd")]
            Self::HdIndexOutOfRange { index } => {
                write!(f, "QUIP HD level {index} is not below 2^31")
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}

/// Result alias for this crate.
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_is_copy_and_displays() {
        let e = Error::BadLength {
            expected: 32,
            actual: 31,
        };
        let copied = e;
        assert_eq!(copied, e);
        #[cfg(feature = "std")]
        assert!(!ToString::to_string(&e).is_empty());
    }

    #[test]
    fn context_too_long_is_distinct_from_bad_length() {
        assert_ne!(
            Error::ContextTooLong,
            Error::BadLength {
                expected: 1,
                actual: 2
            }
        );
    }
}
