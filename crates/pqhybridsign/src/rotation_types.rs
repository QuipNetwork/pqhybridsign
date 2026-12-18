// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pure wire data types for key rotation and recovery payloads, specification
//! section 19.2.
//!
//! Kept in a leaf module (re-exported publicly through [`crate::rotation`]) so
//! component traits and backends can reference [`RotationKind`] and
//! [`RotationPayload`] without creating a cycle back into the composite
//! rotation protocol.

use crate::error::{Error, Result};

/// Width of one commitment or public-key field inside [`RotationPayload`].
const FIELD_LEN: usize = 32;

/// Total encoded width of [`RotationPayload`]: the 1-byte kind plus three
/// 32-byte fields.
pub const ROTATION_PAYLOAD_LEN: usize = 1 + 3 * FIELD_LEN;

/// What a rotation authorizes: a stateful-only graft (fresh stateful tree
/// onto the unchanged classical/stateless-verify half) or a full swap
/// (stateless material and, possibly, the classical key both change).
///
/// **Not** `encoding_path::PathSelector`, despite sharing numeric values.
/// Specification section 19.2 requires the two stay separate types with
/// separate decoders, so a `PathSelector` byte from a signature encoding can
/// never be misread as a rotation vote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RotationKind {
    /// Fresh stateful tree grafted onto the unchanged stateless-verify half.
    StatefulGraft = 0x01,
    /// Full bundle swap: stateless material (and possibly the classical key)
    /// both change.
    FullSwap = 0x02,
}

impl RotationKind {
    /// The wire value for this kind.
    pub const fn to_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for RotationKind {
    type Error = Error;

    /// Any byte other than `0x01` or `0x02` is rejected. There is no
    /// fallback interpretation: an unrecognized kind must fail decoding
    /// rather than default to either variant.
    fn try_from(value: u8) -> Result<Self> {
        match value {
            0x01 => Ok(Self::StatefulGraft),
            0x02 => Ok(Self::FullSwap),
            kind => Err(Error::BadRotationKind { kind }),
        }
    }
}

/// The fixed-length rotation authorization payload, specification section
/// 19.2.
///
/// Both component signatures over `M'_rotation` commit to every field here,
/// including `next_classical_pk`: binding the next classical key into the
/// stateless signature's domain separator (not just the classical
/// co-signature) is what stops a holder of a compromised current classical
/// key from splicing their own key in alongside an honest recovery. See
/// section 19.2 for the attack this closes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RotationPayload {
    /// What this rotation authorizes: a stateful-only graft or a full swap.
    pub kind: RotationKind,
    /// The commitment the currently installed public key carries. Ties this
    /// authorization to a specific current key, so it cannot be replayed
    /// against a key that has since rotated.
    pub current_commitment: [u8; FIELD_LEN],
    /// The commitment the key rotates to on success.
    pub next_commitment: [u8; FIELD_LEN],
    /// The classical public key the key rotates to on success.
    pub next_classical_pk: [u8; FIELD_LEN],
}

impl RotationPayload {
    /// Write the encoded payload into `out`.
    ///
    /// # Errors
    ///
    /// [`Error::OutputBufferTooSmall`] if `out` is shorter than
    /// [`ROTATION_PAYLOAD_LEN`].
    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        if out.len() < ROTATION_PAYLOAD_LEN {
            return Err(Error::OutputBufferTooSmall {
                needed: ROTATION_PAYLOAD_LEN,
                actual: out.len(),
            });
        }
        out[0] = self.kind.to_u8();
        out[1..1 + FIELD_LEN].copy_from_slice(&self.current_commitment);
        out[1 + FIELD_LEN..1 + 2 * FIELD_LEN].copy_from_slice(&self.next_commitment);
        out[1 + 2 * FIELD_LEN..ROTATION_PAYLOAD_LEN].copy_from_slice(&self.next_classical_pk);
        Ok(ROTATION_PAYLOAD_LEN)
    }

    /// Decode a payload, rejecting any length but [`ROTATION_PAYLOAD_LEN`]
    /// and any byte value but `0x01`/`0x02` for the kind.
    ///
    /// # Errors
    ///
    /// [`Error::BadLength`] if `bytes.len() != ROTATION_PAYLOAD_LEN`.
    /// [`Error::BadRotationKind`] if the first byte is not `0x01` or `0x02`.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ROTATION_PAYLOAD_LEN {
            return Err(Error::BadLength {
                expected: ROTATION_PAYLOAD_LEN,
                actual: bytes.len(),
            });
        }
        let kind = RotationKind::try_from(bytes[0])?;
        // Exact-width slices, checked above; the `try_into` cannot fail.
        let current_commitment: [u8; FIELD_LEN] = bytes[1..1 + FIELD_LEN]
            .try_into()
            .map_err(|_| Error::ComponentFailure)?;
        let next_commitment: [u8; FIELD_LEN] = bytes[1 + FIELD_LEN..1 + 2 * FIELD_LEN]
            .try_into()
            .map_err(|_| Error::ComponentFailure)?;
        let next_classical_pk: [u8; FIELD_LEN] = bytes[1 + 2 * FIELD_LEN..ROTATION_PAYLOAD_LEN]
            .try_into()
            .map_err(|_| Error::ComponentFailure)?;
        Ok(Self {
            kind,
            current_commitment,
            next_commitment,
            next_classical_pk,
        })
    }
}
