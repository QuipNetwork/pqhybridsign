// SPDX-License-Identifier: AGPL-3.0-or-later
//! Key rotation and recovery payload, specification section 19.2.
//!
//! ```text
//! RotationPayload = RotationKind(1) || CurrentCommitment(32) || NextCommitment(32) || NextClassicalPK(32)   // 97 bytes fixed
//! M'_rotation     = Prefix(0x02) || RotationLabel || C || len(ctx) || ctx || RotationPayload
//! ```
//!
//! `C` is [`message::public_key_commitment`] of the complete current
//! verify-form public key under the suite's ordinary label, so an
//! authorization verifies only under the composite key that signed it: a
//! classical co-signature from one key and a stateless co-signature from
//! another do not verify together.
//!
//! `RotationKind` shares its two numeric values (`0x01`, `0x02`) with
//! `encoding_path::PathSelector`, but the two are deliberately unrelated
//! types with independent decoders: a rotation authorization and a
//! signature-path tag answer different questions, and coercing one into the
//! other would let a byte that was never meant as a rotation vote get read
//! as one (or vice versa). `RotationLabel` (`StatefulSuite::ROTATE_LABEL`)
//! is the domain separator that keeps an ordinary signature from ever being
//! read back as a rotation co-signature; see `crate::suite`. It applies in
//! two independent places: inside `M'_rotation`'s bytes, and as the label
//! handed to the classical component, which is that component's own domain
//! separator. Either place alone is enough to reject a splice, so neither
//! has to be trusted to hold if the other is restructured.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::{
    error::{Error, Result},
    message,
    suite::StatefulSuite,
};

// Only the AND-gated rotation verification uses the component traits, and
// it needs an allocator.
#[cfg(feature = "alloc")]
use crate::budget::{sign_rotation_after_charge, StatelessBudgetStore};
#[cfg(feature = "alloc")]
use crate::composite::clear_on_error;
#[cfg(feature = "alloc")]
use crate::{
    component::{ClassicalScheme, PqStatefulScheme},
    encoding_path, stateful_composite,
};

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

/// Length of `M'_rotation` for a payload under this suite and `ctx`.
///
/// # Errors
///
/// [`Error::ContextTooLong`] if `ctx` exceeds 255 bytes.
/// [`Error::TranscriptTooLong`] if the frame is longer than the classical
/// component accepts, which no suite in this crate can reach.
pub fn m_prime_rotation_len<S: StatefulSuite>(ctx: &[u8]) -> Result<usize> {
    // The signer sizes its frame here before it charges the budget, so a
    // frame the classical component would refuse costs no unit.
    message::m_prime_len_for::<S::Classical>(S::ROTATE_LABEL, ctx, ROTATION_PAYLOAD_LEN)
}

/// Write `M'_rotation = Prefix(0x02) || S::ROTATE_LABEL || C || len(ctx) ||
/// ctx || RotationPayload` into `out`.
///
/// `current_public_key` is the complete verify-form public key of the key
/// that authorizes the rotation ([`StatefulSuite::VERIFY_PUBLIC_KEY_LEN`]
/// bytes), and `C` is its commitment under [`StatefulSuite::LABEL`]. Built
/// entirely from [`RotationPayload::encode`] and [`message::write_m_prime`]:
/// the payload goes into a stack buffer first, then the ordinary framing
/// runs with [`StatefulSuite::ROTATE_LABEL`] in place of
/// [`StatefulSuite::LABEL`]. No allocation, so this works without the
/// `alloc` feature.
///
/// # Errors
///
/// [`Error::BadLength`] if `current_public_key` is not the verify-form
/// length. [`Error::ContextTooLong`] if `ctx` exceeds 255 bytes.
/// [`Error::OutputBufferTooSmall`] if `out` is too small for the result.
pub fn write_m_prime_rotation<S: StatefulSuite>(
    out: &mut [u8],
    current_public_key: &[u8],
    payload: &RotationPayload,
    ctx: &[u8],
) -> Result<usize> {
    if current_public_key.len() != S::VERIFY_PUBLIC_KEY_LEN {
        return Err(Error::BadLength {
            expected: S::VERIFY_PUBLIC_KEY_LEN,
            actual: current_public_key.len(),
        });
    }
    let mut payload_bytes = [0u8; ROTATION_PAYLOAD_LEN];
    payload.encode(&mut payload_bytes)?;
    let commitment = message::public_key_commitment(S::LABEL, current_public_key);
    message::write_m_prime(out, S::ROTATE_LABEL, &commitment, ctx, &payload_bytes)
}

/// Allocating convenience wrapper around [`write_m_prime_rotation`].
#[cfg(feature = "alloc")]
pub fn m_prime_rotation<S: StatefulSuite>(
    current_public_key: &[u8],
    payload: &RotationPayload,
    ctx: &[u8],
) -> Result<Vec<u8>> {
    let needed = m_prime_rotation_len::<S>(ctx)?;
    let mut out = alloc::vec![0u8; needed];
    write_m_prime_rotation::<S>(&mut out, current_public_key, payload, ctx)?;
    Ok(out)
}

/// The next stored composite public key a valid rotation authorizes:
/// `NextClassicalPK || NextCommitment`, specification section 19.3's install
/// target.
///
/// Built and returned as one value, never in two steps, so a caller cannot
/// install `next_classical_pk` without `next_commitment` or vice versa: the
/// two fields are always populated together, by the one function that
/// produces this type ([`verify_rotation`]). Registry state this task does
/// not own (nonce, keyVersion, policy reset, stateless-budget reset) is
/// deliberately absent; the caller still owns applying those alongside this
/// value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NextStoredPublicKey {
    /// The classical public key to install.
    pub next_classical_pk: [u8; FIELD_LEN],
    /// The commitment to install alongside it.
    pub next_commitment: [u8; FIELD_LEN],
}

/// Encoded length of a [`sign_rotation`]/[`verify_rotation`] signature for
/// suite `S`: `classical(64) || stateless(S::Pq::STATELESS_SIG_LEN)`.
///
/// Fixed length, with no `PathSelector` byte. A rotation is not a
/// path-selected signature: `encoding_path::PathSelector` exists to tell a
/// stateful component signature apart from a stateless one on the ordinary
/// signing path, but a rotation authorization is stateless-only by
/// specification section 19.2 (the composite driver never grinds a stateful
/// rotation signature). Giving rotation a selector byte of its own would
/// create a second place in the wire format where the two paths are told
/// apart, for a distinction that does not exist here.
#[cfg(feature = "alloc")]
pub fn rotation_signature_len<S: StatefulSuite>() -> usize {
    encoding_path::CLASSICAL_SIG_LEN + <S::Pq as PqStatefulScheme>::STATELESS_SIG_LEN
}

/// Sign only the classical half of a rotation authorization: `M'_rotation`
/// under the current classical secret key, specification section 19.2.
///
/// [`sign_rotation`] uses this for its own classical half. It is also
/// exposed on its own: proving that [`verify_rotation`] rejects a spliced
/// co-signature (specification section 19.2's front-running attack, and the
/// sibling property that changing `RotationKind` alone must invalidate the
/// stateless half) needs a *valid* classical signature over an *arbitrary*
/// rotation payload, without re-running the stateless half -- which, for a
/// real `PqStatefulScheme` like SHRINCS, costs seconds per call. This
/// function grants no capability [`sign_rotation`] itself does not already
/// grant: a classical co-signature alone never authorizes a rotation, only
/// [`verify_rotation`]'s AND gate does.
///
/// Writes [`encoding_path::CLASSICAL_SIG_LEN`] bytes into `sig_out` and
/// returns that count.
///
/// # Errors
///
/// [`Error::OutputBufferTooSmall`] if `sig_out` is too small.
/// [`Error::ContextTooLong`] if `ctx` exceeds 255 bytes.
/// [`Error::ComponentFailure`] if `sk` does not match its own cached verify
/// key. Any error the classical component reports while signing.
#[cfg(feature = "alloc")]
pub fn sign_rotation_classical_half<S: StatefulSuite>(
    sk: &stateful_composite::SecretKey<S>,
    ctx: &[u8],
    payload: &RotationPayload,
    sig_out: &mut [u8],
) -> Result<usize> {
    let public = sk.validated_public_key()?;
    let m_prime_rotation =
        zeroize::Zeroizing::new(m_prime_rotation::<S>(public.as_ref(), payload, ctx)?);
    write_classical_half::<S>(sk, ctx, &m_prime_rotation, sig_out)
}

/// Shared by [`sign_rotation_classical_half`] and [`sign_rotation`], so the
/// latter builds `m_prime_rotation` exactly once instead of once per half.
///
/// The label handed to the classical component is
/// [`StatefulSuite::ROTATE_LABEL`], never [`StatefulSuite::LABEL`]. That
/// argument is the component's own domain separator (sr25519 passes it
/// straight to `schnorrkel::signing_context`), so passing the rotation label
/// gives the rotation path a second separation layer that stands on its own,
/// independent of `M'_rotation` carrying `ROTATE_LABEL` in its bytes. Either
/// layer alone rejects an ordinary classical signature spliced in as a
/// rotation co-signature; neither has to be trusted to hold if the other
/// changes.
#[cfg(feature = "alloc")]
fn write_classical_half<S: StatefulSuite>(
    sk: &stateful_composite::SecretKey<S>,
    ctx: &[u8],
    m_prime_rotation: &[u8],
    sig_out: &mut [u8],
) -> Result<usize> {
    if sig_out.len() < encoding_path::CLASSICAL_SIG_LEN {
        return Err(Error::OutputBufferTooSmall {
            needed: encoding_path::CLASSICAL_SIG_LEN,
            actual: sig_out.len(),
        });
    }
    <S::Classical as ClassicalScheme>::sign_deterministic(
        sk.classical_bytes(),
        m_prime_rotation,
        ctx,
        S::ROTATE_LABEL,
        &mut sig_out[..encoding_path::CLASSICAL_SIG_LEN],
    )?;
    Ok(encoding_path::CLASSICAL_SIG_LEN)
}

/// Sign a rotation authorization: `M'_rotation`, signed under both
/// components, specification section 19.2.
///
/// The classical half signs `M'_rotation` directly (the same shape as an
/// ordinary composite signature, but over the rotation message and always
/// deterministic: a rotation authorization has no hedged form) -- see
/// [`sign_rotation_classical_half`]. The stateless half goes through
/// [`PqStatefulScheme::sign_stateless_rotation`], not
/// [`PqStatefulScheme::sign_stateless`], so the component can bind
/// `payload.next_classical_pk` and `payload.kind` into its own domain
/// separator rather than relying on the classical co-signature alone to
/// carry that binding. See [`RotationPayload`]'s documentation for why that
/// binding is required.
///
/// Writes [`rotation_signature_len::<S>`] bytes into `sig_out` and returns
/// that count.
///
/// # `budget` is required, and that is the point
///
/// The stateless half of a rotation authorization is a stateless signature,
/// so it decrements the few-time budget exactly as an ordinary stateless
/// signature does (specification section 21: "Every stateless signature --
/// including each rotation authorization -- decrements the few-time
/// budget"). A rotation that did not charge would let an integrator refill a
/// hard security bound by rotating, which is the failure this parameter
/// exists to make impossible: there is no signature to be had without a
/// store to charge.
///
/// The charge lands on the **pre-rotation** material -- the stateless
/// material `sk` holds right now, read out of its own cached verify key --
/// as specification section 19.3 requires. This function derives that
/// material itself, so no caller can aim the charge at the material a
/// rotation is about to install. It follows that a rotation whose stateless
/// material does not change (a stateful-only graft, and equally a full swap
/// whose stateless half happens to be identical) continues the same count
/// rather than starting a new one: the [`crate::budget::BudgetKey`] is a
/// function of the material and of nothing else.
///
/// # The current key is checked first
///
/// `M'_rotation` commits to the complete current public key, so this checks
/// `sk` against its cached verify key, and checks
/// `payload.current_commitment` against that key, before anything is
/// charged. It also refuses a `payload.next_classical_pk` that fails
/// [`ClassicalScheme::public_key_is_valid`], because [`verify_rotation`]
/// refuses every authorization that names one.
///
/// # Errors
///
/// [`Error::OutputBufferTooSmall`] if `sig_out` is too small, checked before
/// anything is charged. [`Error::ComponentFailure`] if `sk` does not match
/// its cached verify key, `payload.current_commitment` is not this key's, or
/// `payload.next_classical_pk` is not a valid classical public key, also
/// before anything is charged. [`Error::ContextTooLong`] if `ctx` exceeds
/// 255 bytes. [`Error::StatelessBudgetExhausted`] if the pre-rotation
/// material's budget is spent; nothing is charged and neither half is signed.
/// [`Error::BudgetStoreFailed`] if the charge could not be made durable;
/// nothing is charged either. Any error either component reports while
/// signing, in which case the unit is already spent.
///
/// On any error, all of `sig_out` is zeroed, so it holds no usable data.
#[cfg(feature = "alloc")]
pub fn sign_rotation<S: StatefulSuite>(
    sk: &stateful_composite::SecretKey<S>,
    budget: &mut impl StatelessBudgetStore,
    ctx: &[u8],
    payload: &RotationPayload,
    sig_out: &mut [u8],
) -> Result<usize>
where
    S::Pq: stateful_composite::CommittedVerifyKey,
{
    clear_on_error(sig_out, |sig_out| {
        let stateless_len = <S::Pq as PqStatefulScheme>::STATELESS_SIG_LEN;
        let needed = encoding_path::CLASSICAL_SIG_LEN + stateless_len;
        if sig_out.len() < needed {
            return Err(Error::OutputBufferTooSmall {
                needed,
                actual: sig_out.len(),
            });
        }

        let public = sk.validated_public_key()?;
        <S::Pq as stateful_composite::CommittedVerifyKey>::verify_committed_key(
            &payload.current_commitment,
            public.pq_verify_key(),
        )?;
        // The verifier refuses a successor key that fails admission or carries
        // an all-zero commitment (`BundleError::ZeroCommitment`), so an
        // authorization that names one could never be installed.
        if !<S::Classical as ClassicalScheme>::public_key_is_valid(&payload.next_classical_pk)
            || payload.next_commitment == [0u8; FIELD_LEN]
        {
            return Err(Error::ComponentFailure);
        }
        let m_prime_rotation =
            zeroize::Zeroizing::new(m_prime_rotation::<S>(public.as_ref(), payload, ctx)?);

        // Everything that can fail without costing a unit of budget has now
        // run. `sign_rotation_after_charge` will not call the closure below
        // until the charge against the pre-rotation material is durable, and
        // the `RotationBudgetCharged` token it hands over is the proof of
        // that -- there is no path into the signing work without one.
        let pre_rotation_material =
            <S::Pq as PqStatefulScheme>::stateless_key_material(sk.pq_verify_key())?;
        sign_rotation_after_charge(
            budget,
            pre_rotation_material,
            <S::Pq as PqStatefulScheme>::STATELESS_BUDGET,
            |_charged| {
                write_classical_half::<S>(
                    sk,
                    ctx,
                    &m_prime_rotation,
                    &mut sig_out[..encoding_path::CLASSICAL_SIG_LEN],
                )?;

                let written = <S::Pq as PqStatefulScheme>::sign_stateless_rotation(
                    sk.pq_secret_key(),
                    payload,
                    &m_prime_rotation,
                    &mut sig_out[encoding_path::CLASSICAL_SIG_LEN..needed],
                )?;
                // The component contract is to fill exactly `STATELESS_SIG_LEN`
                // bytes, same as `sign_stateless`; a short write here would leave
                // stale `sig_out` bytes inside a signature this function reports
                // as complete.
                if written != stateless_len {
                    return Err(Error::ComponentFailure);
                }

                Ok(needed)
            },
        )
    })
}

/// Verify a rotation authorization and, on success, hand back the complete
/// next stored public key ([`NextStoredPublicKey`]) atomically.
///
/// Both halves are required: `classical_ok` and `stateless_ok` are computed
/// unconditionally, both evaluated regardless of what the other decided, and
/// combined with a bitwise `&` on `subtle::Choice` -- never `&&` -- so
/// neither the result nor the running time reveals which half rejected.
/// Mirrors `stateful_composite::verify`.
///
/// `current_pk` is the complete verify-form key, and `M'_rotation` commits
/// to all of it. The caller must have authenticated the post-quantum verify
/// bundle against the trusted stored key, for example with
/// [`stateful_composite::PublicKey::from_stored_commitment_and_bundle`].
///
/// Returns `None` on any rejection: a bad signature length, a `ctx` over 255
/// bytes, a `current_commitment` that is not this key's, a failed gate, or a
/// `next_classical_pk` that fails [`ClassicalScheme::public_key_is_valid`].
/// Returns `Some(next)` only when both halves verify, with `next` built
/// directly from `payload`'s already-checked fields -- there is no path that
/// returns a partially built `NextStoredPublicKey`, and no separate "then
/// install" step that a caller could invoke without having verified anything.
#[cfg(feature = "alloc")]
pub fn verify_rotation<S: StatefulSuite>(
    current_pk: &stateful_composite::PublicKey<S>,
    ctx: &[u8],
    payload: &RotationPayload,
    sig: &[u8],
) -> Option<NextStoredPublicKey>
where
    S::Pq: stateful_composite::CommittedVerifyKey,
{
    let needed = rotation_signature_len::<S>();
    if sig.len() != needed {
        return None;
    }

    // `RotationPayload`'s commitment fields are a fixed 32 bytes
    // (specification section 19.2), so a suite whose stored public key is a
    // different width cannot appear in a rotation at all. Without this, such
    // a suite compiles and then refuses every rotation at runtime with a
    // bare `None`.
    const { assert!(FIELD_LEN == <S::Pq as PqStatefulScheme>::PUBLIC_KEY_LEN) };

    // The commitment is what binds this authorization to one specific
    // current key. Without it the field is decorative: an authorization
    // issued under key A verifies under key B, and within one epoch two
    // authorizations issued under the same key are unordered, so whoever
    // presents one first wins.
    //
    // Recomputed from the verify key and compared against the payload's
    // trusted side. The early return leaks nothing because both operands are
    // public: the attacker supplies `current_commitment`, and the key's own
    // commitment is a deterministic function of the public verify key, which
    // they can recompute offline. The distinction this creates is therefore
    // one they could already make without asking. What the bitwise `&` below
    // protects is different and untouched -- which of the two hybrid halves
    // rejected, an answer that would hand out a per-half forgery oracle. A
    // rejection here happens before either half runs, so there is no such
    // answer to leak. Both halves stay unconditional and stay combined
    // with `&`.
    if <S::Pq as stateful_composite::CommittedVerifyKey>::verify_committed_key(
        &payload.current_commitment,
        current_pk.pq_verify_key(),
    )
    .is_err()
    {
        return None;
    }

    let m_prime_rotation =
        zeroize::Zeroizing::new(m_prime_rotation::<S>(current_pk.as_ref(), payload, ctx).ok()?);
    let (classical_sig, stateless_sig) = sig.split_at(encoding_path::CLASSICAL_SIG_LEN);

    // `S::ROTATE_LABEL`, matching `write_classical_half`: the classical
    // component's own domain separator is the second, independent separation
    // layer between a rotation co-signature and an ordinary signature.
    let classical_ok = <S::Classical as ClassicalScheme>::verify(
        current_pk.classical(),
        &m_prime_rotation,
        S::ROTATE_LABEL,
        classical_sig,
    );
    let stateless_ok = <S::Pq as PqStatefulScheme>::verify_stateless_rotation(
        current_pk.pq_verify_key(),
        payload,
        &m_prime_rotation,
        stateless_sig,
    );

    // A valid authorization must not install a key that loses the classical
    // factor or targets an all-zero commitment (which `verify_bundle` rejects).
    // Keep both signature checks unconditional, including on refusal.
    let next_key_ok = subtle::Choice::from(u8::from(
        <S::Classical as ClassicalScheme>::public_key_is_valid(&payload.next_classical_pk),
    ));
    let next_commitment_ok =
        !subtle::ConstantTimeEq::ct_eq(payload.next_commitment.as_slice(), &[0u8; FIELD_LEN][..]);
    if bool::from(classical_ok & stateless_ok & next_key_ok & next_commitment_ok) {
        Some(NextStoredPublicKey {
            next_classical_pk: payload.next_classical_pk,
            next_commitment: payload.next_commitment,
        })
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "alloc")]
    use subtle::Choice;

    #[cfg(feature = "alloc")]
    use crate::budget::test_store::MemoryStore;

    // Minimal stand-in components, local to this test module: rotation.rs
    // has no dependency on a real classical or SHRINCS component, and
    // `StatefulSuite` requires full trait implementations regardless of
    // which methods a given test actually exercises.
    //
    // The classical and stateless-rotation halves below are not
    // cryptographic, but they are *functional*: each signature is a
    // deterministic function of the secret key and the exact bytes signed,
    // and verification recomputes and compares. That is what lets the
    // rotation-gate tests below exercise real properties (front-running,
    // single-byte tamper detection, kind-binding) against a fake component,
    // cheaply -- the expensive equivalents against the real SHRINCS
    // component live in `pqhybridsign-shrincs/tests/rotation.rs`.
    #[cfg(feature = "alloc")]
    #[derive(Clone, Copy, Debug)]
    pub struct FakeClassical;

    /// The byte pattern [`FakeClassical`] signs with: `SHA-256(key || len(label)
    /// || label || msg)`, tiled across the signature.
    ///
    /// `label` takes part because a real classical component uses it as its
    /// own domain separator -- sr25519 hands it straight to
    /// `schnorrkel::signing_context` -- and the rotation path's second
    /// separation layer is exactly that binding. A fake that ignored `label`
    /// would report a passing test for a suite that had lost the layer.
    /// `label` is length-prefixed so no label can be confused with a longer
    /// one whose tail happens to start the message.
    ///
    /// SHA-256 rather than an XOR fold, and tiled over the whole signature
    /// rather than one repeated byte, so distinguishing two labels does not
    /// come down to a one-byte coincidence.
    #[cfg(feature = "alloc")]
    fn classical_pattern(key: u8, label: &[u8], msg: &[u8]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update([key]);
        hasher.update((label.len() as u64).to_be_bytes());
        hasher.update(label);
        hasher.update(msg);
        hasher.finalize().into()
    }

    #[cfg(feature = "alloc")]
    impl ClassicalScheme for FakeClassical {
        const NAME: &'static str = "stub";
        const PUBLIC_KEY_LEN: usize = 1;
        const SECRET_KEY_LEN: usize = 1;
        const SIGNATURE_LEN: usize = 1;

        fn public_key_is_valid(pk: &[u8]) -> bool {
            // This test double uses one-byte keys but the rotation wire field
            // is fixed at 32 bytes; its verifier reads the first byte of either.
            pk.len() == Self::PUBLIC_KEY_LEN || pk.len() == FIELD_LEN
        }

        fn derive(seed: &[u8; 32], sk_out: &mut [u8], pk_out: &mut [u8]) -> Result<()> {
            sk_out.fill(seed[0]);
            pk_out.fill(seed[0]);
            Ok(())
        }
        fn public_key_from_secret(secret: &[u8], out: &mut [u8]) -> Result<()> {
            if secret.len() != Self::SECRET_KEY_LEN || out.len() != Self::PUBLIC_KEY_LEN {
                return Err(Error::ComponentFailure);
            }
            out.copy_from_slice(secret);
            Ok(())
        }
        fn sign(
            sk: &[u8],
            msg: &[u8],
            label: &'static [u8],
            _rng: &mut impl rand_core::CryptoRngCore,
            sig_out: &mut [u8],
        ) -> Result<()> {
            Self::sign_deterministic(sk, msg, b"", label, sig_out)
        }
        /// `sig_out` is filled with [`classical_pattern`], tiled, so a single
        /// flipped byte anywhere in the signature is detectable by
        /// [`Self::verify`] (needed by the "valid stateless, tampered
        /// classical half" test case).
        fn sign_deterministic(
            sk: &[u8],
            msg: &[u8],
            _nonce: &[u8],
            label: &'static [u8],
            sig_out: &mut [u8],
        ) -> Result<()> {
            let pattern = classical_pattern(sk.first().copied().unwrap_or(0), label, msg);
            for (i, out) in sig_out.iter_mut().enumerate() {
                *out = pattern[i % pattern.len()];
            }
            Ok(())
        }
        fn verify(pk: &[u8], msg: &[u8], label: &'static [u8], sig: &[u8]) -> Choice {
            let Some(&pk0) = pk.first() else {
                return Choice::from(0u8);
            };
            let pattern = classical_pattern(pk0, label, msg);
            Choice::from(u8::from(
                !sig.is_empty()
                    && sig
                        .iter()
                        .enumerate()
                        .all(|(i, &b)| b == pattern[i % pattern.len()]),
            ))
        }
    }

    #[cfg(feature = "alloc")]
    #[derive(Default)]
    pub struct FakeSecretKey {
        key: u8,
    }

    #[cfg(feature = "alloc")]
    impl zeroize::Zeroize for FakeSecretKey {
        fn zeroize(&mut self) {
            self.key.zeroize();
        }
    }

    /// Stand-in for a rotation domain separator: a real (non-linear) hash
    /// over `payload.kind`, `payload.next_classical_pk`, and the exact
    /// `m_prime_rotation` bytes actually signed. A linear fold (XOR/wrapping
    /// sum) is not safe here: `payload.kind` and `payload.next_classical_pk`
    /// already appear a second time inside `m_prime_rotation`, and a linear
    /// combination of the two can cancel a change in one against the
    /// matching change in the other -- which is exactly why the real domain
    /// separator (specification section 19.2) is a cryptographic hash, not
    /// an XOR fold. Using `sha2::Sha256` here (already a dependency of this
    /// crate) keeps this fake honest about that property instead of hiding
    /// it behind toy arithmetic.
    #[cfg(feature = "alloc")]
    fn mix(payload: &RotationPayload, m_prime_rotation: &[u8]) -> u8 {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update([payload.kind.to_u8()]);
        hasher.update(payload.next_classical_pk);
        hasher.update(m_prime_rotation);
        hasher.finalize()[0]
    }

    #[cfg(feature = "alloc")]
    pub struct FakePq;

    // How many rotation signatures `FakePq` has made on this thread. A
    // refused `sign_rotation` leaves a zeroed buffer whether or not the
    // component signed first, so the buffer cannot show the order of the
    // charge and the signature. The count can.
    #[cfg(feature = "alloc")]
    std::thread_local! {
        static ROTATION_SIGNATURES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    }

    #[cfg(feature = "alloc")]
    impl PqStatefulScheme for FakePq {
        const NAME: &'static str = "fake";
        const SEED_LEN: usize = 1;
        // 32, matching `RotationPayload`'s fixed 32-byte commitment fields.
        // A component whose stored form is a different width could never
        // appear in a `RotationPayload` at all, so a 1-byte stand-in here
        // would be testing a suite that cannot exist.
        const PUBLIC_KEY_LEN: usize = FIELD_LEN;
        const VERIFY_KEY_LEN: usize = 1;
        const SECRET_KEY_LEN: usize = 1;
        const LEAF_CAPACITY_LIMIT: u32 = 1;
        const FIXED_STATEFUL_SIG_LEN: usize = 0;
        const STATELESS_SIG_LEN: usize = 1;
        const STATELESS_BUDGET: u64 = 1;

        type SecretKey = FakeSecretKey;

        fn keygen_from_seed(
            seed: &[u8],
            _max_signatures: u32,
            vk_out: &mut [u8],
        ) -> Result<Self::SecretKey> {
            let key = seed.first().copied().unwrap_or(0);
            vk_out.fill(key);
            Ok(FakeSecretKey { key })
        }
        fn leaf_capacity(_sk: &Self::SecretKey) -> u32 {
            0
        }
        fn next_leaf(_sk: &Self::SecretKey) -> u32 {
            0
        }
        fn verify_key_from_secret(sk: &Self::SecretKey, out: &mut [u8]) -> Result<()> {
            if out.len() != Self::VERIFY_KEY_LEN {
                return Err(Error::ComponentFailure);
            }
            out.fill(sk.key);
            Ok(())
        }
        fn export_secret_key(_sk: &Self::SecretKey, _out: &mut [u8]) -> Result<()> {
            Ok(())
        }
        fn import_secret_key(_bytes: &[u8]) -> Result<Self::SecretKey> {
            Ok(FakeSecretKey::default())
        }
        fn precheck(_msg: &[u8]) -> bool {
            true
        }
        fn max_stateful_sig_len(_max_signatures: u32) -> usize {
            0
        }
        fn max_signatures_from_vk(verify_key: &[u8]) -> Result<u32> {
            if verify_key.len() != Self::VERIFY_KEY_LEN {
                return Err(Error::BadLength {
                    expected: Self::VERIFY_KEY_LEN,
                    actual: verify_key.len(),
                });
            }
            // This fake's one-byte verify key carries no `maxSignatures`
            // field to read a bound out of, so the bound is its declared
            // ceiling. Written as the constant rather than a literal so the
            // two cannot drift apart. Deliberately not `u32::MAX`: a fake
            // that returned the widest value would reproduce, inside the
            // test suite, the very defect this method removes.
            Ok(Self::LEAF_CAPACITY_LIMIT)
        }
        fn sign_stateful(
            _sk: &mut Self::SecretKey,
            _vk: &[u8],
            _msg: &[u8],
            _sig_out: &mut [u8],
        ) -> Result<usize> {
            Ok(0)
        }
        fn sign_stateless(
            _sk: &Self::SecretKey,
            _msg: &[u8],
            _sig_out: &mut [u8],
        ) -> Result<usize> {
            Ok(0)
        }
        fn verify_stateful(_vk: &[u8], _msg: &[u8], _sig: &[u8]) -> Choice {
            Choice::from(0u8)
        }
        fn verify_stateless(_vk: &[u8], _msg: &[u8], _sig: &[u8]) -> Choice {
            Choice::from(0u8)
        }
        fn sign_stateless_rotation(
            sk: &Self::SecretKey,
            payload: &RotationPayload,
            m_prime_rotation: &[u8],
            sig_out: &mut [u8],
        ) -> Result<usize> {
            ROTATION_SIGNATURES.with(|count| count.set(count.get() + 1));
            sig_out[0] = sk.key ^ mix(payload, m_prime_rotation);
            Ok(1)
        }
        fn verify_stateless_rotation(
            vk: &[u8],
            payload: &RotationPayload,
            m_prime_rotation: &[u8],
            sig: &[u8],
        ) -> Choice {
            let (Some(&vk0), Some(&sig0)) = (vk.first(), sig.first()) else {
                return Choice::from(0u8);
            };
            Choice::from(u8::from(
                sig.len() == 1 && sig0 == (vk0 ^ mix(payload, m_prime_rotation)),
            ))
        }
        fn stateless_key_material(vk: &[u8]) -> Result<&[u8]> {
            Ok(vk)
        }
    }

    /// Stand-in commitment: a hash of the verify key, so two verify keys
    /// give two commitments and no test can pass by handing a verify key
    /// back as its own commitment. Deliberately not the identity function
    /// and not a constant.
    #[cfg(feature = "alloc")]
    fn fake_commitment(verify_key: &[u8]) -> [u8; FIELD_LEN] {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"fake-commitment");
        hasher.update(verify_key);
        hasher.finalize().into()
    }

    #[cfg(feature = "alloc")]
    impl stateful_composite::CommittedVerifyKey for FakePq {
        fn verify_committed_key(stored_public_key: &[u8], verify_key: &[u8]) -> Result<()> {
            if stored_public_key.len() != <Self as PqStatefulScheme>::PUBLIC_KEY_LEN {
                return Err(Error::BadLength {
                    expected: <Self as PqStatefulScheme>::PUBLIC_KEY_LEN,
                    actual: stored_public_key.len(),
                });
            }
            if verify_key.len() != <Self as PqStatefulScheme>::VERIFY_KEY_LEN {
                return Err(Error::BadLength {
                    expected: <Self as PqStatefulScheme>::VERIFY_KEY_LEN,
                    actual: verify_key.len(),
                });
            }
            // Recomputed from the verify key's own material, never read out
            // of it: a commitment a key carries inside itself proves only
            // that the key is internally consistent, which an attacker's
            // freshly generated key also is.
            let recomputed = fake_commitment(verify_key);
            if stored_public_key == recomputed.as_slice() {
                Ok(())
            } else {
                Err(Error::ComponentFailure)
            }
        }

        // Mirrors `fake_commitment` exactly, matching `verify_committed_key`
        // above: whatever this writes is what that accepts.
        fn compute_committed_key(verify_key: &[u8], out: &mut [u8]) -> Result<()> {
            if verify_key.len() != <Self as PqStatefulScheme>::VERIFY_KEY_LEN {
                return Err(Error::BadLength {
                    expected: <Self as PqStatefulScheme>::VERIFY_KEY_LEN,
                    actual: verify_key.len(),
                });
            }
            if out.len() != <Self as PqStatefulScheme>::PUBLIC_KEY_LEN {
                return Err(Error::BadLength {
                    expected: <Self as PqStatefulScheme>::PUBLIC_KEY_LEN,
                    actual: out.len(),
                });
            }
            out.copy_from_slice(&fake_commitment(verify_key));
            Ok(())
        }
    }

    #[cfg(feature = "alloc")]
    crate::hybrid_stateful_suite! {
        FakeH,
        classical = FakeClassical as "stub",
        pq = FakePq as "fake",
        label = "hybrid-stub-fake-v1",
        label_len = 20,
        rotate_label = "hybrid-stub-fake-rotate-v1",
        rotate_label_len = 27,
    }

    /// A payload whose `current_commitment` names no particular key. Enough
    /// for the encoding tests, which never reach the rotation gate; anything
    /// that calls [`verify_rotation`] wants [`payload_for`] instead.
    fn payload() -> RotationPayload {
        RotationPayload {
            kind: RotationKind::StatefulGraft,
            current_commitment: [1u8; 32],
            next_commitment: [2u8; 32],
            next_classical_pk: [3u8; 32],
        }
    }

    /// The same payload, with `current_commitment` set to the commitment
    /// `pk` actually carries -- what an owner authorizing a rotation against
    /// `pk` would write. `verify_rotation` refuses anything else, so a
    /// negative test built on [`payload`] alone would pass on the commitment
    /// check rather than on the property it means to prove.
    #[cfg(feature = "alloc")]
    fn payload_for(pk: &stateful_composite::PublicKey<FakeH>) -> RotationPayload {
        RotationPayload {
            current_commitment: fake_commitment(pk.pq_verify_key()),
            ..payload()
        }
    }

    #[test]
    fn a_payload_round_trips_through_encode_and_decode() {
        let p = payload();
        let mut buf = [0u8; ROTATION_PAYLOAD_LEN];
        let written = p.encode(&mut buf).expect("encode");
        assert_eq!(written, ROTATION_PAYLOAD_LEN);

        let decoded = RotationPayload::decode(&buf).expect("decode");
        assert_eq!(decoded, p);
    }

    #[test]
    fn every_byte_but_the_two_valid_kinds_fails_to_decode() {
        for kind in 0u8..=u8::MAX {
            if kind == 0x01 || kind == 0x02 {
                continue;
            }
            let mut buf = [0u8; ROTATION_PAYLOAD_LEN];
            buf[0] = kind;
            assert_eq!(
                RotationPayload::decode(&buf).err(),
                Some(Error::BadRotationKind { kind }),
                "kind {kind:#04x} must be rejected"
            );
        }
    }

    #[test]
    fn a_short_or_long_buffer_fails_to_decode() {
        let mut buf = [0u8; ROTATION_PAYLOAD_LEN];
        buf[0] = 0x01;

        assert_eq!(
            RotationPayload::decode(&buf[..ROTATION_PAYLOAD_LEN - 1]).err(),
            Some(Error::BadLength {
                expected: ROTATION_PAYLOAD_LEN,
                actual: ROTATION_PAYLOAD_LEN - 1
            })
        );

        let mut long = [0u8; ROTATION_PAYLOAD_LEN + 1];
        long[..ROTATION_PAYLOAD_LEN].copy_from_slice(&buf);
        assert_eq!(
            RotationPayload::decode(&long).err(),
            Some(Error::BadLength {
                expected: ROTATION_PAYLOAD_LEN,
                actual: ROTATION_PAYLOAD_LEN + 1
            })
        );
    }

    // Reads a `FakeH` associated constant, and `FakeH` comes from the
    // fixture suite above, which this module can only declare under
    // `alloc`: it imports the component traits under that feature. The
    // constant does not vary by feature, so the other two configurations
    // cover it.
    #[cfg(feature = "alloc")]
    #[test]
    fn rotate_label_ends_in_a_null_byte_with_the_declared_length() {
        assert_eq!(FakeH::ROTATE_LABEL, b"hybrid-stub-fake-rotate-v1\0");
        assert_eq!(FakeH::ROTATE_LABEL.len(), 27);
        assert_eq!(*FakeH::ROTATE_LABEL.last().unwrap(), 0u8);
    }

    // Uses the allocating `m_prime_rotation` wrapper.
    #[cfg(feature = "alloc")]
    #[test]
    fn m_prime_rotation_differs_from_m_prime_over_the_same_bytes() {
        let (_sk, pk) = stateful_composite::keygen::<FakeH>(&[1u8; 32], 1).expect("keygen");
        let p = payload();
        let ctx = b"chain";

        let rotation = m_prime_rotation::<FakeH>(pk.as_ref(), &p, ctx).expect("m_prime_rotation");

        let mut payload_bytes = [0u8; ROTATION_PAYLOAD_LEN];
        p.encode(&mut payload_bytes).expect("encode");

        // The commitment is over the ordinary label, so the rotation and the
        // ordinary framing name one key; only the label in front differs.
        let commitment = message::public_key_commitment(FakeH::LABEL, pk.as_ref());
        let mut expected = alloc::vec![0x02u8];
        expected.extend_from_slice(FakeH::ROTATE_LABEL);
        expected.extend_from_slice(&commitment);
        expected.push(ctx.len() as u8);
        expected.extend_from_slice(ctx);
        expected.extend_from_slice(&payload_bytes);
        assert_eq!(
            rotation, expected,
            "M'_rotation must match the specified layout"
        );

        let ordinary =
            message::m_prime(FakeH::LABEL, &commitment, ctx, &payload_bytes).expect("m_prime");
        assert_ne!(
            rotation, ordinary,
            "the rotate and ordinary labels differ, so the two M' encodings must differ too"
        );
    }

    // ------------------------------------------------------------------
    // `sign_rotation` / `verify_rotation`: the AND gate.
    // ------------------------------------------------------------------

    #[cfg(feature = "alloc")]
    #[test]
    fn a_valid_rotation_verifies() {
        let (sk, pk) = stateful_composite::keygen::<FakeH>(&[1u8; 32], 1).expect("keygen");
        let p = payload_for(&pk);
        let ctx = b"chain";

        let mut sig = alloc::vec![0u8; rotation_signature_len::<FakeH>()];
        let written = sign_rotation::<FakeH>(&sk, &mut MemoryStore::default(), ctx, &p, &mut sig)
            .expect("sign_rotation");
        assert_eq!(written, sig.len());

        assert_eq!(
            verify_rotation::<FakeH>(&pk, ctx, &p, &sig),
            Some(NextStoredPublicKey {
                next_classical_pk: p.next_classical_pk,
                next_commitment: p.next_commitment,
            })
        );
    }

    /// Specification section 19.2's central property, and the reason
    /// `sign_stateless_rotation`/`verify_stateless_rotation` exist as
    /// separate methods rather than reusing the ordinary stateless path: a
    /// stateless rotation signature must not be reusable against a
    /// different `NextClassicalPK`.
    #[cfg(feature = "alloc")]
    #[test]
    fn the_front_running_attack_fails() {
        // An honest rotation authorizing NextClassicalPK = A.
        let (sk, pk) = stateful_composite::keygen::<FakeH>(&[2u8; 32], 1).expect("keygen");
        let ctx = b"chain";
        let mut payload_a = payload_for(&pk);
        payload_a.next_classical_pk = [0xAAu8; 32];

        let mut honest_sig = alloc::vec![0u8; rotation_signature_len::<FakeH>()];
        sign_rotation::<FakeH>(
            &sk,
            &mut MemoryStore::default(),
            ctx,
            &payload_a,
            &mut honest_sig,
        )
        .expect("sign_rotation");

        // The attacker keeps the honest stateless half unchanged, and pairs
        // it with a fresh, valid classical co-signature over a payload
        // naming NextClassicalPK = B.
        let mut payload_b = payload_a;
        payload_b.next_classical_pk = [0xBBu8; 32];
        let classical_len = encoding_path::CLASSICAL_SIG_LEN;
        let mut forged = honest_sig.clone();
        sign_rotation_classical_half::<FakeH>(&sk, ctx, &payload_b, &mut forged[..classical_len])
            .expect("classical sign");

        assert!(
            verify_rotation::<FakeH>(&pk, ctx, &payload_b, &forged).is_none(),
            "a stateless signature bound to NextClassicalPK = A must not \
             verify once paired with a classical co-signature naming \
             NextClassicalPK = B"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn either_half_tampered_alone_is_rejected() {
        let (sk, pk) = stateful_composite::keygen::<FakeH>(&[3u8; 32], 1).expect("keygen");
        let p = payload_for(&pk);
        let ctx = b"chain";
        let mut sig = alloc::vec![0u8; rotation_signature_len::<FakeH>()];
        sign_rotation::<FakeH>(&sk, &mut MemoryStore::default(), ctx, &p, &mut sig)
            .expect("sign_rotation");
        assert!(verify_rotation::<FakeH>(&pk, ctx, &p, &sig).is_some());

        // The first byte is in the classical half, the last in the
        // stateless half; the other half stays valid each time.
        for at in [0, sig.len() - 1] {
            let mut bad = sig.clone();
            bad[at] ^= 0x01;
            assert!(
                verify_rotation::<FakeH>(&pk, ctx, &p, &bad).is_none(),
                "a flipped byte at {at} was accepted"
            );
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn an_ordinary_classical_signature_cannot_be_spliced_in_as_the_rotation_co_signature() {
        let (sk, pk) = stateful_composite::keygen::<FakeH>(&[5u8; 32], 1).expect("keygen");
        let p = payload_for(&pk);
        let ctx = b"chain";
        let mut sig = alloc::vec![0u8; rotation_signature_len::<FakeH>()];
        sign_rotation::<FakeH>(&sk, &mut MemoryStore::default(), ctx, &p, &mut sig)
            .expect("sign_rotation");

        // An ordinary (non-rotation) M' over the payload's own bytes as an
        // application message, signed under the ordinary label.
        let mut payload_bytes = [0u8; ROTATION_PAYLOAD_LEN];
        p.encode(&mut payload_bytes).expect("encode");
        let commitment = message::public_key_commitment(FakeH::LABEL, pk.as_ref());
        let ordinary_m_prime =
            message::m_prime(FakeH::LABEL, &commitment, ctx, &payload_bytes).expect("m_prime");
        let classical_len = encoding_path::CLASSICAL_SIG_LEN;
        FakeClassical::sign_deterministic(
            sk.classical_bytes(),
            &ordinary_m_prime,
            ctx,
            FakeH::LABEL,
            &mut sig[..classical_len],
        )
        .expect("classical sign");
        // (This one signs the ordinary M' directly, not through
        // `sign_rotation_classical_half`, which only ever builds
        // `M'_rotation`: the whole point of this test is a signature over
        // the *ordinary* framing.)

        assert!(
            verify_rotation::<FakeH>(&pk, ctx, &p, &sig).is_none(),
            "an ordinary classical signature must not verify as a rotation \
             co-signature, because LABEL and ROTATE_LABEL differ"
        );
    }

    // ------------------------------------------------------------------
    // The second separation layer: the label handed to the classical
    // component itself, not just the label inside `M'_rotation`'s bytes.
    //
    // The two tests below hold the signed bytes fixed and vary only the
    // label argument, so they fail if the rotation path ever goes back to
    // passing `S::LABEL` -- even though `M'_rotation` would still carry
    // `ROTATE_LABEL` and the splice test above would still pass.
    // ------------------------------------------------------------------

    /// A rotation co-signature must not verify under the ordinary signing
    /// context.
    #[cfg(feature = "alloc")]
    #[test]
    fn a_rotation_co_signature_does_not_verify_under_the_ordinary_label() {
        let (sk, pk) = stateful_composite::keygen::<FakeH>(&[8u8; 32], 1).expect("keygen");
        let p = payload();
        let ctx = b"chain";

        let mut classical = alloc::vec![0u8; encoding_path::CLASSICAL_SIG_LEN];
        sign_rotation_classical_half::<FakeH>(&sk, ctx, &p, &mut classical)
            .expect("classical sign");

        let m_prime_rotation =
            m_prime_rotation::<FakeH>(pk.as_ref(), &p, ctx).expect("m_prime_rotation");

        assert!(
            bool::from(FakeClassical::verify(
                pk.classical(),
                &m_prime_rotation,
                FakeH::ROTATE_LABEL,
                &classical,
            )),
            "the rotation co-signature must verify under ROTATE_LABEL, the \
             label the rotation path signs with"
        );
        assert!(
            !bool::from(FakeClassical::verify(
                pk.classical(),
                &m_prime_rotation,
                FakeH::LABEL,
                &classical,
            )),
            "the rotation co-signature must not verify under LABEL: the \
             classical component's own domain separator has to separate the \
             rotation path from the ordinary one on its own, without relying \
             on M'_rotation's bytes"
        );
    }

    /// The converse: a classical signature over the exact `M'_rotation`
    /// bytes, made under the *ordinary* label, must not pass the rotation
    /// gate. Only the label differs from an accepted co-signature here, so
    /// `M'_rotation`'s own framing cannot be what rejects it.
    #[cfg(feature = "alloc")]
    #[test]
    fn an_ordinary_label_signature_over_m_prime_rotation_fails_the_rotation_gate() {
        let (sk, pk) = stateful_composite::keygen::<FakeH>(&[9u8; 32], 1).expect("keygen");
        let p = payload_for(&pk);
        let ctx = b"chain";

        let mut sig = alloc::vec![0u8; rotation_signature_len::<FakeH>()];
        sign_rotation::<FakeH>(&sk, &mut MemoryStore::default(), ctx, &p, &mut sig)
            .expect("sign_rotation");
        assert!(
            verify_rotation::<FakeH>(&pk, ctx, &p, &sig).is_some(),
            "baseline: the unmodified rotation must verify"
        );

        // Same key, same signed bytes, same stateless half -- only the
        // classical component's label changes.
        let m_prime_rotation =
            m_prime_rotation::<FakeH>(pk.as_ref(), &p, ctx).expect("m_prime_rotation");
        FakeClassical::sign_deterministic(
            sk.classical_bytes(),
            &m_prime_rotation,
            ctx,
            FakeH::LABEL,
            &mut sig[..encoding_path::CLASSICAL_SIG_LEN],
        )
        .expect("classical sign");

        assert!(
            verify_rotation::<FakeH>(&pk, ctx, &p, &sig).is_none(),
            "a classical signature made under LABEL must not pass the \
             rotation gate, which verifies under ROTATE_LABEL"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn changing_rotation_kind_alone_invalidates_the_stateless_half() {
        let (sk, pk) = stateful_composite::keygen::<FakeH>(&[6u8; 32], 1).expect("keygen");
        let ctx = b"chain";
        let mut original = payload_for(&pk);
        original.kind = RotationKind::StatefulGraft;

        let mut sig = alloc::vec![0u8; rotation_signature_len::<FakeH>()];
        sign_rotation::<FakeH>(&sk, &mut MemoryStore::default(), ctx, &original, &mut sig)
            .expect("sign_rotation");

        let mut flipped = original;
        flipped.kind = RotationKind::FullSwap;

        // A fresh, valid classical co-signature over the flipped-kind
        // payload, paired with the original (unmodified) stateless half.
        let classical_len = encoding_path::CLASSICAL_SIG_LEN;
        let mut forged = sig.clone();
        sign_rotation_classical_half::<FakeH>(&sk, ctx, &flipped, &mut forged[..classical_len])
            .expect("classical sign");

        assert!(
            verify_rotation::<FakeH>(&pk, ctx, &flipped, &forged).is_none(),
            "the stateless half was bound to RotationKind::StatefulGraft and \
             must not verify once the kind changes to RotationKind::FullSwap"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn install_returns_the_next_stored_key_differing_from_current_in_both_halves() {
        let (sk, pk) = stateful_composite::keygen::<FakeH>(&[7u8; 32], 1).expect("keygen");
        let ctx = b"chain";
        let mut p = payload_for(&pk);
        p.kind = RotationKind::FullSwap;
        p.next_classical_pk = [0x42u8; 32];
        p.next_commitment = [0x99u8; 32];

        let mut sig = alloc::vec![0u8; rotation_signature_len::<FakeH>()];
        sign_rotation::<FakeH>(&sk, &mut MemoryStore::default(), ctx, &p, &mut sig)
            .expect("sign_rotation");

        let next = verify_rotation::<FakeH>(&pk, ctx, &p, &sig).expect("valid rotation");
        assert_ne!(
            &next.next_classical_pk[..1],
            pk.classical(),
            "the classical half must differ from the current stored key"
        );
        assert_ne!(
            next.next_commitment, p.current_commitment,
            "the commitment half must differ from the current stored key"
        );
    }

    /// The commitment is what ties an authorization to one current key.
    /// A payload naming a different key must be refused even when both
    /// signatures over it are perfectly valid, because the signatures only
    /// prove who authorized it, never which key it was authorized against.
    #[cfg(feature = "alloc")]
    #[test]
    fn verify_rotation_refuses_a_payload_naming_a_different_current_key() {
        let (sk, pk) = stateful_composite::keygen::<FakeH>(&[15u8; 32], 1).expect("keygen");
        let ctx = b"chain";
        let p = payload_for(&pk);

        let mut sig = alloc::vec![0u8; rotation_signature_len::<FakeH>()];
        sign_rotation::<FakeH>(&sk, &mut MemoryStore::default(), ctx, &p, &mut sig)
            .expect("sign_rotation");

        // Control: the honest payload verifies.
        assert!(
            verify_rotation::<FakeH>(&pk, ctx, &p, &sig).is_some(),
            "the honest rotation must still verify"
        );

        // A payload whose current_commitment names some other key. The signer
        // refuses it before charging anything.
        let mut forged = p;
        forged.current_commitment = [0x5au8; 32];
        let mut forged_sig = alloc::vec![0u8; rotation_signature_len::<FakeH>()];
        let mut fresh = MemoryStore::default();
        assert_eq!(
            sign_rotation::<FakeH>(&sk, &mut fresh, ctx, &forged, &mut forged_sig),
            Err(Error::ComponentFailure),
            "the signer must refuse a payload that names another current key"
        );
        assert_eq!(fresh.consumed_for(sk_material(&sk)), None);

        // Both halves signed directly, so they are genuinely valid: the point
        // is that valid signatures are not enough for the verifier either.
        let frame = m_prime_rotation::<FakeH>(pk.as_ref(), &forged, ctx).expect("frame");
        let classical_len = encoding_path::CLASSICAL_SIG_LEN;
        write_classical_half::<FakeH>(&sk, ctx, &frame, &mut forged_sig[..classical_len])
            .expect("classical half");
        FakePq::sign_stateless_rotation(
            sk.pq_secret_key(),
            &forged,
            &frame,
            &mut forged_sig[classical_len..],
        )
        .expect("stateless half");

        assert!(
            verify_rotation::<FakeH>(&pk, ctx, &forged, &forged_sig).is_none(),
            "a payload whose current_commitment is not this key's must be refused"
        );
    }

    // ------------------------------------------------------------------
    // The few-time stateless budget on the rotation path (specification
    // sections 19.3 and 21). `FakePq::STATELESS_BUDGET` is 1, so a whole
    // budget is one signature wide and every boundary is reachable.
    // ------------------------------------------------------------------

    /// A rotation authorization is itself a stateless signature, so it must
    /// decrement the few-time budget. Signing one leaves the bound spent,
    /// which is only observable because the fake component's budget is 1.
    #[cfg(feature = "alloc")]
    #[test]
    fn the_rotation_authorization_itself_decrements_the_budget() {
        let (sk, pk) = stateful_composite::keygen::<FakeH>(&[10u8; 32], 1).expect("keygen");
        let ctx = b"chain";
        let mut budget = MemoryStore::default();
        let material = sk_material(&sk);

        assert_eq!(
            budget.consumed_for(material),
            None,
            "a fresh key has spent nothing"
        );

        let mut sig = alloc::vec![0u8; rotation_signature_len::<FakeH>()];
        sign_rotation::<FakeH>(&sk, &mut budget, ctx, &payload_for(&pk), &mut sig)
            .expect("sign_rotation");

        assert_eq!(
            budget.consumed_for(material),
            Some(1),
            "the rotation signature must be charged like any other stateless signature"
        );
    }

    /// A `FullSwap`-labelled rotation whose stateless material does not
    /// actually change must not refill the bound. This is the original
    /// finding in its exact shape: the label says "full swap", the
    /// commitment changes on install, and the budget must carry on
    /// regardless, because `pkSeed || hypertreeRoot` is what it is keyed to.
    #[cfg(feature = "alloc")]
    #[test]
    fn a_rotation_that_leaves_the_material_unchanged_does_not_reset_the_budget() {
        let (sk, pk) = stateful_composite::keygen::<FakeH>(&[11u8; 32], 1).expect("keygen");
        let ctx = b"chain";
        let mut budget = MemoryStore::default();
        let material = sk_material(&sk);

        // First rotation: a stateful-only graft, which by definition leaves
        // the stateless material alone. It spends the whole budget of 1.
        let mut sig = alloc::vec![0u8; rotation_signature_len::<FakeH>()];
        sign_rotation::<FakeH>(&sk, &mut budget, ctx, &payload_for(&pk), &mut sig)
            .expect("first rotation");
        assert_eq!(budget.consumed_for(material), Some(1));

        // Second rotation, labelled FullSwap and naming a different next
        // commitment and next classical key -- everything a rotation can
        // change except the stateless material itself. It must be refused,
        // because the bound did not refill.
        let mut swap = payload_for(&pk);
        swap.kind = RotationKind::FullSwap;
        swap.next_commitment = [0x99u8; 32];
        swap.next_classical_pk = [0x42u8; 32];
        assert_eq!(
            sign_rotation::<FakeH>(&sk, &mut budget, ctx, &swap, &mut sig),
            Err(Error::StatelessBudgetExhausted),
            "a FullSwap label must not refill a bound the material still owns"
        );
        assert_eq!(
            budget.consumed_for(material),
            Some(1),
            "the refused rotation must record nothing"
        );
    }

    /// The bound clears only when the stateless material genuinely changes.
    /// A key derived from a different root seed has different material,
    /// so it starts unspent -- while the old material's count stays exactly
    /// where it was.
    #[cfg(feature = "alloc")]
    #[test]
    fn the_budget_clears_only_when_the_material_actually_changes() {
        let (old, old_pk) =
            stateful_composite::keygen::<FakeH>(&[12u8; 32], 1).expect("keygen old");
        let (new, new_pk) =
            stateful_composite::keygen::<FakeH>(&[13u8; 32], 1).expect("keygen new");
        let ctx = b"chain";
        let mut budget = MemoryStore::default();
        assert_ne!(
            sk_material(&old),
            sk_material(&new),
            "two root seeds must give two stateless materials"
        );

        let mut sig = alloc::vec![0u8; rotation_signature_len::<FakeH>()];
        sign_rotation::<FakeH>(&old, &mut budget, ctx, &payload_for(&old_pk), &mut sig)
            .expect("old signs");
        sign_rotation::<FakeH>(&new, &mut budget, ctx, &payload_for(&new_pk), &mut sig)
            .expect("new signs");

        assert_eq!(budget.consumed_for(sk_material(&old)), Some(1));
        assert_eq!(
            budget.consumed_for(sk_material(&new)),
            Some(1),
            "the newly installed material starts its own count"
        );
    }

    /// A store that cannot record the charge must refuse the rotation
    /// outright: the stateless component must not sign, because a rotation
    /// signature whose charge a restart forgets is a rotation the budget
    /// never saw. The signer's own call count shows that. The buffer cannot,
    /// because a refused call zeroes it in either order.
    #[cfg(feature = "alloc")]
    #[test]
    fn a_budget_store_failure_refuses_the_rotation_and_signs_nothing() {
        let (sk, pk) = stateful_composite::keygen::<FakeH>(&[14u8; 32], 1).expect("keygen");
        let ctx = b"chain";
        let mut budget = MemoryStore::default();
        budget.fail = true;
        ROTATION_SIGNATURES.with(|count| count.set(0));

        // Filled with a recognisable pattern first. A refused call zeroes
        // the whole buffer, so a fresh buffer of zeros would pass without
        // showing that.
        let mut sig = alloc::vec![0xEEu8; rotation_signature_len::<FakeH>()];
        assert_eq!(
            sign_rotation::<FakeH>(&sk, &mut budget, ctx, &payload_for(&pk), &mut sig),
            Err(Error::BudgetStoreFailed)
        );
        assert_eq!(budget.consumed_for(sk_material(&sk)), None);
        assert_eq!(
            ROTATION_SIGNATURES.with(core::cell::Cell::get),
            0,
            "the component must not sign when the charge did not land"
        );
        assert!(
            sig.iter().all(|byte| *byte == 0),
            "a refused call leaves a zeroed buffer"
        );

        // Once the store recovers, the same unit is still available.
        budget.fail = false;
        sign_rotation::<FakeH>(&sk, &mut budget, ctx, &payload_for(&pk), &mut sig)
            .expect("repaired");
        assert_eq!(budget.consumed_for(sk_material(&sk)), Some(1));
        // The count moves when the component does sign, so the zero above
        // is not a counter that never counts.
        assert_eq!(ROTATION_SIGNATURES.with(core::cell::Cell::get), 1);
    }

    /// `sign_rotation` checks the key for itself and does not rely on import.
    #[cfg(feature = "alloc")]
    #[test]
    fn a_key_whose_cached_verify_key_is_not_its_own_charges_nothing() {
        let (mut sk, pk) = stateful_composite::keygen::<FakeH>(&[15u8; 32], 1).expect("keygen");
        let (_other, other_pk) =
            stateful_composite::keygen::<FakeH>(&[16u8; 32], 1).expect("keygen");
        assert_ne!(pk.pq_verify_key(), other_pk.pq_verify_key());
        let own_material = sk_material(&sk).to_vec();
        sk.set_cached_verify_key(other_pk.pq_verify_key());

        let mut budget = MemoryStore::default();
        let mut sig = alloc::vec![0xEEu8; rotation_signature_len::<FakeH>()];
        for payload in [payload_for(&pk), payload_for(&other_pk)] {
            assert_eq!(
                sign_rotation::<FakeH>(&sk, &mut budget, b"chain", &payload, &mut sig),
                Err(Error::ComponentFailure)
            );
        }
        assert_eq!(budget.consumed_for(&own_material), None);
        assert_eq!(budget.consumed_for(sk_material(&sk)), None);
        assert!(sig.iter().all(|byte| *byte == 0));
    }

    /// The stateless material `sign_rotation` charges against, read the same
    /// way it reads it: out of the key's own cached verify key.
    #[cfg(feature = "alloc")]
    fn sk_material(sk: &stateful_composite::SecretKey<FakeH>) -> &[u8] {
        <<FakeH as StatefulSuite>::Pq as PqStatefulScheme>::stateless_key_material(
            sk.pq_verify_key(),
        )
        .expect("the fake component parses its own verify key")
    }

    #[cfg(feature = "alloc")]
    crate::hybrid_stateful_suite! {
        EdFakeH,
        classical = crate::classical::Ed25519 as "ed25519",
        pq = FakePq as "fake",
        label = "hybrid-ed25519-fake-v1",
        label_len = 23,
        rotate_label = "hybrid-ed25519-fake-rotate-v1",
        rotate_label_len = 30,
    }

    #[cfg(feature = "alloc")]
    crate::hybrid_stateful_suite! {
        SrFakeH,
        classical = crate::classical::Sr25519 as "sr25519",
        pq = FakePq as "fake",
        label = "hybrid-sr25519-fake-v1",
        label_len = 23,
        rotate_label = "hybrid-sr25519-fake-rotate-v1",
        rotate_label_len = 30,
    }

    /// `sign_rotation` refuses `payload`, whose next classical key fails
    /// admission, and charges nothing. Then both halves are signed directly,
    /// so the verifier tests below still hold a valid authorization for it.
    #[cfg(feature = "alloc")]
    fn refused_by_the_signer_then_signed_directly<S>(
        sk: &stateful_composite::SecretKey<S>,
        pk: &stateful_composite::PublicKey<S>,
        ctx: &[u8],
        payload: &RotationPayload,
        sig: &mut [u8],
    ) where
        S: StatefulSuite<Pq = FakePq>,
    {
        let mut budget = MemoryStore::default();
        let mut refused = alloc::vec![0xEEu8; sig.len()];
        assert_eq!(
            sign_rotation::<S>(sk, &mut budget, ctx, payload, &mut refused),
            Err(Error::ComponentFailure),
            "the signer must refuse a successor key the verifier refuses"
        );
        let material = FakePq::stateless_key_material(sk.pq_verify_key()).expect("material");
        assert_eq!(budget.consumed_for(material), None, "nothing is charged");
        assert!(refused.iter().all(|byte| *byte == 0));

        let frame = m_prime_rotation::<S>(pk.as_ref(), payload, ctx).expect("frame");
        let classical_len = encoding_path::CLASSICAL_SIG_LEN;
        write_classical_half::<S>(sk, ctx, &frame, &mut sig[..classical_len])
            .expect("classical half");
        FakePq::sign_stateless_rotation(
            sk.pq_secret_key(),
            payload,
            &frame,
            &mut sig[classical_len..],
        )
        .expect("stateless half");
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn valid_authorization_cannot_install_an_identity_sr25519_key() {
        use crate::classical::Sr25519;
        let (sk, pk) = stateful_composite::keygen::<SrFakeH>(&[42; 32], 1).unwrap();
        let ctx = b"identity key rotation";
        let mut sig = alloc::vec![0; rotation_signature_len::<SrFakeH>()];
        for kind in [RotationKind::FullSwap, RotationKind::StatefulGraft] {
            let mut p = RotationPayload {
                kind,
                current_commitment: fake_commitment(pk.pq_verify_key()),
                next_commitment: [2; 32],
                next_classical_pk: pk.classical().try_into().unwrap(),
            };
            sign_rotation::<SrFakeH>(&sk, &mut MemoryStore::default(), ctx, &p, &mut sig).unwrap();
            assert!(verify_rotation::<SrFakeH>(&pk, ctx, &p, &sig).is_some());
            p.next_classical_pk = [0; 32];
            refused_by_the_signer_then_signed_directly::<SrFakeH>(&sk, &pk, ctx, &p, &mut sig);
            let m = m_prime_rotation::<SrFakeH>(pk.as_ref(), &p, ctx).unwrap();
            // Authorization is valid for the exact identity target, so only
            // the replacement key's admission policy can refuse this rotation.
            assert!(bool::from(Sr25519::verify(
                pk.classical(),
                &m,
                SrFakeH::ROTATE_LABEL,
                &sig[..64]
            )));
            assert!(bool::from(FakePq::verify_stateless_rotation(
                pk.pq_verify_key(),
                &p,
                &m,
                &sig[64..]
            )));
            assert!(verify_rotation::<SrFakeH>(&pk, ctx, &p, &sig).is_none());
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn valid_authorization_cannot_install_a_weak_ed25519_key() {
        use crate::classical::Ed25519;
        use curve25519_dalek::constants::EIGHT_TORSION;
        let (sk, pk) = stateful_composite::keygen::<EdFakeH>(&[42; 32], 1).unwrap();
        let mut p = RotationPayload {
            kind: RotationKind::FullSwap,
            current_commitment: fake_commitment(pk.pq_verify_key()),
            next_commitment: [2; 32],
            next_classical_pk: pk.classical().try_into().unwrap(),
        };
        let ctx = b"weak key rotation";
        let mut sig = alloc::vec![0; rotation_signature_len::<EdFakeH>()];
        sign_rotation::<EdFakeH>(&sk, &mut MemoryStore::default(), ctx, &p, &mut sig).unwrap();
        assert!(verify_rotation::<EdFakeH>(&pk, ctx, &p, &sig).is_some());
        for kind in [RotationKind::FullSwap, RotationKind::StatefulGraft] {
            p.kind = kind;
            for point in EIGHT_TORSION {
                p.next_classical_pk = point.compress().to_bytes();
                refused_by_the_signer_then_signed_directly::<EdFakeH>(&sk, &pk, ctx, &p, &mut sig);
                let m = m_prime_rotation::<EdFakeH>(pk.as_ref(), &p, ctx).unwrap();
                // Both halves validly sign a payload naming the weak key, so
                // only the admission rule rejects it.
                assert!(bool::from(Ed25519::verify(
                    pk.classical(),
                    &m,
                    EdFakeH::ROTATE_LABEL,
                    &sig[..64]
                )));
                assert!(bool::from(FakePq::verify_stateless_rotation(
                    pk.pq_verify_key(),
                    &p,
                    &m,
                    &sig[64..]
                )));
                assert!(verify_rotation::<EdFakeH>(&pk, ctx, &p, &sig).is_none());
            }
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn valid_authorization_cannot_install_an_all_zero_next_commitment() {
        let (sk, pk) = stateful_composite::keygen::<EdFakeH>(&[43; 32], 1).unwrap();
        let ctx = b"zero commitment rotation";
        let mut sig = alloc::vec![0; rotation_signature_len::<EdFakeH>()];
        for kind in [RotationKind::FullSwap, RotationKind::StatefulGraft] {
            let mut p = RotationPayload {
                kind,
                current_commitment: fake_commitment(pk.pq_verify_key()),
                next_commitment: [2; 32],
                next_classical_pk: pk.classical().try_into().unwrap(),
            };
            sign_rotation::<EdFakeH>(&sk, &mut MemoryStore::default(), ctx, &p, &mut sig).unwrap();
            assert!(verify_rotation::<EdFakeH>(&pk, ctx, &p, &sig).is_some());

            p.next_commitment = [0u8; 32];
            refused_by_the_signer_then_signed_directly::<EdFakeH>(&sk, &pk, ctx, &p, &mut sig);
            assert!(
                verify_rotation::<EdFakeH>(&pk, ctx, &p, &sig).is_none(),
                "zero next_commitment must be rejected even with valid signatures"
            );
        }
    }
}
