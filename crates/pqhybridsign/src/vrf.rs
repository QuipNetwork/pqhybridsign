// SPDX-License-Identifier: AGPL-3.0-or-later
//! Hybrid VRF, specification section 15.
//!
//! A verifiable random function maps `(secret key, input)` to an output that
//! is pseudorandom to everyone else and to a proof anyone can check. Consensus
//! uses one for leader election, so the output must be **unique**: for a fixed
//! key and input there must be exactly one value the prover can present.
//!
//! No post-quantum VRF is mature enough to deploy, and a post-quantum
//! signature cannot stand in for one. ML-DSA rejection sampling and the
//! stateless SHRINCS counter grind both admit many valid signatures over one
//! message, and the verifier holds only a public key, so it cannot tell a
//! deterministic signature from a chosen one. So this construction takes the
//! VRF itself from the classical half and adds a post-quantum **binding**
//! signature that proves post-quantum key possession over the same input.
//!
//! ```text
//! evaluate:
//!     (pre_output, classical_proof) = classical_vrf(sk_classical, input)
//!     binding = pq_sign(sk_pq, binding_message(label, input, pre_output))
//!     proof   = pre_output || classical_proof || binding
//!
//! verify:
//!     the classical VRF proof against the classical public key and input,
//!     AND the binding against the post-quantum public key
//!
//! derive bytes:
//!     verify as above, then from pre_output ALONE. The binding is verified
//!     and never read.
//! ```
//!
//! # The uniqueness rule
//!
//! **Every consensus-decisive byte comes from the classical pre-output, and
//! the post-quantum binding MUST NOT enter that derivation.** The pre-output
//! is `sk * H(input)`, one value per `(public key, input)` pair, and the proof
//! is what convinces a verifier of that. The binding carries authentication,
//! not entropy.
//!
//! Two things that look like they would fix grindability and do not:
//!
//! - **Fixing the input from chain state does not.** It closes the other
//!   vector, where a producer picks a favourable input, and BABE already
//!   closes it. For one fixed input the post-quantum signature is still not
//!   unique, so a producer who can read the signature into the output grinds
//!   the signature instead.
//! - **Signing the binding deterministically does not.** Determinism is a
//!   property of the signer, and the signer is the one party with a reason to
//!   deviate. [`sign_deterministic`] exists here to make a proof reproducible
//!   and cheap to re-derive, not to carry uniqueness.
//!
//! This is not hypothetical. The deployed testnet build sets
//! `hybrid_output = SHA256(pre_output || binding)` and is grindable at about
//! 11 signatures per slot.
//!
//! # Randomness does not move the output
//!
//! [`sign`] takes an RNG and [`sign_deterministic`] does not, and both reach
//! the same pre-output. On [`sign`] and [`sign_delta`], `rng` hedges both the
//! classical proof (for sr25519; the ed25519 ECVRF is deterministic per
//! RFC 9381) and the post-quantum binding signature, defending embedded and
//! hardware targets against differential fault analysis on ML-DSA-44 and
//! FN-DSA-512. [`sign_deterministic`] and [`sign_delta_deterministic`] use
//! deterministic signing for both halves so a proof is reproducible byte for
//! byte. A prover who re-runs [`sign`] a million times gets at most a million
//! distinct proofs that all carry one pre-output and therefore one output.
//! `randomness_cannot_move_the_output` and
//! `a_second_valid_binding_gives_the_same_output` hold both halves of that,
//! for both components.
//!
//! # Suite coverage
//!
//! Every suite has a hybrid VRF. The classical VRF is schnorrkel's own for the
//! sr25519 component and an RFC 9381 `ECVRF-EDWARDS25519-SHA512-TAI` for the
//! ed25519 component; both are reached through [`ClassicalVrf`], and the
//! construction above is identical on either side.
//!
//! | Suite | Entry points | Classical VRF | Binding |
//! |---|---|---|---|
//! | EdMl44 | [`sign`], [`verify`], [`make_bytes`] | ECVRF-EDWARDS25519-SHA512-TAI | ML-DSA-44 (hedged in [`sign`], deterministic in [`sign_deterministic`]) |
//! | EdFn512 | [`sign_delta`], [`verify_delta`], [`make_bytes_delta`] | ECVRF-EDWARDS25519-SHA512-TAI | FN-DSA-512 (hedged in [`sign_delta`], deterministic in [`sign_delta_deterministic`]) |
//! | SrMl44 | [`sign`], [`verify`], [`make_bytes`] | schnorrkel, Ristretto | ML-DSA-44 (hedged in [`sign`], deterministic in [`sign_deterministic`]) |
//! | SrFn512 | [`sign_delta`], [`verify_delta`], [`make_bytes_delta`] | schnorrkel, Ristretto | FN-DSA-512 (hedged in [`sign_delta`], deterministic in [`sign_delta_deterministic`]) |
//! | EdSh | [`sign_stateless`], [`verify_stateless`], [`make_bytes_stateless`] | ECVRF-EDWARDS25519-SHA512-TAI | SHRINCS, stateless path |
//! | SrSh | [`sign_stateless`], [`verify_stateless`], [`make_bytes_stateless`] | schnorrkel, Ristretto | SHRINCS, stateless path |
//!
//! The two classical VRFs do not share a proof width, so the proof header is
//! sized by [`header_len`] rather than by a constant: an sr25519 proof is
//! schnorrkel's 64-byte DLEQ proof and an ed25519 proof is RFC 9381's
//! `c || s`, 48 bytes. Size a buffer from [`proof_len`],
//! [`max_proof_len_delta`] or [`proof_len_stateless`] rather than from an
//! arithmetic expression of your own.
//!
//! # EdSh and SrSh spend budget, never a leaf
//!
//! Both stateful suites bind through the SHRINCS **stateless** path, and
//! everything below applies to each of them; they differ only in the classical
//! half. The stateful path would spend one one-time leaf per evaluation and
//! exhaust a 4,096-leaf tree in about 6.8 hours at 6-second slots, which is
//! why specification section 15
//! excludes SrSh from BABE outright. The stateless path spends the few-time
//! budget instead, so the exhaustion argument does not apply, but two limits
//! replace it and neither is small:
//!
//! - **Latency rules out per-slot use below 256s.** A stateless signature
//!   costs about 1.15 s under `profile-256s` and about 0.33 s under
//!   `profile-256s-sha2`, against about 176 s under the 128s profiles. Only
//!   the 256s profiles fit a 6-second slot at all.
//! - **The few-time budget is a hard bound, `2^20` evaluations (`2^18` under
//!   `profile-128s-q18`), on the specific SHRINCS key `sign_stateless`
//!   receives.** Specification section 21 requires that bound to stay
//!   disjoint from the same suite's rotation and recovery reserve: "shared
//!   across rotation and recovery; ordinary signing MUST NOT draw on it."
//!   [`sign_stateless`] and [`verify_stateless`] MUST be called with a
//!   dedicated key, never the rotation/recovery identity key, or a
//!   deployment authoring one block a minute spends that identity key's
//!   entire rotation reserve in about two years and is then unable to
//!   authorize a rotation at all. [`derive_stateless_key`] derives that
//!   dedicated key from a root seed, opt-in and independent of the
//!   suite's ordinary keygen path; see its documentation and each
//!   function's "MUST be a dedicated key" section for what independence
//!   means here and why a second [`crate::budget::StatelessBudgetStore`]
//!   over the *same* key does not substitute for it.
//!
//! So use EdSh or SrSh for a low-frequency VRF, such as epoch randomness. Per-slot
//! leader election belongs on EdMl44 through SrFn512.
//!
//! # A failed evaluation leaves a zeroed buffer
//!
//! Every evaluation entry point writes the pre-output and the classical proof
//! before the post-quantum binding exists. On any error the entry point zeroes
//! all of `proof_out`, so the buffer holds no usable data. For EdSh and SrSh
//! in particular, a budget read or spend that did not succeed means no
//! SHRINCS signature was released, which is the property that matters there.

use crate::component::{ClassicalScheme, PqScheme};
use crate::composite::{clear_on_error, SigningKey};
use crate::encoding_delta;
use crate::error::{Error, Result};
use crate::message::{public_key_commitment, KEY_COMMITMENT_LEN};
use crate::suite::{DeltaSuite, Suite};
use sha2::{Digest, Sha256};
use subtle::Choice;

/// Length in bytes of a VRF pre-output, the unique value every
/// consensus-decisive byte is derived from.
///
/// A constant, not an associated item, because both classical components make
/// their pre-output one compressed curve point over a 255-bit field: a
/// Ristretto point for sr25519, an Edwards point for ed25519. A third
/// component with a wider point would have to move this onto [`ClassicalVrf`]
/// the way [`ClassicalVrf::PROOF_LEN`] already is.
pub const PRE_OUTPUT_LEN: usize = 32;

/// Length in bytes of the header every hybrid VRF proof opens with: the
/// pre-output followed by the classical proof.
///
/// Not a constant, because the two classical components do not agree on
/// [`ClassicalVrf::PROOF_LEN`].
#[must_use]
pub const fn header_len<C: ClassicalVrf>() -> usize {
    PRE_OUTPUT_LEN + C::PROOF_LEN
}

/// Length in bytes of a [`binding_message`] digest.
pub const BINDING_MESSAGE_LEN: usize = 32;

/// Domain separator for the binding message.
///
/// Specification section 15 writes the binding message as
/// `H("hybrid-vrf" || input || vrf_pre_output)` and stops there: it names
/// neither the hash nor an unambiguous encoding, and a bare concatenation of
/// a variable-length input with anything else can be re-cut. The exact layout
/// this crate signs is pinned in [`binding_message`] and by the
/// `the_binding_message_layout_is_pinned` known-answer test. The trailing null
/// byte follows the suite-label convention. This is a fixed domain string;
/// the `v1` in it is part of the bytes, not a version selector.
pub(crate) const BINDING_DOMAIN: &[u8] = b"pqhybridsign/hybrid-vrf/v1\0";

/// Domain of the classical VRF and of the binding message.
///
/// Every suite evaluates its classical VRF under this one label. Suites are
/// still separated, because the suite label is committed into the classical
/// VRF input by [`bound_input`]. This is a fixed domain string; the `v2` in it
/// is part of the bytes, not a version selector.
pub const VRF_DOMAIN: &[u8] = b"pqhybridsign/hybrid-vrf/v2\0";

// A fixed domain string. The `v2` in it is part of the bytes, not a version
// selector.
pub(crate) const INPUT_DOMAIN: &[u8] = b"pqhybridsign/hybrid-vrf-input/v2\0";

/// The classical VRF input: the caller's `input` bound to a complete
/// composite public key.
///
/// ```text
/// SHA-256(INPUT_DOMAIN || u64_be(len(label)) || label || C
///                      || u64_be(len(input)) || input)
/// ```
///
/// `label` is the suite label, including its trailing null byte, and
/// `key_commitment` is [`crate::message::public_key_commitment`] of the
/// complete public key under that label. Because the classical input commits
/// to the post-quantum public key as well, a proof made under one composite
/// key cannot be presented with another key's post-quantum half, and the
/// output changes when either half of the key changes. A protocol must fix
/// the complete composite key before its VRF input becomes predictable:
/// choosing among post-quantum keys would otherwise mean choosing among
/// outputs.
#[must_use]
pub fn bound_input(
    label: &[u8],
    key_commitment: &[u8; KEY_COMMITMENT_LEN],
    input: &[u8],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(INPUT_DOMAIN);
    hash.update((label.len() as u64).to_be_bytes());
    hash.update(label);
    hash.update(key_commitment);
    hash.update((input.len() as u64).to_be_bytes());
    hash.update(input);
    hash.finalize().into()
}

/// [`bound_input`] for a public key that has not been committed to yet.
fn bound_input_for_key(label: &[u8], public_key: &[u8], input: &[u8]) -> [u8; 32] {
    bound_input(label, &public_key_commitment(label, public_key), input)
}

/// A classical component that provides a verifiable random function.
///
/// Sibling of [`ClassicalScheme`], and still a separate trait now that both
/// components implement it: the VRF is compiled only under the `vrf` feature,
/// and folding these five items into [`ClassicalScheme`] would put a feature
/// gate inside the trait every suite already depends on.
///
/// The `label` argument is the VRF domain, [`VRF_DOMAIN`] for every hybrid
/// VRF in this module: on sr25519 it is the schnorrkel signing context,
/// exactly as [`ClassicalScheme::sign`] uses it, and on ed25519 it is
/// length-prefixed ahead of `input` to form the RFC 9381 `alpha_string`. Two
/// suites over one classical key still reach different pre-outputs on one
/// input, because `input` is the [`bound_input`] that commits to the suite
/// label.
///
/// A key used here must not also sit behind a signer that accepts arbitrary
/// bytes. [`crate::classical::Ed25519`] says why: its signing nonce and its
/// VRF nonce come from the same secret prefix.
pub trait ClassicalVrf: ClassicalScheme {
    /// Length in bytes of this component's classical VRF proof, the value
    /// written into `proof_out` by [`Self::vrf_evaluate`].
    ///
    /// 64 for sr25519, schnorrkel's DLEQ proof. 48 for ed25519, RFC 9381's
    /// `c || s` with `cLen = 16` and `qLen = 32`; the RFC's third proof field,
    /// `Gamma`, is this construction's pre-output and is carried ahead of it.
    const PROOF_LEN: usize;

    /// Evaluate the VRF, drawing the proof's Schnorr nonce from `rng`.
    ///
    /// Writes [`PRE_OUTPUT_LEN`] bytes into `pre_output_out` and
    /// [`Self::PROOF_LEN`] bytes into `proof_out`.
    ///
    /// `rng` reaches the proof and nothing else, and a component whose proof
    /// is deterministic by specification -- the ed25519 ECVRF, whose nonce
    /// RFC 9381 derives from the secret key and the input -- ignores it
    /// entirely. The pre-output is a deterministic function of the secret key
    /// and the input either way, so it is identical to what
    /// [`Self::vrf_evaluate_deterministic`] produces.
    ///
    /// # Errors
    ///
    /// [`Error::BadLength`] if any buffer is the wrong size,
    /// [`Error::ComponentFailure`] if the secret key does not decode,
    /// [`Error::EntropyFailure`] if `rng` reports an error. The lengths are
    /// checked before `rng` is read. [`Error::TranscriptTooLong`] if `label`
    /// or `input` is longer than the component's transcript accepts.
    fn vrf_evaluate(
        sk: &[u8],
        label: &'static [u8],
        input: &[u8],
        rng: &mut impl rand_core::CryptoRngCore,
        pre_output_out: &mut [u8],
        proof_out: &mut [u8],
    ) -> Result<()>;

    /// Evaluate the VRF with the proof's Schnorr nonce derived from the
    /// secret key and the input, so the whole proof is reproducible.
    ///
    /// # Errors
    ///
    /// The same as [`Self::vrf_evaluate`].
    fn vrf_evaluate_deterministic(
        sk: &[u8],
        label: &'static [u8],
        input: &[u8],
        pre_output_out: &mut [u8],
        proof_out: &mut [u8],
    ) -> Result<()>;

    /// Check a pre-output and proof against a public key and input.
    ///
    /// Returns a `Choice`, never a `bool`, so the composite layer can combine
    /// it with the binding's result without a short-circuiting branch.
    fn vrf_verify(
        pk: &[u8],
        label: &'static [u8],
        input: &[u8],
        pre_output: &[u8],
        proof: &[u8],
    ) -> Choice;

    /// Derive output bytes from a verified pre-output.
    ///
    /// `context` separates independent outputs drawn from one evaluation, the
    /// way BABE draws a leadership score and a randomness contribution from a
    /// single VRF.
    ///
    /// **The composite layer verifies first.** This reads the pre-output
    /// without checking the proof, because [`make_bytes`] and its delta and
    /// stateless twins run the full hybrid verification before they call
    /// it, and a second check here would be paid twice. Call this only on a
    /// pre-output a verify has accepted.
    ///
    /// # Errors
    ///
    /// [`Error::ComponentFailure`] if the public key or the pre-output does
    /// not decode to a valid group element. [`Error::TranscriptTooLong`] if
    /// a field or `B` is longer than the component's transcript accepts.
    fn vrf_make_bytes<B: Default + AsMut<[u8]>>(
        pk: &[u8],
        label: &'static [u8],
        input: &[u8],
        pre_output: &[u8],
        context: &[u8],
    ) -> Result<B>;
}

/// The message the post-quantum binding signs.
///
/// ```text
/// SHA-256(BINDING_DOMAIN || u64_be(len(label)) || label
///                        || u64_be(len(input)) || input || pre_output)
/// ```
///
/// Every variable-length field carries an 8-byte big-endian length, so no two
/// distinct `(label, input)` pairs can be re-cut into the same byte string.
/// The pre-output is fixed at [`PRE_OUTPUT_LEN`] bytes and closes the message,
/// so it needs no prefix of its own. Lengths are `u64`, not `usize`, because a
/// `usize` is 4 bytes on a 32-bit target and 8 on a 64-bit one, and a binding
/// that depended on the pointer width of the machine that produced it would
/// not verify across hosts.
///
/// Every hybrid VRF here passes [`VRF_DOMAIN`] as `label` and the
/// [`bound_input`] as `input`. The label is included even though
/// specification section 15 omits it, as a second separation layer next to
/// key derivation.
#[must_use]
pub fn binding_message(label: &[u8], input: &[u8], pre_output: &[u8]) -> [u8; BINDING_MESSAGE_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(BINDING_DOMAIN);
    hasher.update((label.len() as u64).to_be_bytes());
    hasher.update(label);
    hasher.update((input.len() as u64).to_be_bytes());
    hasher.update(input);
    hasher.update(pre_output);
    let mut out = [0u8; BINDING_MESSAGE_LEN];
    out.copy_from_slice(&hasher.finalize());
    out
}

/// Split a composite secret key into its classical and post-quantum halves.
fn split_sk(sk: &[u8], total: usize, classical_len: usize) -> Result<(&[u8], &[u8])> {
    if sk.len() != total {
        return Err(Error::BadLength {
            expected: total,
            actual: sk.len(),
        });
    }
    Ok(sk.split_at(classical_len))
}

/// Split a proof buffer into its pre-output, classical proof and binding
/// slots, rejecting a buffer that cannot hold all three.
fn split_proof_out<C: ClassicalVrf>(
    proof_out: &mut [u8],
    binding_len: usize,
) -> Result<(&mut [u8], &mut [u8], &mut [u8])> {
    let header = header_len::<C>();
    let needed = header + binding_len;
    if proof_out.len() < needed {
        return Err(Error::OutputBufferTooSmall {
            needed,
            actual: proof_out.len(),
        });
    }
    let (head, rest) = proof_out.split_at_mut(header);
    let (pre_output, classical) = head.split_at_mut(PRE_OUTPUT_LEN);
    Ok((pre_output, classical, &mut rest[..binding_len]))
}

/// Split a received proof into its pre-output, classical proof and binding.
fn split_proof<C: ClassicalVrf>(proof: &[u8], binding_len: usize) -> Result<(&[u8], &[u8], &[u8])> {
    let header = header_len::<C>();
    let needed = header + binding_len;
    if proof.len() != needed {
        return Err(Error::BadLength {
            expected: needed,
            actual: proof.len(),
        });
    }
    Ok((
        &proof[..PRE_OUTPUT_LEN],
        &proof[PRE_OUTPUT_LEN..header],
        &proof[header..],
    ))
}

/// Refuse a buffer that is not exactly `expected` bytes long.
fn check_len(buf: &[u8], expected: usize) -> Result<()> {
    if buf.len() == expected {
        Ok(())
    } else {
        Err(Error::BadLength {
            expected,
            actual: buf.len(),
        })
    }
}

/// Derive output bytes from a proof that has just verified.
///
/// Every public `make_bytes` entry point runs its family's `verify` before
/// it reaches here, so the pre-output this reads is one the classical proof
/// and the post-quantum binding both vouched for. The binding is verified
/// and never read: every output byte comes from the pre-output alone, which
/// is the uniqueness rule in the module documentation.
fn derive_output<C: ClassicalVrf, B: Default + AsMut<[u8]>>(
    label: &'static [u8],
    composite_pk: &[u8],
    input: &[u8],
    proof: &[u8],
    context: &[u8],
) -> Result<B> {
    C::vrf_make_bytes(
        &composite_pk[..C::PUBLIC_KEY_LEN],
        label,
        input,
        &proof[..PRE_OUTPUT_LEN],
        context,
    )
}

// ---------------------------------------------------------------------------
// EdMl44 and SrMl44: fixed-length post-quantum binding.
// ---------------------------------------------------------------------------

/// Length in bytes of a hybrid VRF proof for a fixed-length suite.
#[must_use]
pub fn proof_len<S: Suite>() -> usize
where
    S::Classical: ClassicalVrf,
{
    header_len::<S::Classical>() + <S::Pq as PqScheme>::SIGNATURE_LEN
}

/// Evaluate the hybrid VRF with hedged classical and post-quantum signing,
/// drawing randomness from `rng`.
///
/// Returns the number of bytes written into `proof_out`, which is
/// [`proof_len`] for this suite. A larger buffer is accepted and only that
/// prefix is written.
///
/// `rng` cannot move the output. See the module documentation.
///
/// # Errors
///
/// [`Error::OutputBufferTooSmall`] if `proof_out` is shorter than
/// [`proof_len`], [`Error::ComponentFailure`] if either component rejects
/// its key, [`Error::EntropyFailure`] if `rng` reports an error. An entropy
/// failure is transient and spends nothing, so the same call is safe to
/// retry. On any error, all of `proof_out` is zeroed, so it holds no usable
/// data.
pub fn sign<S: Suite>(
    key: &SigningKey<'_, S>,
    input: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
    proof_out: &mut [u8],
) -> Result<usize>
where
    S::Classical: ClassicalVrf,
{
    clear_on_error(proof_out, |proof_out| {
        let input = &bound_input(S::LABEL, key.commitment(), input);
        let binding_len = <S::Pq as PqScheme>::SIGNATURE_LEN;
        let (sk_classical, sk_pq) = split_sk(
            key.secret(),
            S::SECRET_KEY_LEN,
            <S::Classical as ClassicalScheme>::SECRET_KEY_LEN,
        )?;
        let (pre_output, classical, binding) =
            split_proof_out::<S::Classical>(proof_out, binding_len)?;

        <S::Classical as ClassicalVrf>::vrf_evaluate(
            sk_classical,
            VRF_DOMAIN,
            input,
            rng,
            pre_output,
            classical,
        )?;
        let message = binding_message(VRF_DOMAIN, input, pre_output);
        // Hedge the post-quantum binding with the caller's RNG to defend
        // against differential fault analysis. VRF uniqueness does not depend
        // on binding determinism; `make_bytes` derives output strictly from
        // `pre_output`. Callers that need byte-for-byte reproducible proofs
        // use `sign_deterministic`.
        <S::Pq as PqScheme>::sign(sk_pq, &message, rng, binding)?;
        Ok(header_len::<S::Classical>() + binding_len)
    })
}

/// Evaluate the hybrid VRF with a reproducible proof (deterministic classical
/// proof and deterministic post-quantum binding).
///
/// # Errors
///
/// The same as [`sign`].
pub fn sign_deterministic<S: Suite>(
    key: &SigningKey<'_, S>,
    input: &[u8],
    proof_out: &mut [u8],
) -> Result<usize>
where
    S::Classical: ClassicalVrf,
{
    clear_on_error(proof_out, |proof_out| {
        let input = &bound_input(S::LABEL, key.commitment(), input);
        let binding_len = <S::Pq as PqScheme>::SIGNATURE_LEN;
        let (sk_classical, sk_pq) = split_sk(
            key.secret(),
            S::SECRET_KEY_LEN,
            <S::Classical as ClassicalScheme>::SECRET_KEY_LEN,
        )?;
        let (pre_output, classical, binding) =
            split_proof_out::<S::Classical>(proof_out, binding_len)?;

        <S::Classical as ClassicalVrf>::vrf_evaluate_deterministic(
            sk_classical,
            VRF_DOMAIN,
            input,
            pre_output,
            classical,
        )?;
        let message = binding_message(VRF_DOMAIN, input, pre_output);
        <S::Pq as PqScheme>::sign_deterministic(sk_pq, &message, &[], binding)?;
        Ok(header_len::<S::Classical>() + binding_len)
    })
}

/// Verify a hybrid VRF proof. Both halves must accept.
///
/// The classical input commits to the complete `pk`, so a proof verifies only
/// under the composite key that produced it.
///
/// The two results combine with a bitwise `Choice` conjunction, never `&&`,
/// mirroring [`crate::composite::verify_with_scratch`]: no short circuit, so
/// neither the result nor the running time reveals which half failed.
#[must_use]
pub fn verify<S: Suite>(pk: &[u8], input: &[u8], proof: &[u8]) -> bool
where
    S::Classical: ClassicalVrf,
{
    // The length is checked here as well as in `verify_bound`, so that a
    // proof of the wrong length is refused before `input` is hashed.
    if pk.len() != S::PUBLIC_KEY_LEN || proof.len() != proof_len::<S>() {
        return false;
    }
    verify_bound::<S>(pk, &bound_input_for_key(S::LABEL, pk, input), proof)
}

/// [`verify`] over an input already bound to `pk`, whose length the caller
/// has checked.
fn verify_bound<S: Suite>(pk: &[u8], input: &[u8], proof: &[u8]) -> bool
where
    S::Classical: ClassicalVrf,
{
    let c_pk = <S::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
    let Ok((pre_output, classical, binding)) =
        split_proof::<S::Classical>(proof, <S::Pq as PqScheme>::SIGNATURE_LEN)
    else {
        return false;
    };

    let classical_ok = <S::Classical as ClassicalVrf>::vrf_verify(
        &pk[..c_pk],
        VRF_DOMAIN,
        input,
        pre_output,
        classical,
    );
    let message = binding_message(VRF_DOMAIN, input, pre_output);
    let binding_ok = <S::Pq as PqScheme>::verify(&pk[c_pk..], &message, binding);
    // The only conversion to `bool`, at the API boundary.
    bool::from(classical_ok & binding_ok)
}

/// Verify a hybrid VRF proof and derive output bytes from its pre-output.
///
/// This runs [`verify`] first and derives only on success, so a caller
/// cannot reach output bytes from a proof nobody vouched for. A caller that
/// has already called [`verify`] pays for the check twice; the check is
/// cheap next to deriving consensus bytes from an attacker's proof.
///
/// # Errors
///
/// [`Error::BadLength`] if `pk` is not the suite's public-key length or
/// `proof` is not [`proof_len`]. [`Error::InvalidProof`] if the proof does
/// not verify under `pk` and `input`, including a public key or pre-output
/// that does not decode. [`Error::ComponentFailure`] if `B` is wider than
/// the classical component can fill, which is 16 320 bytes under the
/// Ed25519 suites. [`Error::TranscriptTooLong`] if `context` or `B` is
/// longer than the classical component's transcript accepts.
pub fn make_bytes<S: Suite, B: Default + AsMut<[u8]>>(
    pk: &[u8],
    input: &[u8],
    proof: &[u8],
    context: &[u8],
) -> Result<B>
where
    S::Classical: ClassicalVrf,
{
    check_len(pk, S::PUBLIC_KEY_LEN)?;
    check_len(proof, proof_len::<S>())?;
    let input = &bound_input_for_key(S::LABEL, pk, input);
    if !verify_bound::<S>(pk, input, proof) {
        return Err(Error::InvalidProof);
    }
    derive_output::<S::Classical, B>(VRF_DOMAIN, pk, input, proof, context)
}

// ---------------------------------------------------------------------------
// SrFn512: delta-length post-quantum binding.
// ---------------------------------------------------------------------------

/// Largest hybrid VRF proof a delta-length suite can produce.
///
/// The binding carries the same one-byte `DeltaLen` field as this suite's
/// ordinary signatures ([`crate::encoding_delta`]), so a shorter FN-DSA-512
/// binding stays representable.
#[must_use]
pub fn max_proof_len_delta<S: DeltaSuite>() -> usize
where
    S::Classical: ClassicalVrf,
{
    header_len::<S::Classical>() + encoding_delta::DELTA_LEN + <S::Pq as PqScheme>::SIGNATURE_LEN
}

/// Evaluate the hybrid VRF under a delta-length suite.
///
/// Returns the number of bytes written, which is at most
/// [`max_proof_len_delta`].
///
/// # Errors
///
/// The same as [`sign`], plus [`Error::DeltaLengthOutOfRange`] if the
/// post-quantum binding's length falls outside
/// `S::MIN_PQ_SIG_LEN..=S::MIN_PQ_SIG_LEN + 255`.
pub fn sign_delta<S: DeltaSuite>(
    key: &SigningKey<'_, S>,
    input: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
    proof_out: &mut [u8],
) -> Result<usize>
where
    S::Classical: ClassicalVrf,
{
    clear_on_error(proof_out, |proof_out| {
        let input = &bound_input(S::LABEL, key.commitment(), input);
        let (sk_classical, sk_pq) = split_sk(
            key.secret(),
            S::SECRET_KEY_LEN,
            <S::Classical as ClassicalScheme>::SECRET_KEY_LEN,
        )?;
        let slots = split_proof_out_delta::<S>(proof_out)?;

        <S::Classical as ClassicalVrf>::vrf_evaluate(
            sk_classical,
            VRF_DOMAIN,
            input,
            rng,
            slots.pre_output,
            slots.classical,
        )?;
        delta_bind::<S>(
            input,
            slots.pre_output,
            slots.delta,
            slots.binding,
            |message, binding| <S::Pq as PqScheme>::sign(sk_pq, message, rng, binding),
        )
    })
}

/// Evaluate the hybrid VRF under a delta-length suite with a reproducible
/// proof (deterministic classical proof and deterministic post-quantum
/// binding).
///
/// # Errors
///
/// The same as [`sign_delta`].
pub fn sign_delta_deterministic<S: DeltaSuite>(
    key: &SigningKey<'_, S>,
    input: &[u8],
    proof_out: &mut [u8],
) -> Result<usize>
where
    S::Classical: ClassicalVrf,
{
    clear_on_error(proof_out, |proof_out| {
        let input = &bound_input(S::LABEL, key.commitment(), input);
        let (sk_classical, sk_pq) = split_sk(
            key.secret(),
            S::SECRET_KEY_LEN,
            <S::Classical as ClassicalScheme>::SECRET_KEY_LEN,
        )?;
        let slots = split_proof_out_delta::<S>(proof_out)?;

        <S::Classical as ClassicalVrf>::vrf_evaluate_deterministic(
            sk_classical,
            VRF_DOMAIN,
            input,
            slots.pre_output,
            slots.classical,
        )?;
        delta_bind::<S>(
            input,
            slots.pre_output,
            slots.delta,
            slots.binding,
            |message, binding| {
                <S::Pq as PqScheme>::sign_deterministic(sk_pq, message, &[], binding)
            },
        )
    })
}

/// The four slots a delta-length proof buffer carves into.
///
/// A struct rather than a tuple: four same-typed mutable slices in a row are
/// trivial to hand to a caller in the wrong order, and the compiler would not
/// notice.
struct DeltaSlots<'a> {
    /// Where the VRF pre-output is written.
    pre_output: &'a mut [u8],
    /// Where the classical VRF proof is written.
    classical: &'a mut [u8],
    /// The one-byte `DeltaLen` field.
    delta: &'a mut [u8],
    /// Where the post-quantum binding is written.
    binding: &'a mut [u8],
}

/// Carve a delta-length proof buffer into its four slots.
fn split_proof_out_delta<S: DeltaSuite>(proof_out: &mut [u8]) -> Result<DeltaSlots<'_>>
where
    S::Classical: ClassicalVrf,
{
    let binding_len = <S::Pq as PqScheme>::SIGNATURE_LEN;
    let (pre_output, classical, tail) =
        split_proof_out::<S::Classical>(proof_out, encoding_delta::DELTA_LEN + binding_len)?;
    let (delta, binding) = tail.split_at_mut(encoding_delta::DELTA_LEN);
    Ok(DeltaSlots {
        pre_output,
        classical,
        delta,
        binding,
    })
}

/// Sign the binding with `sign_binding` and fill the `DeltaLen` field.
/// Shared tail of [`sign_delta`] (hedged) and [`sign_delta_deterministic`].
fn delta_bind<S: DeltaSuite>(
    input: &[u8],
    pre_output: &[u8],
    delta_slot: &mut [u8],
    binding: &mut [u8],
    sign_binding: impl FnOnce(&[u8], &mut [u8]) -> Result<()>,
) -> Result<usize>
where
    S::Classical: ClassicalVrf,
{
    let message = binding_message(VRF_DOMAIN, input, pre_output);
    sign_binding(&message, binding)?;
    delta_slot[0] = encoding_delta::encode_delta_byte(binding.len(), S::MIN_PQ_SIG_LEN)?;
    Ok(header_len::<S::Classical>() + encoding_delta::DELTA_LEN + binding.len())
}

/// Verify a hybrid VRF proof under a delta-length suite.
///
/// The classical input commits to the complete `pk`, as in [`verify`].
#[must_use]
pub fn verify_delta<S: DeltaSuite>(pk: &[u8], input: &[u8], proof: &[u8]) -> bool
where
    S::Classical: ClassicalVrf,
{
    if pk.len() != S::PUBLIC_KEY_LEN {
        return false;
    }
    // Run the cut here as well as in `verify_delta_bound`, so that a
    // malformed proof is refused before `input` is hashed.
    let well_formed = proof
        .get(PRE_OUTPUT_LEN..)
        .is_some_and(|body| decode_delta_body::<S>(body).is_ok());
    if !well_formed {
        return false;
    }
    verify_delta_bound::<S>(pk, &bound_input_for_key(S::LABEL, pk, input), proof)
}

/// [`verify_delta`] over an input already bound to `pk`, whose length the
/// caller has checked.
fn verify_delta_bound<S: DeltaSuite>(pk: &[u8], input: &[u8], proof: &[u8]) -> bool
where
    S::Classical: ClassicalVrf,
{
    if proof.len() < PRE_OUTPUT_LEN {
        return false;
    }
    let c_pk = <S::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
    let (pre_output, body) = proof.split_at(PRE_OUTPUT_LEN);

    let Ok((classical, binding)) = decode_delta_body::<S>(body) else {
        return false;
    };

    let classical_ok = <S::Classical as ClassicalVrf>::vrf_verify(
        &pk[..c_pk],
        VRF_DOMAIN,
        input,
        pre_output,
        classical,
    );
    let message = binding_message(VRF_DOMAIN, input, pre_output);
    let binding_ok = <S::Pq as PqScheme>::verify(&pk[c_pk..], &message, binding);
    bool::from(classical_ok & binding_ok)
}

/// Split `classical_proof || DeltaLen || binding` into its two payloads.
///
/// This does not call [`encoding_delta::decode_delta`], which fixes the
/// classical field at [`encoding_delta::CLASSICAL_SIG_LEN`]. That width is
/// right for a signature and wrong here: the field holds a classical VRF
/// proof, which is 64 bytes on sr25519 and 48 on ed25519. The checks run in
/// `decode_delta`'s order, and the order is the security property -- reject a
/// body too short to hold the header before any length arithmetic, then
/// recover `pq_len` from the one declared byte, then require the body to be
/// exactly that long, so neither a truncated binding nor trailing bytes gets
/// past the split.
fn decode_delta_body<S: DeltaSuite>(body: &[u8]) -> Result<(&[u8], &[u8])>
where
    S::Classical: ClassicalVrf,
{
    let head = <S::Classical as ClassicalVrf>::PROOF_LEN + encoding_delta::DELTA_LEN;
    if body.len() < head {
        return Err(Error::BadLength {
            expected: head,
            actual: body.len(),
        });
    }
    let (classical, tail) = body.split_at(<S::Classical as ClassicalVrf>::PROOF_LEN);
    // `tail[0]` is the `DeltaLen` byte; the addition cannot overflow for any
    // `MIN_PQ_SIG_LEN` this crate ships, but it is checked so a future, larger
    // one fails closed rather than wrapping.
    let pq_len = S::MIN_PQ_SIG_LEN.checked_add(usize::from(tail[0])).ok_or(
        Error::DeltaLengthOutOfRange {
            actual_len: body.len(),
            min_len: S::MIN_PQ_SIG_LEN,
        },
    )?;
    let binding = &tail[encoding_delta::DELTA_LEN..];
    if binding.len() != pq_len {
        return Err(Error::BadLength {
            expected: pq_len,
            actual: binding.len(),
        });
    }
    Ok((classical, binding))
}

/// Verify a delta-length proof and derive output bytes from its pre-output.
///
/// # Errors
///
/// [`Error::BadLength`] if `pk` is not the suite's public-key length or
/// `proof` cannot be cut into its header, `DeltaLen` byte and binding.
/// [`Error::DeltaLengthOutOfRange`] on the same terms as [`verify_delta`].
/// Otherwise the same as [`make_bytes`].
pub fn make_bytes_delta<S: DeltaSuite, B: Default + AsMut<[u8]>>(
    pk: &[u8],
    input: &[u8],
    proof: &[u8],
    context: &[u8],
) -> Result<B>
where
    S::Classical: ClassicalVrf,
{
    check_len(pk, S::PUBLIC_KEY_LEN)?;
    if proof.len() < PRE_OUTPUT_LEN {
        return Err(Error::BadLength {
            expected: PRE_OUTPUT_LEN,
            actual: proof.len(),
        });
    }
    // Run the cut for its error: `verify_delta` folds a malformed body into
    // `false`, and a caller who sized the buffer wrong should hear which
    // length was wrong rather than that the proof is bad.
    decode_delta_body::<S>(&proof[PRE_OUTPUT_LEN..])?;
    let input = &bound_input_for_key(S::LABEL, pk, input);
    if !verify_delta_bound::<S>(pk, input, proof) {
        return Err(Error::InvalidProof);
    }
    derive_output::<S::Classical, B>(VRF_DOMAIN, pk, input, proof, context)
}

// ---------------------------------------------------------------------------
// EdSh and SrSh: stateless post-quantum binding, charged to the few-time budget.
// ---------------------------------------------------------------------------

#[cfg(feature = "alloc")]
mod stateless {
    use super::{
        binding_message, bound_input_for_key, check_len, clear_on_error, derive_output, header_len,
        split_proof, split_proof_out, ClassicalVrf, Error, Result, VRF_DOMAIN,
    };
    use crate::budget::{spend_stateless_budget, StatelessBudgetStore};
    use crate::component::{ClassicalScheme, PqStatefulScheme};
    use crate::stateful_composite::{self, SecretKey};
    use crate::suite::StatefulSuite;

    /// Length in bytes of a hybrid VRF proof for a stateful suite.
    ///
    /// Fixed, because the binding takes the stateless path: a stateless
    /// SHRINCS signature carries no leaf-dependent authentication path, so
    /// unlike a stateful signature its length does not grow with the leaf
    /// index.
    #[must_use]
    pub fn proof_len_stateless<S: StatefulSuite>() -> usize
    where
        S::Classical: ClassicalVrf,
    {
        header_len::<S::Classical>() + <S::Pq as PqStatefulScheme>::STATELESS_SIG_LEN
    }

    /// A stateless key its holder asserts is dedicated to VRF evaluation,
    /// separate from the key that carries an identity's rotation and
    /// recovery authority.
    ///
    /// [`sign_stateless`] takes this rather than a bare
    /// [`SecretKey`](stateful_composite::SecretKey) so that handing it the
    /// identity key is a compile error instead of a silent charge against
    /// the reserve that [`crate::rotation::sign_rotation`] and recovery
    /// depend on. Both draw on the same stateless budget, and that budget is
    /// a security assumption rather than a quota: spending it on ordinary
    /// VRF evaluation is not rate limiting, it is exhausting the material a
    /// rotation would need.
    ///
    /// This type does not prove disjointness, and no type could.
    /// Disjointness is a property of where the key material came from, not
    /// of its shape. What it does is make the claim explicit.
    /// [`derive_stateless_key`] returns one because it derived the material
    /// under its own HKDF label, and key material of any other provenance --
    /// an independently generated key, or HSM-backed material this crate
    /// never derives -- enters by name through
    /// [`adopt_unchecked`](Self::adopt_unchecked).
    pub struct DedicatedVrfKey<S: StatefulSuite>(SecretKey<S>);

    impl<S: StatefulSuite> DedicatedVrfKey<S> {
        /// Treat `sk` as a key dedicated to VRF evaluation.
        ///
        /// The caller asserts that `sk` is not the key that carries this
        /// identity's rotation and recovery authority. Nothing here checks
        /// that, which is why the name says so: a reviewer reading this call
        /// is being told to verify the provenance, and a search for the name
        /// finds every place that claim is made.
        ///
        /// Use [`derive_stateless_key`] instead wherever the key can be
        /// derived from a root seed. It carries the same guarantee without
        /// the assertion, because it derives the material under a separate
        /// label.
        pub fn adopt_unchecked(sk: SecretKey<S>) -> Self {
            Self(sk)
        }

        /// The post-quantum verify key cached inside the wrapped key.
        ///
        /// Public data, not the secret material [`sign_stateless`] needs.
        /// Test-only, and crate-internal even there, because no production
        /// code needs this: [`sign_stateless`] reaches the wrapped key
        /// directly through the tuple field, and a real caller never needs
        /// this key's verify bytes back out of a type built specifically to
        /// stop it handling the key material itself.
        #[cfg(test)]
        pub(crate) fn pq_verify_key(&self) -> &[u8] {
            self.0.pq_verify_key()
        }

        /// The next unused leaf the wrapped key would spend under
        /// `StatefulHybridSignatureScheme::sign_stateful`.
        ///
        /// A dedicated VRF key is never signed with `sign_stateful`; this
        /// exists so crate-internal tests can confirm a stateless VRF
        /// evaluation leaves the wrapped key's leaf counter untouched, not
        /// as a path to anything [`sign_stateless`] itself needs.
        #[cfg(test)]
        pub(crate) fn next_leaf(&self) -> u32 {
            self.0.next_leaf()
        }
    }

    /// Evaluate the hybrid VRF under a stateful suite, binding through the
    /// SHRINCS stateless path.
    ///
    /// **This spends one unit of the few-time stateless budget and no leaf.**
    /// The key's leaf counter is untouched, so a caller needs no journal here.
    ///
    /// # `sk` must be a dedicated key, never the rotation/recovery identity key
    ///
    /// [`DedicatedVrfKey`] makes this a compile-time requirement rather than
    /// a documented one: there is no way to pass a bare
    /// [`SecretKey`](stateful_composite::SecretKey) here, only a key that has
    /// been derived as dedicated ([`derive_stateless_key`]) or explicitly
    /// asserted to be one ([`DedicatedVrfKey::adopt_unchecked`]).
    ///
    /// The type does not prove that assertion; it only makes it explicit and
    /// greppable. The budget this spends is keyed to the wrapped key's own
    /// stateless material ([`crate::budget::BudgetKey::from_material`]), and
    /// that key has no notion of "VRF" versus "rotation" -- it only sees
    /// whatever material it is handed. A [`DedicatedVrfKey`] adopted from the
    /// suite's rotation/recovery identity key via
    /// [`DedicatedVrfKey::adopt_unchecked`] draws on the exact same reserve
    /// [`crate::rotation::sign_rotation`] draws on for that key, which
    /// specification section 21 forbids ("shared across rotation and
    /// recovery; ordinary signing MUST NOT draw on it"): a validator
    /// evaluating a VRF once a minute would spend the rotation reserve in
    /// about two years and then be unable to authorize a rotation at all.
    ///
    /// The fix is a wrapped key whose stateless material is disjoint from
    /// that identity key's, never a second [`StatelessBudgetStore`] over the
    /// same key -- two counters over one FORS-C key permit more few-time
    /// signatures than the key's own bound allows, which is a worse
    /// violation than the one this avoids. [`derive_stateless_key`] derives
    /// one such key from a root seed under its own HKDF info label;
    /// equally valid is any other independently produced
    /// [`SecretKey`](stateful_composite::SecretKey) this suite's
    /// rotation/recovery identity key had no part in deriving, adopted
    /// through [`DedicatedVrfKey::adopt_unchecked`].
    ///
    /// SrSh in particular belongs on a low-frequency VRF regardless of which
    /// key backs it -- see the module documentation for the latency and
    /// budget figures that bound has nothing to do with key separation.
    ///
    /// The order of operations matters and matches
    /// `crate::stateful::StatefulHybridSignatureScheme::sign_stateless`. The
    /// classical VRF runs first because it spends nothing and the binding
    /// message cannot be built without its pre-output. The budget is charged
    /// next, before the component signer runs, because a stateless signature
    /// released before its spend is durable is a signature a restart can
    /// reissue.
    ///
    /// Before any of that, both public halves are derived from the wrapped
    /// secret and checked against its cached post-quantum verify key, and the
    /// classical input is bound to that complete public key with
    /// [`super::bound_input`]. A key whose cached verify key does not match
    /// its secret is refused before any budget is spent.
    ///
    /// # Errors
    ///
    /// [`Error::StatelessBudgetExhausted`] if this key's few-time budget is
    /// spent, [`Error::BudgetStoreFailed`] if the store could not read the
    /// count or durably record the spend, [`Error::OutputBufferTooSmall`] if
    /// `proof_out` is shorter than [`proof_len_stateless`], or
    /// [`Error::ComponentFailure`] if a component rejects its key or message.
    /// [`Error::EntropyFailure`] if `rng` reports an error. That failure is
    /// transient and spends no budget unit, because the classical VRF reads
    /// `rng` before the charge, so the same call is safe to retry.
    /// On any error, all of `proof_out` is zeroed, so it holds no usable
    /// data.
    pub fn sign_stateless<S: StatefulSuite>(
        sk: &DedicatedVrfKey<S>,
        budget: &mut impl StatelessBudgetStore,
        input: &[u8],
        rng: &mut impl rand_core::CryptoRngCore,
        proof_out: &mut [u8],
    ) -> Result<usize>
    where
        S::Classical: ClassicalVrf,
    {
        clear_on_error(proof_out, |proof_out| {
            let public = sk.0.validated_public_key()?;
            let input = &bound_input_for_key(S::LABEL, public.as_ref(), input);
            let binding_len = <S::Pq as PqStatefulScheme>::STATELESS_SIG_LEN;
            let (pre_output, classical, binding) =
                split_proof_out::<S::Classical>(proof_out, binding_len)?;

            <S::Classical as ClassicalVrf>::vrf_evaluate(
                sk.0.classical_bytes(),
                VRF_DOMAIN,
                input,
                rng,
                pre_output,
                classical,
            )?;
            let message = binding_message(VRF_DOMAIN, input, pre_output);
            if !<S::Pq as PqStatefulScheme>::precheck(&message) {
                return Err(Error::ComponentFailure);
            }

            let material =
                <S::Pq as PqStatefulScheme>::stateless_key_material(sk.0.pq_verify_key())?;
            spend_stateless_budget(
                budget,
                material,
                <S::Pq as PqStatefulScheme>::STATELESS_BUDGET,
            )?;

            let written = <S::Pq as PqStatefulScheme>::sign_stateless(
                sk.0.pq_secret_key(),
                &message,
                binding,
            )?;
            if written != binding_len {
                return Err(Error::BadLength {
                    expected: binding_len,
                    actual: written,
                });
            }
            Ok(header_len::<S::Classical>() + binding_len)
        })
    }

    /// Verify a hybrid VRF proof under a stateful suite.
    ///
    /// `pk` is the verify-form composite public key
    /// ([`StatefulSuite::VERIFY_PUBLIC_KEY_LEN`] bytes), not the smaller
    /// stored form: a commitment alone cannot check a SHRINCS signature.
    ///
    /// Matching [`sign_stateless`]'s key-separation requirement, this is the
    /// dedicated key's public counterpart -- the second element
    /// [`derive_stateless_key`] returns, or the public half of whatever other
    /// independently produced key backed the proof -- never the
    /// rotation/recovery identity key's own verify-form public key.
    ///
    /// The classical input commits to the complete verify-form `pk`, so the
    /// caller must have authenticated all of it, for example with
    /// [`stateful_composite::PublicKey::from_stored_commitment_and_bundle`].
    #[must_use]
    pub fn verify_stateless<S: StatefulSuite>(pk: &[u8], input: &[u8], proof: &[u8]) -> bool
    where
        S::Classical: ClassicalVrf,
    {
        // The length is checked here as well as in `verify_stateless_bound`,
        // so that a proof of the wrong length is refused before `input` is
        // hashed.
        if pk.len() != S::VERIFY_PUBLIC_KEY_LEN || proof.len() != proof_len_stateless::<S>() {
            return false;
        }
        verify_stateless_bound::<S>(pk, &bound_input_for_key(S::LABEL, pk, input), proof)
    }

    /// [`verify_stateless`] over an input already bound to `pk`, whose length
    /// the caller has checked.
    fn verify_stateless_bound<S: StatefulSuite>(pk: &[u8], input: &[u8], proof: &[u8]) -> bool
    where
        S::Classical: ClassicalVrf,
    {
        let c_pk = <S::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
        let Ok((pre_output, classical, binding)) =
            split_proof::<S::Classical>(proof, <S::Pq as PqStatefulScheme>::STATELESS_SIG_LEN)
        else {
            return false;
        };

        let classical_ok = <S::Classical as ClassicalVrf>::vrf_verify(
            &pk[..c_pk],
            VRF_DOMAIN,
            input,
            pre_output,
            classical,
        );
        let message = binding_message(VRF_DOMAIN, input, pre_output);
        if !<S::Pq as PqStatefulScheme>::precheck(&message) {
            return false;
        }
        let binding_ok =
            <S::Pq as PqStatefulScheme>::verify_stateless(&pk[c_pk..], &message, binding);
        bool::from(classical_ok & binding_ok)
    }

    /// Verify a stateful-suite proof and derive output bytes from its
    /// pre-output.
    ///
    /// `pk` is the verify-form public key, on the same terms as
    /// [`verify_stateless`].
    ///
    /// # Errors
    ///
    /// [`Error::BadLength`] if `pk` is not the suite's verify-form length
    /// or `proof` is not [`proof_len_stateless`]. Otherwise the same as
    /// [`super::make_bytes`].
    pub fn make_bytes_stateless<S: StatefulSuite, B: Default + AsMut<[u8]>>(
        pk: &[u8],
        input: &[u8],
        proof: &[u8],
        context: &[u8],
    ) -> Result<B>
    where
        S::Classical: ClassicalVrf,
    {
        check_len(pk, S::VERIFY_PUBLIC_KEY_LEN)?;
        check_len(proof, proof_len_stateless::<S>())?;
        let input = &bound_input_for_key(S::LABEL, pk, input);
        if !verify_stateless_bound::<S>(pk, input, proof) {
            return Err(Error::InvalidProof);
        }
        derive_output::<S::Classical, B>(VRF_DOMAIN, pk, input, proof, context)
    }

    /// Derive a stateless-only key dedicated to this suite's hybrid VRF
    /// binding, disjoint from the suite's ordinary rotation/recovery
    /// identity key, specification section 20.3.
    ///
    /// # Why this exists
    ///
    /// [`sign_stateless`] charges the SHRINCS few-time budget of whatever key
    /// `sk` names, and that budget is a hard security bound, not a policy
    /// this crate is willing to let a deployment share by accident. Passing
    /// the suite's rotation/recovery identity key to [`sign_stateless`]
    /// spends the exact reserve that key's own rotation and recovery
    /// authorizations need, which specification section 21 forbids. This
    /// function derives a key with none of that identity key's material in
    /// common. The separation happens one level above the component seeds,
    /// not at them: `root` is first expanded under `vrf-stateless/<label>`
    /// into an intermediate root seed, and that intermediate seed then
    /// goes through the ordinary [`crate::stateful_composite::keygen`], which
    /// applies the usual `classical/<label>` and `pq/<label>` expansions to
    /// it. Both keys therefore use the same two component-info strings; what
    /// differs is the root seed underneath them, which is what makes the
    /// classical secret and the SHRINCS commitment independent of the
    /// identity key's.
    ///
    /// # Opt-in, and that is the point
    ///
    /// [`crate::stateful_composite::keygen`] never calls this, and nothing
    /// elsewhere in this crate does either. A deployment that never
    /// evaluates a VRF for this suite pays nothing for it: no second
    /// hypertree at keygen time, no change to
    /// [`StatefulSuite::VERIFY_PUBLIC_KEY_LEN`], no change to the identity
    /// key's [`crate::stateful_composite::SecretKey::export`] blob. Only a
    /// caller that invokes this function pays for the second key, and a
    /// caller that already manages a dedicated stateless key some other way
    /// -- its own second root seed, an HSM-backed key, anything disjoint
    /// from the identity key's material -- does not need this helper at all:
    /// any independently produced [`SecretKey<S>`] is equally valid as `sk`
    /// in [`sign_stateless`], once adopted through
    /// [`DedicatedVrfKey::adopt_unchecked`].
    ///
    /// # Return type
    ///
    /// This returns a [`DedicatedVrfKey`], not a bare [`SecretKey<S>`]: the
    /// derivation above is what makes the returned key dedicated, so the
    /// caller needs no [`DedicatedVrfKey::adopt_unchecked`] assertion of its
    /// own for this path. That assertion is only for key material this
    /// function did not produce.
    ///
    /// # Not a second allowance
    ///
    /// The returned key's stateless budget is bounded by the same `2^20`
    /// (`2^18` under `profile-128s-q18`) figure as any other stateless key
    /// for this suite. That bound follows from the profile's FORS-C
    /// parameters, not from what the key is used for, so this is not a way
    /// to sign more; it only stops one key's VRF use from spending another
    /// key's rotation reserve.
    ///
    /// `max_stateful_signatures` is fixed at `1`, the smallest value
    /// [`crate::stateful_composite::keygen`] accepts. The returned key must
    /// never be passed to
    /// [`crate::stateful::StatefulHybridSignatureScheme::sign_stateful`]: it
    /// has no [`crate::stateful::LeafJournal`] tracking it, so a stateful
    /// signature from it would spend a one-time leaf nothing durably
    /// records. Only [`sign_stateless`] is a legitimate use of this key.
    ///
    /// # Errors
    ///
    /// Whatever [`crate::derive::derive_stateless_vrf_seed`] or
    /// [`crate::stateful_composite::keygen`] report.
    pub fn derive_stateless_key<S: StatefulSuite>(
        root: &[u8; 32],
    ) -> Result<(DedicatedVrfKey<S>, stateful_composite::PublicKey<S>)>
    where
        S::Classical: ClassicalVrf,
    {
        let seed = crate::derive::derive_stateless_vrf_seed(root, S::LABEL)?;
        let (sk, pk) = stateful_composite::keygen::<S>(&seed, 1)?;
        Ok((DedicatedVrfKey(sk), pk))
    }
}

#[cfg(feature = "alloc")]
pub use stateless::{
    derive_stateless_key, make_bytes_stateless, proof_len_stateless, sign_stateless,
    verify_stateless, DedicatedVrfKey,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classical::{Ed25519, Sr25519};
    use crate::composite;
    use crate::composite_delta;
    use crate::{EdFn512, EdMl44, SrFn512, SrMl44};
    use rand_core::OsRng;

    /// `sk` as a [`SigningKey`] for a fixed-length suite.
    fn fixed_key<S: Suite>(sk: &[u8]) -> SigningKey<'_, S> {
        let mut scratch = std::vec![0u8; S::PUBLIC_KEY_LEN];
        composite::signing_key_from_secret::<S>(sk, &mut scratch).expect("signing key")
    }

    /// `sk` as a [`SigningKey`] for a delta-length suite.
    fn delta_key<S: DeltaSuite>(sk: &[u8]) -> SigningKey<'_, S> {
        let mut scratch = std::vec![0u8; S::PUBLIC_KEY_LEN];
        composite_delta::signing_key_from_secret::<S>(sk, &mut scratch).expect("signing key")
    }

    const INPUT: &[u8] = b"epoch-7/slot-42/randomness";
    const OTHER_INPUT: &[u8] = b"epoch-7/slot-43/randomness";
    const OUT_CTX: &[u8] = b"leadership-score";

    /// The two proof-header widths, spelled out once. They differ, which is
    /// the whole reason [`header_len`] is a function.
    const SR_HEADER: usize = header_len::<Sr25519>();
    const ED_HEADER: usize = header_len::<Ed25519>();

    const SR_ML44_SK_LEN: usize = <SrMl44 as Suite>::SECRET_KEY_LEN;
    const SR_ML44_PK_LEN: usize = <SrMl44 as Suite>::PUBLIC_KEY_LEN;
    const SR_ML44_BINDING_LEN: usize = <<SrMl44 as Suite>::Pq as PqScheme>::SIGNATURE_LEN;
    const SR_ML44_PROOF_LEN: usize = SR_HEADER + SR_ML44_BINDING_LEN;
    const SR_ML44_CLASSICAL_SK_LEN: usize =
        <<SrMl44 as Suite>::Classical as ClassicalScheme>::SECRET_KEY_LEN;
    const SR_ML44_CLASSICAL_PK_LEN: usize =
        <<SrMl44 as Suite>::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;

    fn sr_ml44_keypair(seed: u8) -> ([u8; SR_ML44_SK_LEN], [u8; SR_ML44_PK_LEN]) {
        let mut sk = [0u8; SR_ML44_SK_LEN];
        let mut pk = [0u8; SR_ML44_PK_LEN];
        composite::keypair_from_seed::<SrMl44>(&[seed; 32], &mut sk, &mut pk).expect("keygen");
        (sk, pk)
    }

    fn sr_ml44_proof(sk: &[u8]) -> [u8; SR_ML44_PROOF_LEN] {
        let mut proof = [0u8; SR_ML44_PROOF_LEN];
        let written = sign_deterministic::<SrMl44>(&fixed_key::<SrMl44>(sk), INPUT, &mut proof)
            .expect("evaluate");
        assert_eq!(written, SR_ML44_PROOF_LEN);
        proof
    }

    /// Merlin panics on a destination longer than `u32::MAX` bytes, and a
    /// destination type can return a different slice from each `as_mut` call.
    /// The length checked must therefore be the length of the one slice that
    /// is filled.
    #[test]
    fn sr25519_challenges_the_destination_slice_once() {
        #[derive(Default)]
        struct Output {
            bytes: [u8; 32],
            calls: usize,
        }
        impl AsMut<[u8]> for Output {
            fn as_mut(&mut self) -> &mut [u8] {
                self.calls += 1;
                if self.calls == 1 {
                    &mut self.bytes
                } else {
                    &mut []
                }
            }
        }
        let (sk, pk) = sr_ml44_keypair(3);
        let proof = sr_ml44_proof(&sk);
        let out = make_bytes::<SrMl44, Output>(&pk, INPUT, &proof, OUT_CTX).unwrap();
        let public = schnorrkel::PublicKey::from_bytes(&pk[..32]).unwrap();
        let pre = schnorrkel::vrf::VRFPreOut::from_bytes(&proof[..PRE_OUTPUT_LEN]).unwrap();
        let input = bound_input_for_key(SrMl44::LABEL, &pk, INPUT);
        let reference = pre
            .attach_input_hash(
                &public,
                schnorrkel::signing_context(VRF_DOMAIN).bytes(&input),
            )
            .unwrap();
        assert_eq!(out.bytes, reference.make_bytes::<[u8; 32]>(OUT_CTX));
        assert_eq!(out.calls, 1);

        // A refused destination is never written, so the allocator's zero
        // pages are never touched and the 4 GiB costs address space only.
        // That holds on 64-bit Linux.
        #[cfg(all(target_pointer_width = "64", target_os = "linux", not(miri)))]
        {
            // `super::*` brings `Vec` in only with the `alloc` feature.
            #[cfg(not(feature = "alloc"))]
            use std::vec::Vec;
            struct Oversized(Vec<u8>);
            impl Default for Oversized {
                fn default() -> Self {
                    Self(std::vec![0; u32::MAX as usize + 1])
                }
            }
            impl AsMut<[u8]> for Oversized {
                fn as_mut(&mut self) -> &mut [u8] {
                    &mut self.0
                }
            }
            assert_eq!(
                make_bytes::<SrMl44, Oversized>(&pk, INPUT, &proof, OUT_CTX).err(),
                Some(Error::TranscriptTooLong)
            );
        }
    }

    fn sr_ml44_output(pk: &[u8], proof: &[u8]) -> [u8; 32] {
        make_bytes::<SrMl44, [u8; 32]>(pk, INPUT, proof, OUT_CTX).expect("derive bytes")
    }

    #[test]
    fn a_proof_round_trips() {
        let (sk, pk) = sr_ml44_keypair(1);
        let proof = sr_ml44_proof(&sk);
        assert!(verify::<SrMl44>(&pk, INPUT, &proof));
    }

    /// `make_bytes` reads the pre-output, the first 32 bytes, and the old
    /// code checked nothing past them. A binding altered after the
    /// header still decodes to the same pre-output, so only a check over the
    /// whole proof refuses it. A proof for another input is the second case:
    /// its pre-output decodes too, and it is the wrong one.
    #[test]
    fn make_bytes_refuses_a_proof_that_does_not_verify() {
        let (sk, pk) = sr_ml44_keypair(1);
        let mut altered = sr_ml44_proof(&sk);
        altered[SR_HEADER] ^= 0x01;
        assert_eq!(
            make_bytes::<SrMl44, [u8; 32]>(&pk, INPUT, &altered, OUT_CTX),
            Err(Error::InvalidProof)
        );

        let other_input = sr_ml44_proof(&sk);
        assert_eq!(
            make_bytes::<SrMl44, [u8; 32]>(&pk, OTHER_INPUT, &other_input, OUT_CTX),
            Err(Error::InvalidProof)
        );
    }

    #[test]
    fn make_bytes_refuses_a_proof_whose_classical_field_is_altered() {
        let (sk, pk) = sr_ml44_keypair(1);
        let original = sr_ml44_proof(&sk);
        assert!(make_bytes::<SrMl44, [u8; 32]>(&pk, INPUT, &original, OUT_CTX).is_ok());

        let mut altered = original;
        altered[PRE_OUTPUT_LEN] ^= 0x01;
        assert_eq!(altered[..PRE_OUTPUT_LEN], original[..PRE_OUTPUT_LEN]);
        assert_eq!(altered[SR_HEADER..], original[SR_HEADER..]);
        assert_eq!(
            make_bytes::<SrMl44, [u8; 32]>(&pk, INPUT, &altered, OUT_CTX),
            Err(Error::InvalidProof)
        );
    }

    #[test]
    fn make_bytes_refuses_a_valid_key_that_is_not_the_signer() {
        let (sk, _) = sr_ml44_keypair(1);
        let (_, other_pk) = sr_ml44_keypair(2);
        let proof = sr_ml44_proof(&sk);
        assert_eq!(
            make_bytes::<SrMl44, [u8; 32]>(&other_pk, INPUT, &proof, OUT_CTX),
            Err(Error::InvalidProof)
        );
    }

    #[test]
    fn make_bytes_refuses_a_composite_key_whose_classical_half_is_swapped() {
        let (sk, pk) = sr_ml44_keypair(1);
        let (_, other_pk) = sr_ml44_keypair(2);
        let proof = sr_ml44_proof(&sk);
        let mut swapped = pk;
        swapped[..SR_ML44_CLASSICAL_PK_LEN].copy_from_slice(&other_pk[..SR_ML44_CLASSICAL_PK_LEN]);
        assert_eq!(
            swapped[SR_ML44_CLASSICAL_PK_LEN..],
            pk[SR_ML44_CLASSICAL_PK_LEN..]
        );
        assert_eq!(
            make_bytes::<SrMl44, [u8; 32]>(&swapped, INPUT, &proof, OUT_CTX),
            Err(Error::InvalidProof)
        );
    }

    /// Verification reads the whole composite key and the whole proof, so
    /// `make_bytes` now wants exactly those. The old code accepted a
    /// classical-only key and a header-only proof, because that was all it
    /// read. The length errors name the field, so a caller who sized from
    /// the wrong constant is told which one.
    #[test]
    fn make_bytes_wants_the_whole_composite_key_and_proof() {
        let (sk, pk) = sr_ml44_keypair(2);
        let proof = sr_ml44_proof(&sk);
        assert_eq!(
            make_bytes::<SrMl44, [u8; 32]>(&pk[..SR_ML44_CLASSICAL_PK_LEN], INPUT, &proof, OUT_CTX),
            Err(Error::BadLength {
                expected: SR_ML44_PK_LEN,
                actual: SR_ML44_CLASSICAL_PK_LEN,
            })
        );
        assert_eq!(
            make_bytes::<SrMl44, [u8; 32]>(&pk, INPUT, &proof[..SR_HEADER], OUT_CTX),
            Err(Error::BadLength {
                expected: SR_ML44_PROOF_LEN,
                actual: SR_HEADER,
            })
        );
    }

    #[test]
    fn a_proof_does_not_verify_over_another_input() {
        let (sk, pk) = sr_ml44_keypair(2);
        let proof = sr_ml44_proof(&sk);
        assert!(!verify::<SrMl44>(&pk, OTHER_INPUT, &proof));
    }

    #[test]
    fn a_proof_does_not_verify_under_another_key() {
        let (sk, _) = sr_ml44_keypair(3);
        let (_, other_pk) = sr_ml44_keypair(4);
        let proof = sr_ml44_proof(&sk);
        assert!(!verify::<SrMl44>(&other_pk, INPUT, &proof));
    }

    #[test]
    fn deterministic_evaluation_is_reproducible() {
        let (sk, _) = sr_ml44_keypair(5);
        assert_eq!(sr_ml44_proof(&sk), sr_ml44_proof(&sk));
    }

    /// The uniqueness property, from the prover's side. A prover who re-runs
    /// the hedged path is grinding the only randomness the construction gives
    /// it, and the output must not move.
    #[test]
    fn randomness_cannot_move_the_output() {
        let (sk, pk) = sr_ml44_keypair(6);
        let mut first = [0u8; SR_ML44_PROOF_LEN];
        let mut second = [0u8; SR_ML44_PROOF_LEN];
        sign::<SrMl44>(&fixed_key::<SrMl44>(&sk), INPUT, &mut OsRng, &mut first).expect("first");
        sign::<SrMl44>(&fixed_key::<SrMl44>(&sk), INPUT, &mut OsRng, &mut second).expect("second");

        assert!(verify::<SrMl44>(&pk, INPUT, &first));
        assert!(verify::<SrMl44>(&pk, INPUT, &second));
        assert_ne!(
            first[PRE_OUTPUT_LEN..SR_HEADER],
            second[PRE_OUTPUT_LEN..SR_HEADER],
            "the classical proof is hedged, so two runs must differ"
        );
        assert_eq!(
            first[..PRE_OUTPUT_LEN],
            second[..PRE_OUTPUT_LEN],
            "the pre-output is a deterministic function of the key and the input"
        );
        assert_eq!(sr_ml44_output(&pk, &first), sr_ml44_output(&pk, &second));
    }

    /// The uniqueness property, from the attacker's side, and the reason the
    /// deployed testnet VRF is defective.
    ///
    /// A block producer holds its own post-quantum key, so it can mint as many
    /// valid bindings over one message as it likes: ML-DSA-44's hedged mode
    /// gives a different signature every call and the verifier accepts each
    /// one. The construction survives that only because the binding never
    /// reaches the output. Hash the binding into the output, as the deployed
    /// build does, and this test is the grind.
    #[test]
    fn a_second_valid_binding_gives_the_same_output() {
        let (sk, pk) = sr_ml44_keypair(7);
        let honest = sr_ml44_proof(&sk);
        assert!(verify::<SrMl44>(&pk, INPUT, &honest));

        let message = binding_message(
            VRF_DOMAIN,
            &bound_input_for_key(SrMl44::LABEL, &pk, INPUT),
            &honest[..PRE_OUTPUT_LEN],
        );
        let mut ground = honest;
        <<SrMl44 as Suite>::Pq as PqScheme>::sign(
            &sk[SR_ML44_CLASSICAL_SK_LEN..],
            &message,
            &mut OsRng,
            &mut ground[SR_HEADER..],
        )
        .expect("a second binding over the same message");

        assert_ne!(
            honest[SR_HEADER..],
            ground[SR_HEADER..],
            "the grind must actually reach a different binding"
        );
        assert!(
            verify::<SrMl44>(&pk, INPUT, &ground),
            "the second binding is equally valid, which is the whole problem"
        );
        assert_eq!(
            sr_ml44_output(&pk, &honest),
            sr_ml44_output(&pk, &ground),
            "a chosen binding must not move a consensus-decisive byte"
        );
    }

    #[test]
    fn different_inputs_give_different_outputs() {
        let (sk, pk) = sr_ml44_keypair(8);
        let mut other = [0u8; SR_ML44_PROOF_LEN];
        sign_deterministic::<SrMl44>(&fixed_key::<SrMl44>(&sk), OTHER_INPUT, &mut other)
            .expect("evaluate");
        let first = sr_ml44_output(&pk, &sr_ml44_proof(&sk));
        let second = make_bytes::<SrMl44, [u8; 32]>(&pk, OTHER_INPUT, &other, OUT_CTX)
            .expect("derive bytes");
        assert_ne!(first, second);
    }

    #[test]
    fn different_output_contexts_give_different_outputs() {
        let (sk, pk) = sr_ml44_keypair(9);
        let proof = sr_ml44_proof(&sk);
        let score = sr_ml44_output(&pk, &proof);
        let randomness = make_bytes::<SrMl44, [u8; 32]>(&pk, INPUT, &proof, b"randomness")
            .expect("derive bytes");
        assert_ne!(score, randomness);
    }

    #[test]
    fn a_tampered_pre_output_is_rejected() {
        let (sk, pk) = sr_ml44_keypair(10);
        let mut proof = sr_ml44_proof(&sk);
        proof[0] ^= 0x01;
        assert!(!verify::<SrMl44>(&pk, INPUT, &proof));
    }

    #[test]
    fn a_tampered_binding_is_rejected() {
        let (sk, pk) = sr_ml44_keypair(11);
        let mut proof = sr_ml44_proof(&sk);
        proof[SR_HEADER] ^= 0x01;
        assert!(!verify::<SrMl44>(&pk, INPUT, &proof));
    }

    #[test]
    fn a_proof_of_the_wrong_length_is_rejected() {
        let (sk, pk) = sr_ml44_keypair(12);
        let proof = sr_ml44_proof(&sk);
        assert!(!verify::<SrMl44>(
            &pk,
            INPUT,
            &proof[..SR_ML44_PROOF_LEN - 1]
        ));
        assert!(!verify::<SrMl44>(&pk, INPUT, &[]));
    }

    #[test]
    fn an_output_buffer_that_is_too_small_is_rejected() {
        let (sk, _) = sr_ml44_keypair(13);
        let mut proof = [0u8; SR_ML44_PROOF_LEN - 1];
        assert!(
            sign_deterministic::<SrMl44>(&fixed_key::<SrMl44>(&sk), INPUT, &mut proof).is_err()
        );
    }

    /// Two suites over one classical key must not evaluate to one pre-output.
    /// Both evaluate under [`VRF_DOMAIN`], and the suite label committed into
    /// the [`bound_input`] is what separates them, even for one key
    /// commitment.
    #[test]
    fn the_suite_label_separates_pre_outputs() {
        let sk = [7u8; SR_ML44_CLASSICAL_SK_LEN];
        let (mut left, mut right) = ([0u8; PRE_OUTPUT_LEN], [0u8; PRE_OUTPUT_LEN]);
        let (mut lp, mut rp) = (
            [0u8; <Sr25519 as ClassicalVrf>::PROOF_LEN],
            [0u8; <Sr25519 as ClassicalVrf>::PROOF_LEN],
        );
        let commitment = [9u8; KEY_COMMITMENT_LEN];
        let ml44_input = bound_input(SrMl44::LABEL, &commitment, INPUT);
        let fn512_input = bound_input(SrFn512::LABEL, &commitment, INPUT);
        Sr25519::vrf_evaluate_deterministic(&sk, VRF_DOMAIN, &ml44_input, &mut left, &mut lp)
            .expect("sr_ml44");
        Sr25519::vrf_evaluate_deterministic(&sk, VRF_DOMAIN, &fn512_input, &mut right, &mut rp)
            .expect("sr_fn512");
        assert_ne!(left, right);
    }

    /// Known answers computed independently of this code. They pin the domain
    /// string, the field order and the 8-byte big-endian length widths, so a
    /// 32-bit target that silently used `usize` would fail here too.
    #[test]
    fn the_binding_message_layout_is_pinned() {
        let pre = [7u8; PRE_OUTPUT_LEN];
        assert_eq!(
            hex::encode(binding_message(SrMl44::LABEL, b"vrf-input", &pre)),
            "34d8fc0e2773f377aa5662459005b44b434a0132bf84a5d7566b28d4dd303a90"
        );
        assert_eq!(
            hex::encode(binding_message(SrMl44::LABEL, b"ab", &pre)),
            "3b2197d33db8c621f38f0c85a6c345d14d6235770337d6a45d8ae08491aa179d"
        );
    }

    /// A known answer computed independently of this code. It pins the input
    /// domain string, the field order and the length widths.
    #[test]
    fn the_bound_input_layout_is_pinned() {
        assert_eq!(
            hex::encode(bound_input(
                EdMl44::LABEL,
                &[0x5a; KEY_COMMITMENT_LEN],
                b"known answer input"
            )),
            "3438dd5a2bbf3a662ed40c1d848695f23a15e9c88b4bbe75563ce368eca0c26b"
        );
    }

    /// Without the length prefix, a one-byte input and the label's last byte
    /// could be re-cut into each other. The prefixes are what stop that.
    #[test]
    fn a_re_cut_of_the_same_concatenation_gives_a_different_binding_message() {
        let pre = [7u8; PRE_OUTPUT_LEN];
        assert_ne!(
            binding_message(b"ab", b"c", &pre),
            binding_message(b"a", b"bc", &pre)
        );
    }

    #[test]
    fn a_delta_length_proof_round_trips() {
        let mut sk = [0u8; <SrFn512 as DeltaSuite>::SECRET_KEY_LEN];
        let mut pk = [0u8; <SrFn512 as DeltaSuite>::PUBLIC_KEY_LEN];
        composite_delta::keypair_from_seed::<SrFn512>(&[14u8; 32], &mut sk, &mut pk)
            .expect("keygen");

        let mut proof =
            [0u8; SR_HEADER + 1 + <<SrFn512 as DeltaSuite>::Pq as PqScheme>::SIGNATURE_LEN];
        let written =
            sign_delta_deterministic::<SrFn512>(&delta_key::<SrFn512>(&sk), INPUT, &mut proof)
                .expect("evaluate");
        assert_eq!(written, max_proof_len_delta::<SrFn512>());
        assert!(verify_delta::<SrFn512>(&pk, INPUT, &proof[..written]));
        assert!(!verify_delta::<SrFn512>(
            &pk,
            OTHER_INPUT,
            &proof[..written]
        ));

        let hedged_written =
            sign_delta::<SrFn512>(&delta_key::<SrFn512>(&sk), INPUT, &mut OsRng, &mut proof)
                .expect("hedged");
        assert!(verify_delta::<SrFn512>(
            &pk,
            INPUT,
            &proof[..hedged_written]
        ));
    }

    /// The same uniqueness check as the SrMl44 case, over FN-DSA-512, which is not
    /// deterministic by specification and so has an even larger space of valid
    /// bindings to grind.
    #[test]
    fn a_delta_length_proof_survives_a_reground_binding() {
        let mut sk = [0u8; <SrFn512 as DeltaSuite>::SECRET_KEY_LEN];
        let mut pk = [0u8; <SrFn512 as DeltaSuite>::PUBLIC_KEY_LEN];
        composite_delta::keypair_from_seed::<SrFn512>(&[15u8; 32], &mut sk, &mut pk)
            .expect("keygen");

        let len = max_proof_len_delta::<SrFn512>();
        let mut honest =
            [0u8; SR_HEADER + 1 + <<SrFn512 as DeltaSuite>::Pq as PqScheme>::SIGNATURE_LEN];
        sign_delta_deterministic::<SrFn512>(&delta_key::<SrFn512>(&sk), INPUT, &mut honest)
            .expect("evaluate");

        let classical_sk = <<SrFn512 as DeltaSuite>::Classical as ClassicalScheme>::SECRET_KEY_LEN;
        let message = binding_message(
            VRF_DOMAIN,
            &bound_input_for_key(SrFn512::LABEL, &pk, INPUT),
            &honest[..PRE_OUTPUT_LEN],
        );
        let mut ground = honest;
        <<SrFn512 as DeltaSuite>::Pq as PqScheme>::sign(
            &sk[classical_sk..],
            &message,
            &mut OsRng,
            &mut ground[SR_HEADER + 1..],
        )
        .expect("a second binding");

        assert_ne!(honest[SR_HEADER + 1..], ground[SR_HEADER + 1..]);
        assert!(verify_delta::<SrFn512>(&pk, INPUT, &ground[..len]));
        let first: [u8; 32] =
            make_bytes_delta::<SrFn512, [u8; 32]>(&pk, INPUT, &honest[..len], OUT_CTX)
                .expect("bytes");
        let second: [u8; 32] =
            make_bytes_delta::<SrFn512, [u8; 32]>(&pk, INPUT, &ground[..len], OUT_CTX)
                .expect("bytes");
        assert_eq!(first, second);
    }

    /// The delta-length twin of `make_bytes_refuses_a_proof_that_does_not_verify`.
    /// The binding is the tail of the proof, so the last written byte is
    /// inside it.
    #[test]
    fn make_bytes_delta_refuses_a_proof_that_does_not_verify() {
        let mut sk = [0u8; <SrFn512 as DeltaSuite>::SECRET_KEY_LEN];
        let mut pk = [0u8; <SrFn512 as DeltaSuite>::PUBLIC_KEY_LEN];
        composite_delta::keypair_from_seed::<SrFn512>(&[16u8; 32], &mut sk, &mut pk)
            .expect("keygen");
        let mut proof =
            [0u8; SR_HEADER + 1 + <<SrFn512 as DeltaSuite>::Pq as PqScheme>::SIGNATURE_LEN];
        let written =
            sign_delta_deterministic::<SrFn512>(&delta_key::<SrFn512>(&sk), INPUT, &mut proof)
                .expect("evaluate");

        proof[written - 1] ^= 0x01;
        assert_eq!(
            make_bytes_delta::<SrFn512, [u8; 32]>(&pk, INPUT, &proof[..written], OUT_CTX),
            Err(Error::InvalidProof)
        );
        proof[written - 1] ^= 0x01;

        assert_eq!(
            make_bytes_delta::<SrFn512, [u8; 32]>(&pk, OTHER_INPUT, &proof[..written], OUT_CTX),
            Err(Error::InvalidProof)
        );

        // A header-only proof has no `DeltaLen` byte. `decode_delta_body`
        // names the length it wanted, so the caller is told it is a length
        // problem rather than a bad proof.
        assert_eq!(
            make_bytes_delta::<SrFn512, [u8; 32]>(&pk, INPUT, &proof[..SR_HEADER], OUT_CTX),
            Err(Error::BadLength {
                expected: SR_HEADER - PRE_OUTPUT_LEN + encoding_delta::DELTA_LEN,
                actual: SR_HEADER - PRE_OUTPUT_LEN,
            })
        );
        assert_eq!(
            make_bytes_delta::<SrFn512, [u8; 32]>(
                &pk[..SR_ML44_CLASSICAL_PK_LEN],
                INPUT,
                &proof[..written],
                OUT_CTX
            ),
            Err(Error::BadLength {
                expected: <SrFn512 as DeltaSuite>::PUBLIC_KEY_LEN,
                actual: SR_ML44_CLASSICAL_PK_LEN,
            })
        );
    }

    #[test]
    fn make_bytes_delta_refuses_a_proof_whose_classical_field_is_altered() {
        let mut sk = [0u8; <SrFn512 as DeltaSuite>::SECRET_KEY_LEN];
        let mut pk = [0u8; <SrFn512 as DeltaSuite>::PUBLIC_KEY_LEN];
        composite_delta::keypair_from_seed::<SrFn512>(&[16u8; 32], &mut sk, &mut pk)
            .expect("keygen");
        let mut original =
            [0u8; SR_HEADER + 1 + <<SrFn512 as DeltaSuite>::Pq as PqScheme>::SIGNATURE_LEN];
        let written =
            sign_delta_deterministic::<SrFn512>(&delta_key::<SrFn512>(&sk), INPUT, &mut original)
                .expect("evaluate");
        assert!(
            make_bytes_delta::<SrFn512, [u8; 32]>(&pk, INPUT, &original[..written], OUT_CTX)
                .is_ok()
        );

        let mut altered = original;
        altered[PRE_OUTPUT_LEN] ^= 0x01;
        assert_eq!(altered[..PRE_OUTPUT_LEN], original[..PRE_OUTPUT_LEN]);
        assert_eq!(altered[SR_HEADER..written], original[SR_HEADER..written]);
        assert_eq!(
            make_bytes_delta::<SrFn512, [u8; 32]>(&pk, INPUT, &altered[..written], OUT_CTX),
            Err(Error::InvalidProof)
        );
    }

    #[test]
    fn make_bytes_delta_refuses_a_valid_key_that_is_not_the_signer() {
        let mut sk = [0u8; <SrFn512 as DeltaSuite>::SECRET_KEY_LEN];
        let mut pk = [0u8; <SrFn512 as DeltaSuite>::PUBLIC_KEY_LEN];
        composite_delta::keypair_from_seed::<SrFn512>(&[16u8; 32], &mut sk, &mut pk)
            .expect("signer's keygen");
        let mut other_sk = [0u8; <SrFn512 as DeltaSuite>::SECRET_KEY_LEN];
        let mut other_pk = [0u8; <SrFn512 as DeltaSuite>::PUBLIC_KEY_LEN];
        composite_delta::keypair_from_seed::<SrFn512>(&[17u8; 32], &mut other_sk, &mut other_pk)
            .expect("other keygen");
        let mut proof =
            [0u8; SR_HEADER + 1 + <<SrFn512 as DeltaSuite>::Pq as PqScheme>::SIGNATURE_LEN];
        let written =
            sign_delta_deterministic::<SrFn512>(&delta_key::<SrFn512>(&sk), INPUT, &mut proof)
                .expect("evaluate");
        assert_eq!(
            make_bytes_delta::<SrFn512, [u8; 32]>(&other_pk, INPUT, &proof[..written], OUT_CTX),
            Err(Error::InvalidProof)
        );
    }

    #[test]
    fn make_bytes_delta_refuses_a_composite_key_whose_classical_half_is_swapped() {
        let mut sk = [0u8; <SrFn512 as DeltaSuite>::SECRET_KEY_LEN];
        let mut pk = [0u8; <SrFn512 as DeltaSuite>::PUBLIC_KEY_LEN];
        composite_delta::keypair_from_seed::<SrFn512>(&[16u8; 32], &mut sk, &mut pk)
            .expect("signer's keygen");
        let mut other_sk = [0u8; <SrFn512 as DeltaSuite>::SECRET_KEY_LEN];
        let mut other_pk = [0u8; <SrFn512 as DeltaSuite>::PUBLIC_KEY_LEN];
        composite_delta::keypair_from_seed::<SrFn512>(&[17u8; 32], &mut other_sk, &mut other_pk)
            .expect("other keygen");
        let mut proof =
            [0u8; SR_HEADER + 1 + <<SrFn512 as DeltaSuite>::Pq as PqScheme>::SIGNATURE_LEN];
        let written =
            sign_delta_deterministic::<SrFn512>(&delta_key::<SrFn512>(&sk), INPUT, &mut proof)
                .expect("evaluate");
        let classical_pk = <<SrFn512 as DeltaSuite>::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
        let mut swapped = pk;
        swapped[..classical_pk].copy_from_slice(&other_pk[..classical_pk]);
        assert_eq!(swapped[classical_pk..], pk[classical_pk..]);
        assert_eq!(
            make_bytes_delta::<SrFn512, [u8; 32]>(&swapped, INPUT, &proof[..written], OUT_CTX),
            Err(Error::InvalidProof)
        );
    }

    #[test]
    fn the_classical_public_key_is_all_make_bytes_reads() {
        // Given the bound input, a verifier that holds only the classical half
        // and the pre-output can derive the output, which is the structural
        // statement that the post-quantum binding contributes no entropy.
        let (sk, pk) = sr_ml44_keypair(16);
        let proof = sr_ml44_proof(&sk);
        let from_composite = sr_ml44_output(&pk, &proof);
        let from_classical: [u8; 32] =
            <<SrMl44 as Suite>::Classical as ClassicalVrf>::vrf_make_bytes(
                &pk[..SR_ML44_CLASSICAL_PK_LEN],
                VRF_DOMAIN,
                &bound_input_for_key(SrMl44::LABEL, &pk, INPUT),
                &proof[..PRE_OUTPUT_LEN],
                OUT_CTX,
            )
            .expect("derive bytes");
        assert_eq!(from_composite, from_classical);
    }

    // -----------------------------------------------------------------------
    // The ed25519 suites. The construction is identical, so these repeat the
    // two tests that carry the security property rather than the whole SrMl44
    // battery: the output must not move when a second, equally valid binding
    // is minted, and it must not move when the hedged path is re-run.
    // -----------------------------------------------------------------------

    const ED_ML44_SK_LEN: usize = <EdMl44 as Suite>::SECRET_KEY_LEN;
    const ED_ML44_PK_LEN: usize = <EdMl44 as Suite>::PUBLIC_KEY_LEN;
    const ED_ML44_BINDING_LEN: usize = <<EdMl44 as Suite>::Pq as PqScheme>::SIGNATURE_LEN;
    const ED_ML44_PROOF_LEN: usize = ED_HEADER + ED_ML44_BINDING_LEN;
    const ED_ML44_CLASSICAL_SK_LEN: usize =
        <<EdMl44 as Suite>::Classical as ClassicalScheme>::SECRET_KEY_LEN;

    fn ed_ml44_keypair(seed: u8) -> ([u8; ED_ML44_SK_LEN], [u8; ED_ML44_PK_LEN]) {
        let mut sk = [0u8; ED_ML44_SK_LEN];
        let mut pk = [0u8; ED_ML44_PK_LEN];
        composite::keypair_from_seed::<EdMl44>(&[seed; 32], &mut sk, &mut pk).expect("keygen");
        (sk, pk)
    }

    fn ed_ml44_proof(sk: &[u8]) -> [u8; ED_ML44_PROOF_LEN] {
        let mut proof = [0u8; ED_ML44_PROOF_LEN];
        let written = sign_deterministic::<EdMl44>(&fixed_key::<EdMl44>(sk), INPUT, &mut proof)
            .expect("evaluate");
        assert_eq!(written, ED_ML44_PROOF_LEN);
        proof
    }

    fn ed_ml44_output(pk: &[u8], proof: &[u8]) -> [u8; 32] {
        make_bytes::<EdMl44, [u8; 32]>(pk, INPUT, proof, OUT_CTX).expect("derive bytes")
    }

    #[test]
    fn an_ed25519_proof_round_trips() {
        let (sk, pk) = ed_ml44_keypair(20);
        let proof = ed_ml44_proof(&sk);
        assert!(verify::<EdMl44>(&pk, INPUT, &proof));
        assert!(!verify::<EdMl44>(&pk, OTHER_INPUT, &proof));
    }

    #[test]
    fn the_two_classical_components_do_not_share_a_proof_length() {
        // If they ever did, `header_len` could go back to being a constant --
        // and until then, a caller who assumed 96 bytes for every suite would
        // be writing past the end of an EdMl44 header.
        assert_eq!(SR_HEADER, PRE_OUTPUT_LEN + 64);
        assert_eq!(ED_HEADER, PRE_OUTPUT_LEN + 48);
        assert_eq!(proof_len::<EdMl44>(), ED_ML44_PROOF_LEN);
        assert_eq!(proof_len::<SrMl44>(), SR_ML44_PROOF_LEN);
    }

    /// The uniqueness property from the prover's side, for EdMl44. The ed25519
    /// ECVRF has no witness to hedge -- RFC 9381 derives its nonce from the
    /// secret key and the input -- so the classical header repeats, while the
    /// hedged ML-DSA-44 binding varies across calls and the derived VRF output
    /// stays identical.
    #[test]
    fn randomness_cannot_move_the_output_on_ed25519() {
        let (sk, pk) = ed_ml44_keypair(21);
        let mut first = [0u8; ED_ML44_PROOF_LEN];
        let mut second = [0u8; ED_ML44_PROOF_LEN];
        sign::<EdMl44>(&fixed_key::<EdMl44>(&sk), INPUT, &mut OsRng, &mut first).expect("first");
        sign::<EdMl44>(&fixed_key::<EdMl44>(&sk), INPUT, &mut OsRng, &mut second).expect("second");

        assert!(verify::<EdMl44>(&pk, INPUT, &first));
        assert!(verify::<EdMl44>(&pk, INPUT, &second));
        assert_eq!(
            first[..ED_HEADER],
            second[..ED_HEADER],
            "the ed25519 ECVRF header is deterministic per RFC 9381"
        );
        assert_ne!(
            first[ED_HEADER..],
            second[ED_HEADER..],
            "hedged vrf::sign must produce a hedged ML-DSA-44 binding"
        );
        assert_eq!(ed_ml44_output(&pk, &first), ed_ml44_output(&pk, &second));

        // Deterministic evaluation still reproduces the whole proof byte for byte.
        let mut det_a = [0u8; ED_ML44_PROOF_LEN];
        let mut det_b = [0u8; ED_ML44_PROOF_LEN];
        sign_deterministic::<EdMl44>(&fixed_key::<EdMl44>(&sk), INPUT, &mut det_a).expect("det a");
        sign_deterministic::<EdMl44>(&fixed_key::<EdMl44>(&sk), INPUT, &mut det_b).expect("det b");
        assert_eq!(det_a, det_b);
    }

    /// Hedged `sign` and `sign_delta` must hedge the post-quantum binding as
    /// well as the classical proof, while leaving the derived VRF output
    /// unchanged.
    #[test]
    fn hedged_vrf_sign_hedges_the_pq_binding_for_sr_ml44_and_delta_suites() {
        // SrMl44
        let (sk, pk) = sr_ml44_keypair(29);
        let mut a = [0u8; SR_ML44_PROOF_LEN];
        let mut b = [0u8; SR_ML44_PROOF_LEN];
        sign::<SrMl44>(&fixed_key::<SrMl44>(&sk), INPUT, &mut OsRng, &mut a).expect("sr_ml44 a");
        sign::<SrMl44>(&fixed_key::<SrMl44>(&sk), INPUT, &mut OsRng, &mut b).expect("sr_ml44 b");
        assert!(verify::<SrMl44>(&pk, INPUT, &a));
        assert!(verify::<SrMl44>(&pk, INPUT, &b));
        assert_eq!(a[..PRE_OUTPUT_LEN], b[..PRE_OUTPUT_LEN]);
        assert_ne!(
            a[SR_HEADER..],
            b[SR_HEADER..],
            "hedged SrMl44 VRF must hedge the ML-DSA-44 binding"
        );

        // EdFn512
        let mut sk = [0u8; <EdFn512 as DeltaSuite>::SECRET_KEY_LEN];
        let mut pk = [0u8; <EdFn512 as DeltaSuite>::PUBLIC_KEY_LEN];
        composite_delta::keypair_from_seed::<EdFn512>(&[30u8; 32], &mut sk, &mut pk)
            .expect("keygen");
        let mut da =
            [0u8; ED_HEADER + 1 + <<EdFn512 as DeltaSuite>::Pq as PqScheme>::SIGNATURE_LEN];
        let mut db =
            [0u8; ED_HEADER + 1 + <<EdFn512 as DeltaSuite>::Pq as PqScheme>::SIGNATURE_LEN];
        let na = sign_delta::<EdFn512>(&delta_key::<EdFn512>(&sk), INPUT, &mut OsRng, &mut da)
            .expect("ed_fn512 a");
        let nb = sign_delta::<EdFn512>(&delta_key::<EdFn512>(&sk), INPUT, &mut OsRng, &mut db)
            .expect("ed_fn512 b");
        assert!(verify_delta::<EdFn512>(&pk, INPUT, &da[..na]));
        assert!(verify_delta::<EdFn512>(&pk, INPUT, &db[..nb]));
        assert_eq!(da[..ED_HEADER], db[..ED_HEADER]);
        assert_ne!(
            da[ED_HEADER + 1..na],
            db[ED_HEADER + 1..nb],
            "hedged EdFn512 VRF must hedge the FN-DSA-512 binding"
        );

        // SrFn512
        let mut sk = [0u8; <SrFn512 as DeltaSuite>::SECRET_KEY_LEN];
        let mut pk = [0u8; <SrFn512 as DeltaSuite>::PUBLIC_KEY_LEN];
        composite_delta::keypair_from_seed::<SrFn512>(&[31u8; 32], &mut sk, &mut pk)
            .expect("keygen");
        let mut sa =
            [0u8; SR_HEADER + 1 + <<SrFn512 as DeltaSuite>::Pq as PqScheme>::SIGNATURE_LEN];
        let mut sb =
            [0u8; SR_HEADER + 1 + <<SrFn512 as DeltaSuite>::Pq as PqScheme>::SIGNATURE_LEN];
        let na = sign_delta::<SrFn512>(&delta_key::<SrFn512>(&sk), INPUT, &mut OsRng, &mut sa)
            .expect("sr_fn512 a");
        let nb = sign_delta::<SrFn512>(&delta_key::<SrFn512>(&sk), INPUT, &mut OsRng, &mut sb)
            .expect("sr_fn512 b");
        assert!(verify_delta::<SrFn512>(&pk, INPUT, &sa[..na]));
        assert!(verify_delta::<SrFn512>(&pk, INPUT, &sb[..nb]));
        assert_eq!(sa[..PRE_OUTPUT_LEN], sb[..PRE_OUTPUT_LEN]);
        assert_ne!(
            sa[SR_HEADER + 1..na],
            sb[SR_HEADER + 1..nb],
            "hedged SrFn512 VRF must hedge the FN-DSA-512 binding"
        );
    }

    /// The uniqueness property from the attacker's side, for EdMl44. The grind is
    /// the one the module documentation describes: the block producer holds
    /// its own ML-DSA-44 key and can mint as many valid bindings over one
    /// message as it likes.
    #[test]
    fn a_second_valid_binding_gives_the_same_output_on_ed25519() {
        let (sk, pk) = ed_ml44_keypair(22);
        let honest = ed_ml44_proof(&sk);
        assert!(verify::<EdMl44>(&pk, INPUT, &honest));

        let message = binding_message(
            VRF_DOMAIN,
            &bound_input_for_key(EdMl44::LABEL, &pk, INPUT),
            &honest[..PRE_OUTPUT_LEN],
        );
        let mut ground = honest;
        <<EdMl44 as Suite>::Pq as PqScheme>::sign(
            &sk[ED_ML44_CLASSICAL_SK_LEN..],
            &message,
            &mut OsRng,
            &mut ground[ED_HEADER..],
        )
        .expect("a second binding over the same message");

        assert_ne!(
            honest[ED_HEADER..],
            ground[ED_HEADER..],
            "the grind must actually reach a different binding"
        );
        assert!(
            verify::<EdMl44>(&pk, INPUT, &ground),
            "the second binding is equally valid, which is the whole problem"
        );
        assert_eq!(
            ed_ml44_output(&pk, &honest),
            ed_ml44_output(&pk, &ground),
            "a chosen binding must not move a consensus-decisive byte"
        );
    }

    /// Two suites over one ed25519 key must not evaluate to one pre-output,
    /// for the same reason as on sr25519; the sr25519 half of this is
    /// `the_suite_label_separates_pre_outputs`.
    #[test]
    fn the_suite_label_separates_ed25519_pre_outputs() {
        let sk = [7u8; ED_ML44_CLASSICAL_SK_LEN];
        let (mut left, mut right) = ([0u8; PRE_OUTPUT_LEN], [0u8; PRE_OUTPUT_LEN]);
        let (mut lp, mut rp) = (
            [0u8; <Ed25519 as ClassicalVrf>::PROOF_LEN],
            [0u8; <Ed25519 as ClassicalVrf>::PROOF_LEN],
        );
        let commitment = [9u8; KEY_COMMITMENT_LEN];
        let ml44_input = bound_input(EdMl44::LABEL, &commitment, INPUT);
        let fn512_input = bound_input(EdFn512::LABEL, &commitment, INPUT);
        Ed25519::vrf_evaluate_deterministic(&sk, VRF_DOMAIN, &ml44_input, &mut left, &mut lp)
            .expect("ed_ml44");
        Ed25519::vrf_evaluate_deterministic(&sk, VRF_DOMAIN, &fn512_input, &mut right, &mut rp)
            .expect("ed_fn512");
        assert_ne!(left, right);
    }

    /// EdFn512 puts the ed25519 ECVRF behind the delta-length encoding, where the
    /// classical field is 48 bytes rather than the 64 the signature encoder
    /// assumes. That is the case `decode_delta_body` exists for, and a wrong
    /// width here would put the `DeltaLen` byte inside the ECVRF proof.
    #[test]
    fn a_delta_length_ed25519_proof_round_trips() {
        let mut sk = [0u8; <EdFn512 as DeltaSuite>::SECRET_KEY_LEN];
        let mut pk = [0u8; <EdFn512 as DeltaSuite>::PUBLIC_KEY_LEN];
        composite_delta::keypair_from_seed::<EdFn512>(&[23u8; 32], &mut sk, &mut pk)
            .expect("keygen");

        let mut proof =
            [0u8; ED_HEADER + 1 + <<EdFn512 as DeltaSuite>::Pq as PqScheme>::SIGNATURE_LEN];
        let written =
            sign_delta_deterministic::<EdFn512>(&delta_key::<EdFn512>(&sk), INPUT, &mut proof)
                .expect("evaluate");
        assert_eq!(written, max_proof_len_delta::<EdFn512>());
        assert!(verify_delta::<EdFn512>(&pk, INPUT, &proof[..written]));
        assert!(!verify_delta::<EdFn512>(
            &pk,
            OTHER_INPUT,
            &proof[..written]
        ));
        assert!(
            !verify_delta::<EdFn512>(&pk, INPUT, &proof[..written - 1]),
            "a truncated binding must not be accepted"
        );

        let hedged =
            sign_delta::<EdFn512>(&delta_key::<EdFn512>(&sk), INPUT, &mut OsRng, &mut proof)
                .expect("hedged");
        assert!(verify_delta::<EdFn512>(&pk, INPUT, &proof[..hedged]));
    }

    /// The EdFn512 case of the grind, over FN-DSA-512, whose signatures are not
    /// deterministic by specification and so give an even larger space of
    /// valid bindings to search.
    #[test]
    fn a_delta_length_ed25519_proof_survives_a_reground_binding() {
        let mut sk = [0u8; <EdFn512 as DeltaSuite>::SECRET_KEY_LEN];
        let mut pk = [0u8; <EdFn512 as DeltaSuite>::PUBLIC_KEY_LEN];
        composite_delta::keypair_from_seed::<EdFn512>(&[24u8; 32], &mut sk, &mut pk)
            .expect("keygen");

        let len = max_proof_len_delta::<EdFn512>();
        let mut honest =
            [0u8; ED_HEADER + 1 + <<EdFn512 as DeltaSuite>::Pq as PqScheme>::SIGNATURE_LEN];
        sign_delta_deterministic::<EdFn512>(&delta_key::<EdFn512>(&sk), INPUT, &mut honest)
            .expect("evaluate");

        let classical_sk = <<EdFn512 as DeltaSuite>::Classical as ClassicalScheme>::SECRET_KEY_LEN;
        let message = binding_message(
            VRF_DOMAIN,
            &bound_input_for_key(EdFn512::LABEL, &pk, INPUT),
            &honest[..PRE_OUTPUT_LEN],
        );
        let mut ground = honest;
        <<EdFn512 as DeltaSuite>::Pq as PqScheme>::sign(
            &sk[classical_sk..],
            &message,
            &mut OsRng,
            &mut ground[ED_HEADER + 1..],
        )
        .expect("a second binding");

        assert_ne!(honest[ED_HEADER + 1..], ground[ED_HEADER + 1..]);
        assert!(verify_delta::<EdFn512>(&pk, INPUT, &ground[..len]));
        let first: [u8; 32] =
            make_bytes_delta::<EdFn512, [u8; 32]>(&pk, INPUT, &honest[..len], OUT_CTX)
                .expect("bytes");
        let second: [u8; 32] =
            make_bytes_delta::<EdFn512, [u8; 32]>(&pk, INPUT, &ground[..len], OUT_CTX)
                .expect("bytes");
        assert_eq!(first, second);
    }

    /// The structural statement that the post-quantum binding carries no
    /// entropy, for the ed25519 component: a verifier holding only the
    /// classical half derives the identical bytes.
    #[test]
    fn the_ed25519_public_key_is_all_make_bytes_reads() {
        let (sk, pk) = ed_ml44_keypair(25);
        let proof = ed_ml44_proof(&sk);
        let from_classical: [u8; 32] =
            <<EdMl44 as Suite>::Classical as ClassicalVrf>::vrf_make_bytes(
                &pk[..<<EdMl44 as Suite>::Classical as ClassicalScheme>::PUBLIC_KEY_LEN],
                VRF_DOMAIN,
                &bound_input_for_key(EdMl44::LABEL, &pk, INPUT),
                &proof[..PRE_OUTPUT_LEN],
                OUT_CTX,
            )
            .expect("derive bytes");
        assert_eq!(ed_ml44_output(&pk, &proof), from_classical);
    }
}

/// EdSh and SrSh evaluate through the SHRINCS stateless path, so these tests check
/// the two properties that path adds: the few-time budget is charged, and the
/// key's one-time leaf counter is not. The budget arithmetic is identical on
/// either suite, so it is exercised on SrSh alone; EdSh gets the round trip and
/// the uniqueness check, which are the two that depend on the classical half.
#[cfg(all(
    test,
    feature = "alloc",
    any(
        feature = "profile-256s",
        feature = "profile-256s-sha2",
        feature = "profile-128s-q18",
        feature = "profile-128s-q20"
    )
))]
mod stateful_tests {
    use super::*;
    use crate::budget::{BudgetKey, StatelessBudgetStore};
    use crate::classical::Ed25519;
    use crate::component::PqStatefulScheme;
    use crate::shrincs::{EdSh, SrSh};
    use crate::stateful_composite::keygen;
    use crate::suite::StatefulSuite;
    use alloc::vec;
    use alloc::vec::Vec;
    use rand_core::OsRng;

    const INPUT: &[u8] = b"epoch-7/randomness";
    const OUT_CTX: &[u8] = b"epoch-randomness";

    /// The SrSh proof header. EdSh's is 16 bytes shorter, because the ed25519
    /// ECVRF proof is `c || s` rather than schnorrkel's 64-byte DLEQ proof.
    const SR_HEADER: usize = header_len::<crate::classical::Sr25519>();

    /// A budget store held in memory. A test that wants to see a store fault
    /// sets `fail` rather than relying on a real one.
    ///
    /// Local rather than `pqhybridsign_test_support::MemoryBudget`, which
    /// every other test in the workspace uses. That crate depends on this
    /// one, so for a unit test inside this library cargo compiles this crate
    /// twice -- once as the library the double was built against, once as
    /// the `--test` target -- and the two `StatelessBudgetStore` traits are
    /// then distinct types. Integration tests under `tests/` link this crate
    /// the ordinary way and do use the shared double.
    #[derive(Default)]
    struct MemoryBudget {
        entries: Vec<(BudgetKey, u64)>,
        fail: bool,
    }

    impl MemoryBudget {
        /// Every unit recorded across every key, which is what the tests
        /// assert against.
        fn total(&self) -> u64 {
            self.entries.iter().map(|(_, count)| *count).sum()
        }
    }

    impl StatelessBudgetStore for MemoryBudget {
        type Error = ();

        fn consumed(&self, key: &BudgetKey) -> core::result::Result<Option<u64>, Self::Error> {
            Ok(self
                .entries
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, count)| *count))
        }

        fn record(&mut self, key: &BudgetKey, count: u64) -> core::result::Result<(), Self::Error> {
            if self.fail {
                return Err(());
            }
            match self.entries.iter_mut().find(|(k, _)| k == key) {
                Some(entry) => entry.1 = count,
                None => self.entries.push((*key, count)),
            }
            Ok(())
        }
    }

    /// A plain `keygen` key, wrapped through the escape hatch so these tests
    /// can drive `sign_stateless` directly. These keys stand in for whatever
    /// dedicated key a real caller manages; the suite's actual identity key
    /// is never adopted this way outside the isolation tests below, which
    /// exist precisely to prove what happens if it were.
    fn sr_sh_key(seed: u8) -> (DedicatedVrfKey<SrSh>, Vec<u8>) {
        let (sk, pk) = keygen::<SrSh>(&[seed; 32], 8).expect("keygen");
        // The verify-form composite public key: classical public key followed
        // by the post-quantum verify key, the layout `verify_stateless` reads.
        let mut verify_pk = Vec::with_capacity(<SrSh as StatefulSuite>::VERIFY_PUBLIC_KEY_LEN);
        verify_pk.extend_from_slice(pk.classical());
        verify_pk.extend_from_slice(pk.pq_verify_key());
        (DedicatedVrfKey::adopt_unchecked(sk), verify_pk)
    }

    fn evaluate(sk: &DedicatedVrfKey<SrSh>, budget: &mut MemoryBudget) -> Vec<u8> {
        let mut proof = vec![0u8; proof_len_stateless::<SrSh>()];
        let written =
            sign_stateless::<SrSh>(sk, budget, INPUT, &mut OsRng, &mut proof).expect("evaluate");
        assert_eq!(written, proof.len());
        proof
    }

    #[test]
    fn a_stateless_proof_round_trips() {
        let (sk, pk) = sr_sh_key(1);
        let mut budget = MemoryBudget::default();
        let proof = evaluate(&sk, &mut budget);
        assert!(verify_stateless::<SrSh>(&pk, INPUT, &proof));
        assert!(!verify_stateless::<SrSh>(&pk, b"another input", &proof));
    }

    /// The point of binding SrSh through the stateless path rather than the
    /// stateful one: a per-evaluation leaf spend would exhaust the tree.
    #[test]
    fn evaluation_spends_budget_and_never_a_leaf() {
        let (sk, _) = sr_sh_key(2);
        let before = sk.next_leaf();
        let mut budget = MemoryBudget::default();

        let _ = evaluate(&sk, &mut budget);
        assert_eq!(sk.next_leaf(), before, "no one-time leaf may be spent");
        assert_eq!(
            budget.total(),
            1,
            "one unit of the few-time budget is spent"
        );

        let _ = evaluate(&sk, &mut budget);
        assert_eq!(sk.next_leaf(), before);
        assert_eq!(budget.total(), 2);
    }

    type Shrincs = <SrSh as StatefulSuite>::Pq;

    // How many stateless bindings `CountingShrincs` has signed on this
    // thread.
    std::thread_local! {
        static BINDINGS_SIGNED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    }

    /// The real SHRINCS component, with a count of its stateless signatures.
    ///
    /// A refused evaluation leaves a zeroed buffer whether or not the
    /// binding was signed before the spend, so the buffer cannot show the
    /// order. The signer's own call count can.
    pub struct CountingShrincs;

    impl PqStatefulScheme for CountingShrincs {
        const NAME: &'static str = "counting";
        const SEED_LEN: usize = Shrincs::SEED_LEN;
        const PUBLIC_KEY_LEN: usize = Shrincs::PUBLIC_KEY_LEN;
        const VERIFY_KEY_LEN: usize = Shrincs::VERIFY_KEY_LEN;
        const SECRET_KEY_LEN: usize = Shrincs::SECRET_KEY_LEN;
        const LEAF_CAPACITY_LIMIT: u32 = Shrincs::LEAF_CAPACITY_LIMIT;
        const STATELESS_BUDGET: u64 = Shrincs::STATELESS_BUDGET;
        const FIXED_STATEFUL_SIG_LEN: usize = Shrincs::FIXED_STATEFUL_SIG_LEN;
        const STATELESS_SIG_LEN: usize = Shrincs::STATELESS_SIG_LEN;

        type SecretKey = <Shrincs as PqStatefulScheme>::SecretKey;

        fn keygen_from_seed(
            seed: &[u8],
            max_signatures: u32,
            vk_out: &mut [u8],
        ) -> Result<Self::SecretKey> {
            Shrincs::keygen_from_seed(seed, max_signatures, vk_out)
        }
        fn leaf_capacity(sk: &Self::SecretKey) -> u32 {
            Shrincs::leaf_capacity(sk)
        }
        fn next_leaf(sk: &Self::SecretKey) -> u32 {
            Shrincs::next_leaf(sk)
        }
        fn verify_key_from_secret(sk: &Self::SecretKey, out: &mut [u8]) -> Result<()> {
            Shrincs::verify_key_from_secret(sk, out)
        }
        fn export_secret_key(sk: &Self::SecretKey, out: &mut [u8]) -> Result<()> {
            Shrincs::export_secret_key(sk, out)
        }
        fn import_secret_key(bytes: &[u8]) -> Result<Self::SecretKey> {
            Shrincs::import_secret_key(bytes)
        }
        fn precheck(msg: &[u8]) -> bool {
            Shrincs::precheck(msg)
        }
        fn max_stateful_sig_len(max_signatures: u32) -> usize {
            Shrincs::max_stateful_sig_len(max_signatures)
        }
        fn max_signatures_from_vk(verify_key: &[u8]) -> Result<u32> {
            Shrincs::max_signatures_from_vk(verify_key)
        }
        fn sign_stateful(
            sk: &mut Self::SecretKey,
            vk: &[u8],
            msg: &[u8],
            sig_out: &mut [u8],
        ) -> Result<usize> {
            Shrincs::sign_stateful(sk, vk, msg, sig_out)
        }
        fn sign_stateless(sk: &Self::SecretKey, msg: &[u8], sig_out: &mut [u8]) -> Result<usize> {
            BINDINGS_SIGNED.with(|count| count.set(count.get() + 1));
            Shrincs::sign_stateless(sk, msg, sig_out)
        }
        fn verify_stateful(vk: &[u8], msg: &[u8], sig: &[u8]) -> Choice {
            Shrincs::verify_stateful(vk, msg, sig)
        }
        fn verify_stateless(vk: &[u8], msg: &[u8], sig: &[u8]) -> Choice {
            Shrincs::verify_stateless(vk, msg, sig)
        }
        fn sign_stateless_rotation(
            sk: &Self::SecretKey,
            payload: &crate::rotation::RotationPayload,
            m_prime_rotation: &[u8],
            sig_out: &mut [u8],
        ) -> Result<usize> {
            Shrincs::sign_stateless_rotation(sk, payload, m_prime_rotation, sig_out)
        }
        fn verify_stateless_rotation(
            vk: &[u8],
            payload: &crate::rotation::RotationPayload,
            m_prime_rotation: &[u8],
            sig: &[u8],
        ) -> Choice {
            Shrincs::verify_stateless_rotation(vk, payload, m_prime_rotation, sig)
        }
        fn stateless_key_material(vk: &[u8]) -> Result<&[u8]> {
            Shrincs::stateless_key_material(vk)
        }
    }

    crate::hybrid_stateful_suite! {
        /// SrSh, with the counting component in place of SHRINCS.
        SrCounting,
        classical = crate::classical::Sr25519 as "sr25519",
        pq = CountingShrincs as "counting",
        label = "hybrid-sr25519-counting-v1",
        label_len = 27,
        rotate_label = "hybrid-sr25519-counting-rotate-v1",
        rotate_label_len = 34,
    }

    #[test]
    fn a_store_that_cannot_record_the_spend_refuses_to_evaluate() {
        let (sk, _) = keygen::<SrCounting>(&[3; 32], 8).expect("keygen");
        let sk = DedicatedVrfKey::adopt_unchecked(sk);
        let mut budget = MemoryBudget {
            fail: true,
            ..MemoryBudget::default()
        };
        let mut proof = vec![0xEEu8; proof_len_stateless::<SrCounting>()];
        BINDINGS_SIGNED.with(|count| count.set(0));
        assert_eq!(
            sign_stateless::<SrCounting>(&sk, &mut budget, INPUT, &mut OsRng, &mut proof),
            Err(Error::BudgetStoreFailed)
        );
        assert_eq!(
            BINDINGS_SIGNED.with(core::cell::Cell::get),
            0,
            "no binding may be signed when the spend did not land"
        );
        assert!(
            proof.iter().all(|b| *b == 0),
            "a refused call leaves a zeroed buffer"
        );

        // The count moves when the component does sign, so the zero above
        // is not a counter that never counts.
        budget.fail = false;
        sign_stateless::<SrCounting>(&sk, &mut budget, INPUT, &mut OsRng, &mut proof)
            .expect("the repaired store evaluates");
        assert_eq!(BINDINGS_SIGNED.with(core::cell::Cell::get), 1);
    }

    #[test]
    fn an_exhausted_budget_refuses_to_evaluate() {
        let (sk, _) = sr_sh_key(4);
        let material = <<SrSh as StatefulSuite>::Pq as PqStatefulScheme>::stateless_key_material(
            sk.pq_verify_key(),
        )
        .expect("material");
        let mut budget = MemoryBudget::default();
        budget
            .record(
                &BudgetKey::from_material(material),
                <<SrSh as StatefulSuite>::Pq as PqStatefulScheme>::STATELESS_BUDGET,
            )
            .expect("prime the store at the bound");

        let mut proof = vec![0u8; proof_len_stateless::<SrSh>()];
        assert_eq!(
            sign_stateless::<SrSh>(&sk, &mut budget, INPUT, &mut OsRng, &mut proof),
            Err(Error::StatelessBudgetExhausted)
        );
    }

    /// `sign_stateless` checks the key for itself and does not rely on
    /// import, and it does so before it charges anything. The refused call
    /// leaves a zeroed buffer.
    #[test]
    fn a_key_whose_cached_verify_key_is_not_its_own_is_refused_before_any_spend() {
        let (mut sk, _) = keygen::<SrSh>(&[21u8; 32], 8).expect("keygen");
        let mut not_its_own = sk.pq_verify_key().to_vec();
        not_its_own[0] ^= 1;
        sk.set_cached_verify_key(&not_its_own);
        let sk = DedicatedVrfKey::adopt_unchecked(sk);

        let mut budget = MemoryBudget::default();
        let mut proof = vec![0x55u8; proof_len_stateless::<SrSh>()];
        assert_eq!(
            sign_stateless::<SrSh>(&sk, &mut budget, INPUT, &mut OsRng, &mut proof),
            Err(Error::ComponentFailure)
        );
        assert_eq!(budget.total(), 0);
        assert!(proof.iter().all(|byte| *byte == 0));
    }

    /// The uniqueness check for SrSh. A stateless SHRINCS signature is not
    /// unique either: its FORS-C counter search is a search over valid
    /// signatures. So the same rule has to hold here.
    #[test]
    fn a_second_evaluation_gives_the_same_output() {
        let (sk, pk) = sr_sh_key(5);
        let mut budget = MemoryBudget::default();
        let first = evaluate(&sk, &mut budget);
        let second = evaluate(&sk, &mut budget);

        assert!(verify_stateless::<SrSh>(&pk, INPUT, &first));
        assert!(verify_stateless::<SrSh>(&pk, INPUT, &second));
        assert_eq!(
            first[..PRE_OUTPUT_LEN],
            second[..PRE_OUTPUT_LEN],
            "the pre-output is a deterministic function of the key and the input"
        );

        let a: [u8; 32] =
            make_bytes_stateless::<SrSh, [u8; 32]>(&pk, INPUT, &first, OUT_CTX).expect("bytes");
        let b: [u8; 32] =
            make_bytes_stateless::<SrSh, [u8; 32]>(&pk, INPUT, &second, OUT_CTX).expect("bytes");
        assert_eq!(a, b, "a re-evaluated binding must not move the output");
    }

    /// The stateless twin of `make_bytes_refuses_a_proof_that_does_not_verify`.
    #[test]
    fn make_bytes_stateless_refuses_a_proof_that_does_not_verify() {
        let (sk, pk) = sr_sh_key(6);
        let mut budget = MemoryBudget::default();
        let mut proof = evaluate(&sk, &mut budget);

        let last = proof.len() - 1;
        proof[last] ^= 0x01;
        assert_eq!(
            make_bytes_stateless::<SrSh, [u8; 32]>(&pk, INPUT, &proof, OUT_CTX),
            Err(Error::InvalidProof)
        );
        proof[last] ^= 0x01;

        assert_eq!(
            make_bytes_stateless::<SrSh, [u8; 32]>(&pk, b"another input", &proof, OUT_CTX),
            Err(Error::InvalidProof)
        );

        let classical_pk = <<SrSh as StatefulSuite>::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
        assert_eq!(
            make_bytes_stateless::<SrSh, [u8; 32]>(&pk[..classical_pk], INPUT, &proof, OUT_CTX),
            Err(Error::BadLength {
                expected: <SrSh as StatefulSuite>::VERIFY_PUBLIC_KEY_LEN,
                actual: classical_pk,
            })
        );
        assert_eq!(
            make_bytes_stateless::<SrSh, [u8; 32]>(&pk, INPUT, &proof[..SR_HEADER], OUT_CTX),
            Err(Error::BadLength {
                expected: proof_len_stateless::<SrSh>(),
                actual: SR_HEADER,
            })
        );
    }

    #[test]
    fn make_bytes_stateless_refuses_a_proof_whose_classical_field_is_altered() {
        let (sk, pk) = sr_sh_key(6);
        let mut budget = MemoryBudget::default();
        let original = evaluate(&sk, &mut budget);
        assert!(make_bytes_stateless::<SrSh, [u8; 32]>(&pk, INPUT, &original, OUT_CTX).is_ok());

        let mut altered = original.clone();
        altered[PRE_OUTPUT_LEN] ^= 0x01;
        assert_eq!(altered[..PRE_OUTPUT_LEN], original[..PRE_OUTPUT_LEN]);
        assert_eq!(altered[SR_HEADER..], original[SR_HEADER..]);
        assert_eq!(
            make_bytes_stateless::<SrSh, [u8; 32]>(&pk, INPUT, &altered, OUT_CTX),
            Err(Error::InvalidProof)
        );
    }

    #[test]
    fn make_bytes_stateless_refuses_a_valid_key_that_is_not_the_signer() {
        let (sk, _) = sr_sh_key(6);
        let (_, other_pk) = sr_sh_key(7);
        let mut budget = MemoryBudget::default();
        let proof = evaluate(&sk, &mut budget);
        assert_eq!(
            make_bytes_stateless::<SrSh, [u8; 32]>(&other_pk, INPUT, &proof, OUT_CTX),
            Err(Error::InvalidProof)
        );
    }

    #[test]
    fn make_bytes_stateless_refuses_a_composite_key_whose_classical_half_is_swapped() {
        let (sk, pk) = sr_sh_key(6);
        let (_, other_pk) = sr_sh_key(7);
        let mut budget = MemoryBudget::default();
        let proof = evaluate(&sk, &mut budget);
        let classical_pk = <<SrSh as StatefulSuite>::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
        let mut swapped = pk.clone();
        swapped[..classical_pk].copy_from_slice(&other_pk[..classical_pk]);
        assert_eq!(swapped[classical_pk..], pk[classical_pk..]);
        assert_eq!(
            make_bytes_stateless::<SrSh, [u8; 32]>(&swapped, INPUT, &proof, OUT_CTX),
            Err(Error::InvalidProof)
        );
    }

    fn ed_sh_key(seed: u8) -> (DedicatedVrfKey<EdSh>, Vec<u8>) {
        let (sk, pk) = keygen::<EdSh>(&[seed; 32], 8).expect("keygen");
        let mut verify_pk = Vec::with_capacity(<EdSh as StatefulSuite>::VERIFY_PUBLIC_KEY_LEN);
        verify_pk.extend_from_slice(pk.classical());
        verify_pk.extend_from_slice(pk.pq_verify_key());
        (DedicatedVrfKey::adopt_unchecked(sk), verify_pk)
    }

    fn evaluate_ed_sh(sk: &DedicatedVrfKey<EdSh>, budget: &mut MemoryBudget) -> Vec<u8> {
        let mut proof = vec![0u8; proof_len_stateless::<EdSh>()];
        let written =
            sign_stateless::<EdSh>(sk, budget, INPUT, &mut OsRng, &mut proof).expect("evaluate");
        assert_eq!(written, proof.len());
        proof
    }

    #[test]
    fn an_ed25519_stateless_proof_round_trips() {
        let (sk, pk) = ed_sh_key(6);
        let mut budget = MemoryBudget::default();
        let proof = evaluate_ed_sh(&sk, &mut budget);
        assert_eq!(
            proof.len(),
            header_len::<Ed25519>()
                + <<EdSh as StatefulSuite>::Pq as PqStatefulScheme>::STATELESS_SIG_LEN
        );
        assert!(verify_stateless::<EdSh>(&pk, INPUT, &proof));
        assert!(!verify_stateless::<EdSh>(&pk, b"another input", &proof));
        assert_eq!(budget.total(), 1, "one unit of the few-time budget");
    }

    /// The EdSh uniqueness check. The SHRINCS binding's FORS-C counter search
    /// makes a second, equally valid binding cheap to reach, so a
    /// re-evaluation must land on the same output.
    #[test]
    fn a_second_ed25519_evaluation_gives_the_same_output() {
        let (sk, pk) = ed_sh_key(7);
        let mut budget = MemoryBudget::default();
        let first = evaluate_ed_sh(&sk, &mut budget);
        let second = evaluate_ed_sh(&sk, &mut budget);

        assert!(verify_stateless::<EdSh>(&pk, INPUT, &first));
        assert!(verify_stateless::<EdSh>(&pk, INPUT, &second));
        assert_eq!(
            first[..PRE_OUTPUT_LEN],
            second[..PRE_OUTPUT_LEN],
            "the pre-output is a deterministic function of the key and the input"
        );

        let a: [u8; 32] =
            make_bytes_stateless::<EdSh, [u8; 32]>(&pk, INPUT, &first, OUT_CTX).expect("bytes");
        let b: [u8; 32] =
            make_bytes_stateless::<EdSh, [u8; 32]>(&pk, INPUT, &second, OUT_CTX).expect("bytes");
        assert_eq!(a, b, "a re-evaluated binding must not move the output");
    }

    // -----------------------------------------------------------------------
    // The dedicated stateless key: a validator's ordinary VRF use
    // must draw on its own SHRINCS few-time budget, never the rotation and
    // recovery reserve of the same suite's identity key.
    // -----------------------------------------------------------------------

    /// A key derived from one root seed under `vrf-stateless/` must share
    /// no stateless material with the ordinary keygen path's key over the
    /// same root seed, even though both start from identical bytes.
    #[test]
    fn a_dedicated_stateless_key_shares_no_material_with_the_identity_key() {
        let (identity_sk, _) = sr_sh_key(8);
        let (dedicated_sk, dedicated_pk) =
            derive_stateless_key::<SrSh>(&[8u8; 32]).expect("derive dedicated key");

        let identity_material =
            <<SrSh as StatefulSuite>::Pq as PqStatefulScheme>::stateless_key_material(
                identity_sk.pq_verify_key(),
            )
            .expect("identity material");
        let dedicated_material =
            <<SrSh as StatefulSuite>::Pq as PqStatefulScheme>::stateless_key_material(
                dedicated_sk.pq_verify_key(),
            )
            .expect("dedicated material");

        assert_ne!(
            identity_material, dedicated_material,
            "the dedicated key's stateless material must differ from the identity key's, \
             or the two would resolve to one BudgetKey and share one bound"
        );
        assert_ne!(dedicated_pk.pq_verify_key(), identity_sk.pq_verify_key());
    }

    /// Deriving the same suite's dedicated key from the same root seed
    /// twice must reach the same material: an operator restoring a validator
    /// from its root seed needs the dedicated key back, not a fresh one
    /// with a fresh, unmetered budget.
    #[test]
    fn deriving_the_same_dedicated_stateless_key_twice_gives_the_same_material() {
        let (first, _) = derive_stateless_key::<SrSh>(&[10u8; 32]).expect("first derivation");
        let (second, _) = derive_stateless_key::<SrSh>(&[10u8; 32]).expect("second derivation");
        assert_eq!(first.pq_verify_key(), second.pq_verify_key());
    }

    /// The whole point of the dedicated key: evaluating the VRF through it
    /// must leave the identity key's rotation/recovery reserve at zero,
    /// even when a single [`StatelessBudgetStore`] tracks both keys. Before
    /// this change, passing the identity key itself to `sign_stateless` would
    /// have charged exactly the budget entry this test checks for.
    #[test]
    fn evaluating_the_vrf_through_a_dedicated_key_leaves_the_identity_keys_budget_untouched() {
        // `identity_sk` stands in for the suite's real rotation/recovery
        // identity key, adopted through the escape hatch (inside `sr_sh_key`)
        // for the sole purpose of computing its budget key below. This test
        // is asserting the isolation property directly -- that evaluating
        // through `dedicated_sk` never touches this key's reserve -- which
        // is exactly the case `adopt_unchecked` exists for: proving what the
        // type system otherwise prevents from happening by construction.
        let (identity_sk, _) = sr_sh_key(9);
        let (dedicated_sk, dedicated_pk_bytes) =
            derive_stateless_key::<SrSh>(&[9u8; 32]).expect("derive dedicated key");
        let mut dedicated_pk = Vec::with_capacity(<SrSh as StatefulSuite>::VERIFY_PUBLIC_KEY_LEN);
        dedicated_pk.extend_from_slice(dedicated_pk_bytes.classical());
        dedicated_pk.extend_from_slice(dedicated_pk_bytes.pq_verify_key());

        let identity_material =
            <<SrSh as StatefulSuite>::Pq as PqStatefulScheme>::stateless_key_material(
                identity_sk.pq_verify_key(),
            )
            .expect("identity material");
        let identity_budget_key = BudgetKey::from_material(identity_material);

        let mut budget = MemoryBudget::default();
        let proof = evaluate(&dedicated_sk, &mut budget);

        assert_eq!(
            budget.consumed(&identity_budget_key).expect("read"),
            None,
            "the identity key's rotation/recovery reserve must show no spend at all"
        );
        assert_eq!(
            budget.total(),
            1,
            "exactly one unit is spent, against the dedicated key's own material"
        );
        assert!(verify_stateless::<SrSh>(&dedicated_pk, INPUT, &proof));
    }
}
