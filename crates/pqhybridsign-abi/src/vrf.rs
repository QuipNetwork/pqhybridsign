// SPDX-License-Identifier: AGPL-3.0-or-later
//! The hybrid verifiable random function, dispatched by suite.
//!
//! The core VRF lives in `pqhybridsign::vrf` behind the `vrf` feature. It
//! has three function families, one for each shape of post-quantum
//! binding:
//!
//! - `vrf::sign`, `sign_deterministic`, `verify`, `make_bytes`,
//!   `proof_len` for a fixed-length binding. EdMl44 and SrMl44.
//! - `vrf::sign_delta`, `sign_delta_deterministic`, `verify_delta`,
//!   `make_bytes_delta`, `max_proof_len_delta` for a delta-length
//!   binding. EdFn512 and SrFn512.
//! - `vrf::sign_stateless`, `verify_stateless`, `make_bytes_stateless`,
//!   `proof_len_stateless`, `derive_stateless_key` for the stateful
//!   suites. EdSh and SrSh.
//!
//! [`vrf_proof_len`], [`vrf_verify`] and [`vrf_make_bytes`] span all six
//! suites and dispatch internally. Every suite supports the mechanism.
//!
//! Proving splits, and the split follows the house pattern rather than
//! inventing a new one. [`crate::sign`] covers EdMl44 through SrFn512 and rejects
//! EdSh and SrSh with [`AbiError::WrongEntryPointForSuite`], because a
//! stateless-looking call that silently spent state is the worst failure
//! this crate could offer. VRF proving has exactly that shape: EdMl44 through
//! SrFn512 spend nothing, while EdSh and SrSh spend one unit of the few-time
//! stateless budget and need a durable store to record it. So
//! [`vrf_prove`] and [`vrf_prove_deterministic`] cover EdMl44 through SrFn512 and
//! reject EdSh and SrSh, and [`vrf_prove_stateless`] covers EdSh and SrSh through
//! a key handle and a budget store.
//!
//! EdSh and SrSh also need a key that is not the identity key:
//! `vrf::derive_stateless_key` derives a SHRINCS key
//! disjoint from the rotation and recovery identity key, under a separate
//! label. The core type is `DedicatedVrfKey<S>`, which cannot be exported
//! to bytes, so a binding must hold it. [`VrfStatelessKey`] is that
//! holder, built the same way [`crate::StatefulKeyHandle`] is.

use crate::stateless_suites::{delta_key, fixed_key};
use pqhybridsign::budget::StatelessBudgetStore;
use pqhybridsign::shrincs::{EdSh, SrSh};
use pqhybridsign::stateful_composite::SecretKey;
use pqhybridsign::suite::{DeltaSuite, StatefulSuite, Suite as CoreSuite};
use pqhybridsign::vrf::{self, ClassicalVrf, DedicatedVrfKey};
use pqhybridsign::{EdFn512, EdMl44, SrFn512, SrMl44};

use crate::error::AbiError;
use crate::seed::ROOT_SEED_LEN;
use crate::stack::{wiped, StackDepth};
use crate::suite::Suite;

/// Length in bytes of the output [`vrf_make_bytes`] writes.
///
/// Fixed at 32. The core `pqhybridsign::vrf::make_bytes` is generic over
/// the output buffer; this crate pins 32 bytes so every binding's buffer
/// arithmetic is constant.
pub const VRF_OUTPUT_LEN: usize = 32;

/// Length in bytes of a hybrid VRF proof for `suite`.
///
/// For EdMl44 and SrMl44 this is exact. For EdFn512 and SrFn512 this is the maximum a
/// delta-length binding can occupy. For EdSh and SrSh this is exact: the
/// stateless SHRINCS binding has a fixed length.
pub fn vrf_proof_len(suite: Suite) -> Result<usize, AbiError> {
    match suite {
        Suite::EdMl44 => Ok(proof_len_fixed::<EdMl44>()),
        Suite::SrMl44 => Ok(proof_len_fixed::<SrMl44>()),
        Suite::EdFn512 => Ok(proof_len_delta::<EdFn512>()),
        Suite::SrFn512 => Ok(proof_len_delta::<SrFn512>()),
        Suite::EdSh => Ok(proof_len_stateless_suite::<EdSh>()),
        Suite::SrSh => Ok(proof_len_stateless_suite::<SrSh>()),
    }
}

fn proof_len_fixed<S: CoreSuite>() -> usize
where
    S::Classical: ClassicalVrf,
{
    vrf::proof_len::<S>()
}

fn proof_len_delta<S: DeltaSuite>() -> usize
where
    S::Classical: ClassicalVrf,
{
    vrf::max_proof_len_delta::<S>()
}

fn proof_len_stateless_suite<S: StatefulSuite>() -> usize
where
    S::Classical: ClassicalVrf,
{
    vrf::proof_len_stateless::<S>()
}

/// Evaluate the hybrid VRF.
///
/// `rng` cannot move the output. Whatever it supplies, two evaluations of
/// one input under one key give the same [`vrf_make_bytes`] result, so a
/// prover cannot re-roll for a better value. That is the property the
/// construction rests on and it holds for every suite.
///
/// Whether `rng` is used at all depends on the classical half. The sr25519
/// suites (SrMl44, SrFn512) hedge the classical proof's nonce with it, so two
/// evaluations produce different proof bytes. The ed25519 suites (EdMl44, EdFn512)
/// ignore it: RFC 9381 section 5.4.2.2 derives the ECVRF nonce from the
/// secret key and the input, so their proofs are deterministic and
/// [`vrf_prove_deterministic`] returns the identical bytes. Pass an `rng`
/// regardless -- which suites use it is not part of this API's contract.
///
/// EdMl44 through SrFn512 only. EdSh and SrSh spend one unit of a few-time stateless
/// budget on every evaluation and need a durable store to record it, so
/// they have their own entry point, [`vrf_prove_stateless`], for the same
/// reason [`crate::sign`] refuses them: a call that looks free and is not
/// is the worst failure mode this crate could offer.
///
/// Returns the number of bytes written into `proof_out`, which is
/// [`vrf_proof_len`] for this suite. A larger buffer is accepted and only
/// that prefix is written.
///
/// # Errors
///
/// [`AbiError::WrongEntryPointForSuite`] for EdSh and SrSh.
/// [`AbiError::OutputBufferTooSmall`] if `proof_out` is shorter than
/// [`vrf_proof_len`]. [`AbiError::BadLength`] if `sk` is not the suite's
/// secret-key length. [`AbiError::ComponentFailure`] if either component
/// rejects its key. [`AbiError::EntropyFailure`] if `rng` reports an error.
/// That failure is transient and spends nothing, so the same call is safe
/// to retry.
///
/// After any error, all of `proof_out` holds zeros, including bytes past the
/// proof length.
pub fn vrf_prove(
    suite: Suite,
    sk: &[u8],
    input: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
    proof_out: &mut [u8],
) -> Result<usize, AbiError> {
    wiped(StackDepth::signing(suite), || {
        vrf_prove_unwiped(suite, sk, input, rng, proof_out)
    })
}

/// The body of [`vrf_prove`], which runs it under the stack wipe.
fn vrf_prove_unwiped(
    suite: Suite,
    sk: &[u8],
    input: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
    proof_out: &mut [u8],
) -> Result<usize, AbiError> {
    crate::output::zeroed_on_error(proof_out, |proof_out| match suite {
        Suite::EdMl44 => prove_fixed::<EdMl44>(sk, input, rng, proof_out),
        Suite::SrMl44 => prove_fixed::<SrMl44>(sk, input, rng, proof_out),
        Suite::EdFn512 => prove_delta::<EdFn512>(sk, input, rng, proof_out),
        Suite::SrFn512 => prove_delta::<SrFn512>(sk, input, rng, proof_out),
        Suite::EdSh | Suite::SrSh => Err(AbiError::WrongEntryPointForSuite),
    })
}

fn prove_fixed<S: CoreSuite>(
    sk: &[u8],
    input: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
    proof_out: &mut [u8],
) -> Result<usize, AbiError>
where
    S::Classical: ClassicalVrf,
{
    Ok(vrf::sign::<S>(&fixed_key::<S>(sk)?, input, rng, proof_out)?)
}

fn prove_delta<S: DeltaSuite>(
    sk: &[u8],
    input: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
    proof_out: &mut [u8],
) -> Result<usize, AbiError>
where
    S::Classical: ClassicalVrf,
{
    Ok(vrf::sign_delta::<S>(
        &delta_key::<S>(sk)?,
        input,
        rng,
        proof_out,
    )?)
}

/// Evaluate the hybrid VRF with a reproducible classical proof.
///
/// EdMl44 through SrFn512 only, on the same terms as [`vrf_prove`]: EdSh and SrSh
/// spend a few-time budget unit and prove through
/// [`vrf_prove_stateless`].
///
/// Returns the number of bytes written into `proof_out`.
///
/// After any error, all of `proof_out` holds zeros, including bytes past the
/// proof length.
///
/// # Errors
///
/// The same as [`vrf_prove`].
pub fn vrf_prove_deterministic(
    suite: Suite,
    sk: &[u8],
    input: &[u8],
    proof_out: &mut [u8],
) -> Result<usize, AbiError> {
    wiped(StackDepth::signing(suite), || {
        vrf_prove_deterministic_unwiped(suite, sk, input, proof_out)
    })
}

/// The body of [`vrf_prove_deterministic`], which runs it under the stack wipe.
fn vrf_prove_deterministic_unwiped(
    suite: Suite,
    sk: &[u8],
    input: &[u8],
    proof_out: &mut [u8],
) -> Result<usize, AbiError> {
    crate::output::zeroed_on_error(proof_out, |proof_out| match suite {
        Suite::EdMl44 => prove_fixed_deterministic::<EdMl44>(sk, input, proof_out),
        Suite::SrMl44 => prove_fixed_deterministic::<SrMl44>(sk, input, proof_out),
        Suite::EdFn512 => prove_delta_deterministic::<EdFn512>(sk, input, proof_out),
        Suite::SrFn512 => prove_delta_deterministic::<SrFn512>(sk, input, proof_out),
        Suite::EdSh | Suite::SrSh => Err(AbiError::WrongEntryPointForSuite),
    })
}

fn prove_fixed_deterministic<S: CoreSuite>(
    sk: &[u8],
    input: &[u8],
    proof_out: &mut [u8],
) -> Result<usize, AbiError>
where
    S::Classical: ClassicalVrf,
{
    Ok(vrf::sign_deterministic::<S>(
        &fixed_key::<S>(sk)?,
        input,
        proof_out,
    )?)
}

fn prove_delta_deterministic<S: DeltaSuite>(
    sk: &[u8],
    input: &[u8],
    proof_out: &mut [u8],
) -> Result<usize, AbiError>
where
    S::Classical: ClassicalVrf,
{
    Ok(vrf::sign_delta_deterministic::<S>(
        &delta_key::<S>(sk)?,
        input,
        proof_out,
    )?)
}

/// Verify a hybrid VRF proof. Both halves must accept.
///
/// Covers all six suites: verifying never spends anything, so there is
/// nothing to keep apart by statefulness.
///
/// Returns `false`, never an error, for a malformed `pk` or `proof`.
#[must_use]
pub fn vrf_verify(suite: Suite, pk: &[u8], input: &[u8], proof: &[u8]) -> bool {
    match suite {
        Suite::EdMl44 => vrf::verify::<EdMl44>(pk, input, proof),
        Suite::SrMl44 => vrf::verify::<SrMl44>(pk, input, proof),
        Suite::EdFn512 => vrf::verify_delta::<EdFn512>(pk, input, proof),
        Suite::SrFn512 => vrf::verify_delta::<SrFn512>(pk, input, proof),
        Suite::EdSh => vrf::verify_stateless::<EdSh>(pk, input, proof),
        Suite::SrSh => vrf::verify_stateless::<SrSh>(pk, input, proof),
    }
}

/// Derive [`VRF_OUTPUT_LEN`] output bytes from a verified proof.
///
/// This verifies the proof first, the same check [`vrf_verify`] makes, and
/// derives only on success. A caller that already called [`vrf_verify`]
/// pays for the check twice, which is cheap next to deriving consensus
/// bytes from an attacker's proof.
///
/// `context` separates two uses of one proof: the same proof under
/// `b"leadership"` and `b"randomness"` gives unrelated bytes, so one
/// evaluation can feed two consumers without either learning the other's
/// value early.
///
/// The width is fixed at 32 bytes. The core `pqhybridsign::vrf::make_bytes`
/// is generic over the output buffer and a Rust caller can ask for another
/// width; no C, Python or JavaScript caller has needed one, and a fixed
/// width keeps every binding's buffer arithmetic constant.
///
/// # Errors
///
/// [`AbiError::BadLength`] if `pk` or `proof` is not the suite's length.
/// [`AbiError::InvalidProof`] if the proof does not verify under `pk` and
/// `input`, including a public key or pre-output that does not decode.
///
/// After any error, all of `out` holds zeros. A caller may use the output as
/// secret material, so an error must not leave an earlier output in place.
pub fn vrf_make_bytes(
    suite: Suite,
    pk: &[u8],
    input: &[u8],
    proof: &[u8],
    context: &[u8],
    out: &mut [u8; VRF_OUTPUT_LEN],
) -> Result<(), AbiError> {
    wiped(StackDepth::vrf_output(suite), || {
        vrf_make_bytes_unwiped(suite, pk, input, proof, context, out)
    })
}

/// The body of [`vrf_make_bytes`], which runs it under the stack wipe.
fn vrf_make_bytes_unwiped(
    suite: Suite,
    pk: &[u8],
    input: &[u8],
    proof: &[u8],
    context: &[u8],
    out: &mut [u8; VRF_OUTPUT_LEN],
) -> Result<(), AbiError> {
    crate::output::zeroed_on_error(out, |out| {
        let bytes = match suite {
            Suite::EdMl44 => make_bytes_fixed::<EdMl44>(pk, input, proof, context)?,
            Suite::SrMl44 => make_bytes_fixed::<SrMl44>(pk, input, proof, context)?,
            Suite::EdFn512 => make_bytes_delta::<EdFn512>(pk, input, proof, context)?,
            Suite::SrFn512 => make_bytes_delta::<SrFn512>(pk, input, proof, context)?,
            Suite::EdSh => make_bytes_stateless_suite::<EdSh>(pk, input, proof, context)?,
            Suite::SrSh => make_bytes_stateless_suite::<SrSh>(pk, input, proof, context)?,
        };
        out.copy_from_slice(&bytes);
        Ok(())
    })
}

fn make_bytes_fixed<S: CoreSuite>(
    pk: &[u8],
    input: &[u8],
    proof: &[u8],
    context: &[u8],
) -> Result<[u8; VRF_OUTPUT_LEN], AbiError>
where
    S::Classical: ClassicalVrf,
{
    Ok(vrf::make_bytes::<S, [u8; VRF_OUTPUT_LEN]>(
        pk, input, proof, context,
    )?)
}

fn make_bytes_delta<S: DeltaSuite>(
    pk: &[u8],
    input: &[u8],
    proof: &[u8],
    context: &[u8],
) -> Result<[u8; VRF_OUTPUT_LEN], AbiError>
where
    S::Classical: ClassicalVrf,
{
    Ok(vrf::make_bytes_delta::<S, [u8; VRF_OUTPUT_LEN]>(
        pk, input, proof, context,
    )?)
}

fn make_bytes_stateless_suite<S: StatefulSuite>(
    pk: &[u8],
    input: &[u8],
    proof: &[u8],
    context: &[u8],
) -> Result<[u8; VRF_OUTPUT_LEN], AbiError>
where
    S::Classical: ClassicalVrf,
{
    Ok(vrf::make_bytes_stateless::<S, [u8; VRF_OUTPUT_LEN]>(
        pk, input, proof, context,
    )?)
}

/// A SHRINCS key dedicated to VRF evaluation, held across calls.
///
/// EdSh and SrSh evaluate the VRF through their post-quantum half's few-time
/// stateless path, which draws on a budget shared with rotation and
/// recovery. The key that carries an identity's rotation and recovery
/// authority must not also spend that budget on VRF evaluations, so this
/// type holds a **separate** key.
///
/// [`VrfStatelessKey::derive`] is the way to get one: it derives from the
/// root seed under a label disjoint from the identity key's, so the two
/// never collide. [`VrfStatelessKey::adopt_unchecked`] takes a key the
/// caller supplies and asserts, without checking, that it is not the
/// identity key. The name says so because a reviewer reading that call is
/// being told to verify the provenance.
///
/// The key lives only in memory. There is no export: a dedicated VRF key
/// is derived from the root seed when it is needed, not stored.
pub struct VrfStatelessKey {
    // Boxed, so moving a key moves a pointer and leaves no copy of the key
    // in the frames it passes through.
    inner: Box<Inner>,
}

enum Inner {
    EdSh(DedicatedVrfKey<EdSh>),
    SrSh(DedicatedVrfKey<SrSh>),
}

impl VrfStatelessKey {
    /// Derive a dedicated VRF key from `root`, writing its public key
    /// into `pk_out`.
    ///
    /// `pk_out` must be exactly [`crate::public_key_len`] bytes for
    /// `suite`. The derivation uses a label disjoint from the identity
    /// key's, so the two keys never collide.
    ///
    /// # Errors
    ///
    /// [`AbiError::WrongEntryPointForSuite`] for EdMl44-SrFn512.
    /// [`AbiError::BadLength`] if `pk_out` is not
    /// [`crate::public_key_len`] bytes for `suite`.
    /// [`AbiError::ComponentFailure`] if derivation fails.
    pub fn derive(
        suite: Suite,
        root: &[u8; ROOT_SEED_LEN],
        pk_out: &mut [u8],
    ) -> Result<Self, AbiError> {
        wiped(StackDepth::Small, || {
            Self::derive_unwiped(suite, root, pk_out)
        })
    }

    /// The body of [`Self::derive`], which runs it under the stack wipe.
    fn derive_unwiped(
        suite: Suite,
        root: &[u8; ROOT_SEED_LEN],
        pk_out: &mut [u8],
    ) -> Result<Self, AbiError> {
        match suite {
            Suite::EdSh => Ok(Self {
                inner: Box::new(Inner::EdSh(derive_suite::<EdSh>(root, pk_out)?)),
            }),
            Suite::SrSh => Ok(Self {
                inner: Box::new(Inner::SrSh(derive_suite::<SrSh>(root, pk_out)?)),
            }),
            Suite::EdMl44 | Suite::EdFn512 | Suite::SrMl44 | Suite::SrFn512 => {
                Err(AbiError::WrongEntryPointForSuite)
            }
        }
    }

    /// Treat `sk` as a key dedicated to VRF evaluation.
    ///
    /// The caller asserts that `sk` is not the key that carries this
    /// identity's rotation and recovery authority. Nothing here checks
    /// that, which is why the name says so.
    ///
    /// `sk` is an exported stateful secret-key blob of
    /// [`crate::secret_key_len`] bytes for `suite`. Use [`Self::derive`]
    /// wherever the key can be derived from a root seed.
    ///
    /// # Errors
    ///
    /// [`AbiError::WrongEntryPointForSuite`] for EdMl44-SrFn512.
    /// [`AbiError::BadLength`] if `sk` is not [`crate::secret_key_len`]
    /// bytes for `suite`. [`AbiError::ComponentFailure`] if the blob does
    /// not import.
    pub fn adopt_unchecked(suite: Suite, sk: &[u8]) -> Result<Self, AbiError> {
        wiped(StackDepth::Small, || {
            Self::adopt_unchecked_unwiped(suite, sk)
        })
    }

    /// The body of [`Self::adopt_unchecked`], which runs it under the stack wipe.
    fn adopt_unchecked_unwiped(suite: Suite, sk: &[u8]) -> Result<Self, AbiError> {
        match suite {
            Suite::EdSh => Ok(Self {
                inner: Box::new(Inner::EdSh(DedicatedVrfKey::adopt_unchecked(
                    import_checked::<EdSh>(sk)?,
                ))),
            }),
            Suite::SrSh => Ok(Self {
                inner: Box::new(Inner::SrSh(DedicatedVrfKey::adopt_unchecked(
                    import_checked::<SrSh>(sk)?,
                ))),
            }),
            Suite::EdMl44 | Suite::EdFn512 | Suite::SrMl44 | Suite::SrFn512 => {
                Err(AbiError::WrongEntryPointForSuite)
            }
        }
    }

    /// The suite this key was derived or adopted for.
    #[must_use]
    pub fn suite(&self) -> Suite {
        match *self.inner {
            Inner::EdSh(_) => Suite::EdSh,
            Inner::SrSh(_) => Suite::SrSh,
        }
    }
}

fn derive_suite<S: StatefulSuite>(
    root: &[u8; ROOT_SEED_LEN],
    pk_out: &mut [u8],
) -> Result<DedicatedVrfKey<S>, AbiError>
where
    S::Classical: ClassicalVrf,
{
    let (key, pk) = vrf::derive_stateless_key::<S>(root)?;
    write_exact(pk_out, pk.as_ref())?;
    Ok(key)
}

fn import_checked<S: StatefulSuite>(sk: &[u8]) -> Result<SecretKey<S>, AbiError> {
    if sk.len() != SecretKey::<S>::exported_len() {
        return Err(AbiError::BadLength);
    }
    Ok(SecretKey::<S>::import(sk)?)
}

fn write_exact(out: &mut [u8], src: &[u8]) -> Result<(), AbiError> {
    if out.len() != src.len() {
        return Err(AbiError::BadLength);
    }
    out.copy_from_slice(src);
    Ok(())
}

/// Evaluate the hybrid VRF under EdSh or SrSh, spending one unit of the
/// few-time stateless budget.
///
/// [`vrf_prove`] refuses these suites because a call that looks free and
/// is not is the worst failure mode this crate could offer. This entry
/// point takes the dedicated key and the durable store the spend needs.
///
/// Returns the number of bytes written into `proof_out`.
///
/// # Errors
///
/// [`AbiError::StatelessBudgetExhausted`] if this key's few-time budget
/// is spent. [`AbiError::BudgetStoreFailed`] if the store could not read the
/// count or durably record the spend. [`AbiError::OutputBufferTooSmall`] if
/// `proof_out` is shorter than [`vrf_proof_len`].
/// [`AbiError::ComponentFailure`] if a component rejects its key.
/// [`AbiError::EntropyFailure`] if `rng` reports an error. That failure is
/// transient and spends no budget unit, so the same call is safe to retry.
///
/// After any error, all of `proof_out` holds zeros, including bytes past the
/// proof length.
pub fn vrf_prove_stateless(
    key: &VrfStatelessKey,
    budget: &mut impl StatelessBudgetStore,
    input: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
    proof_out: &mut [u8],
) -> Result<usize, AbiError> {
    wiped(StackDepth::Small, || {
        vrf_prove_stateless_unwiped(key, budget, input, rng, proof_out)
    })
}

/// The body of [`vrf_prove_stateless`], which runs it under the stack wipe.
fn vrf_prove_stateless_unwiped(
    key: &VrfStatelessKey,
    budget: &mut impl StatelessBudgetStore,
    input: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
    proof_out: &mut [u8],
) -> Result<usize, AbiError> {
    crate::output::zeroed_on_error(proof_out, |proof_out| match &*key.inner {
        Inner::EdSh(sk) => prove_stateless_suite(sk, budget, input, rng, proof_out),
        Inner::SrSh(sk) => prove_stateless_suite(sk, budget, input, rng, proof_out),
    })
}

fn prove_stateless_suite<S: StatefulSuite>(
    sk: &DedicatedVrfKey<S>,
    budget: &mut impl StatelessBudgetStore,
    input: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
    proof_out: &mut [u8],
) -> Result<usize, AbiError>
where
    S::Classical: ClassicalVrf,
{
    Ok(vrf::sign_stateless(sk, budget, input, rng, proof_out)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{keygen_from_seed, public_key_len, secret_key_len, AbiError, Suite};
    use pqhybridsign::component::ClassicalScheme;
    use pqhybridsign_test_support::MemoryBudget;
    use rand_core::OsRng;

    const INPUT: &[u8] = b"epoch-7/slot-42/randomness";
    const OTHER: &[u8] = b"epoch-7/slot-43/randomness";
    const OUT_CTX: &[u8] = b"leadership-score";

    const STATELESS: [Suite; 4] = [Suite::EdMl44, Suite::EdFn512, Suite::SrMl44, Suite::SrFn512];

    fn keypair(suite: Suite) -> (Vec<u8>, Vec<u8>) {
        let mut sk = vec![0u8; secret_key_len(suite)];
        let mut pk = vec![0u8; public_key_len(suite)];
        keygen_from_seed(suite, &[11u8; 32], &mut sk, &mut pk).unwrap();
        (sk, pk)
    }

    #[test]
    fn every_stateless_suite_proves_and_verifies() {
        for suite in STATELESS {
            let (sk, pk) = keypair(suite);
            let mut proof = vec![0u8; vrf_proof_len(suite).unwrap()];
            let n = vrf_prove(suite, &sk, INPUT, &mut OsRng, &mut proof).unwrap();
            assert!(
                vrf_verify(suite, &pk, INPUT, &proof[..n]),
                "{suite:?} failed to verify"
            );
        }
    }

    #[test]
    fn a_proof_does_not_verify_against_another_input() {
        for suite in STATELESS {
            let (sk, pk) = keypair(suite);
            let mut proof = vec![0u8; vrf_proof_len(suite).unwrap()];
            let n = vrf_prove(suite, &sk, INPUT, &mut OsRng, &mut proof).unwrap();
            assert!(
                !vrf_verify(suite, &pk, OTHER, &proof[..n]),
                "{suite:?} verified a wrong input"
            );
        }
    }

    #[test]
    fn a_tampered_proof_does_not_verify() {
        for suite in STATELESS {
            let (sk, pk) = keypair(suite);
            let mut proof = vec![0u8; vrf_proof_len(suite).unwrap()];
            let n = vrf_prove(suite, &sk, INPUT, &mut OsRng, &mut proof).unwrap();
            proof[0] ^= 0x01;
            assert!(
                !vrf_verify(suite, &pk, INPUT, &proof[..n]),
                "{suite:?} verified a tampered proof"
            );
        }
    }

    /// `vrf_make_bytes` verifies before it derives, so a proof
    /// that `vrf_verify` rejects is refused with its own code rather than
    /// turned into output bytes.
    #[test]
    fn make_bytes_refuses_a_tampered_proof() {
        for suite in STATELESS {
            let (sk, pk) = keypair(suite);
            let mut proof = vec![0u8; vrf_proof_len(suite).unwrap()];
            let n = vrf_prove(suite, &sk, INPUT, &mut OsRng, &mut proof).unwrap();
            proof[n - 1] ^= 0x01;
            // An output from an earlier call, which the error must clear.
            let mut out = [0xa5u8; VRF_OUTPUT_LEN];
            assert_eq!(
                vrf_make_bytes(suite, &pk, INPUT, &proof[..n], OUT_CTX, &mut out),
                Err(AbiError::InvalidProof),
                "{suite:?} derived bytes from a tampered proof"
            );
            assert_eq!(out, [0u8; VRF_OUTPUT_LEN], "{suite:?} left stale output");
        }
    }

    #[test]
    fn make_bytes_refuses_a_proof_whose_classical_field_is_altered() {
        for suite in STATELESS {
            let (sk, pk) = keypair(suite);
            let mut proof = vec![0u8; vrf_proof_len(suite).unwrap()];
            let n = vrf_prove(suite, &sk, INPUT, &mut OsRng, &mut proof).unwrap();
            let mut out = [0u8; VRF_OUTPUT_LEN];
            assert!(vrf_make_bytes(suite, &pk, INPUT, &proof[..n], OUT_CTX, &mut out).is_ok());

            proof[vrf::PRE_OUTPUT_LEN] ^= 0x01;
            out.fill(0);
            assert_eq!(
                vrf_make_bytes(suite, &pk, INPUT, &proof[..n], OUT_CTX, &mut out),
                Err(AbiError::InvalidProof),
                "{suite:?} derived bytes from an altered classical proof"
            );
            assert_eq!(out, [0u8; VRF_OUTPUT_LEN]);
        }
    }

    #[test]
    fn make_bytes_refuses_a_valid_key_that_is_not_the_signer() {
        for suite in STATELESS {
            let (sk, pk) = keypair(suite);
            let mut other_sk = vec![0u8; secret_key_len(suite)];
            let mut other_pk = vec![0u8; public_key_len(suite)];
            keygen_from_seed(suite, &[12u8; 32], &mut other_sk, &mut other_pk).unwrap();
            let mut proof = vec![0u8; vrf_proof_len(suite).unwrap()];
            let n = vrf_prove(suite, &sk, INPUT, &mut OsRng, &mut proof).unwrap();
            let mut out = [0u8; VRF_OUTPUT_LEN];
            assert!(vrf_make_bytes(suite, &pk, INPUT, &proof[..n], OUT_CTX, &mut out).is_ok());

            out.fill(0);
            assert_eq!(
                vrf_make_bytes(suite, &other_pk, INPUT, &proof[..n], OUT_CTX, &mut out),
                Err(AbiError::InvalidProof),
                "{suite:?} derived bytes under another valid key"
            );
            assert_eq!(out, [0u8; VRF_OUTPUT_LEN]);
        }
    }

    #[test]
    fn make_bytes_refuses_a_composite_key_whose_classical_half_is_swapped() {
        for suite in STATELESS {
            let (sk, pk) = keypair(suite);
            let mut other_sk = vec![0u8; secret_key_len(suite)];
            let mut other_pk = vec![0u8; public_key_len(suite)];
            keygen_from_seed(suite, &[12u8; 32], &mut other_sk, &mut other_pk).unwrap();
            let mut proof = vec![0u8; vrf_proof_len(suite).unwrap()];
            let n = vrf_prove(suite, &sk, INPUT, &mut OsRng, &mut proof).unwrap();
            let mut out = [0u8; VRF_OUTPUT_LEN];
            assert!(vrf_make_bytes(suite, &pk, INPUT, &proof[..n], OUT_CTX, &mut out).is_ok());

            let classical_pk = match suite {
                Suite::EdMl44 | Suite::EdFn512 => {
                    <pqhybridsign::classical::Ed25519 as ClassicalScheme>::PUBLIC_KEY_LEN
                }
                _ => <pqhybridsign::classical::Sr25519 as ClassicalScheme>::PUBLIC_KEY_LEN,
            };
            let mut swapped = pk.clone();
            swapped[..classical_pk].copy_from_slice(&other_pk[..classical_pk]);
            assert_eq!(swapped[classical_pk..], pk[classical_pk..]);
            out.fill(0);
            assert_eq!(
                vrf_make_bytes(suite, &swapped, INPUT, &proof[..n], OUT_CTX, &mut out),
                Err(AbiError::InvalidProof),
                "{suite:?} derived bytes under a swapped classical key"
            );
            assert_eq!(out, [0u8; VRF_OUTPUT_LEN]);
        }
    }

    #[test]
    #[ignore = "derive_stateless_key runs keygen; 47s at 128s"]
    fn make_bytes_stateless_refuses_a_proof_whose_classical_field_is_altered() {
        for suite in [Suite::EdSh, Suite::SrSh] {
            let mut pk = vec![0u8; public_key_len(suite)];
            let key = VrfStatelessKey::derive(suite, &[13u8; 32], &mut pk).unwrap();
            let mut budget = MemoryBudget::default();
            let mut proof = vec![0u8; vrf_proof_len(suite).unwrap()];
            let n = vrf_prove_stateless(&key, &mut budget, INPUT, &mut OsRng, &mut proof).unwrap();
            let mut out = [0u8; VRF_OUTPUT_LEN];
            assert!(vrf_make_bytes(suite, &pk, INPUT, &proof[..n], OUT_CTX, &mut out).is_ok());

            proof[vrf::PRE_OUTPUT_LEN] ^= 0x01;
            out.fill(0);
            assert_eq!(
                vrf_make_bytes(suite, &pk, INPUT, &proof[..n], OUT_CTX, &mut out),
                Err(AbiError::InvalidProof),
                "{suite:?} derived bytes from an altered classical proof"
            );
            assert_eq!(out, [0u8; VRF_OUTPUT_LEN]);
        }
    }

    #[test]
    fn make_bytes_refuses_a_public_key_that_does_not_decode() {
        for suite in STATELESS {
            let (sk, mut pk) = keypair(suite);
            let mut proof = vec![0u8; vrf_proof_len(suite).unwrap()];
            let n = vrf_prove(suite, &sk, INPUT, &mut OsRng, &mut proof).unwrap();
            pk.fill(0xff);
            let mut out = [0u8; VRF_OUTPUT_LEN];
            assert_eq!(
                vrf_make_bytes(suite, &pk, INPUT, &proof[..n], OUT_CTX, &mut out),
                Err(AbiError::InvalidProof),
                "{suite:?} derived bytes from a public key that does not decode"
            );
        }
    }

    #[test]
    fn make_bytes_refuses_a_pre_output_that_does_not_decode() {
        for suite in STATELESS {
            let (sk, pk) = keypair(suite);
            let mut proof = vec![0u8; vrf_proof_len(suite).unwrap()];
            let n = vrf_prove(suite, &sk, INPUT, &mut OsRng, &mut proof).unwrap();
            proof[..32].fill(0xff);
            let mut out = [0u8; VRF_OUTPUT_LEN];
            assert_eq!(
                vrf_make_bytes(suite, &pk, INPUT, &proof[..n], OUT_CTX, &mut out),
                Err(AbiError::InvalidProof),
                "{suite:?} derived bytes from a pre-output that does not decode"
            );
        }
    }

    #[test]
    fn make_bytes_refuses_a_proof_for_another_input() {
        for suite in STATELESS {
            let (sk, pk) = keypair(suite);
            let mut proof = vec![0u8; vrf_proof_len(suite).unwrap()];
            let n = vrf_prove(suite, &sk, OTHER, &mut OsRng, &mut proof).unwrap();
            let mut out = [0u8; VRF_OUTPUT_LEN];
            assert_eq!(
                vrf_make_bytes(suite, &pk, INPUT, &proof[..n], OUT_CTX, &mut out),
                Err(AbiError::InvalidProof),
                "{suite:?} derived bytes from another input's proof"
            );
        }
    }

    #[test]
    fn the_output_does_not_move_with_the_nonce() {
        // The property the construction rests on: a prover cannot re-roll for a
        // better value. Asserting only that the outputs match would also pass if
        // nothing were ever hedged, so the sr25519 suites additionally assert
        // that the proof bytes DID differ -- that is what makes the stable
        // output meaningful rather than trivial.
        //
        // EdMl44/EdFn512 are ed25519: RFC 9381 derives the ECVRF nonce from the key and
        // input, so their proofs are deterministic and must NOT be asserted to
        // differ.
        const HEDGED: [Suite; 2] = [Suite::SrMl44, Suite::SrFn512];
        const DETERMINISTIC: [Suite; 2] = [Suite::EdMl44, Suite::EdFn512];

        for suite in STATELESS {
            let (sk, pk) = keypair(suite);
            let mut a = vec![0u8; vrf_proof_len(suite).unwrap()];
            let mut b = vec![0u8; vrf_proof_len(suite).unwrap()];
            let na = vrf_prove(suite, &sk, INPUT, &mut OsRng, &mut a).unwrap();
            let nb = vrf_prove(suite, &sk, INPUT, &mut OsRng, &mut b).unwrap();

            let mut out_a = [0u8; VRF_OUTPUT_LEN];
            let mut out_b = [0u8; VRF_OUTPUT_LEN];
            vrf_make_bytes(suite, &pk, INPUT, &a[..na], OUT_CTX, &mut out_a).unwrap();
            vrf_make_bytes(suite, &pk, INPUT, &b[..nb], OUT_CTX, &mut out_b).unwrap();
            assert_eq!(out_a, out_b, "{suite:?} output moved with the nonce");

            if HEDGED.contains(&suite) {
                assert_ne!(
                    a[..na],
                    b[..nb],
                    "{suite:?} hedges its nonce, so two proofs must differ"
                );
            }
            if DETERMINISTIC.contains(&suite) {
                assert_eq!(
                    a[..na],
                    b[..nb],
                    "{suite:?} ignores the rng, so two proofs must be identical"
                );
            }
        }
    }

    // The published lattice VRF vectors, which no SHRINCS profile changes.
    const LATTICE_VECTORS: [(Suite, &str, &str); 4] = [
        (
            Suite::EdMl44,
            "ED-ML-44",
            include_str!("../../pqhybridsign/tests/vectors/vrf/h1.json"),
        ),
        (
            Suite::EdFn512,
            "ED-FN-512",
            include_str!("../../pqhybridsign/tests/vectors/vrf/h2.json"),
        ),
        (
            Suite::SrMl44,
            "SR-ML-44",
            include_str!("../../pqhybridsign/tests/vectors/vrf/h3.json"),
        ),
        (
            Suite::SrFn512,
            "SR-FN-512",
            include_str!("../../pqhybridsign/tests/vectors/vrf/h4.json"),
        ),
    ];

    /// The bytes of one hex field of a vector file.
    ///
    /// Each file is a flat JSON object of strings, and the core crate's
    /// vector test pins its text byte for byte. A search for the quoted key
    /// is therefore enough, and this crate needs no JSON parser.
    fn vector_field(json: &str, name: &str) -> Vec<u8> {
        let (_, rest) = json.split_once(&format!("\"{name}\": \"")).unwrap();
        let (hex, _) = rest.split_once('"').unwrap();
        assert_eq!(hex.len() % 2, 0, "{name} has an odd number of digits");
        hex.as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    // The published H5 and H6 vectors, one pair per SHRINCS profile. This
    // crate has no profile feature, so it embeds every pair, and
    // `profile_name()` names the pair that this build can verify.
    const SHRINCS_VECTORS: [(&str, &str, &str); 4] = [
        (
            "shrincs-256s",
            include_str!("../../pqhybridsign/tests/vectors/vrf/shrincs-256s/h5.json"),
            include_str!("../../pqhybridsign/tests/vectors/vrf/shrincs-256s/h6.json"),
        ),
        (
            "shrincs-256s-sha2",
            include_str!("../../pqhybridsign/tests/vectors/vrf/shrincs-256s-sha2/h5.json"),
            include_str!("../../pqhybridsign/tests/vectors/vrf/shrincs-256s-sha2/h6.json"),
        ),
        (
            "shrincs-128s-q18",
            include_str!("../../pqhybridsign/tests/vectors/vrf/shrincs-128s-q18/h5.json"),
            include_str!("../../pqhybridsign/tests/vectors/vrf/shrincs-128s-q18/h6.json"),
        ),
        (
            "shrincs-128s-q20",
            include_str!("../../pqhybridsign/tests/vectors/vrf/shrincs-128s-q20/h5.json"),
            include_str!("../../pqhybridsign/tests/vectors/vrf/shrincs-128s-q20/h6.json"),
        ),
    ];

    /// Verify the published proof of `json` as `suite`, and require the
    /// published output. Returns the public key, the input and the proof.
    fn verify_published(suite: Suite, name: &str, json: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        assert!(json.contains(&format!("\"suite\": \"{name}\"")), "{name}");
        let pk = vector_field(json, "public_key_hex");
        let input = vector_field(json, "input_hex");
        let proof = vector_field(json, "proof_hex");
        let context = vector_field(json, "output_context_hex");

        assert!(vrf_verify(suite, &pk, &input, &proof), "{name} proof");
        let mut output = [0u8; VRF_OUTPUT_LEN];
        vrf_make_bytes(suite, &pk, &input, &proof, &context, &mut output).unwrap();
        assert_eq!(
            output[..],
            vector_field(json, "output_hex"),
            "{name} output"
        );
        (pk, input, proof)
    }

    // A suite routed to another suite's code can still prove and verify
    // through this module alone. It cannot reproduce the published key, proof
    // and output of its own suite.
    #[test]
    fn every_lattice_suite_reproduces_its_published_vector() {
        for (suite, name, json) in LATTICE_VECTORS {
            let (pk, input, proof) = verify_published(suite, name, json);

            let seed = vector_field(json, "root_seed_hex");
            let mut sk = vec![0u8; secret_key_len(suite)];
            let mut derived_pk = vec![0u8; public_key_len(suite)];
            keygen_from_seed(suite, &seed, &mut sk, &mut derived_pk).unwrap();
            assert_eq!(derived_pk, pk, "{name} public key");
            let mut fresh = vec![0u8; vrf_proof_len(suite).unwrap()];
            let n = vrf_prove_deterministic(suite, &sk, &input, &mut fresh).unwrap();
            assert_eq!(fresh[..n], proof, "{name} deterministic proof");
        }
    }

    // The same routing check for the two SHRINCS suites. Their proofs are
    // randomized and their keys are slow to derive, so this verifies the
    // published proof and output and derives nothing. The two classical
    // proofs differ in length, so neither suite's code accepts the other's
    // vector.
    #[test]
    fn every_shrincs_suite_verifies_its_published_vector() {
        let profile = crate::profile_name();
        let (_, h5, h6) = SHRINCS_VECTORS
            .into_iter()
            .find(|(name, _, _)| *name == profile)
            .unwrap();
        for (suite, name, json) in [(Suite::EdSh, "ED-SH", h5), (Suite::SrSh, "SR-SH", h6)] {
            assert!(
                json.contains(&format!("\"profile_name\": \"{profile}\"")),
                "{name}"
            );
            let (pk, _, proof) = verify_published(suite, name, json);
            assert_eq!(pk.len(), public_key_len(suite), "{name} public key");
            assert_eq!(proof.len(), vrf_proof_len(suite).unwrap(), "{name} proof");
        }
    }

    #[test]
    fn a_deterministic_proof_repeats_byte_for_byte() {
        for suite in STATELESS {
            let (sk, _pk) = keypair(suite);
            let mut a = vec![0u8; vrf_proof_len(suite).unwrap()];
            let mut b = vec![0u8; vrf_proof_len(suite).unwrap()];
            let na = vrf_prove_deterministic(suite, &sk, INPUT, &mut a).unwrap();
            let nb = vrf_prove_deterministic(suite, &sk, INPUT, &mut b).unwrap();
            assert_eq!(a[..na], b[..nb], "{suite:?} was not deterministic");
        }
    }

    #[test]
    fn a_different_output_context_gives_different_bytes() {
        let suite = Suite::SrMl44;
        let (sk, pk) = keypair(suite);
        let mut proof = vec![0u8; vrf_proof_len(suite).unwrap()];
        let n = vrf_prove(suite, &sk, INPUT, &mut OsRng, &mut proof).unwrap();

        let mut score = [0u8; VRF_OUTPUT_LEN];
        let mut randomness = [0u8; VRF_OUTPUT_LEN];
        vrf_make_bytes(suite, &pk, INPUT, &proof[..n], b"leadership", &mut score).unwrap();
        vrf_make_bytes(
            suite,
            &pk,
            INPUT,
            &proof[..n],
            b"randomness",
            &mut randomness,
        )
        .unwrap();
        assert_ne!(score, randomness);
    }

    #[test]
    fn proving_rejects_the_stateful_suites() {
        for suite in [Suite::EdSh, Suite::SrSh] {
            let mut proof = vec![0u8; 4096];
            assert_eq!(
                vrf_prove(suite, &[0u8; 328], INPUT, &mut OsRng, &mut proof).unwrap_err(),
                AbiError::WrongEntryPointForSuite,
                "{suite:?} was accepted by the stateless prover"
            );
            assert_eq!(
                vrf_prove_deterministic(suite, &[0u8; 328], INPUT, &mut proof).unwrap_err(),
                AbiError::WrongEntryPointForSuite,
                "{suite:?} was accepted by the deterministic stateless prover"
            );
        }
    }

    #[test]
    fn the_stateless_vrf_key_rejects_the_lattice_suites() {
        // The reverse refusal. EdMl44-SrFn512 have no stateful half, so there is no
        // dedicated stateless VRF key to derive or adopt for them.
        for suite in [Suite::EdMl44, Suite::EdFn512, Suite::SrMl44, Suite::SrFn512] {
            let mut pk = vec![0u8; public_key_len(suite)];
            assert_eq!(
                VrfStatelessKey::derive(suite, &[13u8; 32], &mut pk).err(),
                Some(AbiError::WrongEntryPointForSuite),
                "{suite:?} was accepted by derive"
            );
            assert_eq!(
                VrfStatelessKey::adopt_unchecked(suite, &[0u8; 328]).err(),
                Some(AbiError::WrongEntryPointForSuite),
                "{suite:?} was accepted by adopt_unchecked"
            );
        }
    }

    #[test]
    fn a_short_proof_buffer_is_refused() {
        let suite = Suite::EdMl44;
        let (sk, _pk) = keypair(suite);
        let short = vrf_proof_len(suite).unwrap() - 1;
        assert_eq!(
            vrf_prove(suite, &sk, INPUT, &mut OsRng, &mut vec![0u8; short]).unwrap_err(),
            AbiError::OutputBufferTooSmall
        );

        // The deterministic entry points zero the buffer on a refused call
        // too. One suite per path: fixed length, then delta length.
        for suite in [Suite::EdMl44, Suite::EdFn512] {
            let (sk, _pk) = keypair(suite);
            let mut proof = vec![0x55u8; vrf_proof_len(suite).unwrap() - 1];
            assert_eq!(
                vrf_prove_deterministic(suite, &sk, INPUT, &mut proof),
                Err(AbiError::OutputBufferTooSmall),
                "{suite:?}"
            );
            assert!(proof.iter().all(|byte| *byte == 0), "{suite:?}");
        }
    }

    // `derive_stateless_key` runs a real keygen. Fast at profile-256s;
    // about 47 seconds each at a 128s profile. The ABI crate has no
    // `profile-256s` feature to `cfg` on, so these stay `#[ignore]` and
    // the profile-matrix job runs them explicitly.
    #[test]
    #[ignore = "derive_stateless_key runs keygen; 47s at 128s"]
    fn a_derived_stateless_key_proves_and_verifies() {
        for suite in [Suite::EdSh, Suite::SrSh] {
            let mut pk = vec![0u8; public_key_len(suite)];
            let key = VrfStatelessKey::derive(suite, &[13u8; 32], &mut pk).unwrap();
            assert_eq!(key.suite(), suite);

            let mut budget = MemoryBudget::default();
            let mut proof = vec![0u8; vrf_proof_len(suite).unwrap()];
            let n = vrf_prove_stateless(&key, &mut budget, INPUT, &mut OsRng, &mut proof).unwrap();
            assert!(
                vrf_verify(suite, &pk, INPUT, &proof[..n]),
                "{suite:?} failed to verify"
            );
        }
    }

    #[test]
    #[ignore = "derive_stateless_key runs keygen; 47s at 128s"]
    fn the_stateless_vrf_key_is_not_the_identity_key() {
        // The VRF must not draw on the rotation and recovery
        // budget of the identity key. Two keys derived from one root seed
        // under different labels must not collide.
        //
        // The two derivations below also differ in `max_stateful_signatures`
        // (1 for the VRF path, 4 for the identity path). The SHRINCS bundle
        // stores `maxSignatures` verbatim at bundle offset 64
        // (shrincs/bundle.rs:47, written by `write_bundle` from
        // `keygen_from_seed` at shrincs/scheme.rs:162-164), so that field
        // alone moves the post-quantum half of the composite public key --
        // this is established by reading the bundle format, not by running
        // anything. Asserting on the full public key would therefore pass
        // even with the label separation removed entirely, whatever the
        // seed is. Assert on the classical half instead, which
        // `max_stateful_signatures` cannot move: that assertion was
        // confirmed by running this test, with `derive_stateless_vrf_seed`
        // changed to return `*root` unchanged, to fail under the change,
        // and to pass once the change was reverted.
        let suite = Suite::EdSh;
        let root = [13u8; 32];

        let mut vrf_pk = vec![0u8; public_key_len(suite)];
        let _key = VrfStatelessKey::derive(suite, &root, &mut vrf_pk).unwrap();

        let mut id_sk = vec![0u8; secret_key_len(suite)];
        let mut id_pk = vec![0u8; public_key_len(suite)];
        crate::keygen_stateful_from_seed(suite, &root, 4, &mut id_sk, &mut id_pk).unwrap();

        // `<EdSh as StatefulSuite>::Classical::PUBLIC_KEY_LEN`, not a bare
        // number: this is the classical public key's length, which
        // `max_stateful_signatures` does not enter into.
        let classical_len = <<EdSh as StatefulSuite>::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
        assert_ne!(
            &vrf_pk[..classical_len],
            &id_pk[..classical_len],
            "the VRF key's classical half collided with the identity key's"
        );
    }

    /// An entropy source whose every read fails.
    struct FailingEntropy;

    impl rand_core::CryptoRng for FailingEntropy {}

    impl rand_core::RngCore for FailingEntropy {
        fn next_u32(&mut self) -> u32 {
            unreachable!("the hedged VRF reads a seed, not a word")
        }
        fn next_u64(&mut self) -> u64 {
            unreachable!("the hedged VRF reads a seed, not a word")
        }
        fn fill_bytes(&mut self, _: &mut [u8]) {
            unreachable!("the hedged VRF reads its seed through try_fill_bytes")
        }
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand_core::Error> {
            Err(core::num::NonZeroU32::new(rand_core::Error::CUSTOM_START)
                .unwrap()
                .into())
        }
    }

    #[test]
    #[ignore = "derive_stateless_key runs keygen; 47s at 128s"]
    fn an_entropy_failure_spends_no_stateless_budget() {
        // SR-SH is the one path where an entropy read and a durable spend
        // share a call. The read must come first, so that a transient
        // failure costs no few-time unit and a retry is safe.
        let suite = Suite::SrSh;
        let mut pk = vec![0u8; public_key_len(suite)];
        let key = VrfStatelessKey::derive(suite, &[13u8; 32], &mut pk).unwrap();
        let mut budget = MemoryBudget::default();
        let mut proof = vec![0u8; vrf_proof_len(suite).unwrap()];
        assert_eq!(
            vrf_prove_stateless(&key, &mut budget, INPUT, &mut FailingEntropy, &mut proof),
            Err(AbiError::EntropyFailure)
        );
        assert_eq!(budget.total(), 0);

        vrf_prove_stateless(&key, &mut budget, INPUT, &mut OsRng, &mut proof).unwrap();
        assert_eq!(budget.total(), 1);
    }

    #[test]
    #[ignore = "derive_stateless_key runs keygen; 47s at 128s"]
    fn a_spent_budget_refuses_a_stateless_proof() {
        let suite = Suite::EdSh;
        let mut pk = vec![0u8; public_key_len(suite)];
        let key = VrfStatelessKey::derive(suite, &[13u8; 32], &mut pk).unwrap();
        let mut budget = MemoryBudget::exhausted();
        let mut proof = vec![0u8; vrf_proof_len(suite).unwrap()];
        assert_eq!(
            vrf_prove_stateless(&key, &mut budget, INPUT, &mut OsRng, &mut proof).unwrap_err(),
            AbiError::StatelessBudgetExhausted
        );
    }
}
