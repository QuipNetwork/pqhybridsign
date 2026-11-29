// SPDX-License-Identifier: AGPL-3.0-or-later
//! Identity-bound v2 VRFs for lattice and stateful suites.
//!
//! The classical VRF input commits to the complete composite public key, so a
//! proof under one composite identity cannot be rebound to another PQ key.
//! The v2 classical domain differs from v1; callers must explicitly select
//! the version because the serialized proof does not carry a version byte.
//! V2 outputs differ from v1 outputs and can change when either public-key
//! component changes. As in v1, output bytes come from the classical
//! pre-output, never from the post-quantum signature.
//! A protocol must fix the complete composite key before its VRF input becomes
//! predictable: choosing among PQ keys permits choosing among VRF outputs.
//! The construction requires protocol and cryptographic review before use.
//!
//! These entry points do not change the existing v1 APIs or bindings.
//! A caller-provided proof buffer may contain partial output on
//! error and must be discarded.

use core::marker::PhantomData;

use sha2::{Digest, Sha256};

use crate::{
    composite_v2::SigningKey,
    error::{Error, Result},
    message::public_key_commitment_v2,
    suite::{DeltaSuite, Suite},
    vrf::{self, ClassicalVrf},
};

/// Classical VRF and binding domain used by v2 VRFs.
pub const VRF_DOMAIN_V2: &[u8] = b"pqhybridsign/hybrid-vrf/v2\0";
const INPUT_DOMAIN: &[u8] = b"pqhybridsign/hybrid-vrf-input/v2\0";

/// Construct the classical VRF input bound to a complete public key.
///
/// `label` is the original suite label, including its NUL terminator;
/// `key_commitment` is the commitment computed for the complete key and this
/// label. Lengths use eight-byte big-endian encoding.
#[must_use]
pub fn bound_input(label: &[u8], key_commitment: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(INPUT_DOMAIN);
    hash.update((label.len() as u64).to_be_bytes());
    hash.update(label);
    hash.update(key_commitment);
    hash.update((input.len() as u64).to_be_bytes());
    hash.update(input);
    hash.finalize().into()
}

// The underlying VRF driver is shared with v1, but gets a distinct domain.
// The original suite identity is committed in `bound_input`; key generation
// continues to use S's original label and is not run through these wrappers.
struct FixedV2<S>(PhantomData<S>);
impl<S: Suite> Suite for FixedV2<S> {
    type Classical = S::Classical;
    type Pq = S::Pq;
    const LABEL: &'static [u8] = VRF_DOMAIN_V2;
    const PUBLIC_KEY_LEN: usize = S::PUBLIC_KEY_LEN;
    const SECRET_KEY_LEN: usize = S::SECRET_KEY_LEN;
    const SIGNATURE_LEN: usize = S::SIGNATURE_LEN;
    const SPLIT: usize = S::SPLIT;
}

struct DeltaV2<S>(PhantomData<S>);
impl<S: DeltaSuite> DeltaSuite for DeltaV2<S> {
    type Classical = S::Classical;
    type Pq = S::Pq;
    const LABEL: &'static [u8] = VRF_DOMAIN_V2;
    const MIN_PQ_SIG_LEN: usize = S::MIN_PQ_SIG_LEN;
    const PUBLIC_KEY_LEN: usize = S::PUBLIC_KEY_LEN;
    const SECRET_KEY_LEN: usize = S::SECRET_KEY_LEN;
    const MAX_SIGNATURE_LEN: usize = S::MAX_SIGNATURE_LEN;
}

/// Evaluate a fixed-suite v2 VRF with a deterministic classical proof.
///
/// # Errors
/// Returns an error if the proof buffer is too small or a component fails.
pub fn sign_fixed_deterministic<S: Suite>(
    key: &SigningKey<'_, S>,
    input: &[u8],
    proof_out: &mut [u8],
) -> Result<usize>
where
    S::Classical: ClassicalVrf,
{
    let input = bound_input(S::LABEL, key.commitment(), input);
    vrf::sign_deterministic::<FixedV2<S>>(key.secret(), &input, proof_out)
}

/// Evaluate a fixed-suite v2 VRF using caller-provided proof randomness.
///
/// # Errors
/// Returns an error if the proof buffer is too small or a component fails.
pub fn sign_fixed<S: Suite>(
    key: &SigningKey<'_, S>,
    input: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
    proof_out: &mut [u8],
) -> Result<usize>
where
    S::Classical: ClassicalVrf,
{
    let input = bound_input(S::LABEL, key.commitment(), input);
    vrf::sign::<FixedV2<S>>(key.secret(), &input, rng, proof_out)
}

/// Verify a fixed-suite v2 proof without accepting v1 proofs.
#[must_use]
pub fn verify_fixed<S: Suite>(public: &[u8], input: &[u8], proof: &[u8]) -> bool
where
    S::Classical: ClassicalVrf,
{
    if public.len() != S::PUBLIC_KEY_LEN {
        return false;
    }
    let commitment = public_key_commitment_v2(S::LABEL, public);
    let input = bound_input(S::LABEL, &commitment, input);
    vrf::verify::<FixedV2<S>>(public, &input, proof)
}

/// Verify a fixed-suite v2 proof and derive classical VRF output bytes.
///
/// # Errors
/// Returns an error if the key or proof is invalid or output derivation fails.
pub fn make_bytes_fixed<S: Suite, B: Default + AsMut<[u8]>>(
    public: &[u8],
    input: &[u8],
    proof: &[u8],
    context: &[u8],
) -> Result<B>
where
    S::Classical: ClassicalVrf,
{
    if public.len() != S::PUBLIC_KEY_LEN {
        return Err(Error::BadLength {
            expected: S::PUBLIC_KEY_LEN,
            actual: public.len(),
        });
    }
    let commitment = public_key_commitment_v2(S::LABEL, public);
    let input = bound_input(S::LABEL, &commitment, input);
    vrf::make_bytes::<FixedV2<S>, B>(public, &input, proof, context)
}

/// Evaluate a delta-suite v2 VRF with a deterministic classical proof.
///
/// # Errors
/// Returns an error if the proof buffer is too small or a component fails.
pub fn sign_delta_deterministic<S: DeltaSuite>(
    key: &SigningKey<'_, S>,
    input: &[u8],
    proof_out: &mut [u8],
) -> Result<usize>
where
    S::Classical: ClassicalVrf,
{
    let input = bound_input(S::LABEL, key.commitment(), input);
    vrf::sign_delta_deterministic::<DeltaV2<S>>(key.secret(), &input, proof_out)
}

/// Evaluate a delta-suite v2 VRF using caller-provided proof randomness.
///
/// # Errors
/// Returns an error if the proof buffer is too small or a component fails.
pub fn sign_delta<S: DeltaSuite>(
    key: &SigningKey<'_, S>,
    input: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
    proof_out: &mut [u8],
) -> Result<usize>
where
    S::Classical: ClassicalVrf,
{
    let input = bound_input(S::LABEL, key.commitment(), input);
    vrf::sign_delta::<DeltaV2<S>>(key.secret(), &input, rng, proof_out)
}

/// Verify a delta-suite v2 proof without accepting v1 proofs.
#[must_use]
pub fn verify_delta<S: DeltaSuite>(public: &[u8], input: &[u8], proof: &[u8]) -> bool
where
    S::Classical: ClassicalVrf,
{
    if public.len() != S::PUBLIC_KEY_LEN {
        return false;
    }
    let commitment = public_key_commitment_v2(S::LABEL, public);
    let input = bound_input(S::LABEL, &commitment, input);
    vrf::verify_delta::<DeltaV2<S>>(public, &input, proof)
}

/// Verify a delta-suite v2 proof and derive classical VRF output bytes.
///
/// # Errors
/// Returns an error if the key or proof is invalid or output derivation fails.
pub fn make_bytes_delta<S: DeltaSuite, B: Default + AsMut<[u8]>>(
    public: &[u8],
    input: &[u8],
    proof: &[u8],
    context: &[u8],
) -> Result<B>
where
    S::Classical: ClassicalVrf,
{
    if public.len() != S::PUBLIC_KEY_LEN {
        return Err(Error::BadLength {
            expected: S::PUBLIC_KEY_LEN,
            actual: public.len(),
        });
    }
    let commitment = public_key_commitment_v2(S::LABEL, public);
    let input = bound_input(S::LABEL, &commitment, input);
    vrf::make_bytes_delta::<DeltaV2<S>, B>(public, &input, proof, context)
}

/// Evaluate a stateful-suite v2 VRF using its dedicated stateless VRF key.
///
/// Both public components are derived from the secret and the cached PQ key
/// is checked before producing a proof or spending budget. V1 and v2 share
/// the same stateless budget for the same material; no leaf is spent. As in
/// [`vrf::sign_stateless`], use a key dedicated to VRF evaluation and discard
/// `proof_out` after any error.
///
/// # Errors
/// Returns an error for an inconsistent key, a short buffer, a component
/// failure, an exhausted budget or a budget-store failure.
#[cfg(feature = "alloc")]
pub fn sign_stateless<S: crate::suite::StatefulSuite>(
    key: &vrf::DedicatedVrfKey<S>,
    budget: &mut impl crate::budget::StatelessBudgetStore,
    input: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
    proof_out: &mut [u8],
) -> Result<usize>
where
    S::Classical: ClassicalVrf + crate::component::PublicKeyFromSecret,
    S::Pq: crate::component::StatefulVerifyKeyFromSecret,
{
    let public = key.validated_public_key_v2()?;
    let commitment = public_key_commitment_v2(S::LABEL, public.as_ref());
    let input = bound_input(S::LABEL, &commitment, input);
    vrf::sign_with_label::<S>(key, budget, VRF_DOMAIN_V2, &input, rng, proof_out)
}

/// Verify a stateful-suite v2 proof against its complete verify-form key.
///
/// The key must be trusted, or its PQ bundle authenticated against the
/// trusted stored key using `PublicKey::from_stored_commitment_and_bundle`.
#[cfg(feature = "alloc")]
#[must_use]
pub fn verify_stateless<S: crate::suite::StatefulSuite>(
    public: &[u8],
    input: &[u8],
    proof: &[u8],
) -> bool
where
    S::Classical: ClassicalVrf,
{
    if public.len() != S::VERIFY_PUBLIC_KEY_LEN {
        return false;
    }
    let commitment = public_key_commitment_v2(S::LABEL, public);
    let input = bound_input(S::LABEL, &commitment, input);
    vrf::verify_with_label::<S>(public, VRF_DOMAIN_V2, &input, proof)
}

/// Verify a stateful-suite v2 proof and derive classical VRF output bytes.
///
/// The complete verify-form key must be authenticated as in
/// [`verify_stateless`].
///
/// # Errors
/// Returns an error if the key or proof is invalid or output derivation fails.
#[cfg(feature = "alloc")]
pub fn make_bytes_stateless<S: crate::suite::StatefulSuite, B: Default + AsMut<[u8]>>(
    public: &[u8],
    input: &[u8],
    proof: &[u8],
    context: &[u8],
) -> Result<B>
where
    S::Classical: ClassicalVrf,
{
    if public.len() != S::VERIFY_PUBLIC_KEY_LEN {
        return Err(Error::BadLength {
            expected: S::VERIFY_PUBLIC_KEY_LEN,
            actual: public.len(),
        });
    }
    let commitment = public_key_commitment_v2(S::LABEL, public);
    let input = bound_input(S::LABEL, &commitment, input);
    vrf::make_bytes_with_label::<S, B>(public, VRF_DOMAIN_V2, &input, proof, context)
}
