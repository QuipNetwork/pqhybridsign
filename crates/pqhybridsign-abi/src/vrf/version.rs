// SPDX-License-Identifier: AGPL-3.0-or-later
use super::{Inner, VrfStatelessKey, VRF_OUTPUT_LEN};
use crate::{signature::LatticeKey, AbiError, StatelessBudgetStore, Suite};
use pqhybridsign::{
    shrincs::{EdSh, SrSh},
    vrf_v2, EdFn512, EdMl44, SrFn512, SrMl44,
};
use rand_core::CryptoRngCore;

/// VRF transcript selected by the enclosing protocol. The proof encoding
/// carries no version. Select the version from trusted protocol state for
/// proving, verification and output derivation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VrfVersion {
    /// Original VRF transcript used by the unversioned ABI functions.
    V1,
    /// VRF transcript bound to the complete composite public key.
    V2,
}

impl VrfVersion {
    /// Parse the VRF transcript name selected by the enclosing protocol.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "v1" => Some(Self::V1),
            "v2" => Some(Self::V2),
            _ => None,
        }
    }

    /// Evaluate a lattice VRF with caller-supplied proof randomness.
    /// V2 derives the complete public key from the secret.
    /// Returns the number of bytes written. Discard `proof_out` on error.
    pub fn prove(
        self,
        suite: Suite,
        sk: &[u8],
        input: &[u8],
        rng: &mut impl CryptoRngCore,
        proof_out: &mut [u8],
    ) -> Result<usize, AbiError> {
        let key = match self {
            Self::V1 => return super::vrf_prove(suite, sk, input, rng, proof_out),
            Self::V2 => LatticeKey::derive(suite, sk)?,
        };
        match key {
            LatticeKey::EdMl44(key) => vrf_v2::sign_fixed(&key, input, rng, proof_out),
            LatticeKey::SrMl44(key) => vrf_v2::sign_fixed(&key, input, rng, proof_out),
            LatticeKey::EdFn512(key) => vrf_v2::sign_delta(&key, input, rng, proof_out),
            LatticeKey::SrFn512(key) => vrf_v2::sign_delta(&key, input, rng, proof_out),
        }
        .map_err(AbiError::from)
    }

    /// Deterministic counterpart of [`Self::prove`] for the four lattice suites.
    pub fn prove_deterministic(
        self,
        suite: Suite,
        sk: &[u8],
        input: &[u8],
        proof_out: &mut [u8],
    ) -> Result<usize, AbiError> {
        let key = match self {
            Self::V1 => return super::vrf_prove_deterministic(suite, sk, input, proof_out),
            Self::V2 => LatticeKey::derive(suite, sk)?,
        };
        match key {
            LatticeKey::EdMl44(key) => vrf_v2::sign_fixed_deterministic(&key, input, proof_out),
            LatticeKey::SrMl44(key) => vrf_v2::sign_fixed_deterministic(&key, input, proof_out),
            LatticeKey::EdFn512(key) => vrf_v2::sign_delta_deterministic(&key, input, proof_out),
            LatticeKey::SrFn512(key) => vrf_v2::sign_delta_deterministic(&key, input, proof_out),
        }
        .map_err(AbiError::from)
    }

    /// Evaluate an EdSh or SrSh VRF using its dedicated key and stateless
    /// budget. Both versions charge the same store for the same key material.
    /// Returns the number of bytes written. Discard `proof_out` on error.
    pub fn prove_stateless(
        self,
        key: &VrfStatelessKey,
        budget: &mut impl StatelessBudgetStore,
        input: &[u8],
        rng: &mut impl CryptoRngCore,
        proof_out: &mut [u8],
    ) -> Result<usize, AbiError> {
        match self {
            Self::V1 => super::vrf_prove_stateless(key, budget, input, rng, proof_out),
            Self::V2 => match &key.inner {
                Inner::EdSh(sk) => vrf_v2::sign_stateless(sk, budget, input, rng, proof_out),
                Inner::SrSh(sk) => vrf_v2::sign_stateless(sk, budget, input, rng, proof_out),
            }
            .map_err(AbiError::from),
        }
    }

    /// Verify a proof under the selected version and complete public key.
    /// For EdSh and SrSh, supply the trusted verify-form key. When loading
    /// its SHRINCS bundle separately, authenticate it against the trusted
    /// stored commitment and use the stored classical key.
    #[must_use]
    pub fn verify(self, suite: Suite, pk: &[u8], input: &[u8], proof: &[u8]) -> bool {
        match self {
            Self::V1 => super::vrf_verify(suite, pk, input, proof),
            Self::V2 => match suite {
                Suite::EdMl44 => vrf_v2::verify_fixed::<EdMl44>(pk, input, proof),
                Suite::SrMl44 => vrf_v2::verify_fixed::<SrMl44>(pk, input, proof),
                Suite::EdFn512 => vrf_v2::verify_delta::<EdFn512>(pk, input, proof),
                Suite::SrFn512 => vrf_v2::verify_delta::<SrFn512>(pk, input, proof),
                Suite::EdSh => vrf_v2::verify_stateless::<EdSh>(pk, input, proof),
                Suite::SrSh => vrf_v2::verify_stateless::<SrSh>(pk, input, proof),
            },
        }
    }

    /// Verify as in [`Self::verify`] and derive 32 bytes for `context`.
    /// Writes to `out` only on success.
    pub fn make_bytes(
        self,
        suite: Suite,
        pk: &[u8],
        input: &[u8],
        proof: &[u8],
        context: &[u8],
        out: &mut [u8; VRF_OUTPUT_LEN],
    ) -> Result<(), AbiError> {
        *out = match self {
            Self::V1 => return super::vrf_make_bytes(suite, pk, input, proof, context, out),
            Self::V2 => match suite {
                Suite::EdMl44 => vrf_v2::make_bytes_fixed::<EdMl44, _>(pk, input, proof, context),
                Suite::SrMl44 => vrf_v2::make_bytes_fixed::<SrMl44, _>(pk, input, proof, context),
                Suite::EdFn512 => vrf_v2::make_bytes_delta::<EdFn512, _>(pk, input, proof, context),
                Suite::SrFn512 => vrf_v2::make_bytes_delta::<SrFn512, _>(pk, input, proof, context),
                Suite::EdSh => vrf_v2::make_bytes_stateless::<EdSh, _>(pk, input, proof, context),
                Suite::SrSh => vrf_v2::make_bytes_stateless::<SrSh, _>(pk, input, proof, context),
            }?,
        };
        Ok(())
    }
}
