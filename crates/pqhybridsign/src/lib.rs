// SPDX-License-Identifier: AGPL-3.0-or-later
// This crate genuinely forbids `unsafe`. `forbid` is stricter than the
// workspace `[lints.rust] unsafe-code = "deny"` and, unlike `deny`,
// cannot be relaxed by a downstream `#![allow(unsafe_code)]` -- which
// `clippy::allow_attributes` would not flag, because it does not fire on
// crate-scope inner attributes.
#![forbid(unsafe_code)]
#![cfg_attr(not(feature = "std"), no_std)]
#![doc = "Hybrid classical/post-quantum signatures.

Six suites, all AND-composed from a classical and a post-quantum half:

- **EdMl44** ed25519 + ML-DSA-44, **SrMl44** sr25519 + ML-DSA-44
- **EdFn512** ed25519 + FN-DSA-512, **SrFn512** sr25519 + FN-DSA-512
- **EdSh** ed25519 + SHRINCS, **SrSh** sr25519 + SHRINCS (stateful, behind the
  `stateful` feature)

# Hedged operations

When the caller's RNG reports an error during hedged signing or VRF
generation, the call returns [`error::Error::EntropyFailure`]. The failure is
transient. It spends no leaf and no budget unit, so the same call is safe to
retry.

# Output buffers

The signing and proving functions in [`composite`], [`composite_delta`] and
`vrf`, and `rotation::sign_rotation`, write into a buffer the caller owns. On
any error they zero the whole buffer, so it holds no usable data.

# Module layout

The composite foundation is a toolkit: every module is public API and is
reached through its own path, `pqhybridsign::error::Error`,
`pqhybridsign::policy::LeafPolicyMachine`. There are no root re-exports of
it, because a partial set gave two access patterns for one type. The
lattice suites `EdMl44` through `SrFn512` are re-exported at the crate root. The
stateful hash-based suites live under `pqhybridsign::shrincs`, compiled only
when the `stateful` feature is on.
"]
// Test-only fixtures use `unwrap`/`expect`/`panic` freely (test failure is
// the desired outcome of a bad input), and the `hybrid_stateful_suite!`
// macro's generated `pub struct` is unreachable when a test invokes it
// inside a private `mod tests`, which is how several fixtures build their
// fake suites.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        unreachable_pub
    )
)]

#[cfg(feature = "alloc")]
extern crate alloc;

// Test-only. The crate is `no_std` whenever the `std` feature is off, so
// `std` is not otherwise in scope here, but the test harness links it in
// every configuration `cargo test` can build. Test fakes use it for
// `thread_local!`, which `core` does not provide and which is what keeps a
// fake's call counters private to the test that drives them. `cargo build`
// does not compile `cfg(test)` code, so the `thumbv7em-none-eabi` builds
// that prove the `no_std` claim never see this.
#[cfg(test)]
extern crate std;

// Composite foundation. Generic over the classical and post-quantum halves,
// `no_std`, no signature backend of its own.
pub mod budget;
pub mod component;
pub mod composite;
pub mod composite_delta;
pub mod derive;
pub mod encoding_delta;
pub mod encoding_path;
pub mod error;
pub mod message;
#[cfg(feature = "mnemonic")]
pub mod mnemonic;
pub mod policy;
pub mod rotation;
mod secret_sha512;
mod seeded_rng;
pub mod stateful;
#[cfg(feature = "alloc")]
pub mod stateful_composite;
pub mod suite;
// Hybrid VRF for every suite, specification section 15. Behind the `vrf`
// feature: a signing-only build has no use for it and should not carry
// schnorrkel's VRF code or the ed25519 ECVRF.
#[cfg(feature = "vrf")]
pub mod vrf;

// Lattice suites EdMl44 through SrFn512, over `ed25519-zebra`, `schnorrkel`,
// `fips204`, and `fn-dsa`. Always compiled.
pub mod classical;
pub mod pq;
mod suites;

pub use suites::{EdFn512, EdMl44, SrFn512, SrMl44, MIN_FALCON512_SIG_LEN};

// Stateful hash-based suites EdSh and SrSh, over `hashsigs-rs`. Compiled when
// any SHRINCS profile is active. The `stateful` feature (on by default)
// selects the 256s profile; a caller may instead name another profile
// directly. With no profile, the SHRINCS code and the `hashsigs-rs`
// dependency are dropped entirely.
#[cfg(any(
    feature = "profile-256s",
    feature = "profile-256s-sha2",
    feature = "profile-128s-q18",
    feature = "profile-128s-q20"
))]
pub mod shrincs;

/// Internal hooks for differential conformance tests (`tests/lean_conformance.rs`).
/// Not part of the public API; subject to change without notice.
#[doc(hidden)]
pub mod __conformance {
    #[cfg(all(feature = "mnemonic", not(feature = "std")))]
    use alloc::vec::Vec;

    use crate::error::Result;
    use crate::seeded_rng::SeededRng;

    /// Sign with `Sr25519` using a pre-derived 32-byte seed.
    ///
    /// # Errors
    ///
    /// Returns any error from the underlying `Sr25519` signer.
    pub fn sr25519_sign_with_seed(
        sk: &[u8],
        msg: &[u8],
        label: &'static [u8],
        seed: &[u8; 32],
        sig_out: &mut [u8],
    ) -> Result<()> {
        crate::classical::sr25519::sign_with_rng(
            sk,
            msg,
            label,
            &mut SeededRng::new(*seed),
            sig_out,
        )
    }

    /// Evaluate the `Sr25519` VRF using a pre-derived 32-byte seed.
    ///
    /// # Errors
    ///
    /// Returns any error from the underlying `Sr25519` VRF evaluator.
    #[cfg(feature = "vrf")]
    pub fn sr25519_vrf_eval_with_seed(
        sk: &[u8],
        label: &'static [u8],
        input: &[u8],
        seed: &[u8; 32],
        pre_output_out: &mut [u8],
        proof_out: &mut [u8],
    ) -> Result<()> {
        crate::classical::sr25519::vrf_impl::evaluate_with_rng(
            sk,
            label,
            input,
            &mut SeededRng::new(*seed),
            pre_output_out,
            proof_out,
        )
    }

    /// Sign with `Falcon512` using a pre-derived 32-byte seed.
    ///
    /// # Errors
    ///
    /// Returns any error from the underlying `Falcon512` signer.
    pub fn falcon512_sign_with_seed(
        sk: &[u8],
        msg: &[u8],
        seed: &[u8; 32],
        sig_out: &mut [u8],
    ) -> Result<()> {
        crate::pq::falcon::sign_with_seed(sk, msg, seed, sig_out)
    }

    /// Derive Substrate hard-junction chain codes for `path`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::Error::InvalidDerivationPath`] if `path` is invalid.
    #[cfg(feature = "mnemonic")]
    pub fn chain_codes(path: &str) -> Result<zeroize::Zeroizing<Vec<[u8; 32]>>> {
        crate::mnemonic::chain_codes(path)
    }

    /// Look up a compiled library domain constant by its Lean specification name.
    #[must_use]
    pub fn domain_constant(name: &str) -> Option<&'static [u8]> {
        match name {
            "keyCommitmentDomain" => Some(crate::message::KEY_COMMITMENT_DOMAIN),
            "hkdfSalt" => Some(crate::derive::SALT),
            "hkdfClassicalPrefix" => Some(crate::derive::CLASSICAL_INFO_PREFIX),
            "hkdfPqPrefix" => Some(crate::derive::PQ_INFO_PREFIX),
            "hkdfJunctionPrefix" => Some(crate::derive::JUNCTION_INFO_PREFIX),
            "hkdfVrfStatelessPrefix" => Some(crate::derive::VRF_STATELESS_INFO_PREFIX),
            "sr25519NonceSeedDomain" => Some(crate::classical::sr25519::NONCE_SEED_DOMAIN),
            "sr25519HedgedSeedDomain" => Some(crate::classical::sr25519::HEDGED_SEED_DOMAIN),
            #[cfg(feature = "vrf")]
            "sr25519VrfNonceSeedDomain" => {
                Some(crate::classical::sr25519::vrf_impl::VRF_NONCE_SEED_DOMAIN)
            }
            #[cfg(feature = "vrf")]
            "sr25519VrfHedgedSeedDomain" => {
                Some(crate::classical::sr25519::vrf_impl::VRF_HEDGED_SEED_DOMAIN)
            }
            "falconNonceSeedDomain" => Some(crate::pq::falcon::NONCE_SEED_DOMAIN),
            "falconHedgedSeedDomain" => Some(crate::pq::falcon::HEDGED_SEED_DOMAIN),
            #[cfg(feature = "vrf")]
            "vrfBindingDomain" => Some(crate::vrf::BINDING_DOMAIN),
            #[cfg(feature = "vrf")]
            "vrfDomain" => Some(crate::vrf::VRF_DOMAIN),
            #[cfg(feature = "vrf")]
            "vrfInputDomain" => Some(crate::vrf::INPUT_DOMAIN),
            #[cfg(feature = "vrf")]
            "ed25519VrfHkdfSalt" => Some(crate::classical::ed25519::vrf_impl::MAKE_BYTES_SALT),
            "keyIdentityDomain" => Some(crate::stateful::KEY_IDENTITY_DOMAIN),
            #[cfg(feature = "mnemonic")]
            "quipHdMasterKey" => Some(crate::mnemonic::QUIP_SEED_KEY),
            #[cfg(feature = "mnemonic")]
            "bip32Ed25519MasterKey" => Some(crate::mnemonic::BIP32_ED25519_KEY),
            #[cfg(feature = "mnemonic")]
            "substrateEd25519Hdkd" => Some(crate::mnemonic::ED25519_HDKD),
            #[cfg(feature = "mnemonic")]
            "bip39MnemonicSaltPrefix" => Some(crate::mnemonic::BIP39_SALT_PREFIX),
            _ => None,
        }
    }
}
