// SPDX-License-Identifier: AGPL-3.0-or-later
//! Exercise reported entropy failures through the same dispatch used by the bindings.
#![allow(clippy::unwrap_used, clippy::panic)]

use core::num::NonZeroU32;
use pqhybridsign::{
    classical::Sr25519,
    component::{ClassicalScheme, PqScheme},
    error::Error,
    pq::{Falcon512, MlDsa44},
    vrf::ClassicalVrf,
};
use pqhybridsign_abi::{self as abi, AbiError, Suite};
use rand_core::{CryptoRng, RngCore};

/// An entropy source whose first `successful_reads` reads succeed and whose
/// later reads fail. The infallible methods panic, so a test also fails if a
/// hedged path goes back to a read that cannot report an error.
struct TestEntropy {
    successful_reads: usize,
    attempts: usize,
}

impl TestEntropy {
    fn new(successful_reads: usize) -> Self {
        Self {
            successful_reads,
            attempts: 0,
        }
    }
}

impl CryptoRng for TestEntropy {}

impl RngCore for TestEntropy {
    fn next_u32(&mut self) -> u32 {
        panic!("unexpected word request")
    }
    fn next_u64(&mut self) -> u64 {
        panic!("unexpected word request")
    }
    fn fill_bytes(&mut self, _: &mut [u8]) {
        panic!("expected a fallible seed read")
    }
    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), rand_core::Error> {
        self.attempts += 1;
        if self.attempts > self.successful_reads {
            // An RNG may report failure after writing part of the destination.
            bytes[0] = 0x81;
            return Err(NonZeroU32::new(rand_core::Error::CUSTOM_START)
                .unwrap()
                .into());
        }
        bytes.fill(0x51);
        Ok(())
    }
}

fn secret_key(suite: Suite) -> Vec<u8> {
    let mut secret = vec![0; abi::secret_key_len(suite)];
    let mut public = vec![0; abi::public_key_len(suite)];
    abi::keygen_from_seed(suite, &[37; 32], &mut secret, &mut public).unwrap();
    secret
}

#[test]
fn hedged_signing_returns_an_entropy_failure() {
    // `completed` is the number of entropy reads that succeed before the
    // failing one. The sr25519 suites read once per component. The last row
    // fails the second read of sr25519 + FN-DSA-512, after the classical half
    // has already written its signature, which is why a caller must discard
    // the whole buffer on error.
    for (suite, completed) in [
        (Suite::EdMl44, 0),
        (Suite::EdFn512, 0),
        (Suite::SrMl44, 0),
        (Suite::SrFn512, 0),
        (Suite::SrFn512, 1),
    ] {
        let secret = secret_key(suite);
        let mut signature = vec![0; abi::signature_len(suite)];
        let mut rng = TestEntropy::new(completed);
        assert_eq!(
            abi::sign(
                suite,
                &secret,
                b"message",
                b"context",
                &mut rng,
                &mut signature
            ),
            Err(AbiError::ComponentFailure),
            "{suite:?} after {completed} completed reads"
        );
        assert_eq!(rng.attempts, completed + 1);
    }
}

#[test]
fn hedged_vrf_generation_returns_an_entropy_failure() {
    let suite = Suite::SrFn512;
    let secret = secret_key(suite);
    let mut proof = vec![0; abi::vrf_proof_len(suite).unwrap()];
    let mut rng = TestEntropy::new(0);
    assert_eq!(
        abi::vrf_prove(suite, &secret, b"input", &mut rng, &mut proof),
        Err(AbiError::ComponentFailure)
    );
    assert_eq!(rng.attempts, 1);
}

#[test]
fn ed25519_vrf_generation_reads_no_entropy() {
    // The ed25519 VRF proof is deterministic, so a failing entropy source
    // must not stop it. Only the sr25519 proof is hedged.
    let suite = Suite::EdFn512;
    let secret = secret_key(suite);
    let mut proof = vec![0; abi::vrf_proof_len(suite).unwrap()];
    let mut rng = TestEntropy::new(0);
    assert!(abi::vrf_prove(suite, &secret, b"input", &mut rng, &mut proof).unwrap() > 0);
    assert_eq!(rng.attempts, 0);
}

#[test]
fn components_validate_lengths_before_reading_entropy() {
    // A malformed call must fail on its lengths without consuming entropy,
    // so the error a caller sees does not depend on the entropy source.
    let mut rng = TestEntropy::new(0);
    let secret = [0; Sr25519::SECRET_KEY_LEN];
    assert!(matches!(
        Sr25519::sign(&secret, b"m", b"s", &mut rng, &mut []),
        Err(Error::BadLength { .. })
    ));
    assert!(matches!(
        Sr25519::vrf_evaluate(&secret, b"s", b"in", &mut rng, &mut [0; 32], &mut []),
        Err(Error::BadLength { .. })
    ));
    assert!(matches!(
        MlDsa44::sign(&[], b"m", &mut rng, &mut []),
        Err(Error::BadLength { .. })
    ));
    assert!(matches!(
        Falcon512::sign(&[], b"m", &mut rng, &mut []),
        Err(Error::BadLength { .. })
    ));
    assert_eq!(rng.attempts, 0);
}
