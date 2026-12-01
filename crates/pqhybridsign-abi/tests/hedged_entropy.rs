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
use pqhybridsign_abi::{self as abi, AbiError, SignatureVersion, Suite, VrfVersion};
use rand_core::{CryptoRng, RngCore};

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
fn hedged_signature_propagates_each_component_entropy_failure() {
    for (suite, draws) in [
        (Suite::EdFn512, 1),
        (Suite::SrFn512, 2),
        (Suite::EdMl44, 1),
        (Suite::SrMl44, 2),
    ] {
        let secret = secret_key(suite);
        let mut signature = vec![0; abi::signature_len(suite)];
        for version in [SignatureVersion::V1, SignatureVersion::V2] {
            for completed in 0..draws {
                let mut rng = TestEntropy::new(completed);
                assert_eq!(
                    version.sign(
                        suite,
                        &secret,
                        b"message",
                        b"context",
                        &mut rng,
                        &mut signature
                    ),
                    Err(AbiError::ComponentFailure)
                );
                assert_eq!(rng.attempts, completed + 1);
            }
        }
    }
}

#[test]
fn hedged_vrf_reads_entropy_only_for_the_sr25519_proof() {
    for suite in [Suite::EdFn512, Suite::SrFn512] {
        let secret = secret_key(suite);
        let mut proof = vec![0; abi::vrf_proof_len(suite).unwrap()];
        for version in [VrfVersion::V1, VrfVersion::V2] {
            let mut rng = TestEntropy::new(0);
            let result = version.prove(suite, &secret, b"input", &mut rng, &mut proof);
            if suite == Suite::EdFn512 {
                assert!(result.unwrap() > 0);
                assert_eq!(rng.attempts, 0);
            } else {
                assert_eq!(result, Err(AbiError::ComponentFailure));
                assert_eq!(rng.attempts, 1);
            }
        }
    }
}

#[test]
fn components_validate_lengths_before_reading_entropy() {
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
