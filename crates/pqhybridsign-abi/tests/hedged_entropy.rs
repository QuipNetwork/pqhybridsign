// SPDX-License-Identifier: AGPL-3.0-or-later
//! Exercise reported entropy failures through the same dispatch used by the bindings.
#![allow(clippy::unwrap_used, clippy::panic)]

use core::num::NonZeroU32;
use pqhybridsign::{
    classical::Sr25519,
    component::{ClassicalScheme, PqScheme},
    error::Error,
    pq::{Falcon512, MlDsa44},
    vrf::{ClassicalVrf, PRE_OUTPUT_LEN},
};
use pqhybridsign_abi::{self as abi, AbiError, Suite};
use rand_core::{CryptoRng, RngCore};

/// An entropy source whose first `successful_reads` reads succeed and whose
/// later reads fail. The infallible methods panic, so a test also fails if a
/// hedged path goes back to a read that cannot report an error.
struct TestEntropy {
    successful_reads: usize,
    attempts: usize,
    /// The byte every successful read is filled with.
    seed_byte: u8,
}

impl TestEntropy {
    fn new(successful_reads: usize) -> Self {
        Self::with_seed_byte(successful_reads, 0x51)
    }

    /// As [`TestEntropy::new`], with another seed. Two calls with one seed
    /// make sr25519 sign the same bytes twice.
    fn with_seed_byte(successful_reads: usize, seed_byte: u8) -> Self {
        Self {
            successful_reads,
            attempts: 0,
            seed_byte,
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
            return Err(NonZeroU32::new(rand_core::Error::CUSTOM_START)
                .unwrap()
                .into());
        }
        bytes.fill(self.seed_byte);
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
    // failing one, and each row fails in a different component: ML-DSA-44,
    // sr25519, then FN-DSA-512. In the first and last rows the classical half
    // has already written its signature when the read fails, because ed25519
    // signs without entropy and sr25519 has had its read.
    for (suite, completed) in [(Suite::EdMl44, 0), (Suite::SrMl44, 0), (Suite::SrFn512, 1)] {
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
            Err(AbiError::EntropyFailure),
            "{suite:?} after {completed} completed reads"
        );
        // This is the only assertion that fails when the sr25519 error is
        // swallowed. ML-DSA-44 then fails on the next read with the same
        // error, so the result above still matches.
        assert_eq!(rng.attempts, completed + 1);
    }
}

#[test]
fn a_failed_signature_leaves_a_zeroed_buffer() {
    // The buffer already holds a valid signature over the same message.
    // The second read fails, after sr25519 has written a fresh classical
    // half next to the earlier post-quantum half. The failed call reads a
    // different seed, so that classical half is new bytes and not a copy of
    // the earlier one. Both halves are over the same message, so without
    // the clearing the buffer still verifies. One suite per signing path:
    // SR-ML-44 is fixed length and SR-FN-512 is delta length.
    for suite in [Suite::SrMl44, Suite::SrFn512] {
        let mut secret = vec![0; abi::secret_key_len(suite)];
        let mut public = vec![0; abi::public_key_len(suite)];
        abi::keygen_from_seed(suite, &[37; 32], &mut secret, &mut public).unwrap();
        let mut signature = vec![0; abi::signature_len(suite)];
        let sign = |rng: &mut TestEntropy, signature: &mut [u8]| {
            abi::sign(suite, &secret, b"message", b"context", rng, signature)
        };

        let written = sign(&mut TestEntropy::new(2), &mut signature).unwrap();
        assert!(
            abi::verify(
                suite,
                &public,
                b"message",
                b"context",
                &signature[..written]
            ),
            "{suite:?}"
        );

        assert_eq!(
            sign(&mut TestEntropy::with_seed_byte(1, 0x52), &mut signature),
            Err(AbiError::EntropyFailure),
            "{suite:?}"
        );
        assert!(signature.iter().all(|byte| *byte == 0), "{suite:?}");
    }
}

#[test]
fn hedged_vrf_generation_returns_an_entropy_failure() {
    // Cover all four stateless suites: Sr* reads entropy for both classical
    // and post-quantum halves (2 reads), while Ed* is deterministic per RFC
    // 9381 on the classical half and reads entropy for the hedged post-quantum
    // binding (1 read).
    for (suite, reads_needed) in [
        (Suite::SrFn512, 2),
        (Suite::SrMl44, 2),
        (Suite::EdFn512, 1),
        (Suite::EdMl44, 1),
    ] {
        let secret = secret_key(suite);
        let mut proof = vec![0; abi::vrf_proof_len(suite).unwrap()];
        // A proof from an earlier call, so the zero check below shows that
        // each failed call cleared the buffer.
        abi::vrf_prove(
            suite,
            &secret,
            b"input",
            &mut TestEntropy::new(reads_needed),
            &mut proof,
        )
        .unwrap();
        for allowed in 0..reads_needed {
            let mut rng = TestEntropy::new(allowed);
            assert_eq!(
                abi::vrf_prove(suite, &secret, b"input", &mut rng, &mut proof),
                Err(AbiError::EntropyFailure),
                "{suite:?} with {allowed} allowed reads"
            );
            assert_eq!(rng.attempts, allowed + 1, "{suite:?}");
            assert!(proof.iter().all(|byte| *byte == 0), "{suite:?}");
        }
    }
}

/// A component call with one wrong length and every other argument correctly
/// sized.
type MalformedCall = fn(&mut TestEntropy) -> Result<(), Error>;

#[test]
fn components_validate_lengths_before_reading_entropy() {
    // A malformed call must fail on its lengths without consuming entropy,
    // so the error a caller sees does not depend on the entropy source. Each
    // row has exactly one wrong length, so each check decides its own row:
    // without it the call reaches the failing read.
    const SR_SK: usize = Sr25519::SECRET_KEY_LEN;
    const SR_SIG: usize = Sr25519::SIGNATURE_LEN;
    const SR_PROOF: usize = <Sr25519 as ClassicalVrf>::PROOF_LEN;
    const ML_SK: usize = MlDsa44::SECRET_KEY_LEN;
    const ML_SIG: usize = MlDsa44::SIGNATURE_LEN;
    const FN_SK: usize = Falcon512::SECRET_KEY_LEN;
    const FN_SIG: usize = Falcon512::SIGNATURE_LEN;

    let bad_length: [(&str, MalformedCall); 8] = [
        ("sr25519 sign, secret key", |rng| {
            Sr25519::sign(&[0; SR_SK - 1], b"m", b"s", rng, &mut [0; SR_SIG])
        }),
        ("sr25519 sign, signature", |rng| {
            Sr25519::sign(&[0; SR_SK], b"m", b"s", rng, &mut [0; SR_SIG - 1])
        }),
        ("sr25519 VRF, secret key", |rng| {
            let (mut pre, mut proof) = ([0; PRE_OUTPUT_LEN], [0; SR_PROOF]);
            Sr25519::vrf_evaluate(&[0; SR_SK - 1], b"s", b"in", rng, &mut pre, &mut proof)
        }),
        ("sr25519 VRF, pre-output", |rng| {
            let (mut pre, mut proof) = ([0; PRE_OUTPUT_LEN - 1], [0; SR_PROOF]);
            Sr25519::vrf_evaluate(&[0; SR_SK], b"s", b"in", rng, &mut pre, &mut proof)
        }),
        ("sr25519 VRF, proof", |rng| {
            let (mut pre, mut proof) = ([0; PRE_OUTPUT_LEN], [0; SR_PROOF - 1]);
            Sr25519::vrf_evaluate(&[0; SR_SK], b"s", b"in", rng, &mut pre, &mut proof)
        }),
        ("ML-DSA-44, secret key", |rng| {
            MlDsa44::sign(&[0; ML_SK - 1], b"m", rng, &mut [0; ML_SIG])
        }),
        ("ML-DSA-44, signature", |rng| {
            MlDsa44::sign(&[0; ML_SK], b"m", rng, &mut [0; ML_SIG - 1])
        }),
        ("FN-DSA-512, signature", |rng| {
            Falcon512::sign(&[0; FN_SK], b"m", rng, &mut [0; FN_SIG - 1])
        }),
    ];
    for (name, call) in bad_length {
        let mut rng = TestEntropy::new(0);
        assert!(
            matches!(call(&mut rng), Err(Error::BadLength { .. })),
            "{name}"
        );
        assert_eq!(rng.attempts, 0, "{name}");
    }
}

#[test]
fn falcon_reports_the_invalid_length_before_reading_entropy() {
    // The error names the wrong length, and the read count shows that the
    // check answered before the entropy read. One row for each check.
    const SK: usize = Falcon512::SECRET_KEY_LEN;
    const SIG: usize = Falcon512::SIGNATURE_LEN;
    let mut rng = TestEntropy::new(0);
    for (key_len, out_len, expected, actual) in
        [(SK - 1, SIG, SK, SK - 1), (SK, SIG + 1, SIG, SIG + 1)]
    {
        assert_eq!(
            Falcon512::sign(
                &[0; SK][..key_len],
                b"m",
                &mut rng,
                &mut [0; SIG + 1][..out_len]
            ),
            Err(Error::BadLength { expected, actual }),
        );
    }
    assert_eq!(rng.attempts, 0);
}
