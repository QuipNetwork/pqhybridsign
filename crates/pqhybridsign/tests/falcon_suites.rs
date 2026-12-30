// SPDX-License-Identifier: AGPL-3.0-or-later
// Integration test binary: `cfg(test)` is always true here. `unwrap`/
// `expect`/`panic` are the normal way a test fails; the `hybrid_suite!`
// family of macros generates undocumented, unconditionally `pub` fixture
// structs, which is fine for a binary with no public API of its own.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        missing_docs,
        unreachable_pub
    )
)]
//! EdFn512 (ed25519 + FN-DSA-512) and SrFn512 (sr25519 + FN-DSA-512): round trips and
//! cross-suite rejection, over the real `fn-dsa` component rather than a
//! stub. `pqhybridsign::tests::composite_delta` covers the wire-layout
//! edge cases (buffer sizing, trailing bytes, truncation) against a
//! cheaper stub component; this file only needs to show the real
//! composition works end to end.
#[path = "lattice/mod.rs"]
mod lattice;
#[path = "signing_key/mod.rs"]
mod signing_key;

use lattice::composite_delta::{keypair_from_seed, sign, sign_deterministic, verify};
use pqhybridsign::suite::DeltaSuite;
use pqhybridsign::{EdFn512, EdMl44, SrFn512};
use rand_core::OsRng;

fn keys<S: DeltaSuite>(seed: u8) -> (Vec<u8>, Vec<u8>) {
    let mut sk = vec![0u8; S::SECRET_KEY_LEN];
    let mut pk = vec![0u8; S::PUBLIC_KEY_LEN];
    keypair_from_seed::<S>(&[seed; 32], &mut sk, &mut pk).expect("keygen");
    (sk, pk)
}

fn round_trips<S: DeltaSuite>(seed: u8) {
    let (sk, pk) = keys::<S>(seed);
    let mut sig = vec![0u8; S::MAX_SIGNATURE_LEN];
    let written = sign_deterministic::<S>(
        &signing_key::delta::<S>(&sk),
        b"hello",
        b"chain",
        b"nonce",
        &mut sig,
    )
    .expect("sign");
    sig.truncate(written);
    assert!(verify::<S>(&pk, b"hello", b"chain", &sig));
}

#[test]
fn both_falcon_suites_round_trip() {
    round_trips::<EdFn512>(1);
    round_trips::<SrFn512>(2);
}

#[test]
fn ed_fn512_hedged_signing_verifies() {
    let (sk, pk) = keys::<EdFn512>(3);
    let mut sig = vec![0u8; EdFn512::MAX_SIGNATURE_LEN];
    let written = sign::<EdFn512>(
        &signing_key::delta::<EdFn512>(&sk),
        b"hello",
        b"",
        &mut OsRng,
        &mut sig,
    )
    .expect("sign");
    sig.truncate(written);
    assert!(verify::<EdFn512>(&pk, b"hello", b"", &sig));
}

#[test]
fn ed_fn512_wire_layout_matches_the_specification() {
    let (sk, _pk) = keys::<EdFn512>(4);
    let mut sig = vec![0u8; EdFn512::MAX_SIGNATURE_LEN];
    let written = sign_deterministic::<EdFn512>(
        &signing_key::delta::<EdFn512>(&sk),
        b"m",
        b"",
        b"n",
        &mut sig,
    )
    .expect("sign");
    sig.truncate(written);
    // `fn-dsa` 0.4.0's FN-DSA-512 signature is always exactly 666 bytes
    // (`pqhybridsign::pq::Falcon512::SIGNATURE_LEN`), so the wire form is
    // fixed at 64 + 1 + 666 = 731 bytes, and the delta byte is always 255.
    assert_eq!(sig.len(), 731);
    assert_eq!(sig[64], 255);
}

/// A signature made under one delta suite must not verify under another,
/// nor under a fixed-length suite that shares its classical component: the
/// suite label is the only thing that ties a signature to its suite, so a
/// composite key holder cannot mix Falcon and ML-DSA-44 signatures across
/// EdMl44/EdFn512 or SrMl44/SrFn512.
#[test]
fn a_signature_does_not_verify_under_a_different_suite() {
    let (sk2, pk2) = keys::<EdFn512>(5);
    let mut sig2 = vec![0u8; EdFn512::MAX_SIGNATURE_LEN];
    let written = sign_deterministic::<EdFn512>(
        &signing_key::delta::<EdFn512>(&sk2),
        b"m",
        b"",
        b"n",
        &mut sig2,
    )
    .expect("sign");
    sig2.truncate(written);

    let (sk4, pk4) = keys::<SrFn512>(5);
    let mut sig4 = vec![0u8; SrFn512::MAX_SIGNATURE_LEN];
    let written = sign_deterministic::<SrFn512>(
        &signing_key::delta::<SrFn512>(&sk4),
        b"m",
        b"",
        b"n",
        &mut sig4,
    )
    .expect("sign");
    sig4.truncate(written);

    assert!(
        !verify::<SrFn512>(&pk2, b"m", b"", &sig2),
        "EdFn512 sig must not verify under SrFn512"
    );
    assert!(
        !verify::<EdFn512>(&pk4, b"m", b"", &sig4),
        "SrFn512 sig must not verify under EdFn512"
    );

    // Neither verifies under EdMl44: an unrelated EdMl44 key, and a wire length
    // (731 bytes) that does not even match EdMl44::SIGNATURE_LEN (2484 bytes),
    // which `composite::verify`'s length check rejects outright.
    use lattice::composite;
    use pqhybridsign::suite::Suite;
    let (_ed_ml44_sk, ed_ml44_pk) = {
        let mut sk = vec![0u8; EdMl44::SECRET_KEY_LEN];
        let mut pk = vec![0u8; EdMl44::PUBLIC_KEY_LEN];
        composite::keypair_from_seed::<EdMl44>(&[5u8; 32], &mut sk, &mut pk).expect("keygen");
        (sk, pk)
    };
    assert!(!composite::verify::<EdMl44>(&ed_ml44_pk, b"m", b"", &sig2));
}

#[test]
fn a_flipped_byte_in_either_half_fails() {
    let (sk, pk) = keys::<EdFn512>(6);
    let mut sig = vec![0u8; EdFn512::MAX_SIGNATURE_LEN];
    let written = sign_deterministic::<EdFn512>(
        &signing_key::delta::<EdFn512>(&sk),
        b"m",
        b"",
        b"n",
        &mut sig,
    )
    .expect("sign");
    sig.truncate(written);
    assert!(verify::<EdFn512>(&pk, b"m", b"", &sig));

    // The first byte is in the classical half, the last in the
    // post-quantum half.
    for (half, at) in [("classical", 0), ("post-quantum", sig.len() - 1)] {
        let mut bad = sig.clone();
        bad[at] ^= 1;
        assert!(
            !verify::<EdFn512>(&pk, b"m", b"", &bad),
            "a flipped byte in the {half} half must fail"
        );
    }
}

/// An RNG whose first read succeeds and whose second read panics.
struct PanicsOnSecondRead {
    reads: usize,
}

impl rand_core::CryptoRng for PanicsOnSecondRead {}

impl rand_core::RngCore for PanicsOnSecondRead {
    fn next_u32(&mut self) -> u32 {
        panic!("unexpected word request")
    }
    fn next_u64(&mut self) -> u64 {
        panic!("unexpected word request")
    }
    fn fill_bytes(&mut self, bytes: &mut [u8]) {
        self.try_fill_bytes(bytes).expect("infallible");
    }
    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), rand_core::Error> {
        self.reads += 1;
        assert!(self.reads < 2, "the entropy source panicked");
        bytes.fill(0x51);
        Ok(())
    }
}

/// A panic takes the same path as an error. sr25519 has its read and writes
/// a fresh classical half, then the RNG panics inside FN-DSA-512. The buffer
/// already holds a signature over the same message, so without the clearing
/// a caller that catches the panic finds a fresh classical half next to the
/// earlier post-quantum half, and the two verify together.
#[test]
fn a_panic_between_the_two_components_leaves_a_zeroed_buffer() {
    let (sk, pk) = keys::<SrFn512>(31);
    let key = signing_key::delta::<SrFn512>(&sk);
    let mut sig = vec![0u8; SrFn512::MAX_SIGNATURE_LEN];
    let written = sign::<SrFn512>(&key, b"hello", b"chain", &mut OsRng, &mut sig).expect("sign");
    assert!(verify::<SrFn512>(&pk, b"hello", b"chain", &sig[..written]));

    let mut rng = PanicsOnSecondRead { reads: 0 };
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        sign::<SrFn512>(&key, b"hello", b"chain", &mut rng, &mut sig)
    }));
    assert!(unwound.is_err(), "the second read must panic");
    assert_eq!(rng.reads, 2);
    assert!(sig.iter().all(|byte| *byte == 0));
}
