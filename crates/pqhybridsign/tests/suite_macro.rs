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
mod common;

use common::{Ed25519Stub, MlDsaStub};
use pqhybridsign::hybrid_suite;
use pqhybridsign::suite::{DeltaSuite, Suite};
use pqhybridsign::{composite, composite_delta, derive, hybrid_delta_suite};

hybrid_suite! {
    /// EdMl44 test instance.
    H1Test,
    classical = Ed25519Stub as "ed25519",
    pq = MlDsaStub as "mldsa44",
    label = "hybrid-ed25519-mldsa44-v1",
    label_len = 26,
}

#[test]
fn label_carries_the_trailing_null_byte() {
    use pqhybridsign::suite::Suite;
    assert_eq!(H1Test::LABEL, b"hybrid-ed25519-mldsa44-v1\0");
    assert_eq!(H1Test::LABEL.len(), 26);
    assert_eq!(*H1Test::LABEL.last().unwrap(), 0u8);
}

#[test]
fn composite_sizes_are_the_component_sums() {
    use pqhybridsign::suite::Suite;
    assert_eq!(H1Test::PUBLIC_KEY_LEN, 1344);
    assert_eq!(H1Test::SECRET_KEY_LEN, 2624);
    assert_eq!(H1Test::SIGNATURE_LEN, 2484);
}

hybrid_suite! {
    LongFixed,
    classical = common::HashClassical as "ed25519",
    pq = common::LongNamePq as "custom-pq-component-with-a-long-suite-registry-token",
    label = "hybrid-ed25519-custom-pq-component-with-a-long-suite-registry-token-v1",
    label_len = 71,
}

hybrid_delta_suite! {
    LongDelta,
    classical = common::HashClassicalSr as "sr25519",
    pq = common::LongNamePq as "custom-pq-component-with-a-long-suite-registry-token",
    label = "hybrid-sr25519-custom-pq-component-with-a-long-suite-registry-token-v1",
    label_len = 71,
    min_pq_sig_len = 40,
}

#[test]
fn custom_fixed_and_delta_suites_generate_keys() {
    let master = [7; 32];
    composite::keypair_from_seed::<LongFixed>(
        &master,
        &mut [0; LongFixed::SECRET_KEY_LEN],
        &mut [0; LongFixed::PUBLIC_KEY_LEN],
    )
    .expect("fixed custom suite");
    composite_delta::keypair_from_seed::<LongDelta>(
        &master,
        &mut [0; LongDelta::SECRET_KEY_LEN],
        &mut [0; LongDelta::PUBLIC_KEY_LEN],
    )
    .expect("delta custom suite");
}

#[test]
fn custom_label_lengths_match_concatenated_hkdf_info() {
    let master = [7; 32];
    let reference = hkdf::Hkdf::<sha2::Sha256>::new(Some(b"hybrid-sig"), &master);
    for length in [66, 67, 70, 71, 256] {
        let mut label = vec![b'x'; length - 1];
        label.push(0);
        let mut classical = [0; 32];
        let mut pq = [0; 48];
        derive::derive_component_seeds(&master, &label, &mut classical, &mut pq).unwrap();
        let vrf = derive::derive_stateless_vrf_seed(&master, &label).unwrap();
        for (prefix, actual) in [
            (b"classical/".as_slice(), classical.as_slice()),
            (b"pq/".as_slice(), pq.as_slice()),
            (b"vrf-stateless/".as_slice(), vrf.as_slice()),
        ] {
            let mut expected = vec![0; actual.len()];
            reference
                .expand(&[prefix, &label].concat(), &mut expected)
                .unwrap();
            assert_eq!(actual, expected, "prefix {prefix:?}, label length {length}");
        }
    }
}

hybrid_suite! {
    LimitedSuite,
    classical = common::LimitedClassical as "limited",
    pq = common::HashPq as "mldsa44",
    label = "hybrid-limited-mldsa44-v1",
    label_len = 26,
}

#[test]
fn component_limit_applies_to_the_complete_frame() {
    let (mut sk, mut pk) = (
        [0; LimitedSuite::SECRET_KEY_LEN],
        [0; LimitedSuite::PUBLIC_KEY_LEN],
    );
    composite::keypair_from_seed::<LimitedSuite>(&[9; 32], &mut sk, &mut pk).unwrap();
    let mut sig = [0; LimitedSuite::SIGNATURE_LEN];
    let msg = [7; 37];
    composite::sign_deterministic::<LimitedSuite>(&sk, &msg[..36], b"", b"", &mut sig).unwrap();
    assert!(
        composite::verify_with_scratch::<LimitedSuite>(&pk, &msg[..36], b"", &sig, None).unwrap()
    );
    assert_eq!(
        composite::sign_deterministic::<LimitedSuite>(&sk, &msg, b"", b"", &mut sig),
        Err(pqhybridsign::error::Error::TranscriptTooLong)
    );
    assert_eq!(
        composite::verify_with_scratch::<LimitedSuite>(&pk, &msg, b"", &sig, None),
        Err(pqhybridsign::error::Error::TranscriptTooLong)
    );
}
