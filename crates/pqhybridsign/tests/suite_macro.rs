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
#[path = "lattice/mod.rs"]
mod lattice;

use common::{Ed25519Stub, MlDsaStub};
use pqhybridsign::derive;
use pqhybridsign::hybrid_suite;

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

/// Key derivation once copied `prefix || label` into an 80-byte buffer, so
/// each prefix had its own label limit: 70 bytes for `classical/`, 77 for
/// `pq/` and 66 for `vrf-stateless/`. One length is that of a registry
/// label, and the other is above all three old limits. The reference
/// concatenates the info string itself, so a derivation that drops,
/// truncates or reorders part of a long label fails here.
#[test]
fn long_label_seeds_match_concatenated_hkdf_info() {
    let root = [7; 32];
    let reference = hkdf::Hkdf::<sha2::Sha256>::new(Some(b"hybrid-sig"), &root);
    for length in [26, 78] {
        let mut label = vec![b'x'; length - 1];
        label.push(0);
        let mut classical = [0; 32];
        let mut pq = [0; 48];
        derive::derive_component_seeds(&root, &label, &mut classical, &mut pq).unwrap();
        let vrf = derive::derive_stateless_vrf_seed(&root, &label).unwrap();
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

hybrid_suite! {
    UnlimitedTwinSuite,
    classical = common::UnlimitedTwin as "limited",
    pq = common::HashPq as "mldsa44",
    label = "hybrid-limited-mldsa44-v1",
    label_len = 26,
}

/// `LimitedClassical` takes at most 96 bytes, and `M'` for an empty context
/// is `1 + 26 + 32 + 1` bytes of header ahead of the message. A 36-byte
/// message therefore fills the limit exactly, and one more byte exceeds it.
#[test]
fn component_limit_applies_to_the_complete_frame() {
    use lattice::composite;
    use pqhybridsign::suite::Suite;
    let (mut sk, mut pk) = (
        [0; LimitedSuite::SECRET_KEY_LEN],
        [0; LimitedSuite::PUBLIC_KEY_LEN],
    );
    composite::keypair_from_seed::<LimitedSuite>(&[9; 32], &mut sk, &mut pk).unwrap();
    let mut scratch = [0; LimitedSuite::PUBLIC_KEY_LEN];
    let key = composite::signing_key::<LimitedSuite>(&sk, &pk, &mut scratch).unwrap();
    let mut sig = [0; LimitedSuite::SIGNATURE_LEN];
    let msg = [7; 37];
    composite::sign_deterministic(&key, &msg[..36], b"", b"", &mut sig).unwrap();
    assert!(composite::verify::<LimitedSuite>(
        &pk,
        &msg[..36],
        b"",
        &sig
    ));
    assert_eq!(
        composite::sign_deterministic(&key, &msg, b"", b"", &mut sig),
        Err(pqhybridsign::error::Error::TranscriptTooLong)
    );

    // The refused call zeroed `sig`, so it cannot show that verification
    // applies the limit. The twin suite has the same label, keys and
    // signatures and no limit, so its signature over the longer message is
    // one the limited suite would accept if it checked the signature alone.
    let mut twin_scratch = [0; UnlimitedTwinSuite::PUBLIC_KEY_LEN];
    let twin_key =
        composite::signing_key::<UnlimitedTwinSuite>(&sk, &pk, &mut twin_scratch).unwrap();
    composite::sign_deterministic(&twin_key, &msg, b"", b"", &mut sig).unwrap();
    assert!(composite::verify::<UnlimitedTwinSuite>(
        &pk, &msg, b"", &sig
    ));
    assert!(!composite::verify::<LimitedSuite>(&pk, &msg, b"", &sig));
}
