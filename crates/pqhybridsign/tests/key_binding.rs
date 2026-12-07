// SPDX-License-Identifier: AGPL-3.0-or-later
//! A composite signature binds the complete composite public key.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use pqhybridsign::{
    component::ClassicalScheme,
    composite, composite_delta,
    encoding_delta::{self, DeltaSig},
    error::Error,
    suite::{DeltaSuite, Suite},
    EdFn512, EdMl44, SrFn512, SrMl44,
};

const MESSAGE: &[u8] = b"the same message";
const CONTEXT: &[u8] = b"key binding";

/// `classical`'s classical half followed by `pq`'s post-quantum half. Works
/// for a public key and for a secret key, given the classical length.
fn splice(classical: &[u8], pq: &[u8], classical_len: usize) -> Vec<u8> {
    let mut spliced = classical[..classical_len].to_vec();
    spliced.extend_from_slice(&pq[classical_len..]);
    spliced
}

/// Wire-encode a delta signature into a buffer the test owns, so this file
/// also builds without the `alloc` feature.
fn encode_delta(
    classical: &[u8; encoding_delta::CLASSICAL_SIG_LEN],
    pq: &[u8],
    min: usize,
) -> Vec<u8> {
    let mut out = vec![0; encoding_delta::delta_encoded_len(pq.len())];
    encoding_delta::write_delta(&mut out, &DeltaSig { classical, pq }, min).unwrap();
    out
}

// The splice attacker below holds B's secret and wants a signature under a
// key made of one half of A's public key and one half of B's. The library
// produces the attacker's half: a key assembled from the matching secret
// halves is a legitimate signer for the spliced key, so its signature is
// over the transcript the verifier builds for that key. The victim's half is
// A's honest signature. A commitment that covered one half of the public key
// would leave the victim's half valid in one of the two directions, and the
// forgery would verify.

fn fixed_rejects_splicing<S: Suite>() {
    let mut sk_a = vec![0; S::SECRET_KEY_LEN];
    let mut pk_a = vec![0; S::PUBLIC_KEY_LEN];
    let mut sk_b = vec![0; S::SECRET_KEY_LEN];
    let mut pk_b = vec![0; S::PUBLIC_KEY_LEN];
    composite::keypair_from_seed::<S>(&[1; 32], &mut sk_a, &mut pk_a).unwrap();
    composite::keypair_from_seed::<S>(&[2; 32], &mut sk_b, &mut pk_b).unwrap();
    let classical_pk_len = <S::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
    let classical_sk_len = <S::Classical as ClassicalScheme>::SECRET_KEY_LEN;
    let mut scratch = vec![0; S::PUBLIC_KEY_LEN];

    // A supplied public key that is not the secret's is refused, whether it
    // differs in both halves or in one.
    assert_eq!(
        composite::signing_key::<S>(&sk_a, &pk_b, &mut scratch).err(),
        Some(Error::ComponentFailure)
    );
    let mixed_public = splice(&pk_a, &pk_b, classical_pk_len);
    assert_eq!(
        composite::signing_key::<S>(&sk_a, &mixed_public, &mut scratch).err(),
        Some(Error::ComponentFailure)
    );
    assert_eq!(
        composite::signing_key::<S>(&sk_a, &pk_a, &mut scratch[..S::PUBLIC_KEY_LEN - 1]).err(),
        Some(Error::OutputBufferTooSmall {
            needed: S::PUBLIC_KEY_LEN,
            actual: S::PUBLIC_KEY_LEN - 1,
        })
    );

    let sign = |secret: &[u8], public: &[u8]| {
        let mut scratch = vec![0; S::PUBLIC_KEY_LEN];
        let key = composite::signing_key::<S>(secret, public, &mut scratch).unwrap();
        let mut sig = vec![0; S::SIGNATURE_LEN];
        composite::sign_deterministic::<S>(&key, MESSAGE, CONTEXT, b"nonce", &mut sig).unwrap();
        assert!(composite::verify::<S>(public, MESSAGE, CONTEXT, &sig));
        sig
    };
    let sig_a = sign(&sk_a, &pk_a);
    let sig_b = sign(&sk_b, &pk_b);
    let key_a = composite::signing_key::<S>(&sk_a, &pk_a, &mut scratch).unwrap();
    let mut hedged = vec![0; S::SIGNATURE_LEN];
    composite::sign::<S>(&key_a, MESSAGE, CONTEXT, &mut rand_core::OsRng, &mut hedged).unwrap();
    assert!(composite::verify::<S>(&pk_a, MESSAGE, CONTEXT, &hedged));

    // The attacker owns the post-quantum half of the spliced key.
    let spliced = splice(&pk_a, &pk_b, classical_pk_len);
    let attacker = sign(&splice(&sk_a, &sk_b, classical_sk_len), &spliced);
    // Two honest halves pasted together fail.
    let mut pasted = sig_a.clone();
    pasted[S::SPLIT..].copy_from_slice(&sig_b[S::SPLIT..]);
    assert!(!composite::verify::<S>(&spliced, MESSAGE, CONTEXT, &pasted));
    // So does A's honest classical half with the attacker's half.
    let mut forged = sig_a.clone();
    forged[S::SPLIT..].copy_from_slice(&attacker[S::SPLIT..]);
    assert!(!composite::verify::<S>(&spliced, MESSAGE, CONTEXT, &forged));

    // The attacker owns the classical half of the spliced key.
    let spliced = splice(&pk_b, &pk_a, classical_pk_len);
    let attacker = sign(&splice(&sk_b, &sk_a, classical_sk_len), &spliced);
    let mut forged = sig_a.clone();
    forged[..S::SPLIT].copy_from_slice(&attacker[..S::SPLIT]);
    assert!(!composite::verify::<S>(&spliced, MESSAGE, CONTEXT, &forged));
}

fn delta_rejects_splicing<S: DeltaSuite>() {
    let mut sk_a = vec![0; S::SECRET_KEY_LEN];
    let mut pk_a = vec![0; S::PUBLIC_KEY_LEN];
    let mut sk_b = vec![0; S::SECRET_KEY_LEN];
    let mut pk_b = vec![0; S::PUBLIC_KEY_LEN];
    composite_delta::keypair_from_seed::<S>(&[1; 32], &mut sk_a, &mut pk_a).unwrap();
    composite_delta::keypair_from_seed::<S>(&[2; 32], &mut sk_b, &mut pk_b).unwrap();
    let classical_pk_len = <S::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
    let classical_sk_len = <S::Classical as ClassicalScheme>::SECRET_KEY_LEN;
    let mut scratch = vec![0; S::PUBLIC_KEY_LEN];

    assert_eq!(
        composite_delta::signing_key::<S>(&sk_a, &pk_b, &mut scratch).err(),
        Some(Error::ComponentFailure)
    );
    let mixed_public = splice(&pk_a, &pk_b, classical_pk_len);
    assert_eq!(
        composite_delta::signing_key::<S>(&sk_a, &mixed_public, &mut scratch).err(),
        Some(Error::ComponentFailure)
    );

    let sign = |secret: &[u8], public: &[u8]| {
        let mut scratch = vec![0; S::PUBLIC_KEY_LEN];
        let key = composite_delta::signing_key::<S>(secret, public, &mut scratch).unwrap();
        let mut sig = vec![0; S::MAX_SIGNATURE_LEN];
        let len =
            composite_delta::sign_deterministic::<S>(&key, MESSAGE, CONTEXT, b"nonce", &mut sig)
                .unwrap();
        sig.truncate(len);
        assert!(composite_delta::verify::<S>(public, MESSAGE, CONTEXT, &sig));
        sig
    };
    let sig_a = sign(&sk_a, &pk_a);
    let sig_b = sign(&sk_b, &pk_b);
    let key_a = composite_delta::signing_key::<S>(&sk_a, &pk_a, &mut scratch).unwrap();
    let mut hedged = vec![0; S::MAX_SIGNATURE_LEN];
    let hedged_len =
        composite_delta::sign::<S>(&key_a, MESSAGE, CONTEXT, &mut rand_core::OsRng, &mut hedged)
            .unwrap();
    assert!(composite_delta::verify::<S>(
        &pk_a,
        MESSAGE,
        CONTEXT,
        &hedged[..hedged_len]
    ));
    let honest_a = encoding_delta::decode_delta(&sig_a, S::MIN_PQ_SIG_LEN).unwrap();
    let honest_b = encoding_delta::decode_delta(&sig_b, S::MIN_PQ_SIG_LEN).unwrap();

    // The attacker owns the post-quantum half of the spliced key.
    let spliced = splice(&pk_a, &pk_b, classical_pk_len);
    let attacker = sign(&splice(&sk_a, &sk_b, classical_sk_len), &spliced);
    let attacker = encoding_delta::decode_delta(&attacker, S::MIN_PQ_SIG_LEN).unwrap();
    for pq in [honest_b.pq, attacker.pq] {
        let forged = encode_delta(honest_a.classical, pq, S::MIN_PQ_SIG_LEN);
        assert!(!composite_delta::verify::<S>(
            &spliced, MESSAGE, CONTEXT, &forged
        ));
    }

    // The attacker owns the classical half of the spliced key.
    let spliced = splice(&pk_b, &pk_a, classical_pk_len);
    let attacker = sign(&splice(&sk_b, &sk_a, classical_sk_len), &spliced);
    let attacker = encoding_delta::decode_delta(&attacker, S::MIN_PQ_SIG_LEN).unwrap();
    let forged = encode_delta(attacker.classical, honest_a.pq, S::MIN_PQ_SIG_LEN);
    assert!(!composite_delta::verify::<S>(
        &spliced, MESSAGE, CONTEXT, &forged
    ));
}

#[test]
fn every_lattice_suite_binds_the_composite_identity() {
    fixed_rejects_splicing::<EdMl44>();
    fixed_rejects_splicing::<SrMl44>();
    delta_rejects_splicing::<EdFn512>();
    delta_rejects_splicing::<SrFn512>();
}

#[test]
fn a_long_message_respects_the_alloc_feature() {
    let mut secret = vec![0; EdMl44::SECRET_KEY_LEN];
    let mut public = vec![0; EdMl44::PUBLIC_KEY_LEN];
    let mut scratch = vec![0; EdMl44::PUBLIC_KEY_LEN];
    let mut signature = vec![0; EdMl44::SIGNATURE_LEN];
    composite::keypair_from_seed::<EdMl44>(&[9; 32], &mut secret, &mut public).unwrap();
    let key = composite::signing_key::<EdMl44>(&secret, &public, &mut scratch).unwrap();
    let msg = [1; 512];
    let outcome = composite::sign_deterministic::<EdMl44>(&key, &msg, b"", b"", &mut signature);
    #[cfg(feature = "alloc")]
    {
        outcome.unwrap();
        assert!(composite::verify::<EdMl44>(&public, &msg, b"", &signature));
    }
    #[cfg(not(feature = "alloc"))]
    {
        assert!(matches!(outcome, Err(Error::OutputBufferTooSmall { .. })));
        assert!(!composite::verify::<EdMl44>(&public, &msg, b"", &signature));
    }
}
