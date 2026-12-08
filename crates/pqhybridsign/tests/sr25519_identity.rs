// SPDX-License-Identifier: AGPL-3.0-or-later
//! sr25519 identity-key rejection, including when the PQ signature is valid.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

#[path = "lattice/mod.rs"]
mod lattice;

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_COMPRESSED;
use lattice::{composite, composite_delta};
use pqhybridsign::{
    classical::Sr25519,
    component::{ClassicalScheme, PqScheme},
    encoding_delta::{self, DeltaSig},
    error::Error,
    message,
    suite::{DeltaSuite, Suite},
    SrFn512, SrMl44,
};

const LABEL: &[u8] = b"hybrid-sr25519-mldsa44-v1\0";

fn identity_forgeries() -> [[u8; 64]; 2] {
    let mut zero = [0; 64]; // R = identity, s = 0.
    zero[63] = 0x80; // schnorrkel's required signature marker.
    let mut one = zero;
    one[..32].copy_from_slice(RISTRETTO_BASEPOINT_COMPRESSED.as_bytes());
    one[32] = 1; // R = B, s = 1: a check that rejects only an identity R accepts this.
    [zero, one]
}

/// `M'` for `pk` over the message and context these tests sign, built in a
/// buffer the test owns so this file also builds without the `alloc` feature.
fn transcript(label: &[u8], pk: &[u8]) -> Vec<u8> {
    let commitment = message::public_key_commitment(label, pk);
    let mut m = vec![0; message::m_prime_len(label, b"context", b"message").unwrap()];
    message::write_m_prime(&mut m, label, &commitment, b"context", b"message").unwrap();
    m
}

fn keypair() -> ([u8; 64], [u8; 32]) {
    let (mut sk, mut pk) = ([0; 64], [0; 32]);
    Sr25519::derive(&[42; 32], &mut sk, &mut pk).unwrap();
    (sk, pk)
}

#[test]
fn identity_forgeries_are_rejected() {
    let pk = [0; 32];
    let upstream = schnorrkel::PublicKey::from_bytes(&pk).unwrap();
    // Each forgery holds for any message and label, so each takes one pair.
    let inputs = [
        (b"first".as_slice(), LABEL),
        (b"".as_slice(), b"another-label".as_slice()),
    ];
    for (sig, (msg, label)) in identity_forgeries().into_iter().zip(inputs) {
        let parsed = schnorrkel::Signature::from_bytes(&sig).unwrap();
        // schnorrkel itself accepts these forgeries, so the rejection below
        // comes from the identity check and not from a malformed signature.
        assert!(upstream
            .verify(schnorrkel::signing_context(label).bytes(msg), &parsed)
            .is_ok());
        assert!(!bool::from(Sr25519::verify(&pk, msg, label, &sig)));
    }
}

#[test]
fn admission_rejects_identity_and_malformed_keys() {
    let mut noncanonical = [0xff; 32];
    noncanonical[0] = 0xee; // p + 1 is not a canonical Ristretto encoding.
    noncanonical[31] = 0x7f;
    assert!(schnorrkel::PublicKey::from_bytes(&noncanonical).is_err());
    for bad in [
        &[][..],
        &[0; 31][..],
        &[0; 32][..],
        &[0; 33][..],
        &noncanonical[..],
        &[0xff; 32][..],
    ] {
        assert!(!Sr25519::public_key_is_valid(bad));
        assert!(!bool::from(Sr25519::verify(
            bad,
            b"msg",
            LABEL,
            &identity_forgeries()[0]
        )));
    }
    assert!(Sr25519::public_key_is_valid(&keypair().1));
}

#[test]
fn fixed_and_delta_suites_reject_identity_with_a_valid_pq_signature() {
    let mut sk = vec![0; SrMl44::SECRET_KEY_LEN];
    let mut pk = vec![0; SrMl44::PUBLIC_KEY_LEN];
    composite::keypair_from_seed::<SrMl44>(&[42; 32], &mut sk, &mut pk).unwrap();
    let mut sig = vec![0; SrMl44::SIGNATURE_LEN];
    let mut scratch = vec![0; SrMl44::PUBLIC_KEY_LEN];
    let key = composite::signing_key::<SrMl44>(&sk, &pk, &mut scratch).unwrap();
    composite::sign_deterministic::<SrMl44>(&key, b"message", b"context", b"nonce", &mut sig)
        .unwrap();
    assert!(composite::verify::<SrMl44>(
        &pk, b"message", b"context", &sig
    ));
    pk[..32].fill(0);
    // `M'` commits to the whole key, so the PQ half is re-signed for the
    // identity key. It stays valid, and only the classical key check can
    // reject the composite.
    let m = transcript(SrMl44::LABEL, &pk);
    <<SrMl44 as Suite>::Pq as PqScheme>::sign_deterministic(&sk[64..], &m, b"", &mut sig[64..])
        .unwrap();
    assert!(bool::from(<<SrMl44 as Suite>::Pq as PqScheme>::verify(
        &pk[32..],
        &m,
        &sig[64..]
    )));
    for forged in identity_forgeries() {
        sig[..64].copy_from_slice(&forged); // Preserve the valid PQ half.
        assert!(!composite::verify::<SrMl44>(
            &pk, b"message", b"context", &sig
        ));
    }

    let mut sk = vec![0; <SrFn512 as DeltaSuite>::SECRET_KEY_LEN];
    let mut pk = vec![0; <SrFn512 as DeltaSuite>::PUBLIC_KEY_LEN];
    composite_delta::keypair_from_seed::<SrFn512>(&[42; 32], &mut sk, &mut pk).unwrap();
    let mut sig = vec![0; SrFn512::MAX_SIGNATURE_LEN];
    let mut scratch = vec![0; <SrFn512 as DeltaSuite>::PUBLIC_KEY_LEN];
    let key = composite_delta::signing_key::<SrFn512>(&sk, &pk, &mut scratch).unwrap();
    let len = composite_delta::sign_deterministic::<SrFn512>(
        &key, b"message", b"context", b"nonce", &mut sig,
    )
    .unwrap();
    sig.truncate(len);
    assert!(composite_delta::verify::<SrFn512>(
        &pk, b"message", b"context", &sig
    ));
    pk[..32].fill(0);
    // As above, the PQ half is re-signed for the identity key.
    let m = transcript(SrFn512::LABEL, &pk);
    let mut pq = vec![0; <<SrFn512 as DeltaSuite>::Pq as PqScheme>::SIGNATURE_LEN];
    <<SrFn512 as DeltaSuite>::Pq as PqScheme>::sign_deterministic(&sk[64..], &m, b"", &mut pq)
        .unwrap();
    assert!(bool::from(
        <<SrFn512 as DeltaSuite>::Pq as PqScheme>::verify(&pk[32..], &m, &pq)
    ));
    let honest = DeltaSig {
        classical: &sig[..64].try_into().unwrap(),
        pq: &pq,
    };
    let mut sig = vec![0; encoding_delta::delta_encoded_len(pq.len())];
    encoding_delta::write_delta(&mut sig, &honest, SrFn512::MIN_PQ_SIG_LEN).unwrap();
    for forged in identity_forgeries() {
        sig[..64].copy_from_slice(&forged);
        assert!(!composite_delta::verify::<SrFn512>(
            &pk, b"message", b"context", &sig
        ));
    }
}

/// The zero scalar is a canonical sr25519 secret, and its public key is the
/// identity, which every verifier refuses. A signer must refuse it too, or it
/// would produce signatures that never verify.
#[test]
fn a_secret_whose_public_key_is_the_identity_is_not_a_signing_key() {
    let mut sk = vec![0; SrMl44::SECRET_KEY_LEN];
    let mut pk = vec![0; SrMl44::PUBLIC_KEY_LEN];
    composite::keypair_from_seed::<SrMl44>(&[42; 32], &mut sk, &mut pk).unwrap();
    sk[..32].fill(0);
    let mut derived = [0xff; 32];
    Sr25519::public_key_from_secret(&sk[..64], &mut derived).unwrap();
    assert_eq!(derived, [0; 32], "the secret decodes, to the identity key");
    let mut scratch = vec![0; SrMl44::PUBLIC_KEY_LEN];
    assert_eq!(
        composite::signing_key_from_secret::<SrMl44>(&sk, &mut scratch).err(),
        Some(Error::ComponentFailure)
    );

    let mut sk = vec![0; <SrFn512 as DeltaSuite>::SECRET_KEY_LEN];
    let mut pk = vec![0; <SrFn512 as DeltaSuite>::PUBLIC_KEY_LEN];
    composite_delta::keypair_from_seed::<SrFn512>(&[42; 32], &mut sk, &mut pk).unwrap();
    sk[..32].fill(0);
    let mut scratch = vec![0; <SrFn512 as DeltaSuite>::PUBLIC_KEY_LEN];
    assert_eq!(
        composite_delta::signing_key_from_secret::<SrFn512>(&sk, &mut scratch).err(),
        Some(Error::ComponentFailure)
    );
}

#[cfg(feature = "vrf")]
#[test]
fn vrf_public_key_entry_points_apply_the_same_admission_policy() {
    use pqhybridsign::vrf::ClassicalVrf;
    let (sk, pk) = keypair();
    let mut pre_output = [0; 32];
    let mut proof = [0; 64];
    Sr25519::vrf_evaluate_deterministic(&sk, LABEL, b"input", &mut pre_output, &mut proof).unwrap();
    assert!(bool::from(Sr25519::vrf_verify(
        &pk,
        LABEL,
        b"input",
        &pre_output,
        &proof
    )));
    assert!(Sr25519::vrf_make_bytes::<[u8; 32]>(&pk, LABEL, b"input", &pre_output, b"ctx").is_ok());
    // `vrf_make_bytes` reads no proof, so its rejection comes from key
    // admission alone. `vrf_verify` would also fail on the proof, which was
    // made for the honest key.
    for bad in [&[0; 32][..], &[0; 31][..], &[0xff; 32][..]] {
        assert!(!bool::from(Sr25519::vrf_verify(
            bad,
            LABEL,
            b"input",
            &pre_output,
            &proof
        )));
        assert_eq!(
            Sr25519::vrf_make_bytes::<[u8; 32]>(bad, LABEL, b"input", &pre_output, b"ctx"),
            Err(Error::ComponentFailure),
        );
    }
}
