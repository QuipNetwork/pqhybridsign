// SPDX-License-Identifier: AGPL-3.0-or-later
//! The v1 transcript does not bind the key pair, and v2 does.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use pqhybridsign::{
    component::{ClassicalScheme, PqScheme, PublicKeyFromSecret},
    composite, composite_delta, composite_v2,
    encoding_delta::{self, DeltaSig, CLASSICAL_SIG_LEN},
    message,
    suite::{DeltaSuite, Suite},
    EdFn512, EdMl44, SrFn512, SrMl44,
};

const MESSAGE: &[u8] = b"the same message";
const CONTEXT: &[u8] = b"key binding";

/// The v2 transcript a verifier builds for `public`. An attacker who holds
/// one component secret signs this for the spliced key, so a splice test
/// that only pastes an honest half cannot tell a full-key commitment from
/// one that covers a single half.
fn v2_transcript(label: &[u8], public: &[u8]) -> Vec<u8> {
    let commitment = message::public_key_commitment_v2(label, public);
    let mut transcript = vec![0; message::m_prime_v2_len(label, CONTEXT, MESSAGE).unwrap()];
    message::write_m_prime_v2(&mut transcript, label, &commitment, CONTEXT, MESSAGE).unwrap();
    transcript
}

/// `owner`'s classical key followed by `other`'s post-quantum key.
fn splice(owner: &[u8], other: &[u8], classical_pk_len: usize) -> Vec<u8> {
    let mut spliced = owner[..classical_pk_len].to_vec();
    spliced.extend_from_slice(&other[classical_pk_len..]);
    spliced
}

fn fixed_v1_accepts_spliced_identity<S: Suite>() {
    let mut sk_a = vec![0; S::SECRET_KEY_LEN];
    let mut pk_a = vec![0; S::PUBLIC_KEY_LEN];
    let mut sk_b = vec![0; S::SECRET_KEY_LEN];
    let mut pk_b = vec![0; S::PUBLIC_KEY_LEN];
    composite::keypair_from_seed::<S>(&[1; 32], &mut sk_a, &mut pk_a).unwrap();
    composite::keypair_from_seed::<S>(&[2; 32], &mut sk_b, &mut pk_b).unwrap();

    let mut sig_a = vec![0; S::SIGNATURE_LEN];
    let mut sig_b = vec![0; S::SIGNATURE_LEN];
    composite::sign_deterministic::<S>(&sk_a, MESSAGE, CONTEXT, b"nonce", &mut sig_a).unwrap();
    composite::sign_deterministic::<S>(&sk_b, MESSAGE, CONTEXT, b"nonce", &mut sig_b).unwrap();
    assert!(composite::verify::<S>(&pk_a, MESSAGE, CONTEXT, &sig_a));
    assert!(composite::verify::<S>(&pk_b, MESSAGE, CONTEXT, &sig_b));

    let classical_pk_len = <S::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
    pk_a[classical_pk_len..].copy_from_slice(&pk_b[classical_pk_len..]);
    sig_a[S::SPLIT..].copy_from_slice(&sig_b[S::SPLIT..]);
    assert!(composite::verify::<S>(&pk_a, MESSAGE, CONTEXT, &sig_a));
}

fn delta_v1_accepts_spliced_identity<S: DeltaSuite>() {
    let mut sk_a = vec![0; S::SECRET_KEY_LEN];
    let mut pk_a = vec![0; S::PUBLIC_KEY_LEN];
    let mut sk_b = vec![0; S::SECRET_KEY_LEN];
    let mut pk_b = vec![0; S::PUBLIC_KEY_LEN];
    composite_delta::keypair_from_seed::<S>(&[1; 32], &mut sk_a, &mut pk_a).unwrap();
    composite_delta::keypair_from_seed::<S>(&[2; 32], &mut sk_b, &mut pk_b).unwrap();

    let mut sig_a = vec![0; S::MAX_SIGNATURE_LEN];
    let mut sig_b = vec![0; S::MAX_SIGNATURE_LEN];
    let len_a =
        composite_delta::sign_deterministic::<S>(&sk_a, MESSAGE, CONTEXT, b"nonce", &mut sig_a)
            .unwrap();
    let len_b =
        composite_delta::sign_deterministic::<S>(&sk_b, MESSAGE, CONTEXT, b"nonce", &mut sig_b)
            .unwrap();
    sig_a.truncate(len_a);
    sig_b.truncate(len_b);
    assert!(composite_delta::verify::<S>(
        &pk_a, MESSAGE, CONTEXT, &sig_a
    ));
    assert!(composite_delta::verify::<S>(
        &pk_b, MESSAGE, CONTEXT, &sig_b
    ));

    let classical_pk_len = <S::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
    pk_a[classical_pk_len..].copy_from_slice(&pk_b[classical_pk_len..]);
    let classical_sig_len = <S::Classical as ClassicalScheme>::SIGNATURE_LEN;
    sig_a.truncate(classical_sig_len);
    sig_a.extend_from_slice(&sig_b[classical_sig_len..]);
    assert!(composite_delta::verify::<S>(
        &pk_a, MESSAGE, CONTEXT, &sig_a
    ));
}

#[test]
fn v1_suites_accept_spliced_signatures() {
    fixed_v1_accepts_spliced_identity::<EdMl44>();
    fixed_v1_accepts_spliced_identity::<SrMl44>();
    delta_v1_accepts_spliced_identity::<EdFn512>();
    delta_v1_accepts_spliced_identity::<SrFn512>();
}

fn fixed_v2_rejects_splicing<S: Suite>()
where
    S::Classical: PublicKeyFromSecret,
    S::Pq: PublicKeyFromSecret,
{
    let mut sk_a = vec![0; S::SECRET_KEY_LEN];
    let mut pk_a = vec![0; S::PUBLIC_KEY_LEN];
    let mut sk_b = vec![0; S::SECRET_KEY_LEN];
    let mut pk_b = vec![0; S::PUBLIC_KEY_LEN];
    composite::keypair_from_seed::<S>(&[1; 32], &mut sk_a, &mut pk_a).unwrap();
    composite::keypair_from_seed::<S>(&[2; 32], &mut sk_b, &mut pk_b).unwrap();
    let mut scratch = vec![0; S::PUBLIC_KEY_LEN];
    assert!(composite_v2::fixed_signing_key::<S>(&sk_a, &pk_b, &mut scratch).is_err());
    let mut mixed_public = pk_a.clone();
    let classical_pk_len = <S::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
    mixed_public[classical_pk_len..].copy_from_slice(&pk_b[classical_pk_len..]);
    assert!(composite_v2::fixed_signing_key::<S>(&sk_a, &mixed_public, &mut scratch).is_err());
    assert!(composite_v2::fixed_signing_key::<S>(
        &sk_a,
        &pk_a,
        &mut scratch[..S::PUBLIC_KEY_LEN - 1]
    )
    .is_err());
    let key_a = composite_v2::fixed_signing_key::<S>(&sk_a, &pk_a, &mut scratch).unwrap();
    let key_b = composite_v2::fixed_signing_key::<S>(&sk_b, &pk_b, &mut scratch).unwrap();
    let mut sig_a = vec![0; S::SIGNATURE_LEN];
    let mut sig_b = vec![0; S::SIGNATURE_LEN];
    composite_v2::sign_fixed::<S>(&key_a, MESSAGE, CONTEXT, b"nonce", &mut sig_a).unwrap();
    composite_v2::sign_fixed::<S>(&key_b, MESSAGE, CONTEXT, b"nonce", &mut sig_b).unwrap();
    assert!(composite_v2::verify_fixed::<S>(
        &pk_a, MESSAGE, CONTEXT, &sig_a
    ));
    assert!(composite_v2::verify_fixed::<S>(
        &pk_b, MESSAGE, CONTEXT, &sig_b
    ));
    let mut hedged = vec![0; S::SIGNATURE_LEN];
    composite_v2::sign_fixed_hedged::<S>(
        &key_a,
        MESSAGE,
        CONTEXT,
        &mut rand_core::OsRng,
        &mut hedged,
    )
    .unwrap();
    assert!(composite_v2::verify_fixed::<S>(
        &pk_a, MESSAGE, CONTEXT, &hedged
    ));
    assert!(!composite::verify::<S>(&pk_a, MESSAGE, CONTEXT, &sig_a));
    let mut legacy_sig = vec![0; S::SIGNATURE_LEN];
    composite::sign_deterministic::<S>(&sk_a, MESSAGE, CONTEXT, b"nonce", &mut legacy_sig).unwrap();
    assert!(!composite_v2::verify_fixed::<S>(
        &pk_a,
        MESSAGE,
        CONTEXT,
        &legacy_sig
    ));

    // The attacker holds B's secret and re-signs B's half over the
    // transcript of the spliced key. The victim A's half is A's honest v2
    // signature. First the attacker owns the post-quantum half, then the
    // classical half.
    let classical_sk_len = <S::Classical as ClassicalScheme>::SECRET_KEY_LEN;
    let (classical_sk_b, pq_sk_b) = sk_b.split_at(classical_sk_len);

    let spliced = splice(&pk_a, &pk_b, classical_pk_len);
    let transcript = v2_transcript(S::LABEL, &spliced);
    let mut forged = sig_a.clone();
    <S::Pq as PqScheme>::sign_deterministic(
        pq_sk_b,
        &transcript,
        b"nonce",
        &mut forged[S::SPLIT..],
    )
    .unwrap();
    assert!(bool::from(<S::Pq as PqScheme>::verify(
        &spliced[classical_pk_len..],
        &transcript,
        &forged[S::SPLIT..]
    )));
    assert!(!composite_v2::verify_fixed::<S>(
        &spliced, MESSAGE, CONTEXT, &forged
    ));

    let spliced = splice(&pk_b, &pk_a, classical_pk_len);
    let transcript = v2_transcript(S::LABEL, &spliced);
    let mut forged = sig_a.clone();
    <S::Classical as ClassicalScheme>::sign_deterministic(
        classical_sk_b,
        &transcript,
        b"nonce",
        S::LABEL,
        &mut forged[..S::SPLIT],
    )
    .unwrap();
    assert!(bool::from(<S::Classical as ClassicalScheme>::verify(
        &spliced[..classical_pk_len],
        &transcript,
        S::LABEL,
        &forged[..S::SPLIT]
    )));
    assert!(!composite_v2::verify_fixed::<S>(
        &spliced, MESSAGE, CONTEXT, &forged
    ));
}

fn delta_v2_rejects_splicing<S: DeltaSuite>()
where
    S::Classical: PublicKeyFromSecret,
    S::Pq: PublicKeyFromSecret,
{
    let mut sk_a = vec![0; S::SECRET_KEY_LEN];
    let mut pk_a = vec![0; S::PUBLIC_KEY_LEN];
    let mut sk_b = vec![0; S::SECRET_KEY_LEN];
    let mut pk_b = vec![0; S::PUBLIC_KEY_LEN];
    composite_delta::keypair_from_seed::<S>(&[1; 32], &mut sk_a, &mut pk_a).unwrap();
    composite_delta::keypair_from_seed::<S>(&[2; 32], &mut sk_b, &mut pk_b).unwrap();
    let mut scratch = vec![0; S::PUBLIC_KEY_LEN];
    assert!(composite_v2::delta_signing_key::<S>(&sk_a, &pk_b, &mut scratch).is_err());
    let mut mixed_public = pk_a.clone();
    let classical_pk_len = <S::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
    mixed_public[classical_pk_len..].copy_from_slice(&pk_b[classical_pk_len..]);
    assert!(composite_v2::delta_signing_key::<S>(&sk_a, &mixed_public, &mut scratch).is_err());
    let key_a = composite_v2::delta_signing_key::<S>(&sk_a, &pk_a, &mut scratch).unwrap();
    let key_b = composite_v2::delta_signing_key::<S>(&sk_b, &pk_b, &mut scratch).unwrap();
    let mut sig_a = vec![0; S::MAX_SIGNATURE_LEN];
    let mut sig_b = vec![0; S::MAX_SIGNATURE_LEN];
    let len_a =
        composite_v2::sign_delta::<S>(&key_a, MESSAGE, CONTEXT, b"nonce", &mut sig_a).unwrap();
    let len_b =
        composite_v2::sign_delta::<S>(&key_b, MESSAGE, CONTEXT, b"nonce", &mut sig_b).unwrap();
    sig_a.truncate(len_a);
    sig_b.truncate(len_b);
    assert!(composite_v2::verify_delta::<S>(
        &pk_a, MESSAGE, CONTEXT, &sig_a
    ));
    assert!(composite_v2::verify_delta::<S>(
        &pk_b, MESSAGE, CONTEXT, &sig_b
    ));
    let mut hedged = vec![0; S::MAX_SIGNATURE_LEN];
    let hedged_len = composite_v2::sign_delta_hedged::<S>(
        &key_a,
        MESSAGE,
        CONTEXT,
        &mut rand_core::OsRng,
        &mut hedged,
    )
    .unwrap();
    assert!(composite_v2::verify_delta::<S>(
        &pk_a,
        MESSAGE,
        CONTEXT,
        &hedged[..hedged_len]
    ));
    assert!(!composite_delta::verify::<S>(
        &pk_a, MESSAGE, CONTEXT, &sig_a
    ));
    let mut legacy_sig = vec![0; S::MAX_SIGNATURE_LEN];
    let legacy_len = composite_delta::sign_deterministic::<S>(
        &sk_a,
        MESSAGE,
        CONTEXT,
        b"nonce",
        &mut legacy_sig,
    )
    .unwrap();
    assert!(!composite_v2::verify_delta::<S>(
        &pk_a,
        MESSAGE,
        CONTEXT,
        &legacy_sig[..legacy_len]
    ));

    // Same attacker as in `fixed_v2_rejects_splicing`: B's half is re-signed
    // over the spliced key's transcript, in both directions.
    let honest_a = encoding_delta::decode_delta(&sig_a, S::MIN_PQ_SIG_LEN).unwrap();
    let classical_sk_len = <S::Classical as ClassicalScheme>::SECRET_KEY_LEN;
    let (classical_sk_b, pq_sk_b) = sk_b.split_at(classical_sk_len);

    let spliced = splice(&pk_a, &pk_b, classical_pk_len);
    let transcript = v2_transcript(S::LABEL, &spliced);
    let mut pq = vec![0; <S::Pq as PqScheme>::SIGNATURE_LEN];
    <S::Pq as PqScheme>::sign_deterministic(pq_sk_b, &transcript, b"nonce", &mut pq).unwrap();
    assert!(bool::from(<S::Pq as PqScheme>::verify(
        &spliced[classical_pk_len..],
        &transcript,
        &pq
    )));
    let forged = encoding_delta::encode_delta(
        &DeltaSig {
            classical: honest_a.classical,
            pq: &pq,
        },
        S::MIN_PQ_SIG_LEN,
    )
    .unwrap();
    assert!(!composite_v2::verify_delta::<S>(
        &spliced, MESSAGE, CONTEXT, &forged
    ));

    let spliced = splice(&pk_b, &pk_a, classical_pk_len);
    let transcript = v2_transcript(S::LABEL, &spliced);
    let mut classical = [0; CLASSICAL_SIG_LEN];
    <S::Classical as ClassicalScheme>::sign_deterministic(
        classical_sk_b,
        &transcript,
        b"nonce",
        S::LABEL,
        &mut classical,
    )
    .unwrap();
    assert!(bool::from(<S::Classical as ClassicalScheme>::verify(
        &spliced[..classical_pk_len],
        &transcript,
        S::LABEL,
        &classical
    )));
    let forged = encoding_delta::encode_delta(
        &DeltaSig {
            classical: &classical,
            pq: honest_a.pq,
        },
        S::MIN_PQ_SIG_LEN,
    )
    .unwrap();
    assert!(!composite_v2::verify_delta::<S>(
        &spliced, MESSAGE, CONTEXT, &forged
    ));
}

#[test]
fn v2_suites_bind_the_composite_identity() {
    fixed_v2_rejects_splicing::<EdMl44>();
    fixed_v2_rejects_splicing::<SrMl44>();
    delta_v2_rejects_splicing::<EdFn512>();
    delta_v2_rejects_splicing::<SrFn512>();
}

#[test]
fn v2_long_message_respects_alloc_feature() {
    let mut secret = vec![0; EdMl44::SECRET_KEY_LEN];
    let mut public = vec![0; EdMl44::PUBLIC_KEY_LEN];
    let mut scratch = vec![0; EdMl44::PUBLIC_KEY_LEN];
    let mut signature = vec![0; EdMl44::SIGNATURE_LEN];
    composite::keypair_from_seed::<EdMl44>(&[9; 32], &mut secret, &mut public).unwrap();
    let key = composite_v2::fixed_signing_key::<EdMl44>(&secret, &public, &mut scratch).unwrap();
    let msg = [1; 512];
    let outcome = composite_v2::sign_fixed::<EdMl44>(&key, &msg, b"", b"", &mut signature);
    #[cfg(feature = "alloc")]
    {
        outcome.unwrap();
        assert!(composite_v2::verify_fixed::<EdMl44>(
            &public, &msg, b"", &signature
        ));
    }
    #[cfg(not(feature = "alloc"))]
    {
        assert!(matches!(
            outcome,
            Err(pqhybridsign::error::Error::OutputBufferTooSmall { .. })
        ));
        assert!(!composite_v2::verify_fixed::<EdMl44>(
            &public, &msg, b"", &signature
        ));
    }
}

#[cfg(feature = "vrf")]
#[test]
fn v1_vrf_accepts_a_binding_made_by_another_pq_key() {
    use pqhybridsign::{component::PqScheme, vrf};

    type S = SrMl44;
    let mut sk_a = vec![0; S::SECRET_KEY_LEN];
    let mut pk_a = vec![0; S::PUBLIC_KEY_LEN];
    let mut sk_b = vec![0; S::SECRET_KEY_LEN];
    let mut pk_b = vec![0; S::PUBLIC_KEY_LEN];
    composite::keypair_from_seed::<S>(&[1; 32], &mut sk_a, &mut pk_a).unwrap();
    composite::keypair_from_seed::<S>(&[2; 32], &mut sk_b, &mut pk_b).unwrap();
    let mut proof = vec![0; vrf::proof_len::<S>()];
    vrf::sign_deterministic::<S>(&sk_a, MESSAGE, &mut proof).unwrap();
    assert!(vrf::verify::<S>(&pk_a, MESSAGE, &proof));

    let binding = vrf::binding_message(S::LABEL, MESSAGE, &proof[..vrf::PRE_OUTPUT_LEN]);
    let classical_sk_len = <<S as Suite>::Classical as ClassicalScheme>::SECRET_KEY_LEN;
    let header_len = vrf::header_len::<<S as Suite>::Classical>();
    <<S as Suite>::Pq as PqScheme>::sign_deterministic(
        &sk_b[classical_sk_len..],
        &binding,
        b"",
        &mut proof[header_len..],
    )
    .unwrap();
    let classical_pk_len = <<S as Suite>::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
    pk_a[classical_pk_len..].copy_from_slice(&pk_b[classical_pk_len..]);
    assert!(vrf::verify::<S>(&pk_a, MESSAGE, &proof));
}
