// SPDX-License-Identifier: AGPL-3.0-or-later
//! QPA-05: v2 lattice VRF proofs bind both public-key halves.
#![cfg(feature = "vrf")]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use pqhybridsign::{
    component::{ClassicalScheme, PqScheme, PublicKeyFromSecret},
    composite, composite_delta, composite_v2,
    message::public_key_commitment_v2,
    suite::{DeltaSuite, Suite},
    vrf::{self, ClassicalVrf},
    vrf_v2, EdFn512, EdMl44, SrFn512, SrMl44,
};

const INPUT: &[u8] = b"qpa-05 VRF input";
const OUTPUT_CONTEXT: &[u8] = b"vrf output";

fn fixed<S: Suite>()
where
    S::Classical: PublicKeyFromSecret + ClassicalVrf,
    S::Pq: PublicKeyFromSecret,
{
    let mut sk_a = vec![0; S::SECRET_KEY_LEN];
    let mut pk_a = vec![0; S::PUBLIC_KEY_LEN];
    let mut sk_b = vec![0; S::SECRET_KEY_LEN];
    let mut pk_b = vec![0; S::PUBLIC_KEY_LEN];
    composite::keypair_from_seed::<S>(&[1; 32], &mut sk_a, &mut pk_a).unwrap();
    composite::keypair_from_seed::<S>(&[2; 32], &mut sk_b, &mut pk_b).unwrap();
    let mut scratch = vec![0; S::PUBLIC_KEY_LEN];
    let key = composite_v2::fixed_signing_key::<S>(&sk_a, &pk_a, &mut scratch).unwrap();

    let mut proof = vec![0; vrf::proof_len::<S>()];
    vrf_v2::sign_fixed_deterministic::<S>(&key, INPUT, &mut proof).unwrap();
    assert!(vrf_v2::verify_fixed::<S>(&pk_a, INPUT, &proof));
    assert!(!vrf::verify::<S>(&pk_a, INPUT, &proof));
    let output =
        vrf_v2::make_bytes_fixed::<S, [u8; 32]>(&pk_a, INPUT, &proof, OUTPUT_CONTEXT).unwrap();

    let mut randomized = vec![0; proof.len()];
    vrf_v2::sign_fixed::<S>(&key, INPUT, &mut rand_core::OsRng, &mut randomized).unwrap();
    assert!(vrf_v2::verify_fixed::<S>(&pk_a, INPUT, &randomized));
    assert_eq!(
        output,
        vrf_v2::make_bytes_fixed::<S, [u8; 32]>(&pk_a, INPUT, &randomized, OUTPUT_CONTEXT).unwrap()
    );
    let mut old = vec![0; proof.len()];
    vrf::sign_deterministic::<S>(&sk_a, INPUT, &mut old).unwrap();
    assert!(!vrf_v2::verify_fixed::<S>(&pk_a, INPUT, &old));

    let classical_pk_len = <S::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
    let classical_sk_len = <S::Classical as ClassicalScheme>::SECRET_KEY_LEN;
    pk_a[classical_pk_len..].copy_from_slice(&pk_b[classical_pk_len..]);
    let mut mixed_secret = sk_a.clone();
    mixed_secret[classical_sk_len..].copy_from_slice(&sk_b[classical_sk_len..]);
    let mut mixed_scratch = vec![0; S::PUBLIC_KEY_LEN];
    let mixed_key =
        composite_v2::fixed_signing_key::<S>(&mixed_secret, &pk_a, &mut mixed_scratch).unwrap();
    let mut mixed_proof = vec![0; proof.len()];
    vrf_v2::sign_fixed_deterministic::<S>(&mixed_key, INPUT, &mut mixed_proof).unwrap();
    assert!(vrf_v2::verify_fixed::<S>(&pk_a, INPUT, &mixed_proof));
    assert_ne!(
        output,
        vrf_v2::make_bytes_fixed::<S, [u8; 32]>(&pk_a, INPUT, &mixed_proof, OUTPUT_CONTEXT)
            .unwrap()
    );
    assert!(!vrf_v2::verify_fixed::<S>(
        &pk_a,
        b"different input",
        &mixed_proof
    ));
    let commitment = public_key_commitment_v2(S::LABEL, &pk_a);
    let input = vrf_v2::bound_input(S::LABEL, &commitment, INPUT);
    let binding =
        vrf::binding_message(vrf_v2::VRF_DOMAIN_V2, &input, &proof[..vrf::PRE_OUTPUT_LEN]);
    let header = vrf::header_len::<S::Classical>();
    <S::Pq as PqScheme>::sign_deterministic(
        &sk_b[classical_sk_len..],
        &binding,
        b"",
        &mut proof[header..],
    )
    .unwrap();
    assert!(bool::from(<S::Pq as PqScheme>::verify(
        &pk_b[classical_pk_len..],
        &binding,
        &proof[header..]
    )));
    assert!(!vrf_v2::verify_fixed::<S>(&pk_a, INPUT, &proof));
    assert!(vrf_v2::make_bytes_fixed::<S, [u8; 32]>(&pk_a, INPUT, &proof, OUTPUT_CONTEXT).is_err());
}

fn delta<S: DeltaSuite>()
where
    S::Classical: PublicKeyFromSecret + ClassicalVrf,
    S::Pq: PublicKeyFromSecret,
{
    let mut sk_a = vec![0; S::SECRET_KEY_LEN];
    let mut pk_a = vec![0; S::PUBLIC_KEY_LEN];
    let mut sk_b = vec![0; S::SECRET_KEY_LEN];
    let mut pk_b = vec![0; S::PUBLIC_KEY_LEN];
    composite_delta::keypair_from_seed::<S>(&[1; 32], &mut sk_a, &mut pk_a).unwrap();
    composite_delta::keypair_from_seed::<S>(&[2; 32], &mut sk_b, &mut pk_b).unwrap();
    let mut scratch = vec![0; S::PUBLIC_KEY_LEN];
    let key = composite_v2::delta_signing_key::<S>(&sk_a, &pk_a, &mut scratch).unwrap();

    let mut proof = vec![0; vrf::max_proof_len_delta::<S>()];
    let len = vrf_v2::sign_delta_deterministic::<S>(&key, INPUT, &mut proof).unwrap();
    proof.truncate(len);
    assert!(vrf_v2::verify_delta::<S>(&pk_a, INPUT, &proof));
    assert!(!vrf::verify_delta::<S>(&pk_a, INPUT, &proof));
    let output =
        vrf_v2::make_bytes_delta::<S, [u8; 32]>(&pk_a, INPUT, &proof, OUTPUT_CONTEXT).unwrap();
    let mut randomized = vec![0; vrf::max_proof_len_delta::<S>()];
    let random_len =
        vrf_v2::sign_delta::<S>(&key, INPUT, &mut rand_core::OsRng, &mut randomized).unwrap();
    randomized.truncate(random_len);
    assert!(vrf_v2::verify_delta::<S>(&pk_a, INPUT, &randomized));
    assert_eq!(
        output,
        vrf_v2::make_bytes_delta::<S, [u8; 32]>(&pk_a, INPUT, &randomized, OUTPUT_CONTEXT).unwrap()
    );
    let mut old = vec![0; vrf::max_proof_len_delta::<S>()];
    let old_len = vrf::sign_delta_deterministic::<S>(&sk_a, INPUT, &mut old).unwrap();
    assert!(!vrf_v2::verify_delta::<S>(&pk_a, INPUT, &old[..old_len]));

    let classical_pk_len = <S::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
    let classical_sk_len = <S::Classical as ClassicalScheme>::SECRET_KEY_LEN;
    pk_a[classical_pk_len..].copy_from_slice(&pk_b[classical_pk_len..]);
    let mut mixed_secret = sk_a.clone();
    mixed_secret[classical_sk_len..].copy_from_slice(&sk_b[classical_sk_len..]);
    let mut mixed_scratch = vec![0; S::PUBLIC_KEY_LEN];
    let mixed_key =
        composite_v2::delta_signing_key::<S>(&mixed_secret, &pk_a, &mut mixed_scratch).unwrap();
    let mut mixed_proof = vec![0; vrf::max_proof_len_delta::<S>()];
    let mixed_len =
        vrf_v2::sign_delta_deterministic::<S>(&mixed_key, INPUT, &mut mixed_proof).unwrap();
    mixed_proof.truncate(mixed_len);
    assert!(vrf_v2::verify_delta::<S>(&pk_a, INPUT, &mixed_proof));
    assert_ne!(
        output,
        vrf_v2::make_bytes_delta::<S, [u8; 32]>(&pk_a, INPUT, &mixed_proof, OUTPUT_CONTEXT)
            .unwrap()
    );
    assert!(!vrf_v2::verify_delta::<S>(
        &pk_a,
        b"different input",
        &mixed_proof
    ));
    let commitment = public_key_commitment_v2(S::LABEL, &pk_a);
    let input = vrf_v2::bound_input(S::LABEL, &commitment, INPUT);
    let binding =
        vrf::binding_message(vrf_v2::VRF_DOMAIN_V2, &input, &proof[..vrf::PRE_OUTPUT_LEN]);
    let binding_offset = vrf::header_len::<S::Classical>() + 1;
    <S::Pq as PqScheme>::sign_deterministic(
        &sk_b[classical_sk_len..],
        &binding,
        b"",
        &mut proof[binding_offset..],
    )
    .unwrap();
    assert!(bool::from(<S::Pq as PqScheme>::verify(
        &pk_b[classical_pk_len..],
        &binding,
        &proof[binding_offset..]
    )));
    assert!(!vrf_v2::verify_delta::<S>(&pk_a, INPUT, &proof));
    assert!(vrf_v2::make_bytes_delta::<S, [u8; 32]>(&pk_a, INPUT, &proof, OUTPUT_CONTEXT).is_err());
}

#[test]
fn fixed_vrf_binds_the_complete_identity() {
    fixed::<EdMl44>();
    fixed::<SrMl44>();
}

#[test]
fn delta_vrf_binds_the_complete_identity() {
    delta::<EdFn512>();
    delta::<SrFn512>();
}
