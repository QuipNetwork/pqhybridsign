// SPDX-License-Identifier: AGPL-3.0-or-later
//! Rotation authorizations bind the whole current composite identity in v2.
#![cfg(feature = "profile-256s")]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use pqhybridsign::{
    budget::{BudgetKey, StatelessBudgetStore},
    component::{
        ClassicalScheme, PqStatefulScheme, PublicKeyFromSecret, StatefulVerifyKeyFromSecret,
    },
    error::Error,
    rotation::{self, RotationKind, RotationPayload},
    shrincs::{EdSh, SrSh},
    stateful_composite::{self, CommittedVerifyKey, SecretKey},
    suite::StatefulSuite,
};
use pqhybridsign_test_support::MemoryBudget;

fn exercise<S: StatefulSuite>()
where
    S::Classical: PublicKeyFromSecret,
    S::Pq: StatefulVerifyKeyFromSecret + CommittedVerifyKey,
{
    let (sk_a, pk_a) = stateful_composite::keygen::<S>(&[31; 32], 2).unwrap();
    let (sk_b, pk_b) = stateful_composite::keygen::<S>(&[32; 32], 2).unwrap();
    let blob_a = sk_a.export().unwrap();
    let blob_b = sk_b.export().unwrap();
    let classical_len = <S::Classical as ClassicalScheme>::SECRET_KEY_LEN;
    let mut mixed_blob = blob_a.clone();
    mixed_blob[..classical_len].copy_from_slice(&blob_b[..classical_len]);
    let mixed_sk = SecretKey::<S>::import(&mixed_blob).unwrap();
    let mixed_pk = mixed_sk.validated_public_key_v2().unwrap();
    assert_eq!(mixed_pk.classical(), pk_b.classical());
    assert_eq!(mixed_pk.pq_verify_key(), pk_a.pq_verify_key());

    let stored = pk_a.stored_form().unwrap();
    let payload = RotationPayload {
        kind: RotationKind::FullSwap,
        current_commitment: stored[stored.len() - 32..].try_into().unwrap(),
        next_commitment: [7; 32],
        next_classical_pk: pk_b.classical().try_into().unwrap(),
    };
    let ctx = b"rotation context";
    let mut budget = MemoryBudget::new();
    let mut v1 = vec![0; rotation::rotation_signature_len::<S>()];
    let mut v2_a = v1.clone();
    let mut v2_mixed = v1.clone();
    rotation::sign_rotation::<S>(&sk_a, &mut budget, ctx, &payload, &mut v1).unwrap();
    rotation::sign_rotation_v2::<S>(&sk_a, &mut budget, ctx, &payload, &mut v2_a).unwrap();
    rotation::sign_rotation_v2::<S>(&mixed_sk, &mut budget, ctx, &payload, &mut v2_mixed).unwrap();
    let material = S::Pq::stateless_key_material(pk_a.pq_verify_key()).unwrap();
    assert_eq!(
        budget
            .consumed(&BudgetKey::from_material(material))
            .unwrap(),
        Some(3)
    );
    assert!(rotation::verify_rotation::<S>(&pk_a, ctx, &payload, &v1).is_some());
    assert_eq!(
        rotation::verify_rotation_v2::<S>(&pk_a, ctx, &payload, &v2_a),
        Some(rotation::NextStoredPublicKey {
            next_classical_pk: payload.next_classical_pk,
            next_commitment: payload.next_commitment,
        })
    );
    assert!(rotation::verify_rotation_v2::<S>(&mixed_pk, ctx, &payload, &v2_mixed).is_some());
    assert!(rotation::verify_rotation::<S>(&pk_a, ctx, &payload, &v2_a).is_none());
    assert!(rotation::verify_rotation_v2::<S>(&pk_a, ctx, &payload, &v1).is_none());
    assert!(rotation::verify_rotation_v2::<S>(&pk_a, b"wrong", &payload, &v2_a).is_none());

    // V1 accepts a classical signature made for the mixed identity together
    // with the PQ signature originally issued under the other identity.
    let split = <S::Classical as ClassicalScheme>::SIGNATURE_LEN;
    let mut splice_v1 = v1.clone();
    rotation::sign_rotation_classical_half::<S>(&mixed_sk, ctx, &payload, &mut splice_v1[..split])
        .unwrap();
    assert!(rotation::verify_rotation::<S>(&mixed_pk, ctx, &payload, &splice_v1).is_some());
    let mut splice_v2 = v2_a.clone();
    splice_v2[..split].copy_from_slice(&v2_mixed[..split]);
    assert!(rotation::verify_rotation_v2::<S>(&mixed_pk, ctx, &payload, &splice_v2).is_none());
    assert!(rotation::verify_rotation_v2::<S>(&pk_a, ctx, &payload, &splice_v2).is_none());

    let mut bad_payload = payload;
    bad_payload.current_commitment[0] ^= 1;
    assert!(rotation::verify_rotation_v2::<S>(&pk_a, ctx, &bad_payload, &v2_a).is_none());
    let mut untouched = vec![0x55; v1.len()];
    assert!(
        rotation::sign_rotation_v2::<S>(&sk_a, &mut budget, ctx, &bad_payload, &mut untouched)
            .is_err()
    );
    let mut bad_blob = blob_a;
    let vk_start = bad_blob.len() - pk_b.pq_verify_key().len();
    bad_blob[vk_start..].copy_from_slice(pk_b.pq_verify_key());
    let bad_sk = SecretKey::<S>::import(&bad_blob).unwrap();
    assert!(
        rotation::sign_rotation_v2::<S>(&bad_sk, &mut budget, ctx, &payload, &mut untouched)
            .is_err()
    );
    assert_eq!(budget.total(), 3);
    assert!(untouched.iter().all(|&byte| byte == 0x55));
    assert_eq!(
        rotation::sign_rotation_v2::<S>(
            &sk_a,
            &mut MemoryBudget::failing(),
            ctx,
            &payload,
            &mut untouched
        ),
        Err(Error::BudgetStoreFailed)
    );
    assert_eq!(
        rotation::sign_rotation_v2::<S>(
            &sk_a,
            &mut MemoryBudget::exhausted(),
            ctx,
            &payload,
            &mut untouched
        ),
        Err(Error::StatelessBudgetExhausted)
    );
    assert!(untouched.iter().all(|&byte| byte == 0x55));
}

#[test]
fn ed_sh_rotation_binds_identity_and_shares_budget() {
    exercise::<EdSh>();
}

#[test]
fn sr_sh_rotation_binds_identity_and_shares_budget() {
    exercise::<SrSh>();
}
