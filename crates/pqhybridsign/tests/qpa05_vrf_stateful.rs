// SPDX-License-Identifier: AGPL-3.0-or-later
//! QPA-05 stateful-suite VRF identity binding and budget accounting.
#![cfg(all(feature = "vrf", feature = "profile-256s"))]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use pqhybridsign::{
    budget::{BudgetKey, StatelessBudgetStore},
    component::{
        ClassicalScheme, PqStatefulScheme, PublicKeyFromSecret, StatefulVerifyKeyFromSecret,
    },
    error::Error,
    message::public_key_commitment_v2,
    shrincs::{EdSh, SrSh},
    stateful_composite::{self, CommittedVerifyKey, PublicKey, SecretKey},
    suite::StatefulSuite,
    vrf::{self, ClassicalVrf, DedicatedVrfKey},
    vrf_v2,
};
use pqhybridsign_test_support::MemoryBudget;

const INPUT: &[u8] = b"qpa-05 stateful VRF";
const CONTEXT: &[u8] = b"output";

#[derive(Default)]
struct ReadFailure {
    record_attempted: bool,
}
impl StatelessBudgetStore for ReadFailure {
    type Error = ();
    fn consumed(&self, _: &BudgetKey) -> Result<Option<u64>, Self::Error> {
        Err(())
    }
    fn record(&mut self, _: &BudgetKey, _: u64) -> Result<(), Self::Error> {
        self.record_attempted = true;
        Err(())
    }
}

fn exercise<S: StatefulSuite>()
where
    S::Classical: ClassicalVrf + PublicKeyFromSecret,
    S::Pq: StatefulVerifyKeyFromSecret + CommittedVerifyKey,
{
    let (sk_a, pk_a) = stateful_composite::keygen::<S>(&[1; 32], 2).unwrap();
    let (sk_b, pk_b) = stateful_composite::keygen::<S>(&[2; 32], 2).unwrap();
    let blob_a = sk_a.export().unwrap();
    let blob_b = sk_b.export().unwrap();
    let csk_len = <S::Classical as ClassicalScheme>::SECRET_KEY_LEN;
    let psk_len = <S::Pq as PqStatefulScheme>::SECRET_KEY_LEN;
    let attacker_pq =
        <S::Pq as PqStatefulScheme>::import_secret_key(&blob_b[csk_len..csk_len + psk_len])
            .unwrap();
    let key_a = DedicatedVrfKey::adopt_unchecked(sk_a);
    let mut budget = MemoryBudget::new();
    let mut v1 = vec![0; vrf::proof_len_stateless::<S>()];
    let mut v2 = vec![0; v1.len()];
    vrf::sign_stateless::<S>(&key_a, &mut budget, INPUT, &mut rand_core::OsRng, &mut v1).unwrap();
    vrf_v2::sign_stateless::<S>(&key_a, &mut budget, INPUT, &mut rand_core::OsRng, &mut v2)
        .unwrap();
    assert_eq!(budget.total(), 2);
    assert!(vrf::verify_stateless::<S>(pk_a.as_ref(), INPUT, &v1));
    assert!(vrf_v2::verify_stateless::<S>(pk_a.as_ref(), INPUT, &v2));
    assert!(!vrf::verify_stateless::<S>(pk_a.as_ref(), INPUT, &v2));
    assert!(!vrf_v2::verify_stateless::<S>(pk_a.as_ref(), INPUT, &v1));
    assert!(!vrf_v2::verify_stateless::<S>(pk_a.as_ref(), b"other", &v2));
    let output =
        vrf_v2::make_bytes_stateless::<S, [u8; 32]>(pk_a.as_ref(), INPUT, &v2, CONTEXT).unwrap();
    let mut again = vec![0; v2.len()];
    vrf_v2::sign_stateless::<S>(
        &key_a,
        &mut budget,
        INPUT,
        &mut rand_core::OsRng,
        &mut again,
    )
    .unwrap();
    assert_eq!(
        output,
        vrf_v2::make_bytes_stateless::<S, [u8; 32]>(pk_a.as_ref(), INPUT, &again, CONTEXT).unwrap()
    );
    assert_eq!(budget.total(), 3);

    let classical_pk_len = <S::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
    let mut mixed = pk_a.as_ref().to_vec();
    mixed[classical_pk_len..].copy_from_slice(pk_b.pq_verify_key());
    let header = vrf::header_len::<S::Classical>();
    let commitment = public_key_commitment_v2(S::LABEL, &mixed);
    let input = vrf_v2::bound_input(S::LABEL, &commitment, INPUT);
    let binding = vrf::binding_message(vrf_v2::VRF_DOMAIN_V2, &input, &v2[..vrf::PRE_OUTPUT_LEN]);
    <S::Pq as PqStatefulScheme>::sign_stateless(&attacker_pq, &binding, &mut v2[header..]).unwrap();
    assert!(bool::from(<S::Pq as PqStatefulScheme>::verify_stateless(
        pk_b.pq_verify_key(),
        &binding,
        &v2[header..]
    )));
    assert!(!vrf_v2::verify_stateless::<S>(&mixed, INPUT, &v2));
    assert!(vrf_v2::make_bytes_stateless::<S, [u8; 32]>(&mixed, INPUT, &v2, CONTEXT).is_err());

    // V1 permits the same attacker to rebind the observed classical proof.
    let binding = vrf::binding_message(S::LABEL, INPUT, &v1[..vrf::PRE_OUTPUT_LEN]);
    <S::Pq as PqStatefulScheme>::sign_stateless(&attacker_pq, &binding, &mut v1[header..]).unwrap();
    assert!(vrf::verify_stateless::<S>(&mixed, INPUT, &v1));

    // A cached key substituted on import is rejected before producing output
    // or touching the budget. The verify bundle must match the secret.
    let mut bad_blob = blob_a;
    let vk_start = bad_blob.len() - pk_b.pq_verify_key().len();
    bad_blob[vk_start..].copy_from_slice(pk_b.pq_verify_key());
    let bad_key = DedicatedVrfKey::adopt_unchecked(SecretKey::<S>::import(&bad_blob).unwrap());
    let mut untouched = vec![0x55; v2.len()];
    let mut unused_budget = MemoryBudget::new();
    assert!(vrf_v2::sign_stateless::<S>(
        &bad_key,
        &mut unused_budget,
        INPUT,
        &mut rand_core::OsRng,
        &mut untouched
    )
    .is_err());
    assert_eq!(unused_budget.total(), 0);
    assert!(untouched.iter().all(|&b| b == 0x55));
    let mut read_failure = ReadFailure::default();
    assert_eq!(
        vrf_v2::sign_stateless::<S>(
            &key_a,
            &mut read_failure,
            INPUT,
            &mut rand_core::OsRng,
            &mut untouched
        ),
        Err(Error::BudgetStoreFailed)
    );
    assert!(!read_failure.record_attempted);
    assert_eq!(
        vrf_v2::sign_stateless::<S>(
            &key_a,
            &mut MemoryBudget::failing(),
            INPUT,
            &mut rand_core::OsRng,
            &mut untouched
        ),
        Err(Error::BudgetStoreFailed)
    );
    assert_eq!(
        vrf_v2::sign_stateless::<S>(
            &key_a,
            &mut MemoryBudget::exhausted(),
            INPUT,
            &mut rand_core::OsRng,
            &mut untouched
        ),
        Err(Error::StatelessBudgetExhausted)
    );
    let material = S::Pq::stateless_key_material(pk_a.pq_verify_key()).unwrap();
    assert_eq!(
        budget
            .consumed(&BudgetKey::from_material(material))
            .unwrap(),
        Some(3)
    );

    // Reconstructed verify form must be authenticated against stored data.
    let stored = pk_a.stored_form().unwrap();
    assert!(
        PublicKey::<S>::from_stored_commitment_and_bundle(&stored, pk_b.pq_verify_key()).is_err()
    );
}

#[test]
fn ed_sh_vrf_binds_identity_and_shares_budget() {
    exercise::<EdSh>();
}

#[test]
fn sr_sh_vrf_binds_identity_and_shares_budget() {
    exercise::<SrSh>();
}
