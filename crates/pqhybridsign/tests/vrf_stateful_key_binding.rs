// SPDX-License-Identifier: AGPL-3.0-or-later
//! Stateful-suite VRF identity binding and budget accounting.
#![cfg(all(feature = "vrf", feature = "profile-256s"))]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use pqhybridsign::{
    budget::{BudgetKey, StatelessBudgetStore},
    component::{ClassicalScheme, PqStatefulScheme},
    error::Error,
    message::public_key_commitment,
    shrincs::{EdSh, SrSh},
    stateful_composite::{self, CommittedVerifyKey, PublicKey, SecretKey},
    suite::StatefulSuite,
    vrf::{self, ClassicalVrf, DedicatedVrfKey},
};
use pqhybridsign_test_support::MemoryBudget;

const INPUT: &[u8] = b"stateful VRF key binding";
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
    S::Classical: ClassicalVrf,
    S::Pq: CommittedVerifyKey,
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
    let mut proof = vec![0; vrf::proof_len_stateless::<S>()];
    vrf::sign_stateless::<S>(
        &key_a,
        &mut budget,
        INPUT,
        &mut rand_core::OsRng,
        &mut proof,
    )
    .unwrap();
    assert_eq!(budget.total(), 1);
    assert!(vrf::verify_stateless::<S>(pk_a.as_ref(), INPUT, &proof));
    assert!(!vrf::verify_stateless::<S>(pk_a.as_ref(), b"other", &proof));
    let output =
        vrf::make_bytes_stateless::<S, [u8; 32]>(pk_a.as_ref(), INPUT, &proof, CONTEXT).unwrap();
    let mut again = vec![0; proof.len()];
    vrf::sign_stateless::<S>(
        &key_a,
        &mut budget,
        INPUT,
        &mut rand_core::OsRng,
        &mut again,
    )
    .unwrap();
    assert_eq!(
        output,
        vrf::make_bytes_stateless::<S, [u8; 32]>(pk_a.as_ref(), INPUT, &again, CONTEXT).unwrap()
    );
    assert_eq!(budget.total(), 2);

    let classical_pk_len = <S::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
    let mut mixed = pk_a.as_ref().to_vec();
    mixed[classical_pk_len..].copy_from_slice(pk_b.pq_verify_key());
    let header = vrf::header_len::<S::Classical>();
    let commitment = public_key_commitment(S::LABEL, &mixed);
    let input = vrf::bound_input(S::LABEL, &commitment, INPUT);
    let binding = vrf::binding_message(vrf::VRF_DOMAIN, &input, &proof[..vrf::PRE_OUTPUT_LEN]);
    <S::Pq as PqStatefulScheme>::sign_stateless(&attacker_pq, &binding, &mut proof[header..])
        .unwrap();
    assert!(bool::from(<S::Pq as PqStatefulScheme>::verify_stateless(
        pk_b.pq_verify_key(),
        &binding,
        &proof[header..]
    )));
    assert!(!vrf::verify_stateless::<S>(&mixed, INPUT, &proof));
    assert!(vrf::make_bytes_stateless::<S, [u8; 32]>(&mixed, INPUT, &proof, CONTEXT).is_err());

    // The key that holds A's classical secret and B's post-quantum half is a
    // legitimate signer for the mixed public key. It evaluates the same
    // classical key over the same input as A, so only the key commitment in
    // the VRF input can separate the two outputs.
    let mut mixed_blob = blob_a[..csk_len].to_vec();
    mixed_blob.extend_from_slice(&blob_b[csk_len..]);
    let key_mixed = DedicatedVrfKey::adopt_unchecked(SecretKey::<S>::import(&mixed_blob).unwrap());
    let mut mixed_proof = vec![0; proof.len()];
    vrf::sign_stateless::<S>(
        &key_mixed,
        &mut MemoryBudget::new(),
        INPUT,
        &mut rand_core::OsRng,
        &mut mixed_proof,
    )
    .unwrap();
    assert!(vrf::verify_stateless::<S>(&mixed, INPUT, &mixed_proof));
    assert_ne!(
        output,
        vrf::make_bytes_stateless::<S, [u8; 32]>(&mixed, INPUT, &mixed_proof, CONTEXT).unwrap()
    );

    // A blob whose cached verify key is another key's is refused when it is
    // loaded, so it never reaches the budget.
    let mut bad_blob = blob_a;
    let vk_start = bad_blob.len() - pk_b.pq_verify_key().len();
    bad_blob[vk_start..].copy_from_slice(pk_b.pq_verify_key());
    assert_eq!(
        SecretKey::<S>::import(&bad_blob).err(),
        Some(Error::ComponentFailure)
    );

    let mut read_failure = ReadFailure::default();
    assert_eq!(
        vrf::sign_stateless::<S>(
            &key_a,
            &mut read_failure,
            INPUT,
            &mut rand_core::OsRng,
            &mut again
        ),
        Err(Error::BudgetStoreFailed)
    );
    assert!(!read_failure.record_attempted);
    let material = S::Pq::stateless_key_material(pk_a.pq_verify_key()).unwrap();
    assert_eq!(
        budget
            .consumed(&BudgetKey::from_material(material))
            .unwrap(),
        Some(2)
    );

    // Reconstructed verify form must be authenticated against stored data.
    let stored = pk_a.stored_form().unwrap();
    assert!(
        PublicKey::<S>::from_stored_commitment_and_bundle(&stored, pk_b.pq_verify_key()).is_err()
    );
}

#[test]
fn stateful_vrf_binds_the_composite_identity() {
    exercise::<EdSh>();
    exercise::<SrSh>();
}
