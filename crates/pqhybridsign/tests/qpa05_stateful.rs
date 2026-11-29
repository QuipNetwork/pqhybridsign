// SPDX-License-Identifier: AGPL-3.0-or-later
//! QPA-05 stateful and stateless path version separation and accounting.
#![cfg(feature = "profile-256s")]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use pqhybridsign::{
    budget::{BudgetKey, StatelessBudgetStore},
    component::{ClassicalScheme, PublicKeyFromSecret, StatefulVerifyKeyFromSecret},
    shrincs::{EdSh, SrSh},
    stateful::{
        adopt_key, KeyIdentity, LeafJournal, StatefulHybridSignatureScheme, StatefulSignError,
    },
    stateful_composite::{self, PublicKey, SecretKey},
    suite::StatefulSuite,
};
use pqhybridsign_test_support::MemoryBudget;

#[derive(Default)]
struct Journal {
    key: Option<KeyIdentity>,
    next: u32,
}

#[derive(Default)]
struct ReadFailure {
    recorded: bool,
}

impl StatelessBudgetStore for ReadFailure {
    type Error = ();

    fn consumed(&self, _: &BudgetKey) -> Result<Option<u64>, Self::Error> {
        Err(())
    }
    fn record(&mut self, _: &BudgetKey, _: u64) -> Result<(), Self::Error> {
        self.recorded = true;
        Ok(())
    }
}

impl LeafJournal for Journal {
    type Error = core::convert::Infallible;

    fn bound_key(&self) -> Option<KeyIdentity> {
        self.key
    }
    fn bind_key(&mut self, key: KeyIdentity) -> Result<(), Self::Error> {
        self.key = Some(key);
        Ok(())
    }
    fn next_leaf(&self) -> u32 {
        self.next
    }
    fn commit(&mut self, leaf: u32) -> Result<(), Self::Error> {
        assert_eq!(leaf, self.next);
        self.next += 1;
        Ok(())
    }
}

fn exercise<S>()
where
    S: StatefulSuite
        + StatefulHybridSignatureScheme<
            PublicKey = PublicKey<S>,
            SecretKey = SecretKey<S>,
            Signature = Vec<u8>,
        >,
    S::Classical: PublicKeyFromSecret,
    S::Pq: StatefulVerifyKeyFromSecret,
{
    let (mut sk_a, pk_a) = stateful_composite::keygen::<S>(&[1; 32], 4).unwrap();
    let (mut sk_b, pk_b) = stateful_composite::keygen::<S>(&[2; 32], 4).unwrap();
    assert_eq!(
        sk_a.validated_public_key_v2().unwrap().as_ref(),
        pk_a.as_ref()
    );
    let mut journal_a = Journal::default();
    let mut journal_b = Journal::default();
    adopt_key(&mut journal_a, sk_a.key_identity()).unwrap();
    adopt_key(&mut journal_b, sk_b.key_identity()).unwrap();

    let v1_a = S::sign_stateful(&mut sk_a, &mut journal_a, b"message", b"context").unwrap();
    let v1_b = S::sign_stateful(&mut sk_b, &mut journal_b, b"message", b"context").unwrap();
    let v2_a = sk_a
        .sign_stateful_v2(&mut journal_a, b"message", b"context")
        .unwrap();
    let v2_b = sk_b
        .sign_stateful_v2(&mut journal_b, b"message", b"context")
        .unwrap();
    assert_eq!(journal_a.next, 2);
    assert_eq!(journal_b.next, 2);
    assert!(S::verify_stateful(&pk_a, b"message", b"context", &v1_a));
    assert!(stateful_composite::verify_stateful_v2::<S>(
        &pk_a, b"message", b"context", &v2_a
    ));
    assert!(!stateful_composite::verify_stateless_v2::<S>(
        &pk_a, b"message", b"context", &v2_a
    ));
    assert!(!stateful_composite::verify_stateful_v2::<S>(
        &pk_a, b"changed", b"context", &v2_a
    ));
    assert!(!stateful_composite::verify_stateful_v2::<S>(
        &pk_a, b"message", b"context", &v1_a
    ));
    assert!(!S::verify_stateful(&pk_a, b"message", b"context", &v2_a));

    let classical_len = <S::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
    let signature_len = <S::Classical as ClassicalScheme>::SIGNATURE_LEN;
    let mut mixed_key = pk_a.as_ref().to_vec();
    mixed_key[classical_len..].copy_from_slice(&pk_b.as_ref()[classical_len..]);
    let mixed_key = PublicKey::<S>::from_bytes(&mixed_key).unwrap();
    let mut mixed_sig = v1_a[..signature_len].to_vec();
    mixed_sig.extend_from_slice(&v1_b[signature_len..]);
    assert!(S::verify_stateful(
        &mixed_key, b"message", b"context", &mixed_sig
    ));
    mixed_sig = v2_a[..signature_len].to_vec();
    mixed_sig.extend_from_slice(&v2_b[signature_len..]);
    assert!(!stateful_composite::verify_stateful_v2::<S>(
        &mixed_key, b"message", b"context", &mixed_sig
    ));

    let mut budget_a = MemoryBudget::new();
    let mut budget_b = MemoryBudget::new();
    let old_a = S::sign_stateless(&sk_a, &mut budget_a, b"message", b"context").unwrap();
    let old_b = S::sign_stateless(&sk_b, &mut budget_b, b"message", b"context").unwrap();
    let new_a = sk_a
        .sign_stateless_v2(&mut budget_a, b"message", b"context")
        .unwrap();
    let new_b = sk_b
        .sign_stateless_v2(&mut budget_b, b"message", b"context")
        .unwrap();
    assert_eq!(budget_a.total(), 2);
    assert_eq!(budget_b.total(), 2);
    assert!(stateful_composite::verify_stateless_v2::<S>(
        &pk_a, b"message", b"context", &new_a
    ));
    assert!(!stateful_composite::verify_stateful_v2::<S>(
        &pk_a, b"message", b"context", &new_a
    ));
    assert!(!stateful_composite::verify_stateless_v2::<S>(
        &pk_a, b"message", b"context", &old_a
    ));
    assert!(!S::verify_stateless(&pk_a, b"message", b"context", &new_a));
    mixed_sig = old_a[..signature_len].to_vec();
    mixed_sig.extend_from_slice(&old_b[signature_len..]);
    assert!(S::verify_stateless(
        &mixed_key, b"message", b"context", &mixed_sig
    ));
    mixed_sig = new_a[..signature_len].to_vec();
    mixed_sig.extend_from_slice(&new_b[signature_len..]);
    assert!(!stateful_composite::verify_stateless_v2::<S>(
        &mixed_key, b"message", b"context", &mixed_sig
    ));

    // Legacy imports accept a different cached verify key. V2 must detect it
    // before reaching either the leaf journal or the stateless budget.
    let mut blob = sk_a.export().unwrap();
    let vk_len = pk_b.pq_verify_key().len();
    let vk_start = blob.len() - vk_len;
    blob[vk_start..].copy_from_slice(pk_b.pq_verify_key());
    let mut inconsistent = SecretKey::<S>::import(&blob).unwrap();
    let mut unused_journal = Journal::default();
    let mut unused_budget = MemoryBudget::new();
    assert!(inconsistent
        .sign_stateful_v2(&mut unused_journal, b"message", b"context")
        .is_err());
    assert!(inconsistent
        .sign_stateless_v2(&mut unused_budget, b"message", b"context")
        .is_err());
    assert_eq!(unused_journal.next, 0);
    assert_eq!(unused_budget.total(), 0);

    let mut failed_read = ReadFailure::default();
    assert_eq!(
        sk_a.sign_stateless_v2(&mut failed_read, b"message", b"context"),
        Err(StatefulSignError::BudgetStoreFailed)
    );
    assert!(!failed_read.recorded);
    assert_eq!(journal_a.next, 2);
}

#[test]
fn ed_sh_binds_composite_identity_and_shares_counters() {
    exercise::<EdSh>();
}

#[test]
fn sr_sh_binds_composite_identity_and_shares_counters() {
    exercise::<SrSh>();
}
