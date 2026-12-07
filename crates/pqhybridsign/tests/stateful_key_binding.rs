// SPDX-License-Identifier: AGPL-3.0-or-later
//! Stateful and stateless signatures bind the complete composite identity.
#![cfg(feature = "profile-256s")]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use pqhybridsign::{
    budget::{BudgetKey, StatelessBudgetStore},
    component::ClassicalScheme,
    error::Error,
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

impl Journal {
    /// A journal bound to `sk` and in step with its leaf counter.
    fn adopted<S: StatefulSuite>(sk: &SecretKey<S>) -> Self {
        let mut journal = Self {
            key: None,
            next: sk.next_leaf(),
        };
        adopt_key(&mut journal, sk.key_identity()).unwrap();
        journal
    }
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

/// `classical`'s classical key followed by `pq`'s post-quantum verify key.
fn splice<S: StatefulSuite>(classical: &PublicKey<S>, pq: &PublicKey<S>) -> PublicKey<S> {
    let mut spliced = classical.classical().to_vec();
    spliced.extend_from_slice(pq.pq_verify_key());
    PublicKey::<S>::from_bytes(&spliced).unwrap()
}

/// The key that holds `classical`'s classical secret and everything else from
/// `pq`'s exported blob: the post-quantum secret, the leaf counter and the
/// verify key. It is a consistent key for the spliced identity.
fn splice_secret<S: StatefulSuite>(classical: &[u8], pq: &[u8]) -> SecretKey<S> {
    let classical_len = <S::Classical as ClassicalScheme>::SECRET_KEY_LEN;
    let mut blob = classical[..classical_len].to_vec();
    blob.extend_from_slice(&pq[classical_len..]);
    SecretKey::<S>::import(&blob).unwrap()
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

// The splice attacker below holds B's secret and wants a signature under a
// key made of one half of A's public key and one half of B's. The library
// produces the attacker's half: a key assembled from the matching secret
// halves is a legitimate signer for the spliced key, so its signature is
// over the transcript the verifier builds for that key. The victim's half is
// A's honest signature. A commitment that covered one half of the public key
// would leave the victim's half valid in one of the two directions, and the
// forgery would verify.
fn exercise<S>()
where
    S: StatefulSuite
        + StatefulHybridSignatureScheme<
            PublicKey = PublicKey<S>,
            SecretKey = SecretKey<S>,
            Signature = Vec<u8>,
        >,
{
    let (mut sk_a, pk_a) = stateful_composite::keygen::<S>(&[1; 32], 4).unwrap();
    let (mut sk_b, pk_b) = stateful_composite::keygen::<S>(&[2; 32], 4).unwrap();
    assert_eq!(sk_a.validated_public_key().unwrap().as_ref(), pk_a.as_ref());
    let mut journal_a = Journal::adopted(&sk_a);
    let mut journal_b = Journal::adopted(&sk_b);

    let sig_a = S::sign_stateful(&mut sk_a, &mut journal_a, b"message", b"context").unwrap();
    let sig_b = S::sign_stateful(&mut sk_b, &mut journal_b, b"message", b"context").unwrap();
    assert_eq!(journal_a.next, 1);
    assert_eq!(journal_b.next, 1);
    assert!(S::verify_stateful(&pk_a, b"message", b"context", &sig_a));
    assert!(S::verify_stateful(&pk_b, b"message", b"context", &sig_b));
    assert!(!S::verify_stateless(&pk_a, b"message", b"context", &sig_a));
    assert!(!S::verify_stateful(&pk_a, b"changed", b"context", &sig_a));

    let mut budget_a = MemoryBudget::new();
    let mut budget_b = MemoryBudget::new();
    let new_a = S::sign_stateless(&sk_a, &mut budget_a, b"message", b"context").unwrap();
    let new_b = S::sign_stateless(&sk_b, &mut budget_b, b"message", b"context").unwrap();
    assert_eq!(budget_a.total(), 1);
    assert_eq!(budget_b.total(), 1);
    assert!(S::verify_stateless(&pk_a, b"message", b"context", &new_a));
    assert!(S::verify_stateless(&pk_b, b"message", b"context", &new_b));
    assert!(!S::verify_stateful(&pk_a, b"message", b"context", &new_a));

    // The classical signature opens both wire forms.
    let split = <S::Classical as ClassicalScheme>::SIGNATURE_LEN;
    let join = |classical: &[u8], pq: &[u8]| [&classical[..split], &pq[split..]].concat();
    let blob_a = sk_a.export().unwrap();
    let blob_b = sk_b.export().unwrap();

    // The attacker owns the post-quantum half of the spliced key.
    let spliced = splice(&pk_a, &pk_b);
    let mut attacker = splice_secret::<S>(&blob_a, &blob_b);
    assert_eq!(
        attacker.validated_public_key().unwrap().as_ref(),
        spliced.as_ref()
    );
    let mut journal = Journal::adopted(&attacker);
    let stateful = S::sign_stateful(&mut attacker, &mut journal, b"message", b"context").unwrap();
    let stateless =
        S::sign_stateless(&attacker, &mut MemoryBudget::new(), b"message", b"context").unwrap();
    assert!(S::verify_stateful(
        &spliced, b"message", b"context", &stateful
    ));
    assert!(S::verify_stateless(
        &spliced, b"message", b"context", &stateless
    ));
    // Two honest halves pasted together fail, and so does A's honest
    // classical half with the attacker's half.
    for pq in [&sig_b, &stateful] {
        let forged = join(&sig_a, pq);
        assert!(!S::verify_stateful(
            &spliced, b"message", b"context", &forged
        ));
    }
    for pq in [&new_b, &stateless] {
        let forged = join(&new_a, pq);
        assert!(!S::verify_stateless(
            &spliced, b"message", b"context", &forged
        ));
    }

    // The attacker owns the classical half of the spliced key.
    let spliced = splice(&pk_b, &pk_a);
    let mut attacker = splice_secret::<S>(&blob_b, &blob_a);
    let mut journal = Journal::adopted(&attacker);
    let stateful = S::sign_stateful(&mut attacker, &mut journal, b"message", b"context").unwrap();
    let stateless =
        S::sign_stateless(&attacker, &mut MemoryBudget::new(), b"message", b"context").unwrap();
    assert!(S::verify_stateful(
        &spliced, b"message", b"context", &stateful
    ));
    assert!(S::verify_stateless(
        &spliced, b"message", b"context", &stateless
    ));
    let forged = join(&stateful, &sig_a);
    assert!(!S::verify_stateful(
        &spliced, b"message", b"context", &forged
    ));
    let forged = join(&stateless, &new_a);
    assert!(!S::verify_stateless(
        &spliced, b"message", b"context", &forged
    ));

    // A blob whose cached verify key is another key's is refused when it is
    // loaded, so it never reaches a journal or a budget.
    let mut blob = blob_a.clone();
    let vk_start = blob.len() - pk_b.pq_verify_key().len();
    blob[vk_start..].copy_from_slice(pk_b.pq_verify_key());
    assert_eq!(
        SecretKey::<S>::import(&blob).err(),
        Some(Error::ComponentFailure)
    );

    let mut failed_read = ReadFailure::default();
    assert_eq!(
        S::sign_stateless(&sk_a, &mut failed_read, b"message", b"context"),
        Err(StatefulSignError::BudgetStoreFailed)
    );
    assert!(!failed_read.recorded);
}

#[test]
fn stateful_suites_bind_the_composite_identity() {
    exercise::<EdSh>();
    exercise::<SrSh>();
}
