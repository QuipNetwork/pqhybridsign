// SPDX-License-Identifier: AGPL-3.0-or-later
//! Stateful and stateless signatures bind the complete composite identity.
#![cfg(feature = "profile-256s")]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use pqhybridsign::{
    budget::{BudgetKey, StatelessBudgetStore},
    component::{ClassicalScheme, PqStatefulScheme},
    encoding_path::{self, PathBody, PathProfile, PathSelectedSig, AUTH_PATH_NODE_LEN},
    message,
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

/// The transcript a verifier builds for `public`, which an attacker who
/// holds one component secret signs for a spliced key.
fn transcript<S: StatefulSuite>(public: &[u8]) -> Vec<u8> {
    let commitment = message::public_key_commitment(S::LABEL, public);
    message::m_prime(S::LABEL, &commitment, b"context", b"message").unwrap()
}

/// `owner`'s classical key followed by `other`'s post-quantum verify key.
fn splice<S: StatefulSuite>(owner: &PublicKey<S>, other: &PublicKey<S>) -> PublicKey<S> {
    let mut spliced = owner.classical().to_vec();
    spliced.extend_from_slice(other.pq_verify_key());
    PublicKey::<S>::from_bytes(&spliced).unwrap()
}

/// Wire-encode `classical` with a post-quantum `body` for suite `S`.
fn encode<S: StatefulSuite>(classical: &[u8], body: PathBody<'_>) -> Vec<u8> {
    let profile = PathProfile {
        fixed_stateful_len: <S::Pq as PqStatefulScheme>::FIXED_STATEFUL_SIG_LEN,
        stateless_len: <S::Pq as PqStatefulScheme>::STATELESS_SIG_LEN,
    };
    let sig = PathSelectedSig {
        classical: classical.try_into().unwrap(),
        body,
    };
    encoding_path::encode_path_selected(&sig, &profile).unwrap()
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
{
    let (mut sk_a, pk_a) = stateful_composite::keygen::<S>(&[1; 32], 4).unwrap();
    let (mut sk_b, pk_b) = stateful_composite::keygen::<S>(&[2; 32], 4).unwrap();
    assert_eq!(sk_a.validated_public_key().unwrap().as_ref(), pk_a.as_ref());
    let mut journal_a = Journal::default();
    let mut journal_b = Journal::default();
    adopt_key(&mut journal_a, sk_a.key_identity()).unwrap();
    adopt_key(&mut journal_b, sk_b.key_identity()).unwrap();

    let sig_a = S::sign_stateful(&mut sk_a, &mut journal_a, b"message", b"context").unwrap();
    let sig_b = S::sign_stateful(&mut sk_b, &mut journal_b, b"message", b"context").unwrap();
    assert_eq!(journal_a.next, 1);
    assert_eq!(journal_b.next, 1);
    assert!(S::verify_stateful(&pk_a, b"message", b"context", &sig_a));
    assert!(S::verify_stateful(&pk_b, b"message", b"context", &sig_b));
    assert!(!S::verify_stateless(&pk_a, b"message", b"context", &sig_a));
    assert!(!S::verify_stateful(&pk_a, b"changed", b"context", &sig_a));

    let classical_len = <S::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
    let signature_len = <S::Classical as ClassicalScheme>::SIGNATURE_LEN;
    let mut mixed_key = pk_a.as_ref().to_vec();
    mixed_key[classical_len..].copy_from_slice(&pk_b.as_ref()[classical_len..]);
    let mixed_key = PublicKey::<S>::from_bytes(&mixed_key).unwrap();
    // Two honest halves from two keys do not verify under the mixed key.
    let mut mixed_sig = sig_a[..signature_len].to_vec();
    mixed_sig.extend_from_slice(&sig_b[signature_len..]);
    assert!(!S::verify_stateful(
        &mixed_key, b"message", b"context", &mixed_sig
    ));

    // The attacker holds B's secret and re-signs B's half over the
    // transcript of the spliced key. A's half is A's honest signature.
    // The attacker owns the post-quantum half first, then the classical half.
    let blob_b = sk_b.export().unwrap();
    let classical_sk_len = <S::Classical as ClassicalScheme>::SECRET_KEY_LEN;
    let pq_sk_len = <S::Pq as PqStatefulScheme>::SECRET_KEY_LEN;
    let classical_sk_b = &blob_b[..classical_sk_len];
    let mut pq_sk_b = <S::Pq as PqStatefulScheme>::import_secret_key(
        &blob_b[classical_sk_len..classical_sk_len + pq_sk_len],
    )
    .unwrap();
    let pq_owned = splice(&pk_a, &pk_b);
    let pq_owned_transcript = transcript::<S>(pq_owned.as_ref());
    let classical_owned = splice(&pk_b, &pk_a);
    let classical_owned_transcript = transcript::<S>(classical_owned.as_ref());

    let mut flat = vec![0; <S::Pq as PqStatefulScheme>::max_stateful_sig_len(4)];
    let written = <S::Pq as PqStatefulScheme>::sign_stateful(
        &mut pq_sk_b,
        pk_b.pq_verify_key(),
        &pq_owned_transcript,
        &mut flat,
    )
    .unwrap();
    flat.truncate(written);
    assert!(bool::from(<S::Pq as PqStatefulScheme>::verify_stateful(
        pk_b.pq_verify_key(),
        &pq_owned_transcript,
        &flat
    )));
    let leaf_count =
        (flat.len() - <S::Pq as PqStatefulScheme>::FIXED_STATEFUL_SIG_LEN) / AUTH_PATH_NODE_LEN;
    let forged = encode::<S>(
        &sig_a[..signature_len],
        PathBody::Stateful {
            leaf_count: leaf_count.try_into().unwrap(),
            signature: &flat,
        },
    );
    assert!(!S::verify_stateful(
        &pq_owned, b"message", b"context", &forged
    ));

    let mut forged = sig_a.clone();
    <S::Classical as ClassicalScheme>::sign_deterministic(
        classical_sk_b,
        &classical_owned_transcript,
        b"nonce",
        S::LABEL,
        &mut forged[..signature_len],
    )
    .unwrap();
    assert!(bool::from(<S::Classical as ClassicalScheme>::verify(
        classical_owned.classical(),
        &classical_owned_transcript,
        S::LABEL,
        &forged[..signature_len]
    )));
    assert!(!S::verify_stateful(
        &classical_owned,
        b"message",
        b"context",
        &forged
    ));

    let mut budget_a = MemoryBudget::new();
    let mut budget_b = MemoryBudget::new();
    let new_a = S::sign_stateless(&sk_a, &mut budget_a, b"message", b"context").unwrap();
    let new_b = S::sign_stateless(&sk_b, &mut budget_b, b"message", b"context").unwrap();
    assert_eq!(budget_a.total(), 1);
    assert_eq!(budget_b.total(), 1);
    assert!(S::verify_stateless(&pk_a, b"message", b"context", &new_a));
    assert!(S::verify_stateless(&pk_b, b"message", b"context", &new_b));
    assert!(!S::verify_stateful(&pk_a, b"message", b"context", &new_a));
    mixed_sig = new_a[..signature_len].to_vec();
    mixed_sig.extend_from_slice(&new_b[signature_len..]);
    assert!(!S::verify_stateless(
        &mixed_key, b"message", b"context", &mixed_sig
    ));

    let mut pq = vec![0; <S::Pq as PqStatefulScheme>::STATELESS_SIG_LEN];
    let written =
        <S::Pq as PqStatefulScheme>::sign_stateless(&pq_sk_b, &pq_owned_transcript, &mut pq)
            .unwrap();
    pq.truncate(written);
    assert!(bool::from(<S::Pq as PqStatefulScheme>::verify_stateless(
        pk_b.pq_verify_key(),
        &pq_owned_transcript,
        &pq
    )));
    let forged = encode::<S>(
        &new_a[..signature_len],
        PathBody::Stateless { signature: &pq },
    );
    assert!(!S::verify_stateless(
        &pq_owned, b"message", b"context", &forged
    ));

    let mut forged = new_a.clone();
    <S::Classical as ClassicalScheme>::sign_deterministic(
        classical_sk_b,
        &classical_owned_transcript,
        b"nonce",
        S::LABEL,
        &mut forged[..signature_len],
    )
    .unwrap();
    assert!(!S::verify_stateless(
        &classical_owned,
        b"message",
        b"context",
        &forged
    ));

    // Import accepts a different cached verify key. Signing must detect it
    // before reaching either the leaf journal or the stateless budget. The
    // journal is bound to this key and in step with its leaf counter, so the
    // key check is the only thing that can refuse the stateful call.
    let mut blob = sk_a.export().unwrap();
    let vk_len = pk_b.pq_verify_key().len();
    let vk_start = blob.len() - vk_len;
    blob[vk_start..].copy_from_slice(pk_b.pq_verify_key());
    let mut inconsistent = SecretKey::<S>::import(&blob).unwrap();
    let mut unused_journal = Journal {
        key: None,
        next: inconsistent.next_leaf(),
    };
    adopt_key(&mut unused_journal, inconsistent.key_identity()).unwrap();
    let mut unused_budget = MemoryBudget::new();
    assert_eq!(
        S::sign_stateful(
            &mut inconsistent,
            &mut unused_journal,
            b"message",
            b"context"
        ),
        Err(StatefulSignError::SigningFailed)
    );
    assert_eq!(
        S::sign_stateless(&inconsistent, &mut unused_budget, b"message", b"context"),
        Err(StatefulSignError::SigningFailed)
    );
    assert_eq!(unused_journal.next, inconsistent.next_leaf());
    assert_eq!(unused_budget.total(), 0);

    let mut failed_read = ReadFailure::default();
    assert_eq!(
        S::sign_stateless(&sk_a, &mut failed_read, b"message", b"context"),
        Err(StatefulSignError::BudgetStoreFailed)
    );
    assert!(!failed_read.recorded);
    assert_eq!(journal_a.next, 1);
}

#[test]
fn stateful_suites_bind_the_composite_identity() {
    exercise::<EdSh>();
    exercise::<SrSh>();
}
