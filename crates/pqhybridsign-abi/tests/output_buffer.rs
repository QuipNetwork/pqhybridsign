// SPDX-License-Identifier: AGPL-3.0-or-later
//! After any error from a signing or proving call, the caller's output
//! buffer holds zeros.
//!
//! Every error here but the oversized message is one this crate raises
//! before the core library is reached, or on a path where the core never
//! sees the buffer. The core has its own tests for the errors it raises
//! itself.
#![allow(clippy::unwrap_used, clippy::panic)]

use pqhybridsign::{
    shrincs::SrSh,
    stateful::{StatefulHybridSignatureScheme, StatefulSignError},
    stateful_composite::SecretKey,
};
use pqhybridsign_abi::{
    self as abi, AbiError, BudgetKey, KeyIdentity, LeafJournal, StatelessBudgetStore, Suite,
};
use pqhybridsign_test_support::MemoryBudget;
use rand_core::OsRng;

/// What an earlier call left behind. A real caller's buffer holds an old
/// signature; any nonzero fill shows the same thing.
const STALE: u8 = 0xa5;

/// A buffer with room past the signature, so the check also covers the
/// bytes a successful call would not write.
fn stale_buffer(len: usize) -> Vec<u8> {
    vec![STALE; len + 32]
}

fn assert_zeroed(buffer: &[u8], case: &str) {
    assert!(buffer.iter().all(|byte| *byte == 0), "{case}");
}

fn lattice_key(suite: Suite) -> Vec<u8> {
    let mut secret = vec![0; abi::secret_key_len(suite)];
    let mut public = vec![0; abi::public_key_len(suite)];
    abi::keygen_from_seed(suite, &[37; 32], &mut secret, &mut public).unwrap();
    secret
}

#[derive(Default)]
struct MemoryJournal {
    next: u32,
    bound: Option<KeyIdentity>,
}

impl LeafJournal for MemoryJournal {
    type Error = core::convert::Infallible;

    fn commit(&mut self, leaf: u32) -> Result<(), Self::Error> {
        self.next = leaf + 1;
        Ok(())
    }
    fn next_leaf(&self) -> u32 {
        self.next
    }
    fn bound_key(&self) -> Option<KeyIdentity> {
        self.bound
    }
    fn bind_key(&mut self, identity: KeyIdentity) -> Result<(), Self::Error> {
        self.bound = Some(identity);
        Ok(())
    }
}

/// A budget store that panics when asked to record a spend.
struct PanickingBudget;

impl StatelessBudgetStore for PanickingBudget {
    type Error = core::convert::Infallible;

    fn consumed(&self, _: &BudgetKey) -> Result<Option<u64>, Self::Error> {
        Ok(None)
    }
    fn record(&mut self, _: &BudgetKey, _: u64) -> Result<(), Self::Error> {
        panic!("the budget store panicked")
    }
}

#[test]
fn a_rejected_lattice_call_leaves_a_zeroed_buffer() {
    let suite = Suite::SrMl44;
    let secret = lattice_key(suite);
    let short_secret = &secret[..secret.len() - 1];
    let signature_len = abi::signature_len(suite);
    let proof_len = abi::vrf_proof_len(suite).unwrap();

    // Each row is refused before a component signs: a stateful suite on a
    // lattice entry point, then a secret key that does not import.
    for (case, suite, secret) in [
        ("wrong entry point", Suite::EdSh, secret.as_slice()),
        ("short secret key", suite, short_secret),
    ] {
        let mut out = stale_buffer(signature_len);
        abi::sign(suite, secret, b"m", b"c", &mut OsRng, &mut out).unwrap_err();
        assert_zeroed(&out, &format!("sign, {case}"));

        let mut out = stale_buffer(signature_len);
        abi::sign_deterministic(suite, secret, b"m", b"c", b"n", &mut out).unwrap_err();
        assert_zeroed(&out, &format!("sign_deterministic, {case}"));

        let mut out = stale_buffer(proof_len);
        abi::vrf_prove(suite, secret, b"in", &mut OsRng, &mut out).unwrap_err();
        assert_zeroed(&out, &format!("vrf_prove, {case}"));

        let mut out = stale_buffer(proof_len);
        abi::vrf_prove_deterministic(suite, secret, b"in", &mut out).unwrap_err();
        assert_zeroed(&out, &format!("vrf_prove_deterministic, {case}"));
    }
}

#[test]
fn a_refused_stateful_call_leaves_a_zeroed_buffer_and_spends_nothing() {
    let suite = Suite::EdSh;
    let mut secret = vec![0; abi::secret_key_len(suite)];
    let mut public = vec![0; abi::public_key_len(suite)];
    abi::keygen_stateful_from_seed(suite, &[7; 32], 4, &mut secret, &mut public).unwrap();
    let signature_len = abi::signature_len(suite);

    // A journal that was never bound to this key refuses before any leaf is
    // committed.
    let mut unbound = MemoryJournal::default();
    let mut secret_out = vec![0; secret.len()];
    let mut out = stale_buffer(signature_len);
    assert_eq!(
        abi::sign_stateful(
            suite,
            &secret,
            &mut unbound,
            b"m",
            b"c",
            &mut secret_out,
            &mut out
        ),
        Err(AbiError::JournalKeyMismatch)
    );
    assert_zeroed(&out, "sign_stateful, unbound journal");
    assert_eq!(unbound.next, 0);

    let mut out = stale_buffer(signature_len);
    assert_eq!(
        abi::sign_stateful(
            Suite::EdMl44,
            &secret,
            &mut unbound,
            b"m",
            b"c",
            &mut secret_out,
            &mut out
        ),
        Err(AbiError::WrongEntryPointForSuite)
    );
    assert_zeroed(&out, "sign_stateful, wrong entry point");

    let mut handle = abi::StatefulKeyHandle::open(suite, &secret).unwrap();
    let mut out = stale_buffer(signature_len);
    assert_eq!(
        abi::sign_stateful_with_handle(&mut handle, &mut unbound, b"m", b"c", &mut out),
        Err(AbiError::JournalKeyMismatch)
    );
    assert_zeroed(&out, "sign_stateful_with_handle, unbound journal");
    assert_eq!(unbound.next, 0);

    // A budget store that cannot record the spend refuses the stateless
    // path, through the key blob and through the handle.
    let mut failing = MemoryBudget::failing();
    let mut out = stale_buffer(signature_len);
    assert_eq!(
        abi::sign_stateless(suite, &secret, &mut failing, b"m", b"c", &mut out),
        Err(AbiError::BudgetStoreFailed)
    );
    assert_zeroed(&out, "sign_stateless, failing store");

    let mut out = stale_buffer(signature_len);
    assert_eq!(
        abi::sign_stateless_with_handle(&handle, &mut failing, b"m", b"c", &mut out),
        Err(AbiError::BudgetStoreFailed)
    );
    assert_zeroed(&out, "sign_stateless_with_handle, failing store");
    assert_eq!(failing.total(), 0);

    // A buffer too short for the signature is rejected before spending any
    // stateless budget unit or one-time leaf, and the buffer still comes back
    // zeroed.
    let mut budget = MemoryBudget::new();
    let mut out = vec![STALE; 16];
    assert_eq!(
        abi::sign_stateless(suite, &secret, &mut budget, b"m", b"c", &mut out),
        Err(AbiError::OutputBufferTooSmall)
    );
    assert_zeroed(&out, "sign_stateless, short buffer");
    assert_eq!(
        budget.total(),
        0,
        "short sig_out must spend zero stateless budget units"
    );

    let mut out = vec![STALE; 16];
    assert_eq!(
        abi::sign_stateless_with_handle(&handle, &mut budget, b"m", b"c", &mut out),
        Err(AbiError::OutputBufferTooSmall)
    );
    assert_zeroed(&out, "sign_stateless_with_handle, short buffer");
    assert_eq!(
        budget.total(),
        0,
        "short sig_out on handle must spend zero stateless budget units"
    );

    let mut adopted = MemoryJournal::default();
    abi::adopt_key(&mut adopted, abi::key_identity(suite, &public).unwrap()).unwrap();
    let mut sk_out = vec![0; secret.len()];
    let mut out = vec![STALE; 16];
    assert_eq!(
        abi::sign_stateful(
            suite,
            &secret,
            &mut adopted,
            b"m",
            b"c",
            &mut sk_out,
            &mut out
        ),
        Err(AbiError::OutputBufferTooSmall)
    );
    assert_zeroed(&out, "sign_stateful, short buffer");
    assert_eq!(
        adopted.next, 0,
        "short sig_out must spend zero one-time leaves"
    );

    let mut out = vec![STALE; 16];
    assert_eq!(
        abi::sign_stateful_with_handle(&mut handle, &mut adopted, b"m", b"c", &mut out),
        Err(AbiError::OutputBufferTooSmall)
    );
    assert_zeroed(&out, "sign_stateful_with_handle, short buffer");
    assert_eq!(
        adopted.next, 0,
        "short sig_out on handle must spend zero one-time leaves"
    );

    // A panic in the caller's store takes the same path as an error. A
    // binding that catches it must not find the earlier signature.
    let mut out = stale_buffer(signature_len);
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        abi::sign_stateless(suite, &secret, &mut PanickingBudget, b"m", b"c", &mut out)
    }));
    assert!(unwound.is_err(), "the store must panic");
    assert_zeroed(&out, "sign_stateless, panicking store");
}

/// sr25519 frames each transcript field with a 32-bit length, so SrSh cannot
/// sign a message past `u32::MAX` bytes. The stateless path spends its
/// budget before the classical half signs, so the refusal has to come first
/// or the unit is lost with no signature to show for it.
// The message is never read, so the allocator's zero pages are never
// touched and the 4 GiB costs address space only. That holds on 64-bit Linux.
#[cfg(all(target_pointer_width = "64", target_os = "linux", not(miri)))]
#[test]
fn an_oversized_message_is_refused_before_a_leaf_or_a_budget_unit_is_spent() {
    let suite = Suite::SrSh;
    let mut secret = vec![0; abi::secret_key_len(suite)];
    let mut public = vec![0; abi::public_key_len(suite)];
    abi::keygen_stateful_from_seed(suite, &[7; 32], 4, &mut secret, &mut public).unwrap();
    let signature_len = abi::signature_len(suite);
    let message = vec![0; u32::MAX as usize + 1];

    let mut journal = MemoryJournal::default();
    abi::adopt_key(&mut journal, abi::key_identity(suite, &public).unwrap()).unwrap();
    let mut secret_out = vec![0; secret.len()];
    let mut out = stale_buffer(signature_len);
    assert_eq!(
        abi::sign_stateful(
            suite,
            &secret,
            &mut journal,
            &message,
            b"",
            &mut secret_out,
            &mut out
        ),
        Err(AbiError::BadLength)
    );
    assert_zeroed(&out, "sign_stateful, oversized message");
    assert_eq!(journal.next, 0, "a leaf was committed");

    let mut budget = MemoryBudget::new();
    let mut out = stale_buffer(signature_len);
    assert_eq!(
        abi::sign_stateless(suite, &secret, &mut budget, &message, b"", &mut out),
        Err(AbiError::BadLength)
    );
    assert_zeroed(&out, "sign_stateless, oversized message");
    assert_eq!(budget.total(), 0, "a budget unit was spent");

    // `BadLength` is what the core's own variant becomes at this boundary.
    let mut key = SecretKey::<SrSh>::import(&secret).unwrap();
    assert_eq!(
        SrSh::sign_stateful(&mut key, &mut journal, &message, b"").unwrap_err(),
        StatefulSignError::TranscriptTooLong
    );
    assert_eq!(
        SrSh::sign_stateless(&key, &mut budget, &message, b"").unwrap_err(),
        StatefulSignError::TranscriptTooLong
    );
    assert_eq!((journal.next, budget.total()), (0, 0));
}
