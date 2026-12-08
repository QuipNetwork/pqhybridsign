// SPDX-License-Identifier: AGPL-3.0-or-later
//! One Python exception type per [`pqhybridsign_abi::AbiError`] variant, all
//! deriving from a common [`PqHybridSignError`] base so a caller can catch
//! broadly or narrowly.
//!
//! A single catch-all exception would force every caller to inspect a
//! string or code to tell a bad-length input from an exhausted stateful
//! key, which is exactly the branch-on-an-opaque-value pattern Python
//! exceptions exist to avoid.

use pqhybridsign_abi::AbiError;
use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;

create_exception!(
    _pqhybridsign,
    PqHybridSignError,
    PyException,
    "Base class for every exception this module raises."
);

macro_rules! sub_exception {
    ($name:ident, $doc:literal) => {
        create_exception!(_pqhybridsign, $name, PqHybridSignError, $doc);
    };
}

sub_exception!(BadLengthError, "A byte string had the wrong length.");
sub_exception!(
    ContextTooLongError,
    "The application context exceeded 255 bytes."
);
sub_exception!(
    OutputBufferTooSmallError,
    "An internal output buffer was too small for this signature."
);
sub_exception!(
    BadPathSelectorError,
    "A path-selected signature (ED_SH/SR_SH) carried an unknown selector."
);
sub_exception!(
    LeafCountOutOfRangeError,
    "A stateful signature's declared leaf count was out of range."
);
sub_exception!(
    TrailingBytesError,
    "Bytes remained past the length an encoding implied."
);
sub_exception!(
    ComponentFailureError,
    "A component algorithm (the classical or post-quantum primitive) failed."
);
sub_exception!(
    EntropyFailureError,
    "The operating system's random source reported an error during a hedged signature or VRF \
     proof. Transient, unlike ComponentFailureError: no leaf and no budget unit was spent, so \
     the same call is safe to retry."
);
sub_exception!(
    BadRotationKindError,
    "A rotation payload carried an unknown rotation kind."
);
sub_exception!(
    DeltaLengthOutOfRangeError,
    "A delta-encoded (ED_FN_512/SR_FN_512) signature's length was out of range."
);
sub_exception!(
    LeavesExhaustedError,
    "The key's one-time leaf budget is spent; rotate the key."
);
sub_exception!(
    GrindAbortError,
    "The signature-randomizer grind bound was reached for this key and message."
);
sub_exception!(
    JournalFailedError,
    "The leaf journal could not durably commit; nothing was spent."
);
sub_exception!(SigningFailedError, "Signing failed.");
sub_exception!(
    InvalidSuiteError,
    "The suite code or name is not one of the six suites."
);
sub_exception!(
    WrongEntryPointForSuiteError,
    "This entry point does not accept this suite."
);
sub_exception!(
    CountersDivergedError,
    "The key counter and the leaf journal diverged; this key can sign no more, rotate it. \
     Repairing the counters by hand reissues a spent leaf, which destroys the key's security."
);
sub_exception!(
    JournalKeyMismatchError,
    "This leaf journal does not belong to this key: it has never been bound to any key, \
     or it is bound to a different one. Nothing was spent and the key is intact -- unlike \
     CountersDivergedError, this is not a reason to rotate. Reopen the durable journal that \
     belongs to this key, or, if there genuinely is none, bind one explicitly with \
     adopt_key()."
);
sub_exception!(
    StatelessBudgetExhaustedError,
    "The few-time stateless budget for this key's stateless material is spent. Nothing was \
     spent on the refused attempt. This is not the stateful path's leaf budget \
     (LeavesExhaustedError) and it is not a quota to raise: exceeding it degrades the \
     security assumption of the underlying few-time scheme. It clears only when a rotation \
     actually changes the stateless key material."
);
sub_exception!(
    BudgetStoreFailedError,
    "The stateless budget store could not read or durably record the spend, so no signature was \
     released. Nothing was recorded, so the same unit of budget is still available once the \
     storage fault is repaired."
);
sub_exception!(
    StatefulKeyNotCloneableError,
    "A stateful (ED_SH/SR_SH) secret key cannot be copied, deep-copied or pickled: \
     doing so would let the same one-time leaf be spent twice."
);
sub_exception!(
    InvalidMnemonicError,
    "The recovery phrase is not a valid English BIP39 mnemonic: a wrong word count, an \
     unknown word, or a bad checksum. The three are not distinguished, because telling an \
     attacker which part of a guessed mnemonic was wrong narrows the search."
);
sub_exception!(
    HdIndexOutOfRangeError,
    "A QUIP HD or BIP-44 account or index was 2**31 or more. Every level is hardened, so a \
     level names the child before the 2**31 offset."
);
sub_exception!(
    InvalidDerivationPathError,
    "A Substrate derivation path was not hard junctions only: a soft (/) junction, a /// \
     password, an empty or 0x junction, or a number above 2**64 - 1."
);
sub_exception!(
    InvalidProofError,
    "The hybrid VRF proof did not verify under the public key and input it was presented \
     with, so no output bytes were derived. One exception for both halves: which of the \
     classical proof or the post-quantum binding failed is not reported."
);

/// Translate an [`AbiError`] into the matching Python exception.
pub(crate) fn to_py_err(e: AbiError) -> PyErr {
    let msg = e.to_string();
    match e {
        AbiError::BadLength => BadLengthError::new_err(msg),
        AbiError::ContextTooLong => ContextTooLongError::new_err(msg),
        AbiError::OutputBufferTooSmall => OutputBufferTooSmallError::new_err(msg),
        AbiError::BadPathSelector => BadPathSelectorError::new_err(msg),
        AbiError::LeafCountOutOfRange => LeafCountOutOfRangeError::new_err(msg),
        AbiError::TrailingBytes => TrailingBytesError::new_err(msg),
        AbiError::BadRotationKind => BadRotationKindError::new_err(msg),
        AbiError::DeltaLengthOutOfRange => DeltaLengthOutOfRangeError::new_err(msg),
        AbiError::LeavesExhausted => LeavesExhaustedError::new_err(msg),
        AbiError::GrindAbort => GrindAbortError::new_err(msg),
        AbiError::JournalFailed => JournalFailedError::new_err(msg),
        AbiError::SigningFailed => SigningFailedError::new_err(msg),
        AbiError::InvalidSuite => InvalidSuiteError::new_err(msg),
        AbiError::WrongEntryPointForSuite => WrongEntryPointForSuiteError::new_err(msg),
        AbiError::CountersDiverged => CountersDivergedError::new_err(msg),
        AbiError::JournalKeyMismatch => JournalKeyMismatchError::new_err(msg),
        AbiError::StatelessBudgetExhausted => StatelessBudgetExhaustedError::new_err(msg),
        AbiError::BudgetStoreFailed => BudgetStoreFailedError::new_err(msg),
        AbiError::InvalidMnemonic => InvalidMnemonicError::new_err(msg),
        AbiError::InvalidProof => InvalidProofError::new_err(msg),
        AbiError::HdIndexOutOfRange => HdIndexOutOfRangeError::new_err(msg),
        AbiError::InvalidDerivationPath => InvalidDerivationPathError::new_err(msg),
        AbiError::ComponentFailure => ComponentFailureError::new_err(msg),
        AbiError::EntropyFailure => EntropyFailureError::new_err(msg),
        // `AbiError` is `#[non_exhaustive]`, so this arm is required by the
        // compiler even though every variant that exists today now has its
        // own arm above: it is what a variant added to the enum after this
        // crate was written falls into, without this match failing to
        // compile against the newer `pqhybridsign-abi`.
        _ => ComponentFailureError::new_err(msg),
    }
}

pub(crate) fn register(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("PqHybridSignError", py.get_type::<PqHybridSignError>())?;
    m.add("BadLengthError", py.get_type::<BadLengthError>())?;
    m.add("ContextTooLongError", py.get_type::<ContextTooLongError>())?;
    m.add(
        "OutputBufferTooSmallError",
        py.get_type::<OutputBufferTooSmallError>(),
    )?;
    m.add(
        "BadPathSelectorError",
        py.get_type::<BadPathSelectorError>(),
    )?;
    m.add(
        "LeafCountOutOfRangeError",
        py.get_type::<LeafCountOutOfRangeError>(),
    )?;
    m.add("TrailingBytesError", py.get_type::<TrailingBytesError>())?;
    m.add(
        "ComponentFailureError",
        py.get_type::<ComponentFailureError>(),
    )?;
    m.add("EntropyFailureError", py.get_type::<EntropyFailureError>())?;
    m.add(
        "BadRotationKindError",
        py.get_type::<BadRotationKindError>(),
    )?;
    m.add(
        "DeltaLengthOutOfRangeError",
        py.get_type::<DeltaLengthOutOfRangeError>(),
    )?;
    m.add(
        "LeavesExhaustedError",
        py.get_type::<LeavesExhaustedError>(),
    )?;
    m.add("GrindAbortError", py.get_type::<GrindAbortError>())?;
    m.add("JournalFailedError", py.get_type::<JournalFailedError>())?;
    m.add("SigningFailedError", py.get_type::<SigningFailedError>())?;
    m.add("InvalidSuiteError", py.get_type::<InvalidSuiteError>())?;
    m.add(
        "WrongEntryPointForSuiteError",
        py.get_type::<WrongEntryPointForSuiteError>(),
    )?;
    m.add(
        "CountersDivergedError",
        py.get_type::<CountersDivergedError>(),
    )?;
    m.add(
        "JournalKeyMismatchError",
        py.get_type::<JournalKeyMismatchError>(),
    )?;
    m.add(
        "StatelessBudgetExhaustedError",
        py.get_type::<StatelessBudgetExhaustedError>(),
    )?;
    m.add(
        "BudgetStoreFailedError",
        py.get_type::<BudgetStoreFailedError>(),
    )?;
    m.add(
        "StatefulKeyNotCloneableError",
        py.get_type::<StatefulKeyNotCloneableError>(),
    )?;
    m.add(
        "InvalidMnemonicError",
        py.get_type::<InvalidMnemonicError>(),
    )?;
    m.add("InvalidProofError", py.get_type::<InvalidProofError>())?;
    m.add(
        "HdIndexOutOfRangeError",
        py.get_type::<HdIndexOutOfRangeError>(),
    )?;
    m.add(
        "InvalidDerivationPathError",
        py.get_type::<InvalidDerivationPathError>(),
    )?;
    Ok(())
}
