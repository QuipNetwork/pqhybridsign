# QPA-04: fail closed on budget read errors

The stateless budget read distinguishes a missing entry from a read failure.
`StatelessBudgetStore::consumed` now returns `Result<Option<u64>, Error>`.
`Ok(None)` means the key has never been tracked; `Err` refuses the operation
before recording or producing the post-quantum signature. The existing
`BudgetStoreFailed` error represents both read and write failures.

For a VRF evaluation, the classical pre-output and proof are written before
the budget read. A read failure can therefore leave partial classical output
in a caller-provided `proof_out` buffer, but the post-quantum signer is not
called and no complete hybrid proof is returned. Discard the buffer on error.
The Python and JavaScript bindings return an error rather than those bytes.
The C API can leave partial bytes in its caller-provided buffer on failure.

The Python and JavaScript adapters return a read error when a callback throws
or its value cannot be converted, and rethrow the original exception. A
JavaScript callback must return `null` for a confirmed missing entry: returning
`undefined` is an error. Earlier versions accepted `undefined`, so callbacks
that relied on it must be migrated to `null`. The Rust trait change is a breaking
source change for custom stores: implementers must return `Ok(None)` only for
a confirmed missing entry and `Err` for read or conversion failures.
Python callbacks must return an integer count or `None`; booleans are rejected
even though Python normally treats `bool` as a subtype of `int`.

## C callback migration

`PqhsStatelessBudget.consumed` now returns zero on success and writes the
count, including zero for a confirmed missing entry. Any nonzero status is a
read error. This is a breaking change in callback semantics: a caller that
previously returned nonzero for a missing entry must instead write zero and
return zero. Old callbacks that return nonzero for missing entries fail closed.
A callback claiming success without writing the count is treated as exhausted
through a sentinel, rather than resetting the budget.

The store must continue to provide durable writes and serialize concurrent
read-and-record operations across all users of a budget. This change does not
make an untrusted or incorrectly implemented store durable or atomic.

## Integration

The SDK pins `86a08bef278b21d96154db1d0c819d0ba154b7bd`, which includes the
initial read-error remediation. Its checked-in source does not implement
`StatelessBudgetStore` or enable the stateful budget path in its current crypto
wrapper. The JavaScript and Python follow-ups change binding crates that the
SDK does not consume, so they do not require a further SDK code or dependency
change. A later repin can align repository revisions if desired; it must point
to a committed, reachable revision.

Regression tests cover failed reads and unchanged counts in Rust and C, and
exceptions and invalid read results in Python and JavaScript signing and VRF
entry points. The original error is preserved in language bindings.
