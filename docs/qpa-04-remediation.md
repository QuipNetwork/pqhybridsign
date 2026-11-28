# QPA-04: fail closed on budget read errors

The stateless budget read distinguishes a missing entry from a read failure.
`StatelessBudgetStore::consumed` now returns `Result<Option<u64>, Error>`.
`Ok(None)` means the key has never been tracked; `Err` refuses the operation
before recording or producing a signature or VRF proof. The existing
`BudgetStoreFailed` error represents both read and write failures.

The Python and JavaScript adapters return a read error when a callback throws
or its value cannot be converted, and rethrow the original exception. Their
caller-facing signatures are unchanged. The Rust trait change is a breaking
source change for custom stores: implementers must return `Ok(None)` only for
a confirmed missing entry and `Err` for read or conversion failures.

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

The SDK currently pins an older library revision. Its checked-in source does
not implement `StatelessBudgetStore`; it must be tested and repinned to a
committed, reachable library revision containing this change before SDK users
consume it. No SDK dependency pin should reference an uncommitted working tree.

Regression tests cover failed reads and unchanged counts in Rust and C, and
exceptions and invalid read results in Python and JavaScript signing and VRF
entry points. The original error is preserved in language bindings.
