# Aeon audit, October 2026: Findings that apply to `pqhybridsign`

Source: *Quip Chain security audit*, Aeon, version v1.1 final, dated 2026-11-17
(`quip-chain-audit-v1.1-final.pdf` in this folder).

No finding in the report applies to `pqhybridsign`. The report lists 31 findings,
and none of them targets this repository. The PDF is the authoritative copy.

## Scope of the review

Aeon reviewed this repository at commit `91b962c` on `audit-october-2026` in two
work packages:

- WP4, the `pqhybridsign` library: a source review of `crates/pqhybridsign`
  v0.1.0 with the `alloc`, `std` and `vrf` features. Section 4 of the report
  states that WP4 produced no findings.
- WP2, the integration of the hybrid signatures in the fork and the runtime. WP2
  has one finding, QUIP-31. Its targets are `quip-validator` and the
  `polkadot-sdk` fork, not this library.

The bindings, SHRINCS, `mnemonic.rs`, the stateful framework and `pq/mldsa44`
were out of scope.

## Applicable findings

None.

## Findings that do not apply

- QUIP-01: Low-slot genesis timestamp makes emission and staking mint decades of rewards.
- QUIP-02: Register-type verifier never finishes on a reachable all-Any join.
- QUIP-03: Status change between the target and voter snapshots breaks the desired count.
- QUIP-04: Keyless election winner poisons the historical validator count.
- QUIP-05: Copied historical root rejects a saved proof after the session ends.
- QUIP-06: Nominator exit consumes its unpaid reward page.
- QUIP-07: Validator exit blocks its nominators' era payout.
- QUIP-08: Self-vesting freeze blocks the solver's payout.
- QUIP-09: Stake unbonded after the election snapshot escapes its deferred slash.
- QUIP-10: Fully slashed approved validator stalls the election.
- QUIP-11: Released BABE key binds an equivocation to the wrong owner.
- QUIP-12: Commission raised after the voter snapshot takes the nominator share.
- QUIP-13: Miner-registry v1 to v2 migration strands deposits.
- QUIP-14: Mempool v1 migration strands job reward reserves.
- QUIP-15: open_order_ids decodes every order before applying its limit.
- QUIP-16: Dead-code DROP makes the verifier reject a valid program.
- QUIP-17: Negative depth cycle makes verification cost far more than its weight.
- QUIP-18: quantum-pow v0/v1 storage wipe strands miner deposits.
- QUIP-19: SCLR erases a recorded stack underflow.
- QUIP-20: Active key unprovable after one set_keys.
- QUIP-21: Epoch-boundary equivocation proof is built for the wrong session.
- QUIP-22: Reported equivocator keeps BABE authorship.
- QUIP-23: Token wiring skips explicit security pins when defaults match.
- QUIP-24: Peer is set before the receive security config.
- QUIP-25: renounceOwnership leaves an irrevocable endpoint delegate.
- QUIP-26: Reaped winner with a share below the existential deposit reverts settlement.
- QUIP-27: Over-cap expiry bucket stalls settlement for every user.
- QUIP-28: Open order has no per-solver cap and never prunes its solutions.
- QUIP-29: Solver registration takes no deposit.
- QUIP-30: Closed orders and their submissions are never pruned.
- QUIP-31: Omitted BABE VRF segment lets an incumbent grind its future key.
