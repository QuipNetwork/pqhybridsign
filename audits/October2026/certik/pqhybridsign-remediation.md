# CertiK audit, October 2026: Remediation in `pqhybridsign`

This file records how `pqhybridsign` answers the CertiK findings QPA-01 to
QPA-13. The fixes are in 13 stacked merge requests. Together they make version
0.2.0 of the library.

Status: merged ahead of CertiK's retest. On 2026-12-24, on the project
owner's decision, the 13 fix merge requests were merged into
`audit-october-2026`. CertiK's retest is still pending. The fixes landed
together through !39 (`8d6d93f`), and !43 then merged this branch into
`audit-october-2026` (`287f743`).

## Basis

| Item | Value |
|---|---|
| Remediation base | `91b962c`, the head of `audit-october-2026` |
| Remediation branch | `certik-audit-October2026-remediation` |
| Fix stack | !26 to !37 and !39, on the `audit/certik/01-weak-ed25519-pubkeys` to `audit/certik/13-ed25519-key-reuse` branches |
| Stack head | `85ba585`, version 0.2.0 |
| Rollup head before the merge | `681f0a8` |
| Sync merge S1 | `34abeb9`: merges `audit-october-2026` at `b1edc8b` (the Aeon remediation, and fips204 0.5.2 from !52) into the stack head. In `.gitlab-ci.yml` the stack's side is kept (`timeout: 20m` and the runner tags). In `deny.toml` the target's RUSTSEC-2026-0620 ignore is kept, and the stack's serde_json and pin-project-lite ignores are dropped because the lock has the fixed versions. |
| Sync merge S2 | `708a630`: merges this branch at `681f0a8` into S1. `deny.toml` and `scripts/cooldown-allowlist.toml` keep S1's side, which carries `audit-october-2026`'s text, including the fips204 0.5.2 cooldown entry until 2026-12-27 19:20 UTC. |
| Snapshot fix S3 | `3fb0e2c`: restores the two trybuild `compile_fail` snapshots for rustc 1.100.1, the compiler of the CI image `ci-toolchain:b781f7168aa0aec7`. S1 had brought in !52's snapshots, blessed for rustc 1.101.0. |
| Merge into this branch | `8d6d93f`, the merge of !39 (parents `681f0a8` and `3fb0e2c`) |
| Merge into `audit-october-2026` | `287f743`, the merge of !43 (parents `b1edc8b` and `8d6d93f`) |
| Pipelines | !39 at `3fb0e2c`: 3244448249. !43 at `8d6d93f`: 3244509883. `audit-october-2026` at `287f743`: 3244598297. All passed. |

The merge requests form a stack. !26 targets this branch, and each later merge
request targets the branch of the merge request before it. The stack landed as
one unit instead of in order. The sync merges and the snapshot fix were added
on top of `audit/certik/13-ed25519-key-reuse`, then !39 was retargeted to this
branch and merged. Every branch head in the findings table is an ancestor of
`8d6d93f`, so each fix keeps its commit hash. GitLab marked !26 merged, and
!27 to !37 were closed as included in !39.

## Findings

| Finding | Merge request | Branch head | Fix |
|---|---|---|---|
| QPA-01 | !26 | `014547b` | Refuse weak Ed25519 public keys, and repair the package validation. |
| QPA-02 | !27 | `96f7838` | Refuse the sr25519 identity public key. |
| QPA-03 | !28 | `4385094` | Derive mnemonic keys on separate paths, and keep fewer copies of secrets outside zeroized memory. |
| QPA-04 | !29 | `c5ba1c8` | Fail closed when a stateless budget read fails. |
| QPA-05 | !30 | `7f2c0b6` | Bind every signature, VRF proof, and key rotation to the full public key. |
| QPA-06 | !31 | `4ee5d10` | Publish the key-bound VRF vectors H1 to H6, and check them in every binding. |
| QPA-07 | !32 | `3d37e23` | Return an entropy error from hedged signing, and zero the output buffer on failure. |
| QPA-08 | !33 | `3ef9d07` | Derive keys with the complete custom suite label. |
| QPA-09 | !34 | `9223e29` | Refuse sr25519 transcript fields that Merlin cannot encode. |
| QPA-10 | !35 | `d84c2b9` | Check the signature structure before every verifier frames the message. |
| QPA-11 | !36 | `2e048e5` | Check the Falcon and sr25519 lengths before hashing, decoding, or reading entropy. |
| QPA-12 | !37 | `9c1bf0c` | Give lattice verification caller-provided frame storage, so every build agrees on the message length. |
| QPA-13 | !39 | `85ba585` | Document that one Ed25519 key for raw signing and for the VRF is not supported. |

## Changes after the merge

- **C-ABI output zeroing.** The internal-formalization line narrows QPA-07's
  zeroing of the output buffer on failure (`4be737e`). With `c3d12a2`
  (R2-01), `guard_output` zeroes the buffer only after `check_no_aliasing`
  has passed. A call refused before that point, for an invalid suite, a null
  pointer, a bad length or aliased buffers, leaves the caller's memory
  untouched. `include/pqhybridsign.h` documents this. A caller that reuses a
  buffer and ignores the return code can still see an earlier signature in
  it.
- **Ed25519 verification.** The internal audit's F-02 (`eba71f8`) replaces
  QPA-01's rule, ZIP-215 with small-order public keys refused, by strict
  RFC 8032 verification. That is recorded in
  `audits/October2026/internal/pqhybridsign-remediation.md`.

## CI toolchain

From the stack (`555ad47`, 2026-12-07), and on `audit-october-2026` after !43,
the build and test jobs run on the image `ci-toolchain:b781f7168aa0aec7`,
which pins rustc 1.100.1. The trybuild snapshots match that compiler. Whenever
the image changes, re-bless them in the same change. Only the tag-only publish
jobs, `release:npm`, `release:clib` and `release:crates`, still use
`rust:1.97.1`, where `rust-toolchain.toml` (`channel = "stable"`) installs the
newest stable.

## Users of the library

The Quip `polkadot-sdk` fork and `quip-validator` move to 0.2.0 in their own
`certik-audit-October2026-remediation` branches. Their records are
`audits/October2026/certik/polkadot-sdk-remediation.md` and
`audits/October2026/certik/quip-validator-remediation.md` in those
repositories.
