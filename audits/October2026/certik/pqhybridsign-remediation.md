# CertiK audit, October 2026: Remediation in `pqhybridsign`

This file records how `pqhybridsign` answers the CertiK findings QPA-01 to
QPA-13. The fixes are in 13 stacked merge requests. Together they make version
0.2.0 of the library.

Status: the fixes wait for CertiK to confirm them. After CertiK confirms a fix,
its merge request merges into this branch. This file then records the merge
commit.

## Basis

| Item | Value |
|---|---|
| Remediation base | `91b962c`, the head of `audit-october-2026` |
| Remediation branch | `certik-audit-October2026-remediation` |
| Fix stack | !26 to !37 and !39, on the `audit/certik/01-weak-ed25519-pubkeys` to `audit/certik/13-ed25519-key-reuse` branches |
| Stack head | `85ba585`, version 0.2.0 |

The merge requests form a stack. !26 targets this branch, and each later merge
request targets the branch of the merge request before it. Merge them in
order, with merge commits.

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

## Users of the library

The Quip `polkadot-sdk` fork and `quip-validator` move to 0.2.0 in their own
`certik-audit-October2026-remediation` branches. Their records are
`audits/October2026/certik/polkadot-sdk-remediation.md` and
`audits/October2026/certik/quip-validator-remediation.md` in those
repositories.
