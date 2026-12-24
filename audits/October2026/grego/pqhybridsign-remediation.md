# Grego audit, October 2026: Remediation in `pqhybridsign`

This file records how `pqhybridsign` answers each finding in
`pqhybridsign-applicable.md`. Both applicable findings are fixed in
`audit-october-2026`.

Status: merged ahead of the auditor's retest. On 2026-12-24, on the project
owner's decision, this branch was merged into `audit-october-2026` by !51
(`c275fa3`), after the CertiK stack (!43, `287f743`). No retest by the
auditor is recorded here.

## Basis

| Item | Value |
|---|---|
| Scan | GregoAI wp-2 (2026-11-11) |
| Audited pin | `91b962c` on `audit-october-2026`, which adds one CI commit to tag `v0.1.0` |
| Remediation branch | `grego-audit-October2026-remediation` |
| Remediation merge | `d2cef7a`, which merges !44 at head `58bfde9` |
| Fork pin of this crate | `0c8eaa81`, on the branch of !44 |
| Sync merge | `cb469be`: merges `audit-october-2026` at `287f743` into this branch. `deny.toml` and `scripts/cooldown-allowlist.toml` take the target's side, which keeps the fips204 0.5.2 cooldown entry until 2026-12-27 19:20 UTC |
| Merge into `audit-october-2026` | `c275fa3`, the merge of !51 (parents `287f743` and `cb469be`). Pipelines: !51 at `cb469be`, 3244639765; `audit-october-2026` at `c275fa3`, 3244715121. Both passed |

The branch of !44 also merges `main` at `8e9743c` for the CI runner tags. The
CertiK MR !28 merges the same branch at `1ad3912`, so both tracks carry the
same commits through `1ad3912`. The analysis compared each finding with the
commits between `91b962c` and `1ad3912`.

Two dependency commits follow `1ad3912` on the branch of !44. They change no
code that a finding covers:

- `a305b8b` updates the yanked and advised crates. It ignores
  RUSTSEC-2026-0620 for `curve25519-dalek` 4.1.3, because the fix is only in
  5.1.0 and the affected AVX-512 code does not build on stable.
- `58bfde9` keeps `serde` on 1.0.228 for the seven-day cooldown and
  allowlists `serde_json` 1.0.157, which fixes RUSTSEC-2026-0649 and
  RUSTSEC-2026-0650.

## Findings

Each commit identifier is a commit on the remediation branch. The commit
messages name the wp-2 findings G-002 and G-003.

| Finding | Commit | Remediation |
|---|---|---|
| W2-002 | none on this branch | Fixed. The polkadot-sdk fork refuses the sr25519 identity and small-order ed25519 halves before it calls this crate (polkadot-sdk !17). This crate's own checks come from the CertiK stack, now in `audit-october-2026`: weak ed25519 public keys are refused by QPA-01 (!26, `014547b`) and the sr25519 identity public key by QPA-02 (!27, `96f7838`). The internal audit's F-02 (`eba71f8`) then makes ed25519 verification strict RFC 8032, which also refuses small-order `R`. |
| W2-003 | `4b3a7f5`, `6d196e4`, `23f4212`, `5bba8c4`, `0c4cdba`, `d58d9f6` | Fixed, by the CertiK derivation. This branch fixed it first with QUIP HD v1 (`quip-hd` feature, `hybrid_leaf`): a hard junction derived both halves from one HKDF chain, so a derived H4 key kept its FN-DSA half. The CertiK stack merged that branch at `1ad3912` and then replaced it with the `mnemonic` derivation of version 0.2.0 (QPA-03, !28), which derives the classical and post-quantum halves on separate paths. **Grego's `hybrid_leaf` does not ship**: `audit-october-2026` has no `quip_hd.rs`, no `quip-hd` feature and no `hybrid_leaf`, which derived both halves from one chain. 0.2.0 keeps QUIP HD v1 only for the post-quantum seed (`mnemonic::pq_seed`, DESIGN.md, "Mnemonic derivation") and derives the classical seed on a separate path (BIP-44 or Substrate junctions). The fork and `quip-validator` move to `mnemonic`. The commits listed here stay in the history. |

## Open work before a release

1. Publish `pqhybridsign` 0.2.0 from `audit-october-2026`, and replace the git
   pins in the fork and in `quip-validator`. Their remaining `hybrid_leaf` code
   moves to the `mnemonic` derivation in their own merges.
2. Remove the cooldown entries once each has aged out: `serde_json` 1.0.157 and
   `pin-project-lite` 0.2.19 (already past their dates) and fips204 0.5.2
   (after 2026-12-27 19:20 UTC). Remove the RUSTSEC-2026-0620 ignore when the
   lock reaches `curve25519-dalek` 5.1.0.
