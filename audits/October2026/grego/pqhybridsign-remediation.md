# Grego audit, October 2026: Remediation in `pqhybridsign`

This file records how `pqhybridsign` answers each finding in
`pqhybridsign-applicable.md`. Of the 2 applicable findings, 1 is fixed on this
branch. The other is fixed in the fork for the chain, and the fix inside this
crate is in the CertiK track.

## Basis

| Item | Value |
|---|---|
| Scan | GregoAI wp-2 (2026-11-11) |
| Audited pin | `91b962c` on `audit-october-2026`, which adds one CI commit to tag `v0.1.0` |
| Remediation branch | `grego-audit-October2026-remediation` |
| Remediation merge | `d2cef7a`, which merges !44 at head `58bfde9` |
| Fork pin of this crate | `0c8eaa81`, on the branch of !44 |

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
| W2-002 | none on this branch | Fixed for the chain in the fork. The polkadot-sdk fork refuses the sr25519 identity and small-order ed25519 halves before it calls this crate (polkadot-sdk !17).<br><br>Not on this branch: the checks inside this crate. CertiK !26 adds the check for weak ed25519 public keys (QPA-01), and CertiK !27 adds the check for sr25519 identity public keys (QPA-02). Those MRs merge into `certik-audit-October2026-remediation` after CertiK confirms them. |
| W2-003 | `4b3a7f5`, `6d196e4`, `23f4212`, `5bba8c4`, `0c4cdba`, `d58d9f6` | Fixed. QUIP HD v1, behind the `quip-hd` feature, derives one leaf for each suite with `hybrid_leaf`. A hard junction derives the classical half and the post-quantum half from one HKDF chain, so a derived H4 key keeps its FN-DSA half. The phrase is NFKD-normalized, as in BIP-39, and the normalized copy is wiped. The C, Python, and WebAssembly bindings expose `hybrid_leaf` and the error codes 23 and 24. A golden parity file, `tests/vectors/quip_hd_parity.json`, pins the derivation for the fork and the signers. |

## Open work before a release

1. Publish a release that contains QUIP HD, and replace the git pin
   `0c8eaa81` in the fork and in `quip-validator`.
2. Merge the CertiK MRs !26 and !27 for the library checks of W2-002.
3. Remove the `serde_json` cooldown entry after 2026-12-14, and the
   RUSTSEC-2026-0620 ignore when the lock reaches `curve25519-dalek` 5.1.0.
