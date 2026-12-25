# Internal formalization audit remediation record (`pqhybridsign`)

Branch `internal-formalization` fixes all 11 violations (`IF-01` through `IF-11`), all 12 Round 1 review findings (`R1-01` through `R1-12`), all 10 Round 2 review findings (`R2-01` through `R2-10`), all 10 Round 3 review findings (`R3-01` through `R3-10`), and all 3 Round 4 review findings (`R4-01` through `R4-03`) with atomic commits, regression tests, a machine-checked Lean 4 formal specification, and CI-enforced differential conformance.

## Commit map

### Initial formalization and remediation (`cbd6f8e..07c5117`)

| ID | Commit | Summary | Verification |
|---|---|---|---|
| IF-01 | `2cd3a79` | Added `SecretSha256`, `SecretHmacSha256`, and `SecretHkdfSha256` (`Zeroize + ZeroizeOnDrop`) over `sha2::compress256`, and wired them into `derive.rs` and `mnemonic.rs::bip32_ed25519_root` | `secret_sha256_matches_fips_180_4_and_boundaries`, `secret_hmac_sha256_matches_rfc_4231_and_wipes_state`, `secret_hkdf_sha256_matches_rfc_5869_and_enforces_max_len` |
| IF-02 | `8f83937` | Added pure-Rust RFC 7693 `SecretBlake2b256` (`Zeroize + ZeroizeOnDrop`) and wired it into `mnemonic.rs::substrate_ed25519_seed` and `chain_codes` with pre-sized `Zeroizing<Vec>` | `secret_blake2b256_matches_blake2_crate_and_wipes_state`, `mnemonic::tests::*` |
| IF-03 | `fb32807` | Pre-sized `Zeroizing<String>` directly in `mnemonic.rs::normalize_mnemonic` | `mnemonic::tests::inputs_normalize_as_hd_ts_does` |
| IF-04 | `2fda687` | Added wrapper-level `SecretSha512` hedged seed mixing in `Sr25519::sign` (`HEDGED_SEED_DOMAIN`) and `Sr25519::vrf_evaluate` (`VRF_HEDGED_SEED_DOMAIN`). This changes the 64-byte sr25519 proof of a hedged VRF; the pre-output and VRF output are unchanged. The SR-SH (H6) VRF vectors of all four SHRINCS profiles were regenerated for it in `e19aad7`, and a pre-IF-04 verifier accepts the new proofs (probed on the 256s profile; the verifier is the same for every profile) | `hedged_sign_defends_against_stuck_rng_and_separates_from_deterministic`, `hedged_vrf_evaluate_separates_from_deterministic_and_keeps_unique_pre_output` |
| IF-05 | `105e563` | Enforced `1..=MAX_STATEFUL_SIGNATURES_LIMIT` (`4096`) in `ShrincsScheme::max_signatures_from_vk` | `max_signatures_from_vk_rejects_zero_and_above_limit` |
| IF-06 | `ec4c5fa` | Rejected all-zero `payload.next_commitment` before budget charge in `sign_rotation` and constant-time in `verify_rotation` | `valid_authorization_cannot_install_an_all_zero_next_commitment` |
| IF-07 | `273b035` | Zeroized heap `M'` and `M'_rotation` frames, moved `classical_sign` before `spend_stateless_budget`, enforced `precheck` in `verify_stateless_bound`, and checked `valid_action_context` before stateless SHRINCS signing | `stateful_composite::tests::*`, `rotation::tests::*`, `vrf::tests::*` |
| IF-08 | `7452446` | Added `Zeroizing` wrapper around `codes` vector in `pqhybridsign-py` (superseded by pre-sized allocation and wrapper cleanup in `681d133`) | `cargo clippy --locked -p pqhybridsign-py --all-targets -- -D warnings` |
| IF-09 | `0cf8caa` | Switched `derive_hard_junction`, `derive_hard_junction_path`, and `derive_vrf_stateless_key` to owned `Vec<u8>` wrapped in `Zeroizing`, and zeroized paths and chain codes; refreshed `npm/types/source.stamp` | `typescript_definitions_were_regenerated_for_this_source` |
| IF-10 | `099fb07` | Removed unzeroized `whole_chain_codes.to_vec()` copy and added initial `ranges_overlap` guards in CFFI seed and keygen entry points | `aliased_seed_buffers_are_rejected_without_ub`, `keygen_rejects_aliased_buffers`, `generated_header_matches_the_checked_in_file` |
| IF-11 | `bcccee2` | Checked exact stateful and stateless `sig_out` length up front in `pqhybridsign-abi` before committing a leaf or spending a stateless budget unit, and updated `cbindgen.toml` and `pqhybridsign.h` | `output_buffer.rs`, `sig_out_accepts_exact_or_larger_and_rejects_shorter_for_ed_sh_and_sr_sh`, `generated_header_matches_the_checked_in_file` |
| Formal | `dab0b90` | Added Lean 4 specification (`formal/`), algorithm integration templates, executable oracle `pqhs-spec-check`, and Rust differential test `lean_conformance.rs` | `lake build`, `pqhs-spec-check --self-test`, `PQHS_REQUIRE_LEAN_CONFORMANCE=1 cargo test` |

### Round 1 review hardenings (`R1-01` through `R1-12`)

| Finding | Commit | Summary | Verification |
|---|---|---|---|
| R1-02, R1-12 | `7d94f7f` | Enforced null-first pairwise `check_no_aliasing` across all output-writing CFFI functions (`keygen.rs`, `seed.rs`, `sign.rs`, `vrf.rs`, `stateful.rs`) and kept `guard_output` from clearing aliased inputs. Updated `PQHS_ERR_ALIASED_BUFFERS` docs, `# Errors` sections, `pqhybridsign.h`, and Rust/C tests | `cargo test --locked -p pqhybridsign-cffi`, `bash crates/pqhybridsign-cffi/tests/c/run.sh`, `header_up_to_date` |
| R1-10 | `f50e668` | Checked `sig_out.len()` before `SecretKey::import` in `sign_stateless_suite` and checked suite family before `seed_32` in stateless keygen functions | `cargo test --locked -p pqhybridsign-abi` |
| R1-11, R1-12 | `681d133` | Pre-allocated `Zeroizing<Vec<[u8; 32]>>` without reallocations in `pqhybridsign-py/src/seed.rs` and dropped redundant double `Zeroizing::new(extract_bytes(...)?)` wrappers. Wrapped `vrf_make_bytes` output in `Zeroizing` in Python and WASM, refreshed `npm/types/source.stamp`, and zeroized `ChainCode` copies in `mnemonic.rs::substrate_sr25519_seed` | `cargo clippy`, `types_up_to_date`, `mnemonic::tests::*` |
| R1-08, R1-11 | `33a094d` | Shared 4-field `hedged_seed_in` binding `label` in both `Sr25519::sign` and `Sr25519::vrf_evaluate`, with 3-field `NONCE_SEED_DOMAIN` vector pinning documented; dropped redundant `(*secret).clone()` in `vrf_impl::evaluate_with_rng` | `classical::sr25519::tests::*`, `cargo test --locked -p pqhybridsign --test golden` |
| R1-06, R1-07, R1-08 | `ab72eda` | Fixed `ed25519VrfHkdfSalt`, added `cryptoKeyVrfDomain` and `bip39MnemonicSaltPrefix`, proved `allHashDomains_prefix_free`, added pure-Lean RFC 7693 `blake2b256` and kernel-checked KAT theorems in `Crypto.lean`, aligned `Derive.lean` on UTF-8 byte length, `u64::MAX` overflow, and `junctionChainCode`, and proved 4-field `deriveHedgedSeedWithLabelPreimage_injective` and 6-domain cross-disjointness in `Component.lean` | `lake build`, `#print axioms` |
| R1-01, R1-04, R1-05 | `445d124` | Fixed `(msg, label)` argument order across `Composite.lean` and templates and added `signDelta` with `signDelta_verify_correct`. Modeled 164-byte `ShrincsVerifyBundle` (`budgetKey_invariant_under_stateful_graft`), exact lengths and `grindAbort` spend in `Bindings/Abi.lean`, and `SecretLifecycle` in `Zeroize.lean`. Hardened all templates (`PqSpec` bounds, `NonceStrategy`, `StatefulHybridSuiteTemplate`, fixed/delta/stateful inhabitants) and replaced string-only `Requirements.lean` entries with type-checked proof witnesses under `masterConformanceWitness` | `lake build`, `#print axioms PQHybridSign.Audit.masterConformanceWitness` |
| R1-09 | `7b73470` | Aligned `ROTATION_ENCODE` / `ROTATION_DECODE` with Rust raw wire behavior, added `ROTATION_INSTALLABLE`, gated `QUIP_LEAF` with `checkHdLevels`, checked `UInt8` / `UInt32` bounds before `ofNat`, added `PATH_*`, `BIP39_SEED`, `SUBSTRATE_ED25519`, `CHAIN_CODES`, `NONCE_SEED`, `POLICY_TRACE`, `BUDGET_TRACE`, `DOMAIN_CONSTANT`, `SUITE_FROM_NAME`, and `ABI_ERROR_CODES` to `SpecCheck.lean`, fixed `SUITE_SIZES` to exact 5-field equality, and added `crates/pqhybridsign-abi/tests/lean_conformance.rs` | `pqhs-spec-check --self-test`, `pqhybridsign` and `pqhybridsign-abi` `lean_conformance` tests |
| R1-03 | `ffb6d5a` | Added executable `scripts/check-formal.sh` with a `Makefile` `check-formal` target and a pinned Lean 4 `v4.37.0` `formal` job (SHA-256 verified) in `.gitlab-ci.yml` and `release:validate` | `shellcheck scripts/check-formal.sh`, `bash scripts/check-formal.sh` |

### Round 2 review hardenings (`R2-01` through `R2-10`)

| Finding | Commit | Summary | Verification |
|---|---|---|---|
| R2-01 | `c3d12a2` | Armed `guard_output` in `crates/pqhybridsign-cffi/src/ffi.rs` only after `check_no_aliasing` succeeds so pre-aliasing errors never zero an aliased buffer. Added `valid_out` aliasing checks across all 6 verify functions, included `PqhsStatefulKey`, `PqhsVrfKey`, `PqhsLeafJournal`, and `PqhsStatelessBudget` struct ranges in `check_no_aliasing` before dereference, and regenerated `include/pqhybridsign.h` | `cargo test --locked -p pqhybridsign-cffi`, `header_up_to_date`, `bash crates/pqhybridsign-cffi/tests/c/run.sh` |
| R2-02 | `1432fd7` | Added `checkSeeds` and array validation to `keygenFromSeed`, `keygenStatefulFromSeed`, `keygenFromComponentSeeds`, `deriveHardJunction`, `deriveHardJunctionPath`, and `deriveVrfStatelessKey` in `crates/pqhybridsign-wasm/npm/src/api.ts`. Read each secret-key getter once and wiped the intermediate `Uint8Array` in `finally` | `cd crates/pqhybridsign-wasm/npm && npm run build && npm test` |
| R2-03 | `5ee2332` | Replaced the unconstrained `isDeterministic` flag in `PqNonceStrategy.primitiveInternal` with `signWithInternalRnd`, fixed zero-nonce determinism proofs, added `deriveVerifyKey` and `verify*` correctness and soundness obligations to `StatefulPqSchemeTemplate`, and removed dead `StatelessSuiteSpec.minPqSigLen` | `lake build`, `#print axioms PQHybridSign.Audit.masterConformanceWitness` |
| R2-04 | `4f4e866` | Exposed slice-based `verify_stateful_slice` and `verify_stateless_slice` in `crates/pqhybridsign/src/stateful_composite.rs` and removed `sig.to_vec()` allocations from `crates/pqhybridsign-abi/src/stateful_suites.rs` with an upfront max-length fast path | `oversized_signatures_reject_without_copying`, `cargo test --locked -p pqhybridsign-abi` |
| R2-05 | `54cfe72` | Checked `sk_out` and `pk_out` lengths before `keygen::<S>` in `crates/pqhybridsign-abi/src/stateful_suites.rs` and zeroized `sk_out` on error | `keygen_stateful_preflights_pk_out_and_leaves_sk_out_clean`, `stateful_keygen_with_wrong_pk_out_leaves_sk_out_untouched` |
| R2-06 | `d772fc8`, `9635799` | Enforced suite-family, preflight buffer-length, and null-before-UTF-8 error ordering across `pqhybridsign-abi`, `pqhybridsign-cffi`, `pqhybridsign-py`, and `pqhybridsign-wasm` (`d772fc8`), and refreshed `npm/types/source.stamp` (`9635799`) | `cargo test --locked --workspace`, `types_up_to_date`, `npm test` |
| R2-07 | `15c8fa6` | Modeled `normalizeMnemonic` and ASCII/NFC rejection in `Derive.lean` and `SpecCheck.lean`. Proved lockstep `grindAbort` counter advancement and `verifyShrincsBundle` commitment checks in `Stateful.lean`, with distinct `IF-08`, `IF-09`, and `IF-10` proof witnesses in `Zeroize.lean`, `Abi.lean`, and `Requirements.lean` | `lake build`, `pqhs-spec-check --self-test` |
| R2-08 | `732e07f` | Verified `NONCE_SEED` end-to-end against compiled `Sr25519` and `Falcon512` sign and VRF routines and checked all `namedDomainConstants` plus suite/rotation labels against library constants. Added 1-byte, 2-byte, and 4-byte SCALE compact `CHAIN_CODES` and `SUBSTRATE_ED25519` vectors | `PQHS_REQUIRE_LEAN_CONFORMANCE=1 cargo test --locked -p pqhybridsign --features vrf --test lean_conformance` |
| R2-09 | `7fd4dae` | Enabled `warningAsError = true` in `formal/lakefile.toml` and pinned Lean `v4.36.0` (published 2026-11-16, satisfying the 7-day cooldown) in `formal/lean-toolchain` and `.gitlab-ci.yml`. Hardened `scripts/check-formal.sh` with full `formal/**/*.lean` scanning, Lean character-literal skipping, toolchain version checks, and blocking of `sorryAx`, `admit`, `unsafe`, `implemented_by`, and `extern` | `shellcheck scripts/check-formal.sh`, `bash scripts/check-formal.sh` |
| R2-10 | `2351728` | Synchronized `audits/October2026/internal-formalization/*.md` with the Lean `v4.36.0` pin, `warningAsError = true`, hardened templates, end-to-end conformance tests, and Round 2 commit table | `vale --minAlertLevel=error audits/October2026/internal-formalization/` |

### Round 3 review hardenings (`R3-01` through `R3-10`)

| Finding | Commit | Summary | Verification |
|---|---|---|---|
| R3-01, R3-02 | `6869791` | Replaced broken `verifyWithStoredPublicKey` across `crates/pqhybridsign-wasm/npm/src/{api.ts,index.node.cts,index.web.mts}` and `README.md` with `verifyStateful`, `verifyStateless`, `verifyWithStoredPublicKeyStateful`, and `verifyWithStoredPublicKeyStateless`, plus compile-time `RawModule` assignability checks against generated `.d.ts` files. Enforced `checkBytes`, `checkSuite`, `checkU32`, and tightened `checkLevels` across all entry points and handles. Made `JsJournal::bound_key` fail closed on `undefined`, refreshed `npm/types/source.stamp`, and covered roundtrip, cross-path, foreign-bundle, and validation paths in `roundtrip.test.mjs` | `types_up_to_date`, `cd crates/pqhybridsign-wasm/npm && npm run build && npm test` |
| R3-03 | `8946cab` | Upgraded `scripts/check-formal.sh` lexer to parse Lean 4 raw strings and interpolated strings and banned `csimp` and `native_decide`. Added a Lean kernel and compiler `Environment.constants` audit over all modules in `formal/PQHybridSign/`. Guarded `apt-get install zstd` in `.gitlab-ci.yml` behind `command -v zstd` | `shellcheck scripts/check-formal.sh`, `bash scripts/check-formal.sh` |
| R3-04 | `adb1478` | Hardened `PqNonceStrategy.primitiveInternal` in `formal/PQHybridSign/Templates/PqScheme.lean` to require `prfKeyLen > 0`, `extractPrfKey`, injective `(k, rnd, msg)` preimage `preimage_injective`, factorization through `internalPrf` and `signFromInternalSeed`, and stuck-RNG message separation `primitiveInternal_distinct_msgs_distinct_preimages`, with updated zero-`sorry` `ExampleInstantiation.lean` | `lake build`, `bash scripts/check-formal.sh` |
| R3-05 | `738b1b2` | Added executable composite `signRotation` and `verifyRotation` (`IF-06`), `signStatelessComposite`, `verifyStatefulComposite`, `verifyStatelessComposite`, and `ActionContext` (`IF-07`) to `Core/Stateful.lean`. Routed `withOwnedWasmSecret` through `withZeroizedSecret` (`IF-09`) and proved universal `W2-003` soundness and pre-sized `normalizeMnemonic` zero-reallocation (`IF-03`). Strengthened all 9 remaining weak rows (`QPA-01`, `QPA-04`, `QPA-08`, `W2-003`, `IF-01`, `IF-02`, `IF-03`, `IF-06`, `IF-07`, `IF-09`) in `Audit/Requirements.lean` | `lake build`, `#print axioms PQHybridSign.Audit.masterConformanceWitness` |
| R3-06 | `780eea9`, `d958c8a` | Deleted `#[doc(hidden)] pub mod __conformance` from `crates/pqhybridsign/src/lib.rs`, moved internal `NONCE_SEED`, `chain_codes`, and `DOMAIN_CONSTANT` conformance tests to `#[cfg(all(test, feature = "alloc"))] mod lean_internal_conformance`, and wired `--lib lean_internal_conformance` into `scripts/check-formal.sh` | `cargo check --no-default-features`, `bash scripts/check-formal.sh` |
| R3-07 | `c509b17`, `d958c8a` | Replaced `isAsciiSpace` with `isJsWhitespace` matching `mnemonic.rs::is_js_whitespace` in `Core/Derive.lean`, added a post-normalization ASCII word guard in `SpecCheck.lean` `BIP39_SEED`, separated `ChainCodeOutcome.unsupportedNonAscii` from `invalidDerivationPath` via `deriveChainCodesChecked`, and added JS-whitespace and NFC differential vectors | `PQHS_REQUIRE_LEAN_CONFORMANCE=1 cargo test --locked -p pqhybridsign --features vrf` |
| R3-08 | `2f46776`, `d958c8a` | Added single-pass `StatefulKeyHandle::keygen_from_seed` and `STATEFUL_LEAF_CAPACITY_LIMIT` in `pqhybridsign-abi`, rejected Python `bool` in `PyJournal::next_leaf`, `Suite.from_code`, `keygen_stateful_from_seed`, `pq_seed`, and `ed25519_bip44_seed`, detached the GIL via `py.detach` in `keygen_stateful_from_seed` and `load_stateful_secret_key`, pre-checked `journal.bound_key()`, and added pytest cases | `cargo test --locked -p pqhybridsign-abi`, `maturin develop && pytest` |
| R3-09 | `f1000e4` | Moved `check_no_aliasing` before the suite-family check in `pqhs_vrf_key_derive` (`crates/pqhybridsign-cffi/src/vrf.rs`) with regression tests. Updated the `cbindgen.toml` output-zeroing contract for pre-aliasing rejections and regenerated `include/pqhybridsign.h` | `header_up_to_date`, `cargo test --locked -p pqhybridsign-cffi`, `bash crates/pqhybridsign-cffi/tests/c/run.sh` |

Round 3 documentation finding `R3-10` is synchronized directly in commit `a0aeb08` across this remediation record, `formal-specification-report.md`, and `pqhybridsign-applicable.md`, with exact commit hashes for `R2-06`, `R2-10`, and `R3-01` through `R3-09`.

### Round 4 review hardenings (`R4-01` through `R4-03`)

| Finding | Commit | Summary | Verification |
|---|---|---|---|
| R4-01 | `22eaae8` | Updated `Stateful.lean::mPrimeRotation` to check `currentPk.length = verifyPkLen` and hash `currentPk` under `suiteLabel` (not `rotateLabel`) before calling `buildMPrime` with `rotateLabel`. Rejected all-zero `currentCommitment` before budget spend in `signRotation` and before acceptance in `verifyRotation`. Strengthened `IF-06` witnesses in `Audit/Requirements.lean`, added `M_PRIME_ROTATION` to `SpecCheck.lean`, and cross-checked `EdSh` and `SrSh` `m_prime_rotation` across all four SHRINCS profiles in `crates/pqhybridsign/tests/lean_conformance.rs` | `bash scripts/check-formal.sh`, `PQHS_REQUIRE_LEAN_CONFORMANCE=1 cargo test` |
| R4-02 | `63585c8` | Updated `strip_lean_comments_and_strings` in `scripts/check-formal.sh` to recognize zero-hash Lean 4 raw strings (`r"..."`) with `?` and `!` in the preceding identifier-character guard, and changed `ENV_AUDIT_HEADER` and `ownModIdxs` to discover and audit every `*.lean` module under `formal/` (excluding `.lake/`) | `shellcheck scripts/check-formal.sh`, `bash scripts/check-formal.sh` |

Round 4 documentation finding `R4-03` updates the workspace root `README.md` (`ED-SH` and `SR-SH` WebAssembly signing callbacks and path-separated verification APIs, removing the stale `verifyWithStoredPublicKey` reference) and synchronizes this remediation record and `formal-specification-report.md` with exact commit hashes for `R4-01` and `R4-02`.

## Merge into `audit-october-2026`

Status: merged ahead of any external retest. On 2026-12-24, on the project
owner's decision, this branch was merged into `audit-october-2026` by !49
(`38125a3`). It contains the internal audit branch `internal-october-2026`
(!48, `817734a`), which GitLab then marked merged.

| Item | Value |
|---|---|
| Head before the merge | `4f72e16` |
| Sync merge | `bc8e042`: merges `audit-october-2026` at `c275fa3` (after the CertiK and Grego merges) into this branch. `scripts/cooldown-allowlist.toml` takes the target's side, which keeps the fips204 0.5.2 cooldown entry until 2026-12-27 19:20 UTC |
| Vector regeneration | `e19aad7`: the SR-SH (H6) VRF vectors after IF-04 (see the IF-04 row) |
| Merge into `audit-october-2026` | `38125a3`, the merge of !49 (parents `c275fa3` and `e19aad7`). Pipelines: !49 at `e19aad7`, 3244814635, passed; `audit-october-2026` at `38125a3`, 3244895814 |

**Consensus note (F-02).** The internal audit's F-02 (`eba71f8`, recorded in
`audits/October2026/internal/pqhybridsign-remediation.md`) replaces CertiK
QPA-01's ed25519 rule, ZIP-215 with small-order public keys refused, by strict
RFC 8032 verification: canonical `s`, `A` and `R`, small-order `A` and `R`
refused, and the cofactorless equation. Honest signatures and all vectors still
verify, but the two rules disagree on some adversarial signatures. The Quip
`polkadot-sdk` fork's H2 verification delegates to this crate. So once the fork
and `quip-validator` move to this version, nodes on the old and new versions
can disagree on such signatures. **It is a consensus-rule change: deploy it
only as a coordinated relaunch, with every validator on the new binary, never
as a rolling upgrade.**

## Zero-dependency supply chain policy

All remediations added zero new crates to `Cargo.toml` or `Cargo.lock`. `SecretSha256`, `SecretHmacSha256`, and `SecretHkdfSha256` reuse the existing `sha2::compress256` entry point already enabled under the `compress` feature. `SecretBlake2b256` is a self-contained RFC 7693 hasher cross-checked against `blake2::Blake2b<U32>` in tests.

## Verification gates

Run these commands from the repository root to verify every formal proof, binding, and workspace check:

```bash
bash scripts/check-formal.sh
shellcheck scripts/check-formal.sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked -p pqhybridsign --all-targets --features vrf -- -D warnings
PQHS_REQUIRE_LEAN_CONFORMANCE=1 cargo test --locked --workspace
PQHS_REQUIRE_LEAN_CONFORMANCE=1 cargo test --locked -p pqhybridsign --features vrf
cargo test --locked -p pqhybridsign-cffi --test header_up_to_date
bash crates/pqhybridsign-cffi/tests/c/run.sh
cargo test --locked -p pqhybridsign-wasm --test types_up_to_date
(cd crates/pqhybridsign-wasm/npm && npm run build && npm test)
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps
vale --minAlertLevel=error audits/October2026/internal-formalization/
```
