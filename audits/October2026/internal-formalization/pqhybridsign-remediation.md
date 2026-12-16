# Internal formalization audit remediation record (`pqhybridsign`)

Branch `internal-formalization` fixes all 11 violations (`IF-01` through `IF-11`) and all 12 Round 1 review findings (`R1-01` through `R1-12`) with atomic commits, regression tests, a machine-checked Lean 4 formal specification, and CI-enforced differential conformance.

## Commit map

### Initial formalization and remediation (`cbd6f8e..07c5117`)

| ID | Commit | Summary | Verification |
|---|---|---|---|
| IF-01 | `2cd3a79` | Added `SecretSha256`, `SecretHmacSha256`, and `SecretHkdfSha256` (`Zeroize + ZeroizeOnDrop`) over `sha2::compress256`, and wired them into `derive.rs` and `mnemonic.rs::bip32_ed25519_root` | `secret_sha256_matches_fips_180_4_and_boundaries`, `secret_hmac_sha256_matches_rfc_4231_and_wipes_state`, `secret_hkdf_sha256_matches_rfc_5869_and_enforces_max_len` |
| IF-02 | `8f83937` | Added pure-Rust RFC 7693 `SecretBlake2b256` (`Zeroize + ZeroizeOnDrop`) and wired it into `mnemonic.rs::substrate_ed25519_seed` and `chain_codes` with pre-sized `Zeroizing<Vec>` | `secret_blake2b256_matches_blake2_crate_and_wipes_state`, `mnemonic::tests::*` |
| IF-03 | `fb32807` | Pre-sized `Zeroizing<String>` directly in `mnemonic.rs::normalize_mnemonic` | `mnemonic::tests::inputs_normalize_as_hd_ts_does` |
| IF-04 | `2fda687` | Added wrapper-level `SecretSha512` hedged seed mixing in `Sr25519::sign` (`HEDGED_SEED_DOMAIN`) and `Sr25519::vrf_evaluate` (`VRF_HEDGED_SEED_DOMAIN`) | `hedged_sign_defends_against_stuck_rng_and_separates_from_deterministic`, `hedged_vrf_evaluate_separates_from_deterministic_and_keeps_unique_pre_output` |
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

## Zero-dependency supply chain policy

All remediations added zero new crates to `Cargo.toml` or `Cargo.lock`. `SecretSha256`, `SecretHmacSha256`, and `SecretHkdfSha256` reuse the existing `sha2::compress256` entry point already enabled under the `compress` feature. `SecretBlake2b256` is a self-contained RFC 7693 hasher cross-checked against `blake2::Blake2b<U32>` in tests.

## Verification gates

Run these commands from the repository root to verify every formal proof, binding, and workspace check:

```bash
bash scripts/check-formal.sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked -p pqhybridsign --all-targets --features vrf -- -D warnings
PQHS_REQUIRE_LEAN_CONFORMANCE=1 cargo test --locked --workspace
PQHS_REQUIRE_LEAN_CONFORMANCE=1 cargo test --locked -p pqhybridsign --features vrf
cargo test --locked -p pqhybridsign-cffi --test header_up_to_date
bash crates/pqhybridsign-cffi/tests/c/run.sh
cargo test --locked -p pqhybridsign-wasm --test types_up_to_date
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps
vale --minAlertLevel=error audits/October2026/internal-formalization/
```
