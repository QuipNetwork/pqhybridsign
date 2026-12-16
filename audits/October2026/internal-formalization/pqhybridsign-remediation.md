# Internal formalization audit remediation record (`pqhybridsign`)

Branch `internal-formalization` fixes all 11 violations (`IF-01` through `IF-11`) with one commit per finding, regression tests, and a Lean 4 formal proof and differential conformance suite.

## Commit map

| ID | Commit | Summary | Verification |
|---|---|---|---|
| IF-01 | `2cd3a79` | Added `SecretSha256`, `SecretHmacSha256`, and `SecretHkdfSha256` (`Zeroize + ZeroizeOnDrop`) over `sha2::compress256`, and wired them into `derive.rs` and `mnemonic.rs::bip32_ed25519_root` | `secret_sha256_matches_fips_180_4_and_boundaries`, `secret_hmac_sha256_matches_rfc_4231_and_wipes_state`, `secret_hkdf_sha256_matches_rfc_5869_and_enforces_max_len` |
| IF-02 | `8f83937` | Added pure-Rust RFC 7693 `SecretBlake2b256` (`Zeroize + ZeroizeOnDrop`) and wired it into `mnemonic.rs::substrate_ed25519_seed` and `chain_codes` with pre-sized `Zeroizing<Vec>` | `secret_blake2b256_matches_blake2_crate_and_wipes_state`, `mnemonic::tests::*` |
| IF-03 | `fb32807` | Pre-sized `Zeroizing<String>` directly in `mnemonic.rs::normalize_mnemonic` | `mnemonic::tests::inputs_normalize_as_hd_ts_does` |
| IF-04 | `2fda687` | Added wrapper-level `SecretSha512` hedged seed mixing in `Sr25519::sign` (`HEDGED_SEED_DOMAIN`) and `Sr25519::vrf_evaluate` (`VRF_HEDGED_SEED_DOMAIN`) | `hedged_sign_defends_against_stuck_rng_and_separates_from_deterministic`, `hedged_vrf_evaluate_separates_from_deterministic_and_keeps_unique_pre_output` |
| IF-05 | `105e563` | Enforced `1..=MAX_STATEFUL_SIGNATURES_LIMIT` (`4096`) in `ShrincsScheme::max_signatures_from_vk` | `max_signatures_from_vk_rejects_zero_and_above_limit` |
| IF-06 | `ec4c5fa` | Rejected all-zero `payload.next_commitment` before budget charge in `sign_rotation` and constant-time in `verify_rotation` | `valid_authorization_cannot_install_an_all_zero_next_commitment` |
| IF-07 | `273b035` | Zeroized heap `M'` and `M'_rotation` frames, moved `classical_sign` before `spend_stateless_budget`, enforced `precheck` in `verify_stateless_bound`, and checked `valid_action_context` before stateless SHRINCS signing | `stateful_composite::tests::*`, `rotation::tests::*`, `vrf::tests::*` |
| IF-08 | `7452446` | Wrapped all secret `extract_bytes` buffers and chain-code vectors in `Zeroizing` across `pqhybridsign-py` | `cargo clippy --locked -p pqhybridsign-py --all-targets -- -D warnings` |
| IF-09 | `0cf8caa` | Switched `derive_hard_junction`, `derive_hard_junction_path`, and `derive_vrf_stateless_key` to owned `Vec<u8>` wrapped in `Zeroizing`, and zeroized paths and chain codes. Refreshed `npm/types/source.stamp` with zero `.d.ts` API changes. | `typescript_definitions_were_regenerated_for_this_source` |
| IF-10 | `099fb07` | Removed unzeroized `whole_chain_codes.to_vec()` copy and added `ranges_overlap` aliasing guards returning `PQHS_ERR_ALIASED_BUFFERS` across CFFI seed and keygen entry points | `aliased_seed_buffers_are_rejected_without_ub`, `keygen_rejects_aliased_buffers`, `generated_header_matches_the_checked_in_file` |
| IF-11 | `bcccee2` | Checked exact stateful and stateless `sig_out` length up front in `pqhybridsign-abi` before committing a leaf or spending a stateless budget unit, and updated `cbindgen.toml` and `pqhybridsign.h` | `output_buffer.rs`, `sig_out_accepts_exact_or_larger_and_rejects_shorter_for_ed_sh_and_sr_sh`, `generated_header_matches_the_checked_in_file` |
| Formal | `dab0b90` | Added complete Lean 4 specification (`formal/`), compile-enforced integration templates, executable oracle `pqhs-spec-check`, and Rust differential test `lean_conformance.rs` | `lake build`, `pqhs-spec-check --self-test`, `PQHS_REQUIRE_LEAN_CONFORMANCE=1 cargo test --locked -p pqhybridsign --test lean_conformance` (default and `--features vrf`) |

## Zero-dependency supply chain policy

All 11 remediations added zero new crates to `Cargo.toml` or `Cargo.lock`. `SecretSha256`, `SecretHmacSha256`, and `SecretHkdfSha256` reuse the existing `sha2::compress256` entry point already enabled under the `compress` feature. `SecretBlake2b256` is a self-contained RFC 7693 hasher cross-checked against `blake2::Blake2b<U32>` in tests.

## Verification gates

Run these commands from the repository root to verify every formal proof, binding, and workspace check:

```bash
cd formal && lake build && lake exe pqhs-spec-check --self-test
cd ..
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked -p pqhybridsign --all-targets --features vrf -- -D warnings
PQHS_REQUIRE_LEAN_CONFORMANCE=1 cargo test --locked --workspace
PQHS_REQUIRE_LEAN_CONFORMANCE=1 cargo test --locked -p pqhybridsign --features vrf
cargo test --locked -p pqhybridsign --no-default-features
cargo test --locked -p pqhybridsign --no-default-features --features alloc
cargo test --locked -p pqhybridsign --no-default-features --features mnemonic
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc --locked -p pqhybridsign --features vrf --no-deps
cargo deny check
python3 scripts/check-dependency-cooldown.py
```
