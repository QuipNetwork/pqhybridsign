# Internal formalization audit applicable findings (`pqhybridsign`)

This document records the 11 specification violations (`IF-01` through `IF-11`) discovered by formalizing the entire `pqhybridsign` workspace in Lean 4 (`formal/`).

## Scope

The formal specification covers all five published and internal Rust crates in the workspace:

- `pqhybridsign` (message framing, domain separation, wire encodings, classical and post-quantum components, composite signing, seed and HD derivation, stateful signing, leaf policy, stateless budget accounting, key rotation, and hybrid VRF)
- `pqhybridsign-abi` (suite registry, error codes, wire size tables, pre-flight buffer checks, and `StatefulKeyHandle`)
- `pqhybridsign-cffi` (C ABI entry points, pointer-aliasing guards, null and length validation, and panic boundary)
- `pqhybridsign-py` (Python extension secret-buffer handling)
- `pqhybridsign-wasm` (WebAssembly secret-buffer handling and TypeScript surface parity)

Baseline commit before remediation: `cbd6f8e` (unified October 2026 post-audit baseline combining Aeon, CertiK `QPA-01` through `QPA-13`, Grego `W2-002` and `W2-003`, and Internal October 2026 `F-01` through `F-09`).

## Findings summary

| ID | Severity | Crate | Finding | Formal Requirement | Status |
|---|---|---|---|---|---|
| IF-01 | Medium | `pqhybridsign` | Unzeroized `Hmac<Sha256>` in `bip32_ed25519_root` and `Hkdf<Sha256>` PRK residual in `derive.rs` | `Zeroize.lean` (`Z-03`) | Fixed (`2cd3a79`) |
| IF-02 | Medium | `pqhybridsign` | Unzeroized `Blake2b256` state and stack copies in `substrate_ed25519_seed` and `chain_codes` | `Zeroize.lean` (`Z-04`, `Z-06`) | Fixed (`8f83937`) |
| IF-03 | Low | `pqhybridsign` | `normalize_mnemonic` used `words.join(" ")` before wrapping in `Zeroizing` | `Zeroize.lean` (`Z-05`) | Fixed (`fb32807`) |
| IF-04 | Medium | `pqhybridsign` | `Sr25519::sign` and `Sr25519::vrf_evaluate` passed raw caller RNG bytes without wrapper-level hedging | `Component.lean` (`hedged_vs_deterministic_seed_disjoint`) | Fixed (`2fda687`) |
| IF-05 | Medium | `pqhybridsign` | `ShrincsScheme::max_signatures_from_vk` did not check the `1..=4096` leaf capacity bound | `Component.lean` (`validateMaxSignaturesFromVk_in_range`) | Fixed (`105e563`) |
| IF-06 | Medium | `pqhybridsign` | `rotation::sign_rotation` and `verify_rotation` accepted an all-zero `next_commitment` | `Stateful.lean` (`zero_next_commitment_rejected`) | Fixed (`ec4c5fa`) |
| IF-07 | Medium | `pqhybridsign` | Unzeroized stateful `M'` buffers, classical sign after stateless budget charge, missing `precheck` in `verify_stateless_bound`, and missing action check in stateless SHRINCS signing | `Vrf.lean` (`verifyHybridVrf_enforces_precheck`), `Zeroize.lean` (`Z-12`) | Fixed (`273b035`) |
| IF-08 | Medium | `pqhybridsign-py` | Secret `extract_bytes` copies and `codes` vector lacked `Zeroizing` wrappers | `Zeroize.lean` (`Z-14`) | Fixed (`7452446`) |
| IF-09 | Medium | `pqhybridsign-wasm` | `derive_hard_junction`, `derive_hard_junction_path`, and `derive_vrf_stateless_key` took borrowed `&[u8]` without zeroizing linear-memory copies | `Zeroize.lean` (`Z-15`) | Fixed (`0cf8caa`) |
| IF-10 | Medium | `pqhybridsign-cffi` | Unzeroized `chain_codes.to_vec()` copy and missing `ranges_overlap` aliasing checks in seed and keygen entry points | `Bindings/Abi.lean` (`rangesOverlap_symm`), `Zeroize.lean` (`Z-16`) | Fixed (`099fb07`) |
| IF-11 | Medium | `pqhybridsign-abi` | Short `sig_out` spent a one-time leaf or permanent FORS-C stateless budget unit before failing | `Bindings/Abi.lean` (`abiSignPreflight_spends_nothing_when_short`) | Fixed (`bcccee2`) |

## Finding details

### IF-01 Unzeroized SHA-256, HMAC-SHA256, and HKDF-SHA256 secret states

`mnemonic.rs::bip32_ed25519_root` hashed the 64-byte BIP-39 root seed with `hmac::Hmac<Sha256>`, which provides neither `Zeroize` nor `Drop`. `derive.rs::keyed` left the `hkdf::Hkdf<Sha256>` `HmacCore` ipad and opad states unzeroized after expansion.

### IF-02 Unzeroized BLAKE2b-256 hash state and chain-code copies

`mnemonic.rs::substrate_ed25519_seed` and `chain_codes` hashed secret seeds and private hard junctions through `blake2::Blake2b256`, which has no `Drop` wipe. `chain_codes` also collected plain `[u8; 32]` elements before wrapping the vector.

### IF-03 Reallocation risk in `normalize_mnemonic`

`mnemonic.rs::normalize_mnemonic` called `words.join(" ")` into a plain `String` before `parse` wrapped it in `Zeroizing`. Pre-sizing a `Zeroizing<String>` removes the unzeroized intermediate copy.

### IF-04 Unhedged caller RNG in Sr25519 signing and VRF

`Sr25519::sign` and `Sr25519::vrf_evaluate` seeded `SeededRng` directly with caller RNG bytes. Mixing the secret key, caller randomness, and message or VRF transcript through `SecretSha512` under dedicated hedged domains defends against stuck or rolled-back RNGs.

### IF-05 Unbounded `max_signatures_from_vk` return value

`ShrincsScheme::max_signatures_from_vk` returned raw bundle bytes 64..68 without checking `1..=4096`. A crafted verify key could pass `0` or `u32::MAX` into `decode_path_selected`, violating the `PqStatefulScheme::max_signatures_from_vk` contract.

### IF-06 All-zero `next_commitment` accepted by rotation

`rotation::sign_rotation` and `verify_rotation` did not reject `[0u8; 32]` in `payload.next_commitment`, although `shrincs::bundle::verify_bundle` refuses all-zero commitments. Signing spent an irreversible stateless budget unit on an uninstallable target, and verification returned an uninstallable `NextStoredPublicKey`.

### IF-07 Stateful framing, ordering, precheck, and action-context gaps

Four contract gaps existed in the stateful path:

1. `stateful_composite.rs` and `rotation.rs` left heap `M'` and `M'_rotation` frames unzeroized.
2. `stateful_composite.rs::sign_stateless` ran `classical_sign` after `spend_stateless_budget`.
3. `vrf.rs::verify_stateless_bound` omitted `<S::Pq as PqStatefulScheme>::precheck(&message)`.
4. `shrincs/scheme.rs::sign_stateless` and `sign_stateless_rotation` omitted `action::valid_action_context(&action_ctx)` before signing.

### IF-08 Unzeroized secret input buffers in `pqhybridsign-py`

`stateless.rs`, `stateful.rs`, `vrf.rs`, and `seed.rs` extracted secret seeds, keys, and chain codes with `extract_bytes` into plain `Vec<u8>` values instead of `Zeroizing<Vec<u8>>`.

### IF-09 Unzeroized secret inputs in `pqhybridsign-wasm`

`derive_hard_junction`, `derive_hard_junction_path`, and `derive_vrf_stateless_key` accepted `&[u8]` slices, leaving wasm-bindgen linear-memory copies unzeroized, and did not zeroize chain codes or Substrate hard paths.

### IF-10 Unzeroized chain-code copy and missing aliasing guards in `pqhybridsign-cffi`

`pqhs_derive_hard_junction_path` allocated an unzeroized `Vec<[u8; 32]>` copy when the input slice already provided `&[[u8; 32]]`. Seed and keygen entry points also omitted `ranges_overlap` checks before constructing overlapping Rust slices.

### IF-11 Short `sig_out` spent stateful leaves and stateless budget in `pqhybridsign-abi`

`sign_stateful_suite`, `sign_stateless_suite`, `sign_one`, and `sign_one_stateless` checked `sig_out.len()` after committing a one-time leaf or spending a permanent FORS-C stateless budget unit, even though the caller already has the exact signature length up front.

## Cross-audit traceability

`formal/PQHybridSign/Audit/Requirements.lean` tracks all 37 formal requirements across the five October 2026 audits:

- Aeon October 2026: `AEON-WP2`, `AEON-WP4`
- CertiK October 2026: `QPA-01` through `QPA-13`
- Grego October 2026: `W2-002`, `W2-003`
- Internal October 2026: `F-01` through `F-09`
- Internal Formalization: `IF-01` through `IF-11`
