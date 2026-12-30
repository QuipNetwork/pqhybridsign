# Internal formalization audit applicable findings (`pqhybridsign`)

This document records the 11 specification violations (`IF-01` through `IF-11`) discovered by formalizing the `pqhybridsign` workspace in Lean 4 (`formal/`), including all Round 1, Round 2, and Round 3 review hardenings.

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
| IF-01 | Medium | `pqhybridsign` | Unzeroized `Hmac<Sha256>` in `bip32_ed25519_root` and `Hkdf<Sha256>` PRK residual in `derive.rs` | `Crypto.lean` (`hkdfSha256_kat_rfc5869_tc1`), `Zeroize.lean` (`withZeroizedSecret_always_zeroizes`, `Z-03`) | Fixed (`2cd3a79`, `738b1b2`) |
| IF-02 | Medium | `pqhybridsign` | Unzeroized `Blake2b256` state, stack copies in `substrate_ed25519_seed` and `chain_codes`, and `ChainCode` copies in `substrate_sr25519_seed` | `Crypto.lean` (`blake2b256_kat_abc`), `Zeroize.lean` (`withZeroizedSecret_always_zeroizes`, `Z-04`, `Z-06`) | Fixed (`8f83937`, `681d133`, `738b1b2`) |
| IF-03 | Low | `pqhybridsign` | `normalize_mnemonic` used `words.join(" ")` before wrapping in `Zeroizing` | `Derive.lean` (`normalizeMnemonic_presized_zero_realloc_and_wipes`), `Zeroize.lean` (`withZeroizedSecret_zeroizes_on_error`, `Z-05`) | Fixed (`fb32807`, `738b1b2`, `c509b17`) |
| IF-04 | Medium | `pqhybridsign` | `Sr25519::sign` and `Sr25519::vrf_evaluate` passed raw caller RNG bytes without 4-field wrapper-level hedging | `Component.lean` (`deriveHedgedSeedWithLabelPreimage_injective`) | Fixed (`2fda687`, `33a094d`) |
| IF-05 | Medium | `pqhybridsign` | `ShrincsScheme::max_signatures_from_vk` did not check the `1..=4096` leaf capacity bound | `Component.lean` (`validateMaxSignaturesFromVk_in_range`) | Fixed (`105e563`) |
| IF-06 | Medium | `pqhybridsign` | `rotation::sign_rotation` and `verify_rotation` accepted an all-zero `next_commitment` | `Stateful.lean` (`signRotation_rejects_zero_next_commitment`, `verifyRotation_sound`, `verifyRotation_rejects_zero_next_commitment`) | Fixed (`ec4c5fa`, `738b1b2`) |
| IF-07 | Medium | `pqhybridsign` | Unzeroized stateful `M'` buffers, classical sign after stateless budget charge, missing `precheck` in `verify_stateless_bound`, and missing action check in stateless SHRINCS signing | `Stateful.lean` (`signStatelessComposite_*`, `verify*Composite_rejects_*`, `ActionContext`), `Vrf.lean` (`verifyHybridVrf_enforces_precheck`), `Zeroize.lean` (`Z-12`) | Fixed (`273b035`, `738b1b2`) |
| IF-08 | Medium | `pqhybridsign-py` | Reallocating `Vec<[u8; 32]>` growth buffers and stack element copies in `derive_hard_junction_path`, unzeroized stack `out` array in `vrf_make_bytes`, Python `bool` acceptance in `next_leaf` and integer parameters, and double hypertree derivation holding the GIL | `Zeroize.lean` (`preAllocatedSecretVec_zero_realloc_and_wipes`, `Z-14`) | Fixed (`7452446`, `681d133`, `d772fc8`, `2f46776`) |
| IF-09 | Medium | `pqhybridsign-wasm` | `derive_hard_junction`, `derive_hard_junction_path`, and `derive_vrf_stateless_key` took borrowed `&[u8]` without zeroizing linear-memory copies, `vrf_make_bytes` used an unzeroized stack `out` array, `JsJournal::bound_key` accepted `undefined`, and the npm wrapper omitted path-separated stateful verifiers and full JS argument validation | `Zeroize.lean` (`withOwnedWasmSecret_wipes_linear_memory`, `Z-15`) | Fixed (`0cf8caa`, `681d133`, `1432fd7`, `d772fc8`, `9635799`, `6869791`, `738b1b2`) |
| IF-10 | Medium | `pqhybridsign-cffi` | Unzeroized `chain_codes.to_vec()` copy, pre-overlap output clearing in `guard_output`, incomplete aliasing guards across output-writing, verify, and handle/vtable CFFI entry points, and late `check_no_aliasing` in `pqhs_vrf_key_derive` | `Bindings/Abi.lean` (`checkNoAliasing_null_precedes_overlap`, `checkNoAliasing_rejects_overlap`), `Zeroize.lean` (`Z-16`) | Fixed (`099fb07`, `7d94f7f`, `c3d12a2`, `d772fc8`, `f1000e4`) |
| IF-11 | Medium | `pqhybridsign-abi` | Short `sig_out` spent a one-time leaf or permanent FORS-C stateless budget unit, `sign_stateless_suite` imported `sk` before checking `sig_out`, `keygen_stateful_from_seed` and `VrfStatelessKey::derive` ran keygen before checking output lengths, stateful verification cloned untrusted `sig` slices with `sig.to_vec()`, and stateful handle keygen required a second import pass | `Bindings/Abi.lean` (`abiStatefulSignPreflight_preserves_spend_on_grindAbort`) | Fixed (`bcccee2`, `f50e668`, `4f4e866`, `54cfe72`, `d772fc8`, `2f46776`) |

## Finding details

### IF-01 Unzeroized SHA-256, HMAC-SHA256, and HKDF-SHA256 secret states

`mnemonic.rs::bip32_ed25519_root` hashed the 64-byte BIP-39 root seed with `hmac::Hmac<Sha256>`, which provides neither `Zeroize` nor `Drop`. `derive.rs::keyed` left the `hkdf::Hkdf<Sha256>` `HmacCore` ipad and opad states unzeroized after expansion.

### IF-02 Unzeroized BLAKE2b-256 hash state and chain-code copies

`mnemonic.rs::substrate_ed25519_seed` and `chain_codes` hashed secret seeds and private hard junctions through `blake2::Blake2b256`, which has no `Drop` wipe. `chain_codes` also collected plain `[u8; 32]` elements before wrapping the vector. `substrate_sr25519_seed` also passed `ChainCode(*code)` and discarded the returned child `ChainCode` without zeroizing either array.

### IF-03 Reallocation risk in `normalize_mnemonic`

`mnemonic.rs::normalize_mnemonic` called `words.join(" ")` into a plain `String` before `parse` wrapped it in `Zeroizing`. Pre-sizing a `Zeroizing<String>` removes the unzeroized intermediate copy.

### IF-04 Unhedged caller RNG in Sr25519 signing and VRF

`Sr25519::sign` and `Sr25519::vrf_evaluate` seeded `SeededRng` directly with caller RNG bytes. Mixing the secret key, caller randomness, `label`, and message or VRF input through a 4-field `SecretSha512` preimage under dedicated hedged domains defends against stuck or rolled-back RNGs and provides uniform label separation across both signing and VRF evaluation. `Sr25519::vrf_evaluate` also dropped a redundant `(*secret).clone()` before constructing the `Keypair`.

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

### IF-08 Unzeroized chain-code reallocations and VRF output buffer in `pqhybridsign-py`

`bytes_in.rs::extract_bytes` already returned `Zeroizing<Vec<u8>>` at baseline `cbd6f8e`. The concrete zeroization gaps in `pqhybridsign-py` were:

1. `seed.rs::derive_hard_junction_path` pushed `[u8; 32]` elements into a growing `Vec`, which frees intermediate heap allocations without zeroization on growth and copies each element through an unzeroized stack array.
2. `vrf.rs::vrf_make_bytes` wrote the 32-byte VRF output into a plain stack `[u8; 32]` buffer instead of `Zeroizing<[u8; 32]>`.

Pre-collecting Python object references and pre-allocating `Zeroizing<Vec<[u8; 32]>>` removes heap reallocations. Direct slot writes and `Zeroizing::new([0u8; VRF_OUTPUT_LEN])` for `out` eliminate the stack copies, and the redundant outer `Zeroizing::new(extract_bytes(...)?)` wrappers were removed.

### IF-09 Unzeroized secret inputs and VRF output buffer in `pqhybridsign-wasm`

`derive_hard_junction`, `derive_hard_junction_path`, and `derive_vrf_stateless_key` accepted `&[u8]` slices, leaving wasm-bindgen linear-memory copies unzeroized, and did not zeroize chain codes or Substrate hard paths. `vrf_make_bytes` also held its 32-byte output on the stack without `Zeroizing`.

### IF-10 Unzeroized chain-code copy and incomplete aliasing guards in `pqhybridsign-cffi`

`pqhs_derive_hard_junction_path` allocated an unzeroized `Vec<[u8; 32]>` copy when the input slice already provided `&[[u8; 32]]`. Output-writing CFFI entry points across `keygen.rs`, `seed.rs`, `sign.rs`, `vrf.rs`, and `stateful.rs` also lacked a uniform null-first pairwise `ranges_overlap` check covering every output slice, input slice, and scalar output pointer, and `guard_output` could clear an aliased input buffer on `PQHS_ERR_ALIASED_BUFFERS`.

### IF-11 Pre-flight buffer sizing and error precedence in `pqhybridsign-abi`

`sign_stateful_suite`, `sign_stateless_suite`, `sign_one`, and `sign_one_stateless` checked `sig_out.len()` after committing a one-time leaf or spending a permanent FORS-C stateless budget unit. Also, `sign_stateless_suite` ran `SecretKey::import` before checking `sig_out.len()`, and `keygen_from_seed` / `keygen_from_component_seeds` checked seed length before rejecting stateful suites with `WrongEntryPointForSuite`.

## Cross-audit traceability

`formal/PQHybridSign/Audit/Requirements.lean` links all 37 formal requirements across the five October 2026 audits to type-checked Lean 4 proof witnesses:

- Aeon October 2026: `AEON-WP2`, `AEON-WP4`
- CertiK October 2026: `QPA-01` through `QPA-13`
- Grego October 2026: `W2-002`, `W2-003`
- Internal October 2026: `F-01` through `F-09`
- Internal Formalization: `IF-01` through `IF-11`
