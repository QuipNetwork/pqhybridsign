# Lean 4 formal specification and conformance report (`pqhybridsign`)

The `formal/` directory holds a machine-checked Lean 4 (`v4.37.0`) formal specification for the `pqhybridsign` workspace, compile-enforced templates for new algorithm integrations, and an executable differential conformance oracle (`pqhs-spec-check`) that cross-checks the compiled Rust code byte-for-byte.

## Proof trust base and axiom audit

Every module under `formal/` builds with zero errors, zero warnings, zero `sorry` placeholders, and zero custom axioms.

Running `#print axioms PQHybridSign.Audit.masterConformanceWitness` audits primary theorems across all 11 `Core` modules, `Bindings/Abi`, `Templates`, and all 37 type-checked `auditRequirements` witnesses in one check and reports Lean core axioms alone:

```text
[propext, Classical.choice, Quot.sound]
```

No theorem relies on `sorryAx`, `Lean.ofReduceBool`, or native compiler trust axioms. `scripts/check-formal.sh` enforces the build, `sorry`/axiom scan, `#print axioms` output, self-test, and differential conformance in `make check-formal` and the GitLab CI `formal` job.

## Specification architecture

| Module | Rust target | Proven properties |
|---|---|---|
| `PQHybridSign/Core/Types.lean` | `error.rs`, `stateful.rs`, `suite.rs`, `shrincs/scheme.rs` | Big-endian and little-endian integer encoding (`u32_be_roundtrip`, `u32_be_from_roundtrip`, `u64ToBeBytes_injective`), `Choice` commutativity and bitwise conjunction equivalence, suite code and name injectivity, QUIP HD algorithm injectivity |
| `PQHybridSign/Core/Domain.lean` | All domain strings across core crate | Pairwise disjointness and prefix-freedom of all hash domains (`allHashDomains_nodup`, `allHashDomains_prefix_free`), including `ed25519VrfHkdfSalt` (`"pqhybridsign/ecvrf-ed25519/make-bytes/v1\0"`), `cryptoKeyVrfDomain`, and `bip39MnemonicSaltPrefix`; universal first-byte separation of all 4 HKDF info prefixes (`hkdf_info_disjoint`); uniqueness and NUL-ended prefix-freedom of all 12 signing labels and 8 rotation labels (`valid_labels_prefix_free`); registry table (`namedDomainConstants`) |
| `PQHybridSign/Core/Crypto.lean` | `sha2`, `secret_sha512.rs` | Pure-Lean executable SHA-256, SHA-512, HMAC-SHA256, HMAC-SHA512, HKDF-SHA256, PBKDF2-HMAC-SHA512, and RFC 7693 BLAKE2b-256 validated by kernel-checked (`decide +kernel`) KAT theorems across FIPS 180-4, RFC 4231, RFC 5869 Test Cases 1 through 3, and RFC 7693 (`verifyCryptoKats_sound`) |
| `PQHybridSign/Core/Message.lean` | `message.rs` | Key commitment preimage injectivity (`publicKeyCommitmentPreimage_injective`), `M'` framing injectivity (`buildMPrime_injective`), exact length agreement, `n > 32` QPA-13 separation (`mPrime_always_longer_than_32_bytes`), `no_alloc` vs `alloc` parity (`buildMPrimeWithLimit_alloc_parity`) |
| `PQHybridSign/Core/Encoding.lean` | `encoding_delta.rs`, `encoding_path.rs` | Delta round-trip (`delta_roundtrip`), delta canonicality (`delta_canonical`), bounded PQ length (`delta_decode_bounded`), path-selected stateful and stateless round-trip and canonicality (`path_selected_canonical`), out-of-range `LeafCount` rejection before body slicing, unknown selector rejection |
| `PQHybridSign/Core/Component.lean` | `component.rs`, `classical/`, `pq/`, `shrincs/` | 3-field and 4-field nonce/hedged seed preimage injectivity (`deriveSeedPreimage_injective`, `deriveHedgedSeedWithLabelPreimage_injective`), cross-domain disjointness across all six seed domains (`all_six_seed_domains_cross_disjoint`), strict RFC 8032 Ed25519 guard conjunction (`ed25519_strict_accept_implies_all_guards`), Sr25519 identity and `u32::MAX` rejection, SHRINCS `max_signatures_from_vk` `1..=4096` bound (`validateMaxSignaturesFromVk_in_range`), variable-length `minSignatureLen..=maxSignatureLen` bounds on `PqSpec`, and `sign_checks_lengths_before_entropy` on `ClassicalSpec` |
| `PQHybridSign/Core/Composite.lean` | `composite.rs`, `composite_delta.rs` | Hybrid EUF-CMA AND-gate reduction for fixed and delta suites (`verifyFixed_requires_both_components`, `verifyDelta_requires_both_components`), fixed and delta sign-then-verify correctness (`signFixed_verify_correct`, `signDelta_verify_correct`), BUFF strong non-separability (`strong_non_separability`), decode-before-framing order, output buffer zeroing on error |
| `PQHybridSign/Core/Derive.lean` | `derive.rs`, `mnemonic.rs` | Universal HKDF domain disjointness (`hkdf_domains_universally_disjoint`), same-domain info injectivity, hard-junction empty-path identity and append associativity, BIP-39 root seed (`bip39RootSeed`), QUIP HD `< 2^31` guard (`checkHdLevels_rejects_high_bit`), UTF-8 byte-length and `u64::MAX` overflow validation in `isValidHardJunctionBody`, `junctionChainCode` and `deriveChainCodes`, and Substrate hard-only junction rejection (`soft_junction_rejected`) |
| `PQHybridSign/Core/Stateful.lean` | `stateful.rs`, `policy.rs`, `budget.rs`, `rotation.rs`, `shrincs/bundle.rs` | `KeyIdentity` preimage injectivity, commit-before-sign and strict leaf monotonicity (`signAfterCommit_strictly_monotonic`), epoch freeze monotonicity and no-replay under `LeafPolicyMachine` (`accept_prevents_replay`), fail-closed `StatelessBudgetStore` cap soundness (`spendBudget_never_exceeds_bound`), 164-byte `ShrincsVerifyBundle` model proving `budgetKey_invariant_under_stateful_graft`, `RotationPayload` round-trip, canonicality, and IF-06 zero `next_commitment` rejection |
| `PQHybridSign/Core/Vrf.lean` | `vrf.rs` | `bound_input` and `binding_message` preimage injectivity, VRF output uniqueness invariant under PQ hedging (`hybridVrf_output_unique_under_hedging`), stateless `precheck` gate, QPA-13 Ed25519 composite vs VRF non-collision |
| `PQHybridSign/Core/Zeroize.lean` | All 5 crates | Monadic bracket lifecycle state machine (`SecretLifecycle.live` to `.zeroized` on both `.ok` and `.error` exits via `withZeroizedSecret_always_zeroizes` and `withTwoZeroizedSecrets_always_zeroizes`), paired with a 16-site code-audit registry (`all_mandatory_secret_sites_safe`) verified empirically against process memory by `crates/pqhybridsign-cffi/tests/c/residue.c` |
| `PQHybridSign/Bindings/Abi.lean` | `pqhybridsign-abi`, `pqhybridsign-cffi` | Suite code `1..=6` and name bijections, ABI error code `1..=25` injectivity with code `4` permanently retired, CFFI error code `0, 1..=25, 100..=102` injectivity, exact wire-size tables for all 6 suites across all 4 SHRINCS profiles, IF-11 exact pre-flight zero-spend proof and faithful post-commit spend on `grindAbort` (`abiStatefulSignPreflight_preserves_spend_on_grindAbort`), CFFI `ranges_overlap` symmetry |
| `PQHybridSign/Audit/Requirements.lean` | All five October 2026 audits | Machine-checked 37-item traceability matrix where each entry carries a type-checked proposition and proof witness, plus `masterConformanceWitness` covering every module |

## Compile-enforced templates for new algorithm integrations

Contributors adding a new classical scheme, post-quantum scheme, stateful scheme, or hybrid suite must instantiate the corresponding Lean template before merging Rust code. Lean rejects any candidate that omits a security proof obligation.

| Template file | Target integration | Compile-checked proof obligations |
|---|---|---|
| `PQHybridSign/Templates/ClassicalScheme.lean` | New `ClassicalScheme` (such as Ed448 or P-256) | 64-byte signature width, explicit `ClassicalNonceStrategy` (`wrapperHedged` factoring through `deriveSeedPreimage` with prefix-free domains or `primitiveDeterministic`), linked `maxTranscriptFieldLen`, strict invalid-key rejection (`strict_key_guard`), length-before-entropy ordering, fail-closed entropy |
| `PQHybridSign/Templates/PqScheme.lean` | New stateless `PqScheme` (such as ML-DSA-65, Falcon, or SLH-DSA) | Fixed or 1-byte delta wire bounds (`minSignatureLen..=maxSignatureLen`, `maxLen - minLen < 256`), explicit `PqNonceStrategy` (`wrapperHedged` with prefix-free domains or `primitiveInternal`), length-before-entropy ordering, fail-closed RNG |
| `PQHybridSign/Templates/StatefulPqScheme.lean` | New `PqStatefulScheme` (such as XMSS or a new SHRINCS profile) | 32-byte commitment, leaf capacity within `1..=4096`, `maxSignaturesFromVk` bound enforcement, fixed non-empty stateless budget material, positive budget cap, prefix-free domain, real `signStateful`/`signStateless`/`signRotation`/`verify*` operations with commit-before-sign, budget-cap, precheck, and zero-target rotation proofs |
| `PQHybridSign/Templates/HybridSuite.lean` | New stateless or stateful hybrid suite | Fresh NUL-ended suite label disjoint from all existing signing labels, rotation labels, and `allHashDomains` (prefix-free), non-zero fresh ABI code outside `1..=6`, fresh ABI name, optional QUIP HD algorithm ID `< 2^31` outside `0x102..0x402`, plus `StatefulHybridSuiteTemplate` |
| `PQHybridSign/Templates/ExampleInstantiation.lean` | Non-vacuity proof | Concrete zero-`sorry` inhabitants for wrapper-hedged classical, RFC-deterministic classical, fixed-length PQ, variable-length delta PQ (`600..=666`, proving a 600-byte signature verifies), stateful PQ, fixed hybrid (`ABI 7`), delta hybrid (`ABI 8`), and stateful hybrid (`ABI 9`) templates |

### Integration checklist for a new algorithm

1. Add a new Lean module instantiating `ClassicalSchemeTemplate`, `PqSchemeTemplate`, or `StatefulPqSchemeTemplate`.
2. Instantiate `HybridSuiteTemplate` or `StatefulHybridSuiteTemplate` for each new suite combination and verify `bash scripts/check-formal.sh` passes with zero warnings and zero `sorry`.
3. Add the new domain strings, suite labels, wire sizes, and ABI codes to `Domain.lean` and `Bindings/Abi.lean`.
4. Implement the Rust component, suite macro entry, ABI dispatch, CFFI header, Python binding, and WASM binding.
5. Extend `crates/pqhybridsign/tests/lean_conformance.rs` and `crates/pqhybridsign-abi/tests/lean_conformance.rs` to cross-check the new suite against `pqhs-spec-check`.

## Differential conformance and CI enforcement

`scripts/check-formal.sh` (invoked via `make check-formal` and the GitLab CI `formal` job with pinned, SHA-256-verified Lean 4 `v4.37.0`) enforces all five stages:

1. `lake build` in `formal/` with zero errors and zero warnings.
2. Source check confirming zero `sorry` or custom `axiom` declarations under `formal/PQHybridSign/`.
3. `#print axioms PQHybridSign.Audit.masterConformanceWitness` asserting exact equality to `[propext, Classical.choice, Quot.sound]`.
4. `pqhs-spec-check --self-test` validating SHA-256, SHA-512, HMAC-SHA256, HMAC-SHA512, HKDF-SHA256, BLAKE2b-256, delta and path-selected encodings, rotation round-trip and `IF-06`, `LeafPolicyMachine`, stateless budget accounting, and ABI tables.
5. `PQHS_REQUIRE_LEAN_CONFORMANCE=1` differential conformance across all four SHRINCS profiles (`profile-256s`, `profile-256s-sha2`, `profile-128s-q18`, `profile-128s-q20`) in `crates/pqhybridsign/tests/lean_conformance.rs` and ABI-level conformance in `crates/pqhybridsign-abi/tests/lean_conformance.rs`, cross-checking:
   - `public_key_commitment` and `m_prime` across all 6 suites and context boundary lengths (`0`, `3`, `255`, and rejected `256`)
   - `derive_component_seeds`, `derive_hard_junction`, and `derive_stateless_vrf_seed`
   - `KeyIdentity::derive` and `BudgetKey::from_material`
   - `encode_delta` and `decode_delta` across valid lengths (`600`, `633`, `666`) and rejected length `599`
   - `encode_path_selected` and `decode_path_selected` (stateful and stateless) plus `QPA-11` out-of-range `LeafCount` and bad selector rejection
   - `RotationPayload` raw wire encoding and decoding (including all-zero `next_commitment`) plus separate `ROTATION_INSTALLABLE` (`IF-06`) rejection
   - `mnemonic::pq_seed` (including `>= 2^31` `W2-002` rejection), `bip39_root_seed_from_mnemonic`, `substrate_ed25519_seed`, and hard-junction `CHAIN_CODES` (`W2-003` rejection of `> u64::MAX`, `0x`, `+`, soft `/`)
   - `vrf::bound_input`, `vrf::binding_message`, and all six `NONCE_SEED` derivations (`Sr25519` and `Falcon512` deterministic/hedged)
   - `LeafPolicyMachine` (`POLICY_TRACE`), `spend_stateless_budget` (`BUDGET_TRACE`), and `DOMAIN_CONSTANT` parity
   - Exact 5-field `SUITE_SIZES` (`pkLen`, `skLen`, `minSigLen`, `maxSigLen`, `vrfProofMaxLen`), `SUITE_FROM_NAME`, and all 24 `AbiError` codes (plus retired code `4`) directly against `pqhybridsign-abi`
