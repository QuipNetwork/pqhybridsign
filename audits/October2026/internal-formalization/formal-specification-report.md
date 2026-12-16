# Lean 4 formal specification and conformance report (`pqhybridsign`)

The `formal/` directory holds a machine-checked Lean 4 (`v4.37.0`) formal specification for the entire `pqhybridsign` workspace, compile-enforced templates for new algorithm integrations, and an executable differential conformance oracle (`pqhs-spec-check`) that cross-checks the compiled Rust code byte-for-byte.

## Proof trust base and axiom audit

Every module under `formal/` builds with zero errors, zero warnings, zero `sorry` placeholders, and zero custom axioms.

Running `#print axioms` on `PQHybridSign.Audit.masterConformanceWitness` and every security theorem reports Lean core axioms alone:

```text
[propext, Classical.choice, Quot.sound]
```

No theorem relies on `sorryAx`, `Lean.ofReduceBool`, or native compiler trust axioms.

## Specification architecture

| Module | Rust target | Proven properties |
|---|---|---|
| `PQHybridSign/Core/Types.lean` | `error.rs`, `stateful.rs`, `suite.rs`, `shrincs/scheme.rs` | Big-endian `u32` and `u64` round-trip and injectivity (`u32_be_roundtrip`, `u32_be_from_roundtrip`, `u64ToBeBytes_injective`), `Choice` commutativity and bitwise conjunction equivalence, suite code and name injectivity, QUIP HD algorithm injectivity |
| `PQHybridSign/Core/Domain.lean` | All domain strings across core crate | Pairwise disjointness of all 18 hash domains (`allHashDomains_nodup`), universal first-byte separation of all 4 HKDF info prefixes (`hkdf_info_disjoint`), uniqueness and NUL-ended prefix-freedom of all 12 signing labels and 8 rotation labels (`valid_labels_prefix_free`) |
| `PQHybridSign/Core/Crypto.lean` | `sha2`, `secret_sha512.rs` | Pure-Lean executable SHA-256, SHA-512, HMAC-SHA256, HMAC-SHA512, and HKDF-SHA256 validated by FIPS 180-4, RFC 4231, and RFC 5869 KATs (`verifyCryptoKats`) |
| `PQHybridSign/Core/Message.lean` | `message.rs` | Key commitment preimage injectivity (`publicKeyCommitmentPreimage_injective`), `M'` framing injectivity (`buildMPrime_injective`), exact length agreement, `n > 32` QPA-13 separation (`mPrime_always_longer_than_32_bytes`), `no_alloc` vs `alloc` parity (`buildMPrimeWithLimit_alloc_parity`) |
| `PQHybridSign/Core/Encoding.lean` | `encoding_delta.rs`, `encoding_path.rs` | Delta round-trip (`delta_roundtrip`), delta canonicality (`delta_canonical`), bounded PQ length (`delta_decode_bounded`), path-selected stateful and stateless round-trip and canonicality (`path_selected_canonical`), out-of-range `LeafCount` rejection before body slicing, unknown selector rejection |
| `PQHybridSign/Core/Component.lean` | `component.rs`, `classical/`, `pq/`, `shrincs/` | Nonce and hedged seed preimage injectivity (`deriveSeedPreimage_injective`), hedged vs deterministic domain disjointness, strict RFC 8032 Ed25519 guard conjunction (`ed25519_strict_accept_implies_all_guards`), Sr25519 identity and `u32::MAX` rejection, SHRINCS `max_signatures_from_vk` `1..=4096` bound (`validateMaxSignaturesFromVk_in_range`) |
| `PQHybridSign/Core/Composite.lean` | `composite.rs` | Hybrid EUF-CMA AND-gate reduction for fixed and delta suites (`verifyFixed_requires_both_components`, `verifyDelta_requires_both_components`), fixed sign-then-verify correctness, BUFF strong non-separability (`strong_non_separability`), decode-before-framing order, output buffer zeroing on error |
| `PQHybridSign/Core/Derive.lean` | `derive.rs`, `mnemonic.rs` | Universal HKDF domain disjointness (`hkdf_domains_universally_disjoint`), same-domain info injectivity, hard-junction empty-path identity and append associativity, QUIP HD `< 2^31` guard (`checkHdLevels_rejects_high_bit`), Substrate hard-only junction rejection (`soft_junction_rejected`) |
| `PQHybridSign/Core/Stateful.lean` | `stateful.rs`, `policy.rs`, `budget.rs`, `rotation.rs` | `KeyIdentity` preimage injectivity, commit-before-sign and strict leaf monotonicity (`signAfterCommit_strictly_monotonic`), epoch freeze monotonicity and no-replay under `LeafPolicyMachine` (`accept_prevents_replay`), fail-closed `StatelessBudgetStore` cap soundness (`spendBudget_never_exceeds_bound`), `RotationPayload` round-trip, canonicality, and IF-06 zero `next_commitment` rejection |
| `PQHybridSign/Core/Vrf.lean` | `vrf.rs` | `bound_input` and `binding_message` preimage injectivity, VRF output uniqueness invariant under PQ hedging (`hybridVrf_output_unique_under_hedging`), stateless `precheck` gate, QPA-13 Ed25519 composite vs VRF non-collision |
| `PQHybridSign/Core/Zeroize.lean` | All 5 crates | Secret lifecycle contract covering 16 audited zeroization sites across `pqhybridsign`, `pqhybridsign-py`, `pqhybridsign-wasm`, and `pqhybridsign-cffi` (`all_mandatory_secret_sites_safe`) |
| `PQHybridSign/Bindings/Abi.lean` | `pqhybridsign-abi`, `pqhybridsign-cffi` | Suite code `1..=6` and name bijections, ABI error code `1..=25` injectivity with code `4` permanently retired, CFFI error code `0, 1..=25, 100..=102` injectivity, exact wire-size tables for all 6 suites across all 4 SHRINCS profiles, IF-11 pre-flight zero-spend proof (`abiSignPreflight_spends_nothing_when_short`), CFFI `ranges_overlap` symmetry |
| `PQHybridSign/Audit/Requirements.lean` | All five October 2026 audits | Machine-checked 37-item traceability matrix with unique IDs and `masterConformanceWitness` |

## Compile-enforced templates for new algorithm integrations

Contributors adding a new classical scheme, post-quantum scheme, stateful scheme, or hybrid suite must instantiate the corresponding Lean template before merging Rust code. Lean rejects any candidate that omits a security proof obligation.

| Template file | Target integration | Compile-checked proof obligations |
|---|---|---|
| `PQHybridSign/Templates/ClassicalScheme.lean` | New `ClassicalScheme` (such as Ed448 or P-256) | 64-byte signature width, fresh NUL-ended deterministic and hedged nonce domains disjoint from `allHashDomains`, strict invalid-key rejection (`strict_key_guard`), fail-closed entropy, zeroization certification |
| `PQHybridSign/Templates/PqScheme.lean` | New stateless `PqScheme` (such as ML-DSA-65 or SLH-DSA) | Fixed or 1-byte delta wire bounds (`maxLen - minLen < 256`), fresh deterministic and hedged nonce domains, length-before-entropy ordering, fail-closed RNG, zeroization certification |
| `PQHybridSign/Templates/StatefulPqScheme.lean` | New `PqStatefulScheme` (such as XMSS or a new SHRINCS profile) | 32-byte commitment, leaf capacity within `1..=4096`, `maxSignaturesFromVk` bound enforcement, fixed non-empty stateless budget material, positive budget cap, fresh domain, zero rotation target rejection, zeroization certification |
| `PQHybridSign/Templates/HybridSuite.lean` | New hybrid suite wiring classical + PQ + ABI | Fresh NUL-ended suite label disjoint from all 12 signing labels and 8 rotation labels, non-zero fresh ABI code outside `1..=6`, fresh ABI name, optional QUIP HD algorithm ID `< 2^31` outside `0x102..0x402`, automatic cross-suite `M'` and HKDF separation proofs |
| `PQHybridSign/Templates/ExampleInstantiation.lean` | Non-vacuity proof | Complete concrete instantiation (`ED448-ML-65` at ABI code `7` and `ExampleStatefulXmss`) compiling with zero `sorry` to prove every template obligation set is satisfiable |

### Integration checklist for a new algorithm

1. Add a new Lean module instantiating `ClassicalSchemeTemplate`, `PqSchemeTemplate`, or `StatefulPqSchemeTemplate`.
2. Instantiate `HybridSuiteTemplate` for each new suite combination and verify `lake build` passes with zero warnings and zero `sorry`.
3. Add the new domain strings, suite labels, wire sizes, and ABI codes to `Domain.lean` and `Bindings/Abi.lean`.
4. Implement the Rust component, suite macro entry, ABI dispatch, CFFI header, Python binding, and WASM binding.
5. Extend `crates/pqhybridsign/tests/lean_conformance.rs` to cross-check the new suite against `pqhs-spec-check`.

## Differential conformance verification

`crates/pqhybridsign/tests/lean_conformance.rs` invokes the compiled Lean binary `formal/.lake/build/bin/pqhs-spec-check` and verifies byte-for-byte agreement between the compiled Rust workspace and the Lean specification on:

- `public_key_commitment` and `m_prime` across all 6 suites and context boundary lengths (`0`, `3`, `255`, and rejected `256`)
- `derive_component_seeds`, `derive_hard_junction`, and `derive_stateless_vrf_seed`
- `KeyIdentity::derive` and `BudgetKey::from_material`
- `encode_delta` and `decode_delta` across valid lengths (`600`, `633`, `666`) and rejected length `599`
- `RotationPayload` encoding and decoding for `StatefulGraft` and `FullSwap`, plus rejection of all-zero `next_commitment`
- `mnemonic::pq_seed` (QUIP HD v1) across all 4 stateless suites and multiple `(account, index)` pairs
- `vrf::bound_input` and `vrf::binding_message` under `--features vrf`
- Exact compiled wire sizes (`pkLen`, `skLen`, `minSigLen`, `maxSigLen`) across all 6 suites for the active SHRINCS profile

During initial differential testing, `lean_conformance.rs` detected a draft wire-size discrepancy in the Lean `shrincsPathProfile` table (`29,092`-byte stateless signature and `496`-byte exported stateful secret key under `shrincs-256s`). Updating `Bindings/Abi.lean` to use the exact `hashsigs-rs 0.2.1` parameter equations closed the discrepancy and verified all checks byte-for-byte.
