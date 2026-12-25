# pqhybridsign 0.2.0: acceptance of the October 2026 audit findings

This document answers one question from the project owner: has the library been tested to make sure every audit finding is resolved?

**Subject.** The release candidate is `audit-october-2026` at `26f3692` (`26f36921810b7d7d5c78f5071835e4a4a0e6d50b`). polkadot-sdk `5f1a4b6` and quip-validator `ba2e500` pin this commit. The 0.2.0 release branch adds two regression tests on top of it (T1, `39658ec`, see below); its crate sources are byte-identical to `26f3692`.

**CI evidence.** Branch pipeline **3245051122** at `26f3692` succeeded.
- 25 of its 26 non-manual jobs passed.
- The 26th, `dependency-report`, failed. It is allowed to fail and is not a test job.
- `build-toolchain-image` is manual.

The T1 tests (see [T1](#t1-the-two-closing-tests)) run in the `test-debug`, `test-release` and `profile-matrix` jobs of every pipeline on the release branch.

**Method.**
- Review read every record at `26f3692`. Each fix commit the records name was checked with `git merge-base --is-ancestor <commit> 26f3692`.
- For each finding, review read the fix and the code that stands at the release candidate, then the bodies of the tests.
- Each test faced one question: would it fail without the fix?
- Every CI log line cited as evidence was checked against the public raw job logs of pipeline 3245051122.
- The negative controls ran on a scratch build at `26f3692` with rustc 1.100.1, the compiler of the CI image. Each makes one minimal source edit and reports pass or fail only.
- **[V]** marks a claim verified by reading the code or log, or by running a control. **[I]** marks an inference.

## Summary

**35 findings in the pqhybridsign records:**

| Audit | Findings |
|---|---|
| CertiK | 13 |
| internal | 9 |
| internal-formalization | 11 |
| Grego | 2 |
| Aeon | 0 (the record lists none as applicable) |

**Hacken**, whose records live in the polkadot-sdk fork and in quip-validator:
- 3 more findings have their fix in pqhybridsign.
- 4 Info findings are pin-dependent: their fix is outside the library but relies on its behaviour.
- The other 25 are excluded.

| Outcome | N | Findings |
|---|---|---|
| **Fixed, and a regression test exercises the fix, green in CI** | **16** | QPA-01 (as replaced by F-02), QPA-02, QPA-04, QPA-05, QPA-06, QPA-07, QPA-08, QPA-12; F-01, F-03, F-04, F-06; IF-05, IF-06, IF-11; W2-002 |
| **Fixed and tested, but part of the fix has no test** | **9** | QPA-03, QPA-09, QPA-10, QPA-11, F-02, IF-04, IF-08, IF-09, IF-10 |
| **Fixed, no test exercises the fix** (zeroization a unit test can't observe, or a property true by construction) | **6** | F-05, IF-01, IF-02, IF-03, IF-07, W2-003 |
| **Documentation only** (design choice, discussion item or doc fix) | **4** | QPA-13 (Discussion), F-07 and F-08 (documented design choices), F-09 (rustdoc fix) |
| **Open in the records** | **0** | No finding is recorded as open or won't-fix. [Open items](#open-items) lists what the records leave pending or accept, and what 0.2.0 does not resolve |
| Hacken, fix in pqhybridsign | 3 (+4 pin-dependent: F-2026-20524, F-2026-20514, F-2026-20519, F-2026-20521) | F-2026-20494 is tested. F-2026-20496 has no direct pqhybridsign test, but has consumer tests in the SDK and the validator. F-2026-20520 is mostly SDK code with no SDK test; its library side is QPA-03 |

F-02: T1 (`39658ec`) closes gaps 1 (canonical `s`) and 3 (small-order R); gap 2 (canonical R/A inside `verify`) has no isolated test and no known black-box construction.

**Every fix commit the records name is an ancestor of `26f3692`** [V]. The one exception is `cd07e2c`, which is a polkadot-sdk commit and not a pqhybridsign one.

**Two fixes are replaced by a later fix:**
- QPA-01's ZIP-215 rule was replaced by F-02's strict RFC 8032 verification, `eba71f8`. F-02 is what stands, and it is tested.
- Grego W2-003's `hybrid_leaf` was replaced by QPA-03's split derivation. `quip_hd.rs` does not exist at the release candidate.

## T1: the two closing tests

T1 (`39658ec`) adds two tests to `crates/pqhybridsign/tests/ed25519_strict.rs`, in the module `canonical_s_and_small_order_r`. Each test first shows that its forged signature would pass every other check: the `s + L` signature reduces to the original valid `s`, and the identity-`R` signature satisfies the cofactorless equation. So the named check is the only thing that refuses it.

- **`an_s_plus_l_malleation_of_a_valid_signature_is_rejected`** (F-02, canonical `s`). It turns a valid `(R, s)` into `(R, s + L)`, which reduces to the same scalar.
- **`an_identity_r_signed_by_the_key_holder_is_rejected`** (F-02 and QPA-01, small-order `R`). `R` is the identity, and `s = k·a` is made by the key holder. The cofactorless equation holds.

Controls on a scratch build of T1 with rustc 1.100.1, pass or fail only:

| Build | `ed25519_strict` result | The T1 tests |
|---|---|---|
| T1 as committed | 11 passed, 0 failed | both pass |
| NC-F02d: accept `s ≥ L` by reducing it mod L | 10 passed, 1 failed | `an_s_plus_l_malleation_of_a_valid_signature_is_rejected` fails; nothing else does |
| NC-F02e: delete only `\|\| r_point.is_small_order()` | 10 passed, 1 failed | `an_identity_r_signed_by_the_key_holder_is_rejected` fails; nothing else does |

The tree was restored and clean after the controls.

## Gaps

1. **F-02 (High), canonical `s`: closed by T1 (`39658ec`).**
   - Before T1, letting the verifier accept `s ≥ L` (control NC-F02d: reduce mod L instead of refusing) left the whole crate green: 433 passed and 0 failed across 34 test binaries.
   - Strict RFC 8032 requires the refusal, and the record claims it.
   - A regression would make signatures malleable by third parties: anyone holding a valid signature could make a second one, which is a consensus-relevant change.
   - `an_s_plus_l_malleation_of_a_valid_signature_is_rejected` is green at T1 and red under NC-F02d.
2. **F-02: no isolated regression test for canonical R or canonical A inside `verify`** [V: controls NC-F02f and NC-F02g, lax decoding of only R or only A inside `verify`, leave the suite green].
   - Canonical A at admission (`public_key_is_valid`) is tested: control NC-F02b, the y ∈ 2..18 alias loop in `ed25519_strict.rs`, and the validator's genesis admission probe.
   - **Why no straightforward black-box construction is known** [I]:
     - A test needs a signature that lax decoding accepts and strict decoding refuses.
     - An honest signature can't be re-encoded. `k = SHA-512(R_bytes ‖ A_bytes ‖ M)` hashes the encoded bytes, so a different encoding of the same point changes `k`, and `[s]B = R + [k]A` then fails under both decoders.
     - A signature made directly over a non-canonical encoding needs R (or A) to be a point with y < 19, the only non-small-order points with aliases, and with a known discrete log.
     - Mixed-order points don't help either. For R = P′ + T, choosing `k` can satisfy the torsion part, but the prime-order part still needs the discrete log of P′. The same holds for A.
   - Whether another construction exists is open.
   - If none does, a regression here would be just as hard to trigger in production [I].
   - The practical guards are structural: a source pin on `decode_canonical_point(r_bytes)` and `decode_canonical_point(pk)` in `verify`, or decoding through the one helper the admission tests already pin.
3. **F-02 / QPA-01, the small-order screen on R: closed by T1 (`39658ec`).**
   - Before T1, deleting only `|| r_point.is_small_order()` (control NC-F02e) left the crate at 433/0.
   - The older test that accepted this case was deleted in an integration merge, not inverted.
   - With a prime-order A, the only small-order R that satisfies the cofactorless equation is the identity, and only the key holder can make that signature. So this was a consensus-rule regression risk, not a forgery.
   - `an_identity_r_signed_by_the_key_holder_is_rejected` is green at T1 and red under NC-F02e.
4. **QPA-03, the per-site wipes: code only** [V, control NC-03b].
   - Making the ECVRF `s` a plain stack scalar again leaves the crate tests and the C residue check green.
   - The C-ABI stack wipe is tested: control NC-03a turns the residue check red, with 137 residues and 98 stack findings. But that wipe sits at the C ABI.
   - **Direct Rust callers, which include polkadot-sdk, get no wipe and no test.** DESIGN.md says so.
5. **Zeroization fixes that no test can observe** [I]: F-05, IF-01, IF-02, IF-03, IF-07 (part 1), IF-08 (the core part), IF-09 (the Rust side) and IF-10 (the copy removal).
   - Their named tests check that the new types give correct outputs, and would pass with the old code.
   - The C residue check is not a substitute. Its needles are derived seeds and mnemonic text, not hash states or chain codes, and the ABI stack wipe hides stack copies.
6. **IF-04: the two named hedged-signing tests pass without the fix** [V, control NC-04].
   - Removing the hedge (`seed = rnd.clone()` at both sites, as before `2fda687`) leaves both tests at 2/0 and the crate at 433/0.
   - Only `lean_internal_conformance`, in the `formal` job, pins the hedge.
7. **IF-07: no regression test for any of its four parts** [V]. Two of them can only trigger with probability about 2⁻²⁵⁶ on real SHRINCS, and only the Lean model covers them.
8. **QPA-09: no test calls the real `Sr25519::verify` with a field over 4 GiB** [V].
9. **QPA-10: the VRF part (`9f48c6a`) has no test** [V].
10. **QPA-11: the sr25519 part (`4c34f38`) has no test** [V].
11. **W2-003 and Hacken F-2026-20496: no pqhybridsign test states the property** that a hard-derived H4 key's post-quantum half is independent of the classical child [V].
    - It holds by construction: `pq_seed` takes no classical input.
    - The tests shaped like the finding are on the consumer side: quip-validator's `a_hard_derived_h4_key_keeps_its_own_post_quantum_half` (green in validator pipeline 3246544533, job `cargo-test` 19307493380) and the SDK's junction test.
12. **Tests that pass without checking anything:**
    - `lean_conformance` returns early and prints `ok` outside the `formal` job [V]. Its lines in `test-debug`, `test-release`, `no-std` and `profile-matrix` are not evidence.
    - `stateful_composite::tests::srsh_verification_rejects_an_identity_classical_key` stays green with QPA-02's identity check removed (control NC-02) [V].
      - It rejects through the PQ half (controls NC-02e and NC-02f): with the identity check dropped and `pq_ok` forced true it goes red, but with `pq_ok` forced true alone it stays green.
      - The reason is that C covers the zeroed classical bytes, so M′ changes and the fixture's SHRINCS signature fails.
      - Its comment, "The PQ half stays valid", has been false since QPA-05.
    - Seven other QPA-02 tests do go red [V].
13. **CI coverage:**
    - The key-binding VRF tests run only in `test-debug` and `test-release`, where the `vrf` feature is unified on. A grep guards this.
    - The SR-SH H6 vector regeneration (`regenerate-vrf-vectors`) never runs on `audit-october-2026` pipelines [V], so no branch pipeline re-derives the vector files.
    - The Python and C jobs report only totals: "159 passed" and "OK: all C ABI checks passed".
14. **Stale documentation** [V]:
    - DESIGN.md (sections "Mnemonic derivation" and "The stack wipe at the binding boundary") still says the HMAC, HKDF and BLAKE2b states can't be wiped. IF-01 and IF-02 fixed that.
    - Two comments still say the Ed25519 verifier follows ZIP-215: the VRF test documentation in `ed25519.rs`, and an assert message in `ed25519_strict.rs`.
    - `Requirements.lean` and `Derive.lean` map "W2-002" and "W2-003" to formal witnesses that don't cover Grego's findings.
15. **Hacken F-2026-20519 (pin-dependent): pqhybridsign has no composite-level test** that two messages under the empty nonce sign differently [V]. The property is tested only on the consumer side: SDK `360f727318` and `3540955`, validator `d07e23a`.

## Negative controls

How the controls ran:
- They ran on a scratch build at `26f3692` with rustc 1.100.1.
- Each control makes one minimal source edit, applied as an exact single-occurrence replacement, and runs the named tests. Then it restores the tree. The tree was clean at the start and at the end.
- A baseline of every command on the unmodified tree passed first.
- A "red" result means the tests compiled, ran and failed at the asserted test.

| Control | Finding | Edit | Tests | Expected | Result |
|---|---|---|---|---|---|
| NC-01a | QPA-01 / F-02 admission | `public_key_is_valid`: drop the small-order screen | `ed25519_strict`; `golden_conformance::ed_sh_import_rejects_a_small_order_classical_key`; `rotation::tests::valid_authorization_cannot_install_a_weak_ed25519_key` | red | **red**: 3 strict tests, plus the import test and the rotation test |
| NC-F02c | F-02 / QPA-01 verify | delete `if a_point.is_small_order() \|\| r_point.is_small_order()` | `ed25519_strict` | red | **red**: `all_small_order_keys_and_aliases_are_rejected`, `non_canonical_public_key_and_commitment_encodings_are_rejected` |
| NC-F02a | F-02 equation (the consensus rule) | the cofactored ZIP-215 equation instead of the cofactorless one | `ed25519_strict` | red | **red**: `cofactored_only_mixed_order_signature_is_rejected` |
| NC-F02b | F-02 canonical encodings | lax `decompress()` instead of canonical decoding | `ed25519_strict` | red | **red**: `non_canonical_public_key_and_commitment_encodings_are_rejected` |
| NC-F02d | F-02 canonical `s` | `from_bytes_mod_order` instead of refusing `s ≥ L` | `ed25519_strict`; the whole crate with `--features vrf` | green at `26f3692` (gap) | **green** at `26f3692`: 9/0 strict, crate 433/0 (gap 1). **Red at T1** (see [T1](#t1-the-two-closing-tests)) |
| NC-F02e | F-02 / QPA-01 small-order R | delete only `\|\| r_point.is_small_order()` | the crate | green at `26f3692` (gap) | **green** at `26f3692`: 433/0 (gap 3). **Red at T1** |
| NC-F02f, NC-F02g | F-02 canonical R / canonical A inside `verify` | lax decoding of only R, or only A, inside `verify` | the crate | green (gap) | **green** (gap 2) |
| NC-02 | QPA-02 | delete the sr25519 identity check in `parse_public_key` | `sr25519_identity`; `stateful_composite::tests::srsh_verification_rejects_an_identity_classical_key` | red | `sr25519_identity` **red** (all 4 tests). The srsh test stayed **green** (gap 12) |
| NC-02b | QPA-02 | the same edit | `golden_conformance::sr_sh_import_rejects_an_identity_classical_key`; `rotation::tests::valid_authorization_cannot_install_an_identity_sr25519_key`; `sr25519_identity::vrf_public_key_entry_points_apply_the_same_admission_policy` (`vrf`) | red | **red**, all three |
| NC-02e, NC-02f | why the srsh test stays green | identity check dropped and `pq_ok` forced true / `pq_ok` forced true only | the srsh test | — | red / green, as gap 12 explains |
| NC-03a | QPA-03 C-ABI stack wipe | `core::mem::forget(StackWipe(depth))` (no erase) | the C residue check | red | **red**: 137 residues not allowlisted, 98 stack findings, on both the static and shared libraries |
| NC-03b | QPA-03 per-site wipe | ECVRF `s` as a plain scalar instead of `Zeroizing` | the crate with `--features vrf`; the C residue check | green (gap) | **green**: crate 433/0, residue 0 findings (gap 4) |
| NC-04 | IF-04 hedge | `seed = rnd.clone()` at both sites | the two hedged-signing tests; the crate | green (gap) | **green**: 2/0 and 433/0 (gap 6) |
| NC-05a | QPA-05 framing: commitment | zero C in M′ | `key_binding`; `golden` | red | **red**: `every_lattice_suite_binds_the_composite_identity`; both golden tests |
| NC-05b | QPA-05 framing: prefix | `PREFIX` 0x02 → 0x01 | `message::tests::layout_matches_the_specification`; `golden` | red | **red**: the layout test and both golden tests |
| NC-F01s | F-01 (via QPA-05), signatures | C commits only to the classical 32 bytes | `key_binding` | red | **red**: `every_lattice_suite_binds_the_composite_identity` |
| NC-F01v | F-01 (via QPA-05/06), VRF | the VRF bound input commits only to the classical 32 bytes | `vrf_key_binding` (`vrf`) | red | **red**: `lattice_vrf_binds_the_complete_identity` |
| NC-F03 | F-03 (via QPA-05) | delete `key.validated_public_key()?` in `SecretKey::import` | `stateful_composite::tests::import_rejects_a_cached_verify_key_that_is_not_the_secrets` | red | **red** |

Reviewers re-ran a sample of these controls independently, each on their own scratch build with rustc 1.100.1, and got the same results.

## Hacken: findings whose fix lives in pqhybridsign

The SDK record lists 20 Hacken findings and the validator record lists 27. Together they cover all 32.

### Included: the fix is, at least in part, pqhybridsign behaviour

| ID | Sev | Why it is included |
|---|---|---|
| F-2026-20494 | Low | Both records say that after the sync, CertiK QPA-01/02 and internal F-02 (strict RFC 8032) in pqhybridsign 0.2.0 stand, and that the fork delegates to them [V]. Tested in the library: `non_canonical_public_key_and_commitment_encodings_are_rejected`, `composite_verifiers_reject_a_weak_classical_key_even_with_valid_pq_signatures` (EdFn512 = H2), `fixed_and_delta_suites_reject_identity_with_a_valid_pq_signature` (SrFn512 = H4), all green in `test-debug`, `test-release` and `profile-matrix` |
| F-2026-20496 | Low | Both records say the fix is CertiK's derivation in pqhybridsign 0.2.0: the HKDF junction on raw seeds (already in 0.1.0) plus the `mnemonic` split derivation (QPA-03) [V]. See gap 11 |
| F-2026-20520 | Low | The SDK record says "CertiK's fix (`cd07e2c`) stands". **`cd07e2c` is an SDK commit, not a pqhybridsign commit.** The library-side part is the QPA-03 work in pqhybridsign. On the C ABI the residue check covers its stack wipe; the per-site `Zeroizing` wipes have no test (gap 4) [V] |

### Pin-dependent: the fix is outside pqhybridsign, but the record ties it to pqhybridsign behaviour or to the pin

| ID | Sev | Why |
|---|---|---|
| F-2026-20524 | Info | The SDK fix `d8198f6` removes the SDK's own `verify_delta` and relies on pqhybridsign `vrf::make_bytes_delta` verifying the proof. `vrf::tests::make_bytes_delta_refuses_a_proof_that_does_not_verify` is green [V] |
| F-2026-20514 | Info | In the validator record, the `set_keys` weight "was measured with pqhybridsign 0.1.0". Re-running the weights at the final head is open work for the consumer [V] |
| F-2026-20519 | Info | The property that distinct messages under the empty nonce sign differently belongs to pqhybridsign's `composite_delta::sign_deterministic`. It has consumer tests (SDK `360f727318`, `3540955`; validator `d07e23a`), but no composite-level library test (gap 15) |
| F-2026-20521 | Info | The half-wise and cross-suite checks exercise pqhybridsign's composite verifier: the AND of the two halves, and the label inside C and M′. Consumer tests: SDK `half_wise_verification.rs` and `library_interop.rs::padding_is_canonical`. The library's own half-wise tamper tests are the QPA-05 / F-01 tests |

### Excluded (25)

| ID | Sev | Reason |
|---|---|---|
| F-2026-20487 | High | Genesis checks in quip-validator. No pqhybridsign code |
| F-2026-20489 | Medium | Browser signer (`js/quip-signer`) in quip-validator |
| F-2026-20490 | Medium | `insert-hybrid-key` keystore password, quip-validator |
| F-2026-20513 | Medium | Validator secret-URI parser |
| F-2026-20525 | Medium | BABE seal domain in the SDK, plus the validator signer guard |
| F-2026-20542 | Medium | Relaunch key guard, validator |
| F-2026-20777 | Medium | Dev-phrase guard, SDK `key insert` plus validator |
| F-2026-0444 | Low | Empty secret URI, SDK `key insert` plus validator |
| F-2026-20492 | Low | Genesis GRANDPA decode check, validator |
| F-2026-20493 | Low | `sc-cli` errors plus the SDK fork's input-free errors, plus validator |
| F-2026-20495 | Low | Scheme-to-role binding in SDK `key insert` and the validator |
| F-2026-20515 | Low | Validator `decode_envelope` length |
| F-2026-20516 | Low | `checked_account_id_from_public`, in quip-validator `transaction-crypto-core`. Absent from pqhybridsign |
| F-2026-20522 | Low | Browser signer seed, validator |
| F-2026-20527 | Low | Runtime length fee, validator |
| F-2026-20529 | Low | Browser signer genesis hash, validator |
| F-2026-20536 | Low | SDK keystore listing |
| F-2026-20545 | Low | Runtime `DisabledValidators`, validator |
| F-2026-20546 | Low | Revert command, validator |
| F-2026-20585 | Low | `babe_epochAuthorship` RPC removed, validator |
| F-2026-20517 | Info | Grinding-test assertions in the SDK, plus the validator import test |
| F-2026-20518 | Info | SDK `VrfInput::new` made crate-private |
| F-2026-20544 | Info | SDK `pallet-grandpa` mock, plus validator node tests |
| F-2026-20584 | Info | Validator extrinsic-signing exports |
| F-2026-20586 | Info | Validator host-import CI gate |

## Cross-repository check

- **Genesis admission agrees with the library.** quip-validator `1ad7118`, an ancestor of `ba2e500`, adds `qpa01_grandpa_key_admission_agrees_with_the_pinned_library` in both runtimes. It checks that the validator's genesis admission and pqhybridsign's `Ed25519::public_key_is_valid` agree on a canonical key and on its non-canonical encoding [V].
  - It passed in validator pipeline **3246544533**, job `cargo-test` **19307493380**, for `quip_protocol_runtime` and for `quip_testnet_runtime`.
  - That pipeline ran on `187bb5b8`, whose tree is byte-identical to `ba2e500`.
- **The consumer test for W2-003 / F-2026-20496**, `a_hard_derived_h4_key_keeps_its_own_post_quantum_half`, is green in the same job [V].

## Open items

These are the items the records leave pending or accept, as the records word them, and what 0.2.0 does **not** resolve.

1. **No auditor has retested any of these fixes.** CertiK QPA-01 to QPA-13 are "Pending (preliminary report)", and the remediation was "merged ahead of CertiK's retest". Grego and internal-formalization are likewise merged ahead of the auditor's retest, or ahead of any external retest.
2. **F-07, an accepted design choice.** The generic `verify` still accepts EdSh and SrSh without a stored commitment, and callers that check one use `verify_with_stored_public_key_*` [V]. Only DESIGN.md says so; the doc comment in `pqhybridsign-abi/src/verify.rs` does not [V].
3. **F-08, an accepted design choice.** `sign_deterministic` still ignores `nonce` for Ed25519 and ML-DSA-44, because RFC 8032 and FIPS 204 deterministic signing fix the nonce internally.
4. **QPA-13 (Discussion).** That one Ed25519 key for raw signing and for the VRF is not supported is documented, not enforced.
5. **QPA-07: the C-ABI output zeroing is partial.** A call refused before the aliasing check leaves the caller's buffer untouched. A caller that reuses a buffer and ignores the return code can still see an earlier signature in it.
6. **QPA-03: residual copies for direct Rust callers.** The stack wipe is in the binding layer, so a Rust program that calls pqhybridsign directly keeps the residual copies on its stack (DESIGN.md). polkadot-sdk is such a caller.
7. **F-05's record is stale.** It says the `Hkdf::<Sha256>` residual in `hmac` 0.12 "remains documented under CertiK QPA-03", but IF-01 later replaced it with `SecretHkdfSha256` [V]. The Ed25519 VRF `make_bytes` still uses plain `hkdf::Hkdf::<Sha512>` over the VRF output `beta` [V]. That is low concern, because `beta` is public output.
8. **Grego, "Open work before a release":**
   - Publish 0.2.0 and replace the git pins in the fork and in quip-validator.
   - Remove the cooldown entries once each has aged out: `serde_json` 1.0.157 and `pin-project-lite` 0.2.19 (both already past), and `fips204` 0.5.2 (after 2026-12-27 19:20 UTC).
   - Remove the RUSTSEC-2026-0620 ignore once the lock reaches `curve25519-dalek` 5.1.0.
9. **Consensus note.** The QPA-05 framing change (prefix 0x02 plus C in M′) and F-02's strict RFC 8032 verification are consensus-rule changes. Deploy them only as a coordinated relaunch, with every validator on the new binary, never as a rolling upgrade.
10. **Hacken F-2026-20520 (SDK side).**
    - The SDK record says: "A residual stack copy in `from_component_seeds` is recorded for follow-up."
    - Also open in the SDK at `5f1a4b6` [V]: callers of `to_raw_vec` don't wipe the buffer, `Pair::from_component_seeds` builds a plain `[u8; 64]`, and `Pair` is `Clone`.
11. **Hacken F-2026-20514 (validator).** The `set_keys` weight was measured with pqhybridsign 0.1.0. Re-running the weights is open work for the consumer, and it does not gate the pqhybridsign publish.
