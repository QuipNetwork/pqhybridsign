-- SPDX-License-Identifier: AGPL-3.0-or-later
import PQHybridSign.Core.Types
import PQHybridSign.Core.Domain
import PQHybridSign.Core.Crypto
import PQHybridSign.Core.Message
import PQHybridSign.Core.Encoding
import PQHybridSign.Core.Component
import PQHybridSign.Core.Composite
import PQHybridSign.Core.Derive
import PQHybridSign.Core.Stateful
import PQHybridSign.Core.Vrf
import PQHybridSign.Core.Zeroize
import PQHybridSign.Bindings.Abi
import PQHybridSign.Templates.ExampleInstantiation

/-!
# Audit Requirements Traceability Matrix (`Audit/Requirements.lean`)

Links every finding across all five October 2026 audit tracks to a **type-checked
Lean 4 proof witness** (`prop : Prop`, `proof : prop`) rather than an unchecked
string:
- **Aeon Security Audit** (`WP2`, `WP4`)
- **CertiK Audit** (`QPA-01` .. `QPA-13`)
- **Grego / QUIP HD Audit** (`W2-002`, `W2-003`)
- **Internal October 2026 Audit** (`F-01` .. `F-09`)
- **Internal Formalization Audit** (`IF-01` .. `IF-11`)

`masterConformanceWitness` transitively references every primary theorem from
all 11 `Core` modules (`Types`, `Domain`, `Crypto`, `Message`, `Encoding`,
`Component`, `Composite`, `Derive`, `Stateful`, `Vrf`, `Zeroize`), `Bindings/Abi`,
`Templates` (`ExampleInstantiation`), and all 37 `auditRequirements` proof
witnesses, so `#print axioms PQHybridSign.Audit.masterConformanceWitness` audits
the entire proof tree for `sorryAx`, `Lean.ofReduceBool`, or custom axioms in one
check.
-/

namespace PQHybridSign.Audit

open PQHybridSign
open PQHybridSign.Domain
open PQHybridSign.Crypto
open PQHybridSign.Message
open PQHybridSign.Encoding
open PQHybridSign.Component
open PQHybridSign.Composite
open PQHybridSign.Derive
open PQHybridSign.Stateful
open PQHybridSign.Vrf
open PQHybridSign.Zeroize
open PQHybridSign.Bindings
open PQHybridSign.Templates
open PQHybridSign.Templates.Example

inductive AuditTrack where
  | aeon
  | certik
  | grego
  | internalOct2026
  | internalFormalization
  deriving DecidableEq, Repr

/--
Each audit requirement carries an actual Lean `Prop` and its machine-checked
`proof` term, so renaming or breaking any cited theorem is a compile error and
every proof term is automatically audited by `#print axioms`.
-/
structure RequirementEntry where
  id : String
  track : AuditTrack
  summary : String
  theoremName : String
  prop : Prop
  proof : prop

def RequirementEntry.witness (id : String) (track : AuditTrack)
    (summary theoremName : String) {P : Prop} (h : P) : RequirementEntry :=
  ⟨id, track, summary, theoremName, P, h⟩

/-- Complete registry of audit-derived formal requirements (37 items). -/
def auditRequirements : List RequirementEntry := [
  -- Aeon October 2026
  RequirementEntry.witness "AEON-WP2" .aeon
    "Suite label validity across all 6 suites and 4 SHRINCS profiles"
    "Domain.all_suite_labels_valid"
    (fun (p : ShrincsProfile) (s : SuiteId) =>
      And.intro (all_suite_labels_valid p s) (ShrincsProfile.statelessBudget_pos p)),
  RequirementEntry.witness "AEON-WP4" .aeon
    "Strict cryptographic framing, domain disjointness, and prefix-freedom"
    "Domain.allHashDomains_prefix_free"
    allHashDomains_prefix_free,
  -- CertiK QPA-01 .. QPA-13
  RequirementEntry.witness "QPA-01" .certik
    "Exact wire size and encoding canonicality (delta & path-selected)"
    "Encoding.delta_canonical / path_selected_canonical"
    (And.intro delta_canonical path_selected_canonical),
  RequirementEntry.witness "QPA-02" .certik
    "Sr25519 identity public-key rejection"
    "Component.sr25519_rejects_identity_and_oversized"
    sr25519_rejects_identity_and_oversized,
  RequirementEntry.witness "QPA-03" .certik
    "Scoped secret-buffer lifecycle zeroization (paired with residue.c)"
    "Zeroize.withZeroizedSecret_always_zeroizes"
    (fun (secret : Bytes) (body : SecretCell → Except CoreError Unit) =>
      withZeroizedSecret_always_zeroizes secret body),
  RequirementEntry.witness "QPA-04" .certik
    "Stateless budget store fails closed on read/write error"
    "Stateful.spendBudget_fails_closed_on_read_error / spendBudget_fails_closed_on_write_error"
    (And.intro spendBudget_fails_closed_on_read_error spendBudget_fails_closed_on_write_error),
  RequirementEntry.witness "QPA-05" .certik
    "Composite public-key commitment C bound inside M'"
    "Composite.strong_non_separability"
    (@strong_non_separability),
  RequirementEntry.witness "QPA-06" .certik
    "Hybrid VRF bound_input commits full composite public key"
    "Vrf.boundInputPreimage_injective"
    (@boundInputPreimage_injective),
  RequirementEntry.witness "QPA-07" .certik
    "Fail-closed entropy and output buffer zeroing on error"
    "Composite.clearOnError_zeroes_on_error"
    clearOnError_zeroes_on_error,
  RequirementEntry.witness "QPA-08" .certik
    "Stateful leaf journal key-identity binding and lockstep"
    "Stateful.signAfterCommit_rejects_unbound_or_mismatched / strictly_monotonic / preserves_lockstep"
    (And.intro signAfterCommit_rejects_unbound_or_mismatched
      (And.intro signAfterCommit_strictly_monotonic signAfterCommit_preserves_lockstep)),
  RequirementEntry.witness "QPA-09" .certik
    "Sr25519 u32::MAX transcript field length guard"
    "Component.sr25519_rejects_identity_and_oversized"
    sr25519_rejects_identity_and_oversized,
  RequirementEntry.witness "QPA-10" .certik
    "Decode wire signature before framing/allocating M'"
    "Composite.verifyDelta_decodes_before_framing"
    verifyDelta_decodes_before_framing,
  RequirementEntry.witness "QPA-11" .certik
    "Path-selected decode checks LeafCount before auth path"
    "Encoding.path_selected_rejects_out_of_range_leaf_before_body"
    path_selected_rejects_out_of_range_leaf_before_body,
  RequirementEntry.witness "QPA-12" .certik
    "no_alloc vs alloc M' framing byte-for-byte parity"
    "Message.buildMPrimeWithLimit_alloc_parity"
    (@buildMPrimeWithLimit_alloc_parity),
  RequirementEntry.witness "QPA-13" .certik
    "Same-key Ed25519 composite/VRF nonce non-collision"
    "Vrf.ed25519_mPrime_never_equals_vrf_point_len"
    (@ed25519_mPrime_never_equals_vrf_point_len),
  -- Grego / QUIP HD
  RequirementEntry.witness "W2-002" .grego
    "QUIP HD & BIP-44 hardened index range < 2^31"
    "Derive.checkHdLevels_rejects_high_bit"
    checkHdLevels_rejects_high_bit,
  RequirementEntry.witness "W2-003" .grego
    "Substrate hard-only derivation path & u64::MAX overflow validation"
    "Derive.deriveChainCodesChecked_ok_sound / deriveChainCodes_ok_sound / soft_junction_rejected"
    (And.intro deriveChainCodesChecked_ok_sound (And.intro deriveChainCodes_ok_sound soft_junction_rejected)),
  -- Internal October 2026 (F-01 .. F-09)
  RequirementEntry.witness "F-01" .internalOct2026
    "Cross-component public-key binding in M' & VRF (remediated via QPA-05/06)"
    "Composite.strong_non_separability"
    (@strong_non_separability),
  RequirementEntry.witness "F-02" .internalOct2026
    "Strict RFC 8032 Ed25519 small-order and canonicality checks"
    "Component.ed25519_strict_accept_implies_all_guards"
    ed25519_strict_accept_implies_all_guards,
  RequirementEntry.witness "F-03" .internalOct2026
    "Authenticated 164-byte SHRINCS bundle commitment verification and stateful-graft budget invariance"
    "Stateful.verifyShrincsBundle_binds_stored_commitment / budgetKey_invariant_under_stateful_graft"
    (And.intro verifyShrincsBundle_binds_stored_commitment budgetKey_invariant_under_stateful_graft),
  RequirementEntry.witness "F-04" .internalOct2026
    "Hedged RNG mixing in Falcon512::sign under dedicated domain"
    "Component.deriveSeedPreimage_injective"
    (@deriveSeedPreimage_injective),
  RequirementEntry.witness "F-05" .internalOct2026
    "Scoped zeroization of MlDsa44 derive key & hard-junction temporaries"
    "Zeroize.withTwoZeroizedSecrets_always_zeroizes"
    (fun (s1 s2 : Bytes) (body : SecretCell → SecretCell → Except CoreError Unit) =>
      withTwoZeroizedSecrets_always_zeroizes s1 s2 body),
  RequirementEntry.witness "F-06" .internalOct2026
    "Hedged PQ binding in VRF preserving output uniqueness"
    "Vrf.hybridVrf_output_unique_under_hedging"
    hybridVrf_output_unique_under_hedging,
  RequirementEntry.witness "F-07" .internalOct2026
    "Compile-time profile mutual exclusion and exact size tables"
    "Bindings.stateless_suite_exact_wire_sizes"
    stateless_suite_exact_wire_sizes,
  RequirementEntry.witness "F-08" .internalOct2026
    "Deterministic vs hedged nonce seed domain disjointness"
    "Component.all_six_seed_domains_cross_disjoint"
    all_six_seed_domains_cross_disjoint,
  RequirementEntry.witness "F-09" .internalOct2026
    "Documentation wire size parity with compiled constants"
    "Bindings.stateless_suite_exact_wire_sizes"
    stateless_suite_exact_wire_sizes,
  -- Internal Formalization (IF-01 .. IF-11)
  RequirementEntry.witness "IF-01" .internalFormalization
    "Zeroizing SecretSha256 / SecretHmacSha256 / SecretHkdfSha256 (KAT-verified + lifecycle wipe)"
    "Crypto.hkdfSha256_kat_rfc5869_tc1 / Zeroize.withZeroizedSecret_always_zeroizes"
    (And.intro hkdfSha256_kat_rfc5869_tc1
      (fun (secret : Bytes) (body : SecretCell → Except CoreError Unit) =>
        withZeroizedSecret_always_zeroizes secret body)),
  RequirementEntry.witness "IF-02" .internalFormalization
    "Zeroizing SecretBlake2b256 & chain_codes temporaries (KAT-verified + lifecycle wipe)"
    "Crypto.blake2b256_kat_abc / Zeroize.withZeroizedSecret_always_zeroizes"
    (And.intro blake2b256_kat_abc
      (fun (secret : Bytes) (body : SecretCell → Except CoreError Unit) =>
        withZeroizedSecret_always_zeroizes secret body)),
  RequirementEntry.witness "IF-03" .internalFormalization
    "Pre-sized Zeroizing<String> in normalize_mnemonic (exact capacity, zero realloc, lifecycle wipe)"
    "Derive.normalizeMnemonic_presized_zero_realloc_and_wipes / Zeroize.withZeroizedSecret_zeroizes_on_error"
    (And.intro normalizeMnemonic_presized_zero_realloc_and_wipes
      (fun (secret : Bytes) (body : SecretCell → Except CoreError Unit) (e : CoreError) h =>
        withZeroizedSecret_zeroizes_on_error secret body e h)),
  RequirementEntry.witness "IF-04" .internalFormalization
    "Defense-in-depth 4-field hedged RNG mixing in Sr25519 sign & VRF"
    "Component.deriveHedgedSeedWithLabelPreimage_injective"
    (@deriveHedgedSeedWithLabelPreimage_injective),
  RequirementEntry.witness "IF-05" .internalFormalization
    "ShrincsScheme::max_signatures_from_vk enforces 1..=4096"
    "Component.validateMaxSignaturesFromVk_in_range"
    validateMaxSignaturesFromVk_in_range,
  RequirementEntry.witness "IF-06" .internalFormalization
    "Composite rotation sign/verify uses suiteLabel for C, rotateLabel for M'_rotation, and rejects zero current/next commitment, invalid nextClassicalPk, and mismatched currentCommitment"
    "Stateful.signRotation_rejects_* / verifyRotation_sound / verifyRotation_rejects_*"
    (And.intro signRotation_rejects_zero_next_commitment
      (And.intro signRotation_rejects_zero_current_commitment
        (And.intro signRotation_rejects_invalid_next_classical_pk
          (And.intro signRotation_rejects_current_commitment_mismatch
            (And.intro verifyRotation_sound
              (And.intro verifyRotation_rejects_zero_next_commitment
                verifyRotation_rejects_zero_current_commitment)))))),
  RequirementEntry.witness "IF-07" .internalFormalization
    "Stateful M' zeroize, pre-spend sign order, §20.2 path-selector separation, VRF precheck, action ctx"
    "Stateful.signStatelessComposite_* / verify*Composite_rejects_* / Vrf.verifyHybridVrf_enforces_precheck / ActionContext"
    (And.intro signStatelessComposite_zeroizes_mPrime_and_signs_classical_before_spend
      (And.intro verifyStatefulComposite_rejects_stateless_path
        (And.intro verifyStatelessComposite_rejects_stateful_path
          (And.intro verifyHybridVrf_enforces_precheck
            (And.intro validActionContext_rejects_zero_required_fields
              (@rotationDomainSeparatorPreimage_injective)))))),
  RequirementEntry.witness "IF-08" .internalFormalization
    "Zero-reallocation pre-sized secret chain-code vector and zeroization in pqhybridsign-py"
    "Zeroize.preAllocatedSecretVec_zero_realloc_and_wipes"
    preAllocatedSecretVec_zero_realloc_and_wipes,
  RequirementEntry.witness "IF-09" .internalFormalization
    "Owned Zeroizing Vec<u8> linear-memory secret inputs routed through SecretCell lifecycle in pqhybridsign-wasm"
    "Zeroize.withOwnedWasmSecret_wipes_linear_memory"
    (fun (wasmCopy : Bytes) (body : SecretCell → Except CoreError Unit) =>
      withOwnedWasmSecret_wipes_linear_memory wasmCopy body),
  RequirementEntry.witness "IF-10" .internalFormalization
    "CFFI null-first precedence and output overlap rejection in check_no_aliasing"
    "Bindings.checkNoAliasing_null_precedes_overlap / checkNoAliasing_rejects_overlap"
    (And.intro checkNoAliasing_null_precedes_overlap checkNoAliasing_rejects_overlap),
  RequirementEntry.witness "IF-11" .internalFormalization
    "ABI pre-flight sig_out length check & post-commit spend accounting"
    "Bindings.abiStatefulSignPreflight_preserves_spend_on_grindAbort"
    abiStatefulSignPreflight_preserves_spend_on_grindAbort
]

theorem audit_requirement_ids_unique :
    (auditRequirements.map (·.id)).Nodup := by
  decide

theorem audit_requirement_count :
    auditRequirements.length = 37 := by
  decide

theorem all_audit_requirements_witnessed :
    ∀ r ∈ auditRequirements, r.prop :=
  fun r _ => r.proof

/--
Master theorem transitively witnessing primary theorems from ALL 11 `Core` modules
(`Types`, `Domain`, `Crypto`, `Message`, `Encoding`, `Component`, `Composite`,
`Derive`, `Stateful`, `Vrf`, `Zeroize`), `Bindings/Abi`, `Templates`
(`ExampleInstantiation`), and every entry in `auditRequirements`.

Running `#print axioms PQHybridSign.Audit.masterConformanceWitness` therefore
audits the entire proof stack for `sorryAx`, `Lean.ofReduceBool`, or custom
axioms in a single check.
-/
theorem masterConformanceWitness :
    -- 1. Core/Types
    (∀ n : UInt32, u32FromBeBytes (u32ToBeBytes n) = some n) ∧
    (Function.Injective SuiteId.abiCode) ∧
    (Function.Injective SuiteId.abiName) ∧
    -- 2. Core/Domain
    allHashDomains.Nodup ∧
    (∀ a ∈ allHashDomains, ∀ b ∈ allHashDomains, a ≠ b → ¬(a <+: b)) ∧
    allSuiteLabels.Nodup ∧
    allRotationLabels.Nodup ∧
    -- 3. Core/Crypto (kernel-checked KATs)
    (verifyCryptoKats = true) ∧
    -- 4. Core/Message
    (∀ l1 l2 c1 c2 ctx1 ctx2 m1 m2 out,
      isValidSuiteLabel l1 → isValidSuiteLabel l2 →
      buildMPrime l1 c1 ctx1 m1 = .ok out →
      buildMPrime l2 c2 ctx2 m2 = .ok out →
      l1 = l2 ∧ c1 = c2 ∧ ctx1 = ctx2 ∧ m1 = m2) ∧
    (∀ l ctx m n, mPrimeLen l ctx m = .ok n → n > 32) ∧
    -- 5. Core/Encoding
    (∀ sig minLen wire, encodeDelta sig minLen = .ok wire → decodeDelta wire minLen = .ok sig) ∧
    (∀ input maxSigs prof res, decodePathSelected input maxSigs prof = .ok res →
      encodePathSelected res prof = .ok input) ∧
    -- 6. Core/Component
    (∀ d1 d2 r1 r2, d1 ∈ allSeedDomains → d2 ∈ allSeedDomains → d1 ≠ d2 → d1 ++ r1 ≠ d2 ++ r2) ∧
    (∀ b m, validateMaxSignaturesFromVk b = .ok m →
      1 ≤ m.toNat ∧ m.toNat ≤ ShrincsProfile.leafCapacityLimit.toNat) ∧
    -- 7. Core/Composite (fixed AND delta correctness + hybrid EUF-CMA + strong non-separability)
    (∀ s sk pk ctx msg wire rC rP,
      s.classical.publicKeyFromSecret (sk.take s.classical.secretKeyLen) = .ok (pk.take s.classical.publicKeyLen) →
      s.classical.publicKeyIsValid (pk.take s.classical.publicKeyLen) = true →
      s.pq.publicKeyFromSecret (sk.drop s.classical.secretKeyLen) = .ok (pk.drop s.classical.publicKeyLen) →
      signFixed s sk pk ctx msg (some rC) (some rP) = .ok wire →
      verifyFixed s pk ctx msg wire = .ok Choice.mkTrue) ∧
    (∀ s sk pk ctx msg wire rC rP,
      s.classical.publicKeyFromSecret (sk.take s.classical.secretKeyLen) = .ok (pk.take s.classical.publicKeyLen) →
      s.classical.publicKeyIsValid (pk.take s.classical.publicKeyLen) = true →
      s.pq.publicKeyFromSecret (sk.drop s.classical.secretKeyLen) = .ok (pk.drop s.classical.publicKeyLen) →
      signDelta s sk pk ctx msg (some rC) (some rP) = .ok wire →
      verifyDelta s pk ctx msg wire = .ok Choice.mkTrue) ∧
    -- 8. Core/Derive
    (∀ l1 l2 cc, classicalInfo l1 ≠ pqInfo l2 ∧ classicalInfo l1 ≠ junctionInfo cc ∧
      classicalInfo l1 ≠ vrfStatelessInfo l2 ∧ pqInfo l1 ≠ junctionInfo cc ∧
      pqInfo l1 ≠ vrfStatelessInfo l2 ∧ junctionInfo cc ≠ vrfStatelessInfo l1) ∧
    (isValidHardJunctionBody "18446744073709551616" = false) ∧
    -- 9. Core/Stateful
    (∀ s s' j j' leaf cOk sOk,
      signAfterCommit s j cOk sOk = (s', j', .ok leaf) →
      leaf = j.nextLeaf ∧ s'.nextLeaf = leaf + 1 ∧ j'.nextLeaf = leaf + 1 ∧
      j'.nextLeaf = s'.nextLeaf ∧ leaf < s.capacity) ∧
    (∀ s j cOk sOk, s.nextLeaf = j.nextLeaf →
      let res := signAfterCommit s j cOk sOk
      res.1.nextLeaf = res.2.1.nextLeaf) ∧
    (∀ st st' leaf, acceptStatefulLeaf st leaf = .ok st' → ∃ err, acceptStatefulLeaf st' leaf = .error err) ∧
    (∀ recompute raw stored b, verifyShrincsBundle recompute raw stored = .ok b →
      stored ≠ List.replicate 32 0 ∧
      recompute (raw.take 68) b.pkSeed b.hypertreeRoot = b.commitment ∧
      recompute (raw.take 68) b.pkSeed b.hypertreeRoot = stored) ∧
    (∀ (b1 b2 : ShrincsVerifyBundle), b1.isWellFormed → b2.isWellFormed → b1.pkSeed = b2.pkSeed →
      b1.hypertreeRoot = b2.hypertreeRoot →
      extractStatelessMaterial b1.encode = extractStatelessMaterial b2.encode ∧
      budgetKeyFromBundle b1.encode = budgetKeyFromBundle b2.encode) ∧
    (∀ p wire, encodeRotationPayload p = .ok wire → decodeRotationPayload wire = .ok p) ∧
    -- 10. Core/Vrf
    (∀ cv pqVerify pqPrecheck suiteLabel pkC pkPq input context pre1 pre2 pf1 pf2 b1 b2 out1 out2,
      hybridVrfMakeBytes cv pqVerify pqPrecheck suiteLabel pkC pkPq input pre1 pf1 b1 context = .ok out1 →
      hybridVrfMakeBytes cv pqVerify pqPrecheck suiteLabel pkC pkPq input pre2 pf2 b2 context = .ok out2 →
      out1 = out2) ∧
    -- 11. Core/Zeroize
    (∀ (secret : Bytes) (body : SecretCell → Except CoreError Unit),
      let post := (withZeroizedSecret secret body).2
      post.state = .zeroized ∧ post.bytes = List.replicate secret.length 0 ∧
      (∀ b ∈ post.bytes, b = 0)) ∧
    (mandatorySecretSites.all siteSafeOnNormalAndError = true) ∧
    -- 12. Bindings/Abi
    (Function.Injective AbiErrorCode.toUInt8) ∧
    (Function.Injective CffiErrorCode.toNat) ∧
    (∀ e : AbiErrorCode, e.toUInt8 ≠ 4) ∧
    (suiteFromName "H1" = .error .invalidSuite) ∧
    (∀ prof nextLeaf cap, cap ≥ exactStatefulSigLen prof.fixedStatefulLen nextLeaf →
      abiStatefulSignPreflight prof nextLeaf cap (.error .grindAbort) = (.error .grindAbort, 1)) ∧
    -- 13. Templates (fixed, delta, stateful, and RFC-deterministic inhabitants)
    (exampleHybridSuiteTemplate.abiCode = 7) ∧
    (exampleDeltaHybridSuiteTemplate.abiCode = 8) ∧
    (exampleStatefulHybridSuiteTemplate.abiCode = 9) ∧
    ((exampleDeltaPqTemplate.spec.verify (List.replicate 897 9) [] (List.replicate 600 5)).toBool = true) ∧
    (exampleDeterministicClassicalTemplate.spec.signatureLen = 64) ∧
    -- 14. Audit/Requirements (all 37 requirements witnessed and unique)
    (auditRequirements.map (·.id)).Nodup ∧
    (auditRequirements.length = 37) ∧
    (∀ r ∈ auditRequirements, r.prop) := by
  exact ⟨u32_be_roundtrip,
         SuiteId.abiCode_injective,
         SuiteId.abiName_injective,
         allHashDomains_nodup,
         allHashDomains_prefix_free,
         all_suite_labels_pairwise_disjoint,
         all_rotation_labels_pairwise_disjoint,
         verifyCryptoKats_sound,
         fun _ _ _ _ _ _ _ _ _ h1 h2 hm1 hm2 => buildMPrime_injective h1 h2 hm1 hm2,
         fun _ _ _ _ hn => mPrime_always_longer_than_32_bytes hn,
         delta_roundtrip,
         path_selected_canonical,
         all_six_seed_domains_cross_disjoint,
         validateMaxSignaturesFromVk_in_range,
         signFixed_verify_correct,
         signDelta_verify_correct,
         hkdf_domains_universally_disjoint,
         soft_junction_rejected.2.2.2.2.1,
         signAfterCommit_strictly_monotonic,
         signAfterCommit_preserves_lockstep,
         accept_prevents_replay,
         verifyShrincsBundle_binds_stored_commitment,
         budgetKey_invariant_under_stateful_graft,
         rotationPayload_roundtrip,
         hybridVrf_output_unique_under_hedging,
         fun s b => withZeroizedSecret_always_zeroizes s b,
         all_mandatory_secret_sites_safe,
         abiErrorCode_injective,
         cffiErrorCode_injective,
         abiErrorCode_4_retired,
         legacy_h1_rejected,
         abiStatefulSignPreflight_preserves_spend_on_grindAbort,
         rfl,
         rfl,
         rfl,
         exampleDeltaPq_accepts_short_600_byte_sig,
         rfl,
         audit_requirement_ids_unique,
         audit_requirement_count,
         all_audit_requirements_witnessed⟩

end PQHybridSign.Audit
