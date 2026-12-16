-- SPDX-License-Identifier: AGPL-3.0-or-later
import PQHybridSign.Templates.ClassicalScheme
import PQHybridSign.Templates.PqScheme
import PQHybridSign.Templates.StatefulPqScheme
import PQHybridSign.Templates.HybridSuite

/-!
# Template Non-Vacuity Proof: Concrete Working Example Instantiation

Proves that every integration template (`ClassicalSchemeTemplate`, `PqSchemeTemplate`,
`StatefulPqSchemeTemplate`, and `HybridSuiteTemplate`) is **satisfiable and non-vacuous**
by constructing concrete, zero-`sorry` inhabitants for a hypothetical suite
`ED448-ML-65` (ABI code `7`, name `"ED448-ML-65"`, label `"hybrid-ed448-mldsa65-v1\0"`),
plus a concrete stateful PQ scheme template (`ExampleStatefulXmss`).

If any obligation in the templates were self-contradictory, this module would fail to compile.
-/

namespace PQHybridSign.Templates.Example

open PQHybridSign
open PQHybridSign.Domain
open PQHybridSign.Component
open PQHybridSign.Encoding
open PQHybridSign.Templates

-- ===========================================================================
-- 1. Concrete Classical Scheme Template Inhabitant (Toy 32/64/64)
-- ===========================================================================

private def toyClassicalPkValid (pk : Bytes) : Bool :=
  pk.length == 32 && pk.getLast? == some 1

private def toyClassicalVerify (pk _msg _label sig : Bytes) : Choice :=
  if toyClassicalPkValid pk && sig.length == 64 && sig.take 32 == pk then
    Choice.mkTrue
  else
    Choice.mkFalse

private def toyClassicalSign (sk _msg _label : Bytes) (rng : Option Bytes) : Except CoreError Bytes :=
  if sk.length ≠ 64 then
    .error (.badLength 64 sk.length)
  else
    match rng with
    | none => .error .entropyFailure
    | some _ =>
      let pk := sk.take 32
      if !toyClassicalPkValid pk then .error .componentFailure
      else .ok (pk ++ List.replicate 32 1)

private def toyClassicalSpec : ClassicalSpec := {
  name := "ToyEd"
  publicKeyLen := 32
  secretKeyLen := 64
  signatureLen := 64
  maxTranscriptFieldLen := none
  publicKeyIsValid := toyClassicalPkValid
  derive := fun seed =>
    if seed.length ≠ 32 then .error (.badLength 32 seed.length)
    else
      let pk := (seed.take 31) ++ [1]
      .ok (pk ++ seed, pk)
  publicKeyFromSecret := fun sk =>
    if sk.length ≠ 64 then .error (.badLength 64 sk.length)
    else .ok (sk.take 32)
  signHedged := toyClassicalSign
  signDeterministic := fun sk _ _ _ =>
    if sk.length ≠ 64 then .error (.badLength 64 sk.length)
    else
      let pk := sk.take 32
      if !toyClassicalPkValid pk then .error .componentFailure
      else .ok (pk ++ List.replicate 32 2)
  verify := toyClassicalVerify
  publicKeyValid_implies_len := by
    intro pk h
    unfold toyClassicalPkValid at h
    simp only [Bool.and_eq_true, beq_iff_eq] at h
    exact h.1
  verify_requires_valid_pk := by
    intro pk m l s h
    unfold toyClassicalVerify Choice.toBool at h
    split at h
    · rename_i hc; simp only [Bool.and_eq_true] at hc; exact hc.1.1
    · simp [Choice.mkFalse] at h
  verify_requires_sig_len := by
    intro pk m l s h
    unfold toyClassicalVerify Choice.toBool at h
    split at h
    · rename_i hc; simp only [Bool.and_eq_true, beq_iff_eq] at hc; exact hc.1.2
    · simp [Choice.mkFalse] at h
  verify_rejects_oversized_transcript := by
    intro _ _ _ _ _ h; cases h
  derive_produces_valid_keypair := by
    intro seed sk pk hseed hder
    simp only [hseed, ne_eq, not_true_eq_false, ↓reduceIte, Except.ok.injEq, Prod.mk.injEq] at hder
    rcases hder with ⟨rfl, rfl⟩
    have htake : (seed.take 31).length = 31 := by rw [List.length_take, hseed]; decide
    have hpkLen : (seed.take 31 ++ [1]).length = 32 := by
      simp only [List.length_append, List.length_singleton, htake]
    have hskLen : (seed.take 31 ++ [1] ++ seed).length = 64 := by
      simp only [List.length_append, hpkLen, hseed]
    have hlast : (seed.take 31 ++ [(1 : UInt8)]).getLast? = some 1 := by simp
    have htakeSk : (seed.take 31 ++ [1] ++ seed).take 32 = seed.take 31 ++ [1] :=
      List.take_left' hpkLen
    refine ⟨hskLen, hpkLen, ?_, ?_⟩
    · unfold toyClassicalPkValid
      simp only [hpkLen, hlast, beq_self_eq_true, Bool.and_self]
    · simp only [hskLen, ne_eq, not_true_eq_false, ↓reduceIte, htakeSk]
  sign_entropy_failure_fails_closed := by
    intro sk m l hlen _
    left
    unfold toyClassicalSign
    simp only [hlen, ne_eq, not_true_eq_false, ↓reduceIte]
  correctness_deterministic := by
    intro sk pk m n l sig hpk hvalid hsign
    dsimp only at hpk hsign
    split at hpk; · contradiction
    rename_i hsk
    have hsk' : sk.length = 64 := Classical.not_not.mp hsk
    simp only [Except.ok.injEq] at hpk
    subst hpk
    simp only [hsk', ne_eq, not_true_eq_false, ↓reduceIte, hvalid, Bool.not_true, Bool.false_eq_true,
      Except.ok.injEq] at hsign
    subst hsign
    unfold toyClassicalVerify Choice.toBool
    have hpkLen : (sk.take 32).length = 32 := by rw [List.length_take, hsk']; decide
    have hsigLen : (sk.take 32 ++ List.replicate 32 (2 : UInt8)).length = 64 := by
      simp only [List.length_append, List.length_replicate, hpkLen]
    have htake : (sk.take 32 ++ List.replicate 32 (2 : UInt8)).take 32 = sk.take 32 :=
      List.take_left' hpkLen
    simp only [hvalid, hsigLen, htake, beq_self_eq_true, Bool.and_self, ↓reduceIte, Choice.mkTrue]
  correctness_hedged := by
    intro sk pk m l rnd sig hpk hvalid hsign
    unfold toyClassicalSign at hsign
    split at hpk; · contradiction
    rename_i hsk
    have hsk' : sk.length = 64 := Classical.not_not.mp hsk
    simp only [Except.ok.injEq] at hpk
    subst hpk
    simp only [hsk', ne_eq, not_true_eq_false, ↓reduceIte, hvalid, Bool.not_true, Bool.false_eq_true,
      Except.ok.injEq] at hsign
    subst hsign
    unfold toyClassicalVerify Choice.toBool
    have hpkLen : (sk.take 32).length = 32 := by rw [List.length_take, hsk']; decide
    have hsigLen : (sk.take 32 ++ List.replicate 32 (1 : UInt8)).length = 64 := by
      simp only [List.length_append, List.length_replicate, hpkLen]
    have htake : (sk.take 32 ++ List.replicate 32 (1 : UInt8)).take 32 = sk.take 32 :=
      List.take_left' hpkLen
    simp only [hvalid, hsigLen, htake, beq_self_eq_true, Bool.and_self, ↓reduceIte, Choice.mkTrue]
}

def exampleClassicalTemplate : ClassicalSchemeTemplate := {
  spec := toyClassicalSpec
  deterministicNonceDomain := asciiBytes "pqhybridsign/nonce-seed/example-ed448/v1" ++ [0]
  hedgedNonceDomain := asciiBytes "pqhybridsign/hedged-seed/example-ed448/v1" ++ [0]
  maxTranscriptFieldLen := none
  sig_len_is_64 := rfl
  det_domain_valid := by decide
  hedged_domain_valid := by decide
  hedged_det_disjoint := by decide
  det_domain_fresh := by decide
  hedged_domain_fresh := by decide
  strict_key_guard := by
    intro pk l m s hbad
    change toyClassicalPkValid pk = false at hbad
    unfold toyClassicalSpec toyClassicalVerify Choice.toBool
    simp only [hbad, Bool.false_and, Bool.false_eq_true, ↓reduceIte, Choice.mkFalse]
  zeroizesSecretState := true
  zeroizes_certified := rfl
}

-- ===========================================================================
-- 2. Concrete Stateless PQ Scheme Template Inhabitant (Toy ML-DSA-65-shaped)
-- ===========================================================================

private def toyPqSpec : PqSpec := {
  name := "ToyMlDsa65"
  publicKeyLen := 1952
  secretKeyLen := 4032
  signatureLen := 3309
  seedLen := 32
  isDeterministic := false
  derive := fun seed =>
    if seed.length ≠ 32 then .error (.badLength 32 seed.length)
    else .ok (List.replicate 4032 7, List.replicate 1952 9)
  publicKeyFromSecret := fun sk =>
    if sk.length ≠ 4032 then .error (.badLength 4032 sk.length)
    else .ok (List.replicate 1952 9)
  signHedged := fun sk _ rng =>
    if sk.length ≠ 4032 then .error (.badLength 4032 sk.length)
    else match rng with
      | none => .error .entropyFailure
      | some _ => .ok (List.replicate 3309 3)
  signDeterministic := fun sk _ _ =>
    if sk.length ≠ 4032 then .error (.badLength 4032 sk.length)
    else .ok (List.replicate 3309 4)
  verify := fun pk _ sig =>
    if pk.length == 1952 && sig.length == 3309 then Choice.mkTrue else Choice.mkFalse
  verify_requires_pk_len := by
    intro pk m s h
    unfold Choice.toBool at h
    split at h
    · rename_i hc; simp only [Bool.and_eq_true, beq_iff_eq] at hc; exact hc.1
    · simp [Choice.mkFalse] at h
  verify_requires_sig_len := by
    intro pk m s h
    unfold Choice.toBool at h
    split at h
    · rename_i hc; simp only [Bool.and_eq_true, beq_iff_eq] at hc; exact hc.2
    · simp [Choice.mkFalse] at h
  derive_produces_valid_keypair := by
    intro seed sk pk hseed hder
    simp only [hseed, ne_eq, not_true_eq_false, ↓reduceIte, Except.ok.injEq, Prod.mk.injEq] at hder
    rcases hder with ⟨rfl, rfl⟩
    simp only [List.length_replicate, ne_eq, not_true_eq_false, ↓reduceIte, and_self]
  sign_checks_lengths_before_entropy := by
    intro sk m hne; simp [hne]
  sign_entropy_failure_fails_closed := by
    intro sk m hlen; simp [hlen]
  correctness_deterministic := by
    intro sk pk m n sig hpk hsign
    split at hpk; · contradiction
    simp only [Except.ok.injEq] at hpk; subst hpk
    split at hsign; · contradiction
    simp only [Except.ok.injEq] at hsign; subst hsign
    simp only [List.length_replicate, beq_self_eq_true, Bool.and_self, ↓reduceIte,
      Choice.mkTrue, Choice.toBool]
  correctness_hedged := by
    intro sk pk m rnd sig hpk hsign
    split at hpk; · contradiction
    simp only [Except.ok.injEq] at hpk; subst hpk
    split at hsign; · contradiction
    simp only [Except.ok.injEq] at hsign; subst hsign
    simp only [List.length_replicate, beq_self_eq_true, Bool.and_self, ↓reduceIte,
      Choice.mkTrue, Choice.toBool]
}

def examplePqTemplate : PqSchemeTemplate := {
  spec := toyPqSpec
  encoding := .fixed 3309
  deterministicNonceDomain := asciiBytes "pqhybridsign/nonce-seed/example-mldsa65/v1" ++ [0]
  hedgedNonceDomain := asciiBytes "pqhybridsign/hedged-seed/example-mldsa65/v1" ++ [0]
  encoding_matches_spec := rfl
  det_domain_valid := by decide
  hedged_domain_valid := by decide
  hedged_det_disjoint := by decide
  det_domain_fresh := by decide
  hedged_domain_fresh := by decide
  zeroizesSecretBuffers := true
  zeroizes_certified := rfl
}

-- ===========================================================================
-- 3. Concrete Stateful PQ Scheme Template Inhabitant (Toy XMSS-style)
-- ===========================================================================

def exampleStatefulPqTemplate : StatefulPqSchemeTemplate := {
  name := "ExampleStatefulXmss"
  verifyPublicKeyLen := 164
  exportedSecretKeyLen := 264
  commitmentLen := 32
  statelessMaterialLen := 64
  maxStatefulLeafCapacity := 1024
  statelessBudgetCap := 1 <<< 18
  pathProfile := { fixedStatefulLen := 192, statelessLen := 4160 }
  maxSignaturesFromVk := fun vk =>
    if vk.length ≠ 164 then .error (.badLength 164 vk.length)
    else match u32FromBeBytes ((vk.drop 64).take 4) with
      | none => .error .componentFailure
      | some m =>
        if m.toNat < 1 ∨ m.toNat > 1024 then .error .componentFailure
        else .ok m
  statelessKeyMaterial := fun vk =>
    if vk.length ≠ 164 then .error (.badLength 164 vk.length)
    else .ok ((vk.drop 100).take 64)
  precheck := fun msg => msg.length == 32
  schemeDomain := asciiBytes "pqhybridsign/example-stateful-xmss/v1" ++ [0]
  commitment_is_32 := rfl
  capacity_in_bounds := by decide
  vk_max_sigs_bounded := by
    intro vk m h
    split at h; · contradiction
    cases hu : u32FromBeBytes ((vk.drop 64).take 4) with
    | none => simp [hu] at h
    | some v =>
      simp only [hu] at h
      split at h; · contradiction
      rename_i hcond
      simp only [Except.ok.injEq] at h
      subst h
      have h1024 : (1024 : UInt32).toNat = 1024 := by decide
      omega
  material_len_pos := by decide
  material_len_exact := by
    intro vk mat h
    split at h; · contradiction
    rename_i hlen
    have hlen' : vk.length = 164 := Classical.not_not.mp hlen
    simp only [Except.ok.injEq] at h
    subst h
    rw [List.length_take, List.length_drop, hlen']
    decide
  budget_pos := by decide
  domain_valid := by decide
  domain_fresh := by decide
  rejectsZeroRotationTarget := true
  rejects_zero_certified := rfl
  zeroizesSecretState := true
  zeroizes_certified := rfl
}

-- ===========================================================================
-- 4. Concrete Hybrid Suite Template Inhabitant (`ED448-ML-65`, ABI code 7)
-- ===========================================================================

def exampleHybridSuiteTemplate : HybridSuiteTemplate := {
  classical := exampleClassicalTemplate
  pq := examplePqTemplate
  suiteLabel := asciiBytes "hybrid-ed448-mldsa65-v1" ++ [0]
  abiCode := 7
  abiName := "ED448-ML-65"
  quipHdAlg := some 0x502
  label_valid := by decide
  label_fresh_signing := by decide
  label_fresh_rotation := by decide
  abiCode_nonzero := by decide
  abiCode_fresh := by decide
  abiName_nonempty := by decide
  abiName_fresh := by decide
  quipHdAlg_valid := by
    intro alg h
    simp only [Option.some.injEq] at h
    subst h
    decide
}

end PQHybridSign.Templates.Example
