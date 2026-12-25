-- SPDX-License-Identifier: AGPL-3.0-or-later
import PQHybridSign.Templates.ClassicalScheme
import PQHybridSign.Templates.PqScheme
import PQHybridSign.Templates.StatefulPqScheme
import PQHybridSign.Templates.HybridSuite

/-!
# Template Non-Vacuity Proofs: Fixed, Delta, and Stateful Instantiations

Proves that every integration template (`ClassicalSchemeTemplate`, `PqSchemeTemplate`,
`StatefulPqSchemeTemplate`, `HybridSuiteTemplate`, and `StatefulHybridSuiteTemplate`)
is **satisfiable and non-vacuous** by constructing concrete, zero-`sorry` inhabitants:
1. `exampleClassicalTemplate` — wrapper-hedged classical scheme (`Sr25519`-style)
   genuinely factoring through `deriveHedgedSeedWithLabel` and `deriveComponentSeed`.
2. `exampleDeterministicClassicalTemplate` — RFC-deterministic classical scheme (`Ed25519`-style).
3. `examplePqTemplate` — fixed-length PQ scheme (`MlDsa65`-style, `.primitiveInternal`).
4. `exampleDeltaPqTemplate` — variable-length delta PQ scheme (`Falcon512`-style, `600..=666`,
   `.wrapperHedged`, proving a 600-byte signature verifies under `maxSignatureLen = 666`).
5. `exampleStatefulPqTemplate` — stateful PQ scheme (`ExampleStatefulXmss`) with real
   `signStateful`/`verifyStateful`/`signStateless`/`verifyStateless`/`signRotation`/`verifyRotation`
   and behavioral proofs (commit-before-sign, `precheck`, IF-06 zero target rejection).
6. `exampleHybridSuiteTemplate` (`ED448-ML-65`, code 7), `exampleDeltaHybridSuiteTemplate`
   (`ED448-FN-512`, code 8), and `exampleStatefulHybridSuiteTemplate` (`ED448-XMSS`, code 9).
-/

namespace PQHybridSign.Templates.Example

open PQHybridSign
open PQHybridSign.Domain
open PQHybridSign.Component
open PQHybridSign.Encoding
open PQHybridSign.Stateful
open PQHybridSign.Templates

-- ===========================================================================
-- 1. Wrapper-Hedged Classical Scheme Inhabitant (Sr25519-shaped, 32/64/64)
-- ===========================================================================

private def exClassicalDetDom : Bytes :=
  asciiBytes "pqhybridsign/nonce-seed/example-ed448/v1" ++ [0]

private def exClassicalHedgedDom : Bytes :=
  asciiBytes "pqhybridsign/hedged-seed/example-ed448/v1" ++ [0]

private def toyClassicalPkValid (pk : Bytes) : Bool :=
  pk.length == 32 && pk.getLast? == some 1

private def toyClassicalSignFromSeed (sk _msg _label seed : Bytes) : Except CoreError Bytes :=
  if sk.length ≠ 64 then
    .error (.badLength 64 sk.length)
  else
    let pk := sk.take 32
    if !toyClassicalPkValid pk then .error .componentFailure
    else
      let tag := seed.take 32 ++ List.replicate (32 - (seed.take 32).length) 0
      .ok (pk ++ tag)

private def toyClassicalVerify (pk _msg _label sig : Bytes) : Choice :=
  if toyClassicalPkValid pk && sig.length == 64 && sig.take 32 == pk then
    Choice.mkTrue
  else
    Choice.mkFalse

private theorem toyClassicalSignFromSeed_verifies (sk msg label seed sig : Bytes)
    (hsk : sk.length = 64)
    (hvalid : toyClassicalPkValid (sk.take 32) = true)
    (hsign : toyClassicalSignFromSeed sk msg label seed = .ok sig) :
    (toyClassicalVerify (sk.take 32) msg label sig).toBool = true := by
  unfold toyClassicalSignFromSeed at hsign
  simp only [hsk, ne_eq, not_true_eq_false, ↓reduceIte, hvalid, Bool.not_true, Bool.false_eq_true,
    Except.ok.injEq] at hsign
  subst hsign
  unfold toyClassicalVerify Choice.toBool
  have hpkLen : (sk.take 32).length = 32 := by rw [List.length_take, hsk]; decide
  have htagLen : (seed.take 32 ++ List.replicate (32 - (seed.take 32).length) (0 : UInt8)).length = 32 := by
    simp only [List.length_append, List.length_replicate, List.length_take]
    omega
  have hsigLen : (sk.take 32 ++ (seed.take 32 ++ List.replicate (32 - (seed.take 32).length) (0 : UInt8))).length = 64 := by
    simp only [List.length_append, hpkLen, htagLen]
  have htake : (sk.take 32 ++ (seed.take 32 ++ List.replicate (32 - (seed.take 32).length) (0 : UInt8))).take 32 = sk.take 32 :=
    List.take_left' hpkLen
  simp only [hvalid, hsigLen, htake, beq_self_eq_true, Bool.and_self, ↓reduceIte, Choice.mkTrue]

private def toyClassicalSpec : ClassicalSpec := {
  name := "ToyHedgedClassical"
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
  signHedged := fun sk msg label rng =>
    if sk.length ≠ 64 then .error (.badLength 64 sk.length)
    else match rng with
      | none => .error .entropyFailure
      | some rnd =>
        toyClassicalSignFromSeed sk msg label
          (deriveHedgedSeedWithLabel exClassicalHedgedDom sk rnd label msg)
  signDeterministic := fun sk msg nonce label =>
    if sk.length ≠ 64 then .error (.badLength 64 sk.length)
    else
      toyClassicalSignFromSeed sk msg label
        (deriveComponentSeed exClassicalDetDom sk nonce msg)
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
  sign_checks_lengths_before_entropy := by
    intro sk m l hne _; simp [hne]
  sign_entropy_failure_fails_closed := by
    intro sk m l hlen _
    left; simp [hlen]
  correctness_deterministic := by
    intro sk pk m n l sig hpk hvalid hsign
    split at hpk; · contradiction
    rename_i hsk
    have hsk' : sk.length = 64 := Classical.not_not.mp hsk
    simp only [Except.ok.injEq] at hpk; subst hpk
    simp only [hsk', ne_eq, not_true_eq_false, ↓reduceIte] at hsign
    exact toyClassicalSignFromSeed_verifies sk m l _ sig hsk' hvalid hsign
  correctness_hedged := by
    intro sk pk m l rnd sig hpk hvalid hsign
    split at hpk; · contradiction
    rename_i hsk
    have hsk' : sk.length = 64 := Classical.not_not.mp hsk
    simp only [Except.ok.injEq] at hpk; subst hpk
    simp only [hsk', ne_eq, not_true_eq_false, ↓reduceIte] at hsign
    exact toyClassicalSignFromSeed_verifies sk m l _ sig hsk' hvalid hsign
}

def exampleClassicalTemplate : ClassicalSchemeTemplate := {
  spec := toyClassicalSpec
  nonceStrategy := .wrapperHedged
    exClassicalDetDom
    exClassicalHedgedDom
    toyClassicalSignFromSeed
    (by decide)
    (by decide)
    (by decide)
    (by decide)
    (by decide)
    (by intro sk m l rnd hlen _; simp [toyClassicalSpec, hlen])
    (by intro sk m n l hlen _; simp [toyClassicalSpec, hlen])
  maxTranscriptFieldLen := none
  maxTranscriptFieldLen_matches := rfl
  sig_len_is_64 := rfl
  strict_key_guard := by
    intro pk m l s hbad
    change toyClassicalPkValid pk = false at hbad
    unfold toyClassicalSpec toyClassicalVerify Choice.toBool
    simp only [hbad, Bool.false_and, Bool.false_eq_true, ↓reduceIte, Choice.mkFalse]
}

-- ===========================================================================
-- 2. RFC-Deterministic Classical Scheme Inhabitant (Ed25519-shaped)
-- ===========================================================================

private def toyDetSignPure (sk _msg _label : Bytes) : Except CoreError Bytes :=
  if sk.length ≠ 64 then .error (.badLength 64 sk.length)
  else .ok (sk.take 32 ++ List.replicate 32 5)

private def toyDetClassicalSpec : ClassicalSpec := {
  name := "ToyRfcDetEd"
  publicKeyLen := 32
  secretKeyLen := 64
  signatureLen := 64
  maxTranscriptFieldLen := none
  publicKeyIsValid := toyClassicalPkValid
  derive := toyClassicalSpec.derive
  publicKeyFromSecret := toyClassicalSpec.publicKeyFromSecret
  signHedged := fun sk msg label _ => toyDetSignPure sk msg label
  signDeterministic := fun sk msg _ label => toyDetSignPure sk msg label
  verify := toyClassicalVerify
  publicKeyValid_implies_len := toyClassicalSpec.publicKeyValid_implies_len
  verify_requires_valid_pk := toyClassicalSpec.verify_requires_valid_pk
  verify_requires_sig_len := toyClassicalSpec.verify_requires_sig_len
  verify_rejects_oversized_transcript := toyClassicalSpec.verify_rejects_oversized_transcript
  derive_produces_valid_keypair := toyClassicalSpec.derive_produces_valid_keypair
  sign_checks_lengths_before_entropy := by
    intro sk m l hne _; unfold toyDetSignPure; simp [hne]
  sign_entropy_failure_fails_closed := by
    intro sk m l hlen _
    right
    refine ⟨sk.take 32 ++ List.replicate 32 5, ?_, rfl⟩
    unfold toyDetSignPure
    simp [hlen]
  correctness_deterministic := by
    intro sk pk m n l sig hpk hvalid hsign
    unfold toyClassicalSpec at hpk
    dsimp only at hpk
    split at hpk; · contradiction
    rename_i hsk
    have hsk' : sk.length = 64 := Classical.not_not.mp hsk
    simp only [Except.ok.injEq] at hpk; subst hpk
    unfold toyDetSignPure at hsign
    simp only [hsk', ne_eq, not_true_eq_false, ↓reduceIte, Except.ok.injEq] at hsign
    subst hsign
    unfold toyClassicalVerify Choice.toBool
    have hpkLen : (sk.take 32).length = 32 := by rw [List.length_take, hsk']; decide
    have hsigLen : (sk.take 32 ++ List.replicate 32 (5 : UInt8)).length = 64 := by
      simp only [List.length_append, List.length_replicate, hpkLen]
    have htake : (sk.take 32 ++ List.replicate 32 (5 : UInt8)).take 32 = sk.take 32 :=
      List.take_left' hpkLen
    simp only [hvalid, hsigLen, htake, beq_self_eq_true, Bool.and_self, ↓reduceIte, Choice.mkTrue]
  correctness_hedged := by
    intro sk pk m l rnd sig hpk hvalid hsign
    unfold toyClassicalSpec at hpk
    dsimp only at hpk
    split at hpk; · contradiction
    rename_i hsk
    have hsk' : sk.length = 64 := Classical.not_not.mp hsk
    simp only [Except.ok.injEq] at hpk; subst hpk
    unfold toyDetSignPure at hsign
    simp only [hsk', ne_eq, not_true_eq_false, ↓reduceIte, Except.ok.injEq] at hsign
    subst hsign
    unfold toyClassicalVerify Choice.toBool
    have hpkLen : (sk.take 32).length = 32 := by rw [List.length_take, hsk']; decide
    have hsigLen : (sk.take 32 ++ List.replicate 32 (5 : UInt8)).length = 64 := by
      simp only [List.length_append, List.length_replicate, hpkLen]
    have htake : (sk.take 32 ++ List.replicate 32 (5 : UInt8)).take 32 = sk.take 32 :=
      List.take_left' hpkLen
    simp only [hvalid, hsigLen, htake, beq_self_eq_true, Bool.and_self, ↓reduceIte, Choice.mkTrue]
}

def exampleDeterministicClassicalTemplate : ClassicalSchemeTemplate := {
  spec := toyDetClassicalSpec
  nonceStrategy := .primitiveDeterministic (by intro _ _ _ _ _ _; rfl)
  maxTranscriptFieldLen := none
  maxTranscriptFieldLen_matches := rfl
  sig_len_is_64 := rfl
  strict_key_guard := by
    intro pk m l s hbad
    change toyClassicalPkValid pk = false at hbad
    unfold toyDetClassicalSpec toyClassicalVerify Choice.toBool
    simp only [hbad, Bool.false_and, Bool.false_eq_true, ↓reduceIte, Choice.mkFalse]
}

-- ===========================================================================
-- 3. Fixed-Length Stateless PQ Scheme Inhabitant (ML-DSA-65-shaped, FIPS internal)
-- ===========================================================================

private def toyExtractPrfKey (sk : Bytes) : Bytes :=
  sk.take 32

private def toyInternalPrfPreimage (k rnd msg : Bytes) : Bytes :=
  k ++ rnd ++ msg

private def toyInternalPrf (preimage : Bytes) : Bytes :=
  Crypto.sha256 preimage

private def toySignFromInternalSeed (sk _msg seed : Bytes) : Except CoreError Bytes :=
  if sk.length ≠ 4032 then .error (.badLength 4032 sk.length)
  else
    .ok ((seed.headD 0) :: List.replicate 3308 3)

private def toyInternalPrfSign (sk msg rnd : Bytes) : Except CoreError Bytes :=
  toySignFromInternalSeed sk msg
    (toyInternalPrf (toyInternalPrfPreimage (toyExtractPrfKey sk) rnd msg))

private def toyPqSpec : PqSpec := {
  name := "ToyMlDsa65"
  publicKeyLen := 1952
  secretKeyLen := 4032
  minSignatureLen := 3309
  maxSignatureLen := 3309
  sig_len_bounds_valid := by decide
  seedLen := 32
  derive := fun seed =>
    if seed.length ≠ 32 then .error (.badLength 32 seed.length)
    else .ok (List.replicate 4032 7, List.replicate 1952 9)
  publicKeyFromSecret := fun sk =>
    if sk.length ≠ 4032 then .error (.badLength 4032 sk.length)
    else .ok (List.replicate 1952 9)
  signHedged := fun sk msg rng =>
    if sk.length ≠ 4032 then .error (.badLength 4032 sk.length)
    else match rng with
      | none => .error .entropyFailure
      | some rnd => toyInternalPrfSign sk msg rnd
  signDeterministic := fun sk msg _ =>
    toyInternalPrfSign sk msg (List.replicate 32 0)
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
    · rename_i hc; simp only [Bool.and_eq_true, beq_iff_eq] at hc; omega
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
    rename_i hsk
    have hsk' : sk.length = 4032 := Classical.not_not.mp hsk
    simp only [Except.ok.injEq] at hpk; subst hpk
    unfold toyInternalPrfSign toySignFromInternalSeed at hsign
    simp only [hsk', ne_eq, not_true_eq_false, ↓reduceIte, Except.ok.injEq] at hsign
    subst hsign
    simp only [List.length_cons, List.length_replicate, beq_self_eq_true, Bool.and_self,
      ↓reduceIte, Choice.mkTrue, Choice.toBool]
  correctness_hedged := by
    intro sk pk m rnd sig hpk hsign
    split at hpk; · contradiction
    rename_i hsk
    have hsk' : sk.length = 4032 := Classical.not_not.mp hsk
    simp only [Except.ok.injEq] at hpk; subst hpk
    simp only [hsk', ne_eq, not_true_eq_false, ↓reduceIte] at hsign
    unfold toyInternalPrfSign toySignFromInternalSeed at hsign
    simp only [hsk', ne_eq, not_true_eq_false, ↓reduceIte, Except.ok.injEq] at hsign
    subst hsign
    simp only [List.length_cons, List.length_replicate, beq_self_eq_true, Bool.and_self,
      ↓reduceIte, Choice.mkTrue, Choice.toBool]
}

private theorem toy_append_eq_len {a1 a2 b1 b2 : Bytes}
    (hlen : a1.length = a2.length) (heq : a1 ++ b1 = a2 ++ b2) :
    a1 = a2 ∧ b1 = b2 := by
  induction a1 generalizing a2 with
  | nil =>
    cases a2 with
    | nil => exact ⟨rfl, heq⟩
    | cons _ _ => simp at hlen
  | cons x xs ih =>
    cases a2 with
    | nil => simp at hlen
    | cons y ys =>
      simp only [List.length_cons, Nat.add_right_cancel_iff] at hlen
      simp only [List.cons_append, List.cons.injEq] at heq
      have ⟨hxs, hb⟩ := ih hlen heq.2
      exact ⟨by rw [heq.1, hxs], hb⟩

def examplePqTemplate : PqSchemeTemplate := {
  spec := toyPqSpec
  encoding := .fixed 3309
  nonceStrategy := .primitiveInternal
    32
    (by decide)
    toyExtractPrfKey
    (by intro sk hlen; unfold toyExtractPrfKey; rw [List.length_take]; change sk.length = 4032 at hlen; omega)
    toyInternalPrfPreimage
    toyInternalPrf
    toySignFromInternalSeed
    toyInternalPrfSign
    (by intro _ _ _ _; rfl)
    (by
      intro k1 k2 r1 r2 m1 m2 hk1 hk2 hr1 hr2 heq
      unfold toyInternalPrfPreimage at heq
      rw [List.append_assoc, List.append_assoc] at heq
      have ⟨hk, hrest⟩ := toy_append_eq_len (by omega) heq
      have ⟨hr, hm⟩ := toy_append_eq_len (by omega) hrest
      exact ⟨hk, hr, hm⟩)
    (by intro _ _ _ _; rfl)
    (by intro sk msg rnd hlen
        change sk.length = 4032 at hlen
        change (if sk.length ≠ 4032 then _ else _) = _
        simp only [hlen, ne_eq, not_true_eq_false, ↓reduceIte])
    (by intro _ _ _ _; rfl)
  encoding_matches_spec := ⟨rfl, rfl⟩
}

-- ===========================================================================
-- 4. Variable-Length Delta PQ Scheme Inhabitant (Falcon-512-shaped, 600..=666)
-- ===========================================================================

private def exDeltaDetDom : Bytes :=
  asciiBytes "pqhybridsign/nonce-seed/example-fndsa512/v1" ++ [0]

private def exDeltaHedgedDom : Bytes :=
  asciiBytes "pqhybridsign/hedged-seed/example-fndsa512/v1" ++ [0]

/--
Variable-length signer producing signatures across the full `600..=666` range
based on the derived seed's first byte (`600 + seed[0] % 67`), proving that
`PqSpec` and `PqSchemeTemplate` genuinely support signatures shorter than `maxL`.
-/
private def toyDeltaSignFromSeed (sk _msg seed : Bytes) : Except CoreError Bytes :=
  if sk.length ≠ 1345 then .error (.badLength 1345 sk.length)
  else
    let delta := (seed.headD 0).toNat % 67
    .ok (List.replicate (600 + delta) 5)

private def toyDeltaPqSpec : PqSpec := {
  name := "ToyFalcon512"
  publicKeyLen := 897
  secretKeyLen := 1345
  minSignatureLen := 600
  maxSignatureLen := 666
  sig_len_bounds_valid := by decide
  seedLen := 32
  derive := fun seed =>
    if seed.length ≠ 32 then .error (.badLength 32 seed.length)
    else .ok (List.replicate 1345 7, List.replicate 897 9)
  publicKeyFromSecret := fun sk =>
    if sk.length ≠ 1345 then .error (.badLength 1345 sk.length)
    else .ok (List.replicate 897 9)
  signHedged := fun sk msg rng =>
    if sk.length ≠ 1345 then .error (.badLength 1345 sk.length)
    else match rng with
      | none => .error .entropyFailure
      | some rnd => toyDeltaSignFromSeed sk msg (deriveComponentSeed exDeltaHedgedDom sk rnd msg)
  signDeterministic := fun sk msg nonce =>
    if sk.length ≠ 1345 then .error (.badLength 1345 sk.length)
    else toyDeltaSignFromSeed sk msg (deriveComponentSeed exDeltaDetDom sk nonce msg)
  verify := fun pk _ sig =>
    if pk.length == 897 && 600 ≤ sig.length && sig.length ≤ 666 then
      Choice.mkTrue
    else
      Choice.mkFalse
  verify_requires_pk_len := by
    intro pk m s h
    unfold Choice.toBool at h
    split at h
    · rename_i hc; simp only [Bool.and_eq_true, beq_iff_eq] at hc; exact hc.1.1
    · simp [Choice.mkFalse] at h
  verify_requires_sig_len := by
    intro pk m s h
    unfold Choice.toBool at h
    split at h
    · rename_i hc
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
      exact ⟨hc.1.2, hc.2⟩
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
    rename_i hsk
    have hsk' : sk.length = 1345 := Classical.not_not.mp hsk
    unfold toyDeltaSignFromSeed at hsign
    simp only [hsk', ne_eq, not_true_eq_false, ↓reduceIte, Except.ok.injEq] at hsign
    subst hsign
    have hmod : ((deriveComponentSeed exDeltaDetDom sk n m).headD 0).toNat % 67 < 67 :=
      Nat.mod_lt _ (by decide)
    have hge : 600 ≤ 600 + ((deriveComponentSeed exDeltaDetDom sk n m).headD 0).toNat % 67 := by
      omega
    have hle : 600 + ((deriveComponentSeed exDeltaDetDom sk n m).headD 0).toNat % 67 ≤ 666 := by
      omega
    simp only [List.length_replicate, beq_self_eq_true, hge, hle, decide_true,
      Bool.and_self, ↓reduceIte, Choice.mkTrue, Choice.toBool]
  correctness_hedged := by
    intro sk pk m rnd sig hpk hsign
    split at hpk; · contradiction
    simp only [Except.ok.injEq] at hpk; subst hpk
    split at hsign; · contradiction
    rename_i hsk
    have hsk' : sk.length = 1345 := Classical.not_not.mp hsk
    unfold toyDeltaSignFromSeed at hsign
    simp only [hsk', ne_eq, not_true_eq_false, ↓reduceIte, Except.ok.injEq] at hsign
    subst hsign
    have hmod : ((deriveComponentSeed exDeltaHedgedDom sk rnd m).headD 0).toNat % 67 < 67 :=
      Nat.mod_lt _ (by decide)
    have hge : 600 ≤ 600 + ((deriveComponentSeed exDeltaHedgedDom sk rnd m).headD 0).toNat % 67 := by
      omega
    have hle : 600 + ((deriveComponentSeed exDeltaHedgedDom sk rnd m).headD 0).toNat % 67 ≤ 666 := by
      omega
    simp only [List.length_replicate, beq_self_eq_true, hge, hle, decide_true,
      Bool.and_self, ↓reduceIte, Choice.mkTrue, Choice.toBool]
}

def exampleDeltaPqTemplate : PqSchemeTemplate := {
  spec := toyDeltaPqSpec
  encoding := .delta 600 666 (by decide)
  nonceStrategy := .wrapperHedged
    exDeltaDetDom
    exDeltaHedgedDom
    toyDeltaSignFromSeed
    (by decide)
    (by decide)
    (by decide)
    (by decide)
    (by decide)
    (by intro sk m rnd hlen
        change sk.length = 1345 at hlen
        change (if sk.length ≠ 1345 then _ else _) = _
        simp only [hlen, ne_eq, not_true_eq_false, ↓reduceIte])
    (by intro sk m n hlen
        change sk.length = 1345 at hlen
        change (if sk.length ≠ 1345 then _ else _) = _
        simp only [hlen, ne_eq, not_true_eq_false, ↓reduceIte])
  encoding_matches_spec := ⟨rfl, rfl⟩
}

/-- Witness proving a 600-byte signature (< `maxSignatureLen = 666`) verifies cleanly. -/
theorem exampleDeltaPq_accepts_short_600_byte_sig :
    (exampleDeltaPqTemplate.spec.verify (List.replicate 897 9) [] (List.replicate 600 5)).toBool = true := by
  unfold exampleDeltaPqTemplate toyDeltaPqSpec
  simp only [List.length_replicate]
  decide

-- ===========================================================================
-- 5. Stateful PQ Scheme Template Inhabitant (Toy XMSS-style with real ops)
-- ===========================================================================

private def exStatefulBudgetCap : Nat := 1 <<< 18
private def exStatefulPathProfile : PathProfile := { fixedStatefulLen := 192, statelessLen := 4160 }

private def exDeriveVerifyKey (sk : Bytes) : Option Bytes :=
  if sk.length == 264 then some (sk.take 164) else none

private def exSignStateful (sk : Bytes) (s : SignerState) (j : JournalState)
    (commitOk signOk : Bool) (_msg : Bytes) :
    Except StatefulSignError (Nat × SignerState × JournalState × Bytes) × JournalState :=
  let (s', j', res) := signAfterCommit s j commitOk signOk
  match res with
  | .error e => (.error e, j')
  | .ok leaf =>
    if sk.length != 264 then (.error .signingFailed, j')
    else (.ok (leaf, s', j', sk.take 32 ++ List.replicate 160 1), j')

private def exVerifyStateful (vk _msg sig : Bytes) : Choice :=
  if vk.length == 164 &&
     exStatefulPathProfile.fixedStatefulLen ≤ sig.length &&
     sig.length ≤ exStatefulPathProfile.statefulLen 1024 &&
     sig.take 32 == vk.take 32 then
    Choice.mkTrue
  else
    Choice.mkFalse

private def exSignStateless (sk : Bytes) (consumed : Nat) (readOk writeOk : Bool) (msg : Bytes) :
    Except CoreError (Nat × Bytes) :=
  if msg.length != 32 then
    .error .componentFailure
  else if sk.length != 264 then
    .error .componentFailure
  else
    match spendStatelessBudget consumed exStatefulBudgetCap readOk writeOk with
    | .error _ => .error .componentFailure
    | .ok next => .ok (next, sk.take 32 ++ List.replicate 4128 2)

private def exVerifyStateless (vk msg sig : Bytes) : Choice :=
  if msg.length == 32 && vk.length == 164 && sig.length == 4160 && sig.take 32 == vk.take 32 then
    Choice.mkTrue
  else
    Choice.mkFalse

private def exSignRotation (sk : Bytes) (consumed : Nat) (readOk writeOk : Bool) (p : RotationPayload) :
    Except CoreError (Nat × Bytes) :=
  if !p.isInstallable then
    .error .componentFailure
  else if sk.length != 264 then
    .error .componentFailure
  else
    match spendStatelessBudget consumed exStatefulBudgetCap readOk writeOk with
    | .error _ => .error .componentFailure
    | .ok next => .ok (next, sk.take 32 ++ List.replicate 4128 3)

private def exVerifyRotation (vk : Bytes) (p : RotationPayload) (sig : Bytes) : Choice :=
  if p.isInstallable && vk.length == 164 && sig.length == 4160 && sig.take 32 == vk.take 32 then
    Choice.mkTrue
  else
    Choice.mkFalse

def exampleStatefulPqTemplate : StatefulPqSchemeTemplate := {
  name := "ExampleStatefulXmss"
  verifyPublicKeyLen := 164
  exportedSecretKeyLen := 264
  commitmentLen := 32
  statelessMaterialLen := 64
  maxStatefulLeafCapacity := 1024
  statelessBudgetCap := exStatefulBudgetCap
  pathProfile := exStatefulPathProfile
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
  deriveVerifyKey := exDeriveVerifyKey
  signStateful := exSignStateful
  verifyStateful := exVerifyStateful
  signStateless := exSignStateless
  verifyStateless := exVerifyStateless
  signRotation := exSignRotation
  verifyRotation := exVerifyRotation
  commitment_is_32 := rfl
  capacity_in_bounds := by decide
  deriveVerifyKey_len := by
    intro sk vk h
    unfold exDeriveVerifyKey at h
    split at h
    · rename_i hlen
      simp only [beq_iff_eq] at hlen
      simp only [Option.some.injEq] at h
      subst h
      rw [List.length_take, hlen]
      decide
    · contradiction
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
  domain_prefix_free := by decide
  signStateful_no_commit_no_sig := by
    intro sk s j signOk msg res
    unfold exSignStateful
    have hnc := signAfterCommit_no_commit_no_sig s j signOk
    cases h : signAfterCommit s j false signOk with
    | mk s' rest =>
      cases rest with
      | mk j' r =>
        cases r with
        | error e =>
          have hj := (hnc 0).2.2
          rw [h] at hj
          exact ⟨by simp, hj⟩
        | ok leaf =>
          have hne := (hnc leaf).1
          rw [h] at hne
          exact absurd rfl hne
  signStateful_strictly_monotonic := by
    intro sk s s' j j' leaf commitOk signOk msg sig hok
    unfold exSignStateful at hok
    cases h : signAfterCommit s j commitOk signOk with
    | mk s0 rest =>
      cases rest with
      | mk j0 r =>
        rw [h] at hok
        cases r with
        | error e => simp at hok
        | ok l0 =>
          simp only at hok
          split at hok; · simp at hok
          simp only [Except.ok.injEq, Prod.mk.injEq] at hok
          rcases hok with ⟨rfl, rfl, rfl, _⟩
          have hm := signAfterCommit_strictly_monotonic s s0 j j0 l0 commitOk signOk h
          exact ⟨hm.1, hm.2.1, hm.2.2.1, hm.2.2.2.2⟩
  signStateful_verify_correct := by
    intro sk vk s s' j j' leaf commitOk signOk msg sig hvk hok
    unfold exDeriveVerifyKey at hvk
    split at hvk
    · rename_i hskLen
      simp only [beq_iff_eq] at hskLen
      simp only [Option.some.injEq] at hvk
      subst hvk
      unfold exSignStateful at hok
      cases h : signAfterCommit s j commitOk signOk with
      | mk s0 rest =>
        cases rest with
        | mk j0 r =>
          rw [h] at hok
          cases r with
          | error e => simp at hok
          | ok l0 =>
            simp only [hskLen, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte,
              Except.ok.injEq, Prod.mk.injEq] at hok
            rcases hok with ⟨_, _, _, rfl⟩
            unfold exVerifyStateful Choice.toBool
            have hvkLen : (sk.take 164).length = 164 := by rw [List.length_take, hskLen]; decide
            have h32 : (sk.take 32).length = 32 := by rw [List.length_take, hskLen]; decide
            have hsigLen : (sk.take 32 ++ List.replicate 160 (1 : UInt8)).length = 192 := by
              simp only [List.length_append, List.length_replicate, h32]
            have htakeSig : (sk.take 32 ++ List.replicate 160 (1 : UInt8)).take 32 = sk.take 32 :=
              List.take_left' h32
            have htakeVk : (sk.take 164).take 32 = sk.take 32 := by
              rw [List.take_take]; rfl
            have hprof : exStatefulPathProfile.fixedStatefulLen ≤ 192 ∧
                192 ≤ exStatefulPathProfile.statefulLen 1024 := by decide
            simp only [hvkLen, hsigLen, htakeSig, htakeVk, beq_self_eq_true, hprof.1, hprof.2,
              decide_true, Bool.and_self, ↓reduceIte, Choice.mkTrue]
    · contradiction
  verifyStateful_rejects_bad_vk_len := by
    intro vk msg sig hne
    unfold exVerifyStateful
    have hfalse : (vk.length == 164) = false := beq_false_of_ne hne
    simp [hfalse]
  verifyStateful_rejects_bad_sig_len := by
    intro vk msg sig hbad
    unfold exVerifyStateful
    rcases hbad with hlt | hgt
    · have hf : decide (exStatefulPathProfile.fixedStatefulLen ≤ sig.length) = false := by
        simp only [decide_eq_false_iff_not]; omega
      simp [hf]
    · have hf : decide (sig.length ≤ exStatefulPathProfile.statefulLen 1024) = false := by
        simp only [decide_eq_false_iff_not]; omega
      simp [hf]
  signStateless_enforces_precheck := by
    intro sk consumed readOk writeOk msg hpre
    unfold exSignStateless
    have hne : (msg.length != 32) = true := by
      simp only [bne_iff_ne, ne_eq]
      intro heq
      simp [heq] at hpre
    simp [hne]
  signStateless_respects_budget := by
    intro sk consumed readOk writeOk msg next sig hok
    unfold exSignStateless at hok
    split at hok; · contradiction
    split at hok; · contradiction
    cases hsp : spendStatelessBudget consumed exStatefulBudgetCap readOk writeOk with
    | error e => simp [hsp] at hok
    | ok n =>
      simp only [hsp, Except.ok.injEq, Prod.mk.injEq] at hok
      rcases hok with ⟨rfl, _⟩
      have hb := spendBudget_never_exceeds_bound consumed exStatefulBudgetCap n readOk writeOk hsp
      have hr : readOk = true := by
        cases readOk
        · simp [spendStatelessBudget] at hsp
        · rfl
      have hw : writeOk = true := by
        cases writeOk
        · simp [spendStatelessBudget, hr] at hsp
          split at hsp <;> contradiction
        · rfl
      exact ⟨hr, hw, hb.1, hb.2⟩
  signStateless_verify_correct := by
    intro sk vk consumed readOk writeOk msg next sig hvk hok
    unfold exDeriveVerifyKey at hvk
    split at hvk
    · rename_i hskLen
      simp only [beq_iff_eq] at hskLen
      simp only [Option.some.injEq] at hvk
      subst hvk
      unfold exSignStateless at hok
      split at hok; · contradiction
      rename_i hmsgNe
      have hmsgLen : msg.length = 32 := by
        simp only [bne_iff_ne, ne_eq] at hmsgNe
        exact Classical.not_not.mp hmsgNe
      simp only [hskLen, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte] at hok
      cases hsp : spendStatelessBudget consumed exStatefulBudgetCap readOk writeOk with
      | error e => simp [hsp] at hok
      | ok n =>
        simp only [hsp, Except.ok.injEq, Prod.mk.injEq] at hok
        rcases hok with ⟨_, rfl⟩
        unfold exVerifyStateless Choice.toBool
        have hvkLen : (sk.take 164).length = 164 := by rw [List.length_take, hskLen]; decide
        have h32 : (sk.take 32).length = 32 := by rw [List.length_take, hskLen]; decide
        have hsigLen : (sk.take 32 ++ List.replicate 4128 (2 : UInt8)).length = 4160 := by
          simp only [List.length_append, List.length_replicate, h32]
        have htakeSig : (sk.take 32 ++ List.replicate 4128 (2 : UInt8)).take 32 = sk.take 32 :=
          List.take_left' h32
        have htakeVk : (sk.take 164).take 32 = sk.take 32 := by
          rw [List.take_take]; rfl
        simp only [hmsgLen, hvkLen, hsigLen, htakeSig, htakeVk, beq_self_eq_true, Bool.and_self,
          ↓reduceIte, Choice.mkTrue]
    · contradiction
  verifyStateless_enforces_precheck := by
    intro vk msg sig hpre
    unfold exVerifyStateless
    simp [hpre]
  verifyStateless_rejects_bad_vk_len := by
    intro vk msg sig hne
    unfold exVerifyStateless
    have hfalse : (vk.length == 164) = false := beq_false_of_ne hne
    simp [hfalse]
  verifyStateless_rejects_bad_sig_len := by
    intro vk msg sig hne
    unfold exVerifyStateless
    have hfalse : (sig.length == 4160) = false := beq_false_of_ne hne
    simp [hfalse]
  signRotation_rejects_zero_target := by
    intro sk consumed readOk writeOk p hbad
    unfold exSignRotation
    simp [hbad]
  signRotation_verify_correct := by
    intro sk vk consumed readOk writeOk p next sig hvk hok
    unfold exDeriveVerifyKey at hvk
    split at hvk
    · rename_i hskLen
      simp only [beq_iff_eq] at hskLen
      simp only [Option.some.injEq] at hvk
      subst hvk
      unfold exSignRotation at hok
      split at hok; · contradiction
      rename_i hinst
      have hinst' : p.isInstallable = true := by
        cases hi : p.isInstallable
        · simp only [hi, Bool.not_false] at hinst
          exact absurd True.intro hinst
        · rfl
      simp only [hskLen, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte] at hok
      cases hsp : spendStatelessBudget consumed exStatefulBudgetCap readOk writeOk with
      | error e => simp [hsp] at hok
      | ok n =>
        simp only [hsp, Except.ok.injEq, Prod.mk.injEq] at hok
        rcases hok with ⟨_, rfl⟩
        unfold exVerifyRotation Choice.toBool
        have hvkLen : (sk.take 164).length = 164 := by rw [List.length_take, hskLen]; decide
        have h32 : (sk.take 32).length = 32 := by rw [List.length_take, hskLen]; decide
        have hsigLen : (sk.take 32 ++ List.replicate 4128 (3 : UInt8)).length = 4160 := by
          simp only [List.length_append, List.length_replicate, h32]
        have htakeSig : (sk.take 32 ++ List.replicate 4128 (3 : UInt8)).take 32 = sk.take 32 :=
          List.take_left' h32
        have htakeVk : (sk.take 164).take 32 = sk.take 32 := by
          rw [List.take_take]; rfl
        simp only [hinst', hvkLen, hsigLen, htakeSig, htakeVk, beq_self_eq_true, Bool.and_self,
          ↓reduceIte, Choice.mkTrue]
    · contradiction
  verifyRotation_rejects_zero_target := by
    intro vk p sig hzero
    unfold exVerifyRotation
    have hni : p.isInstallable = false := by
      unfold RotationPayload.isInstallable zeroCommitment rotationFieldLen
      simp only [bne, hzero, Bool.not_true]
    simp only [hni, Bool.false_and, Bool.false_eq_true, ↓reduceIte]
  verifyRotation_rejects_bad_vk_len := by
    intro vk p sig hne
    unfold exVerifyRotation
    have hfalse : (vk.length == 164) = false := beq_false_of_ne hne
    simp [hfalse]
  verifyRotation_rejects_bad_sig_len := by
    intro vk p sig hne
    unfold exVerifyRotation
    have hfalse : (sig.length == 4160) = false := beq_false_of_ne hne
    simp [hfalse]
}

-- ===========================================================================
-- 6. Concrete Hybrid Suite Inhabitants (Fixed, Delta, and Stateful)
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
  label_prefix_free_hash := by decide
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

def exampleDeltaHybridSuiteTemplate : HybridSuiteTemplate := {
  classical := exampleClassicalTemplate
  pq := exampleDeltaPqTemplate
  suiteLabel := asciiBytes "hybrid-ed448-fndsa512-v1" ++ [0]
  abiCode := 8
  abiName := "ED448-FN-512"
  quipHdAlg := some 0x602
  label_valid := by decide
  label_fresh_signing := by decide
  label_fresh_rotation := by decide
  label_prefix_free_hash := by decide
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

def exampleStatefulHybridSuiteTemplate : StatefulHybridSuiteTemplate := {
  classical := exampleClassicalTemplate
  pq := exampleStatefulPqTemplate
  suiteLabel := asciiBytes "hybrid-ed448-xmss-v1" ++ [0]
  rotateLabel := asciiBytes "hybrid-ed448-xmss-rotate-v1" ++ [0]
  abiCode := 9
  abiName := "ED448-XMSS"
  label_valid := by decide
  rotate_label_valid := by decide
  labels_distinct := by decide
  label_fresh_signing := by decide
  label_fresh_rotation := by decide
  label_prefix_free_hash := by decide
  rotate_fresh_signing := by decide
  rotate_fresh_rotation := by decide
  rotate_prefix_free_hash := by decide
  abiCode_nonzero := by decide
  abiCode_fresh := by decide
  abiName_nonempty := by decide
  abiName_fresh := by decide
}

end PQHybridSign.Templates.Example
