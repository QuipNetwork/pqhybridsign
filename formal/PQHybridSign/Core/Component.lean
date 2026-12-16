-- SPDX-License-Identifier: AGPL-3.0-or-later
import PQHybridSign.Core.Types
import PQHybridSign.Core.Domain
import PQHybridSign.Core.Crypto

/-!
# Cryptographic Component Specifications (`component.rs`, `classical/`, `pq/`, `shrincs/`)

Defines the exact mathematical contracts required of every classical,
stateless post-quantum, and stateful post-quantum component in `pqhybridsign`,
incorporating every requirement surfaced by the October 2026 audits:
- **QPA-01 / F-02**: Strict RFC 8032 Ed25519 verification & key admission
  (canonical `A`, canonical `R`, canonical `s < L`, `!is_small_order(A)`,
  `!is_small_order(R)`, cofactorless `[s]B = R + [k]A`).
- **QPA-02**: Sr25519 Ristretto identity-key rejection at admission, signing,
  verification, and VRF.
- **QPA-07**: Entropy failures return `Error::EntropyFailure` and never panic.
- **QPA-09**: `MAX_TRANSCRIPT_FIELD_LEN` enforced before Merlin transcript calls.
- **QPA-11**: Input/output lengths checked BEFORE hashing, decoding, or RNG reads.
- **F-04 / IF-04**: Wrapper-level hedged seed derivation mixing `(domain, sk, rnd, msg)`
  with explicit 64-bit big-endian lengths for non-deterministic schemes (Falcon-512, Sr25519).
- **IF-05**: `max_signatures_from_vk` enforces `1 ≤ max ≤ LEAF_CAPACITY_LIMIT`.
-/

namespace PQHybridSign.Component

open PQHybridSign
open PQHybridSign.Domain
open PQHybridSign.Crypto

/--
Shared length-prefixed seed derivation used by `Falcon512` and `Sr25519`
(`SHA-512(domain || u64_be(len(sk)) || sk || u64_be(len(extra)) || extra || u64_be(len(msg)) || msg)[..32]`).
-/
def deriveSeedPreimage (domain sk extra msg : Bytes) : Bytes :=
  domain ++ natToU64Be sk.length ++ sk ++ natToU64Be extra.length ++ extra ++ natToU64Be msg.length ++ msg

def deriveComponentSeed (domain sk extra msg : Bytes) : Bytes :=
  (sha512 (deriveSeedPreimage domain sk extra msg)).take 32

private theorem list_append_eq_of_eq_len' {α : Type} {a1 a2 b1 b2 : List α}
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

private theorem natToU64Be_inj {a b : Nat} (ha : a < 2 ^ 64) (hb : b < 2 ^ 64)
    (heq : natToU64Be a = natToU64Be b) : a = b := by
  have hu : UInt64.ofNat a = UInt64.ofNat b := u64ToBeBytes_injective heq
  have hnat : (UInt64.ofNat a).toNat = (UInt64.ofNat b).toNat := congrArg UInt64.toNat hu
  simpa [UInt64.toNat_ofNat, Nat.mod_eq_of_lt ha, Nat.mod_eq_of_lt hb] using hnat

/--
**Theorem (F-04 / IF-04 Nonce & Hedged Seed Injectivity)**:
For any fixed domain separator `d` (such as `falconHedgedSeedDomain`,
`falconNonceSeedDomain`, `sr25519HedgedSeedDomain`, `sr25519NonceSeedDomain`),
no two distinct `(sk, extra, msg)` triples (each of length `< 2^64`) can share
the same seed preimage.
-/
theorem deriveSeedPreimage_injective
    {d sk1 sk2 e1 e2 m1 m2 : Bytes}
    (hsk1 : sk1.length < 2 ^ 64) (hsk2 : sk2.length < 2 ^ 64)
    (he1 : e1.length < 2 ^ 64) (he2 : e2.length < 2 ^ 64)
    (hm1 : m1.length < 2 ^ 64) (hm2 : m2.length < 2 ^ 64)
    (heq : deriveSeedPreimage d sk1 e1 m1 = deriveSeedPreimage d sk2 e2 m2) :
    sk1 = sk2 ∧ e1 = e2 ∧ m1 = m2 := by
  unfold deriveSeedPreimage at heq
  simp only [List.append_assoc] at heq
  have h1 := List.append_cancel_left heq
  have ⟨hlSk, hr1⟩ := list_append_eq_of_eq_len' (by simp [natToU64Be_length]) h1
  have hSkEq := natToU64Be_inj hsk1 hsk2 hlSk
  have ⟨hSk, hr2⟩ := list_append_eq_of_eq_len' hSkEq hr1
  have ⟨hlE, hr3⟩ := list_append_eq_of_eq_len' (by simp [natToU64Be_length]) hr2
  have hEEq := natToU64Be_inj he1 he2 hlE
  have ⟨hE, hr4⟩ := list_append_eq_of_eq_len' hEEq hr3
  have ⟨hlM, hM⟩ := list_append_eq_of_eq_len' (by simp [natToU64Be_length]) hr4
  have _ := natToU64Be_inj hm1 hm2 hlM
  exact ⟨hSk, hE, hM⟩

/--
**Theorem (Hedged vs Deterministic Domain Separation)**:
Because all six nonce/hedged domain strings are valid NUL-terminated strings
that are pairwise distinct, no `(sk, extra, msg)` triple can make a hedged seed
preimage equal a deterministic seed preimage (or cross between Falcon and Sr25519).
-/
theorem hedged_vs_deterministic_seed_disjoint
    (d1 d2 sk1 sk2 e1 e2 m1 m2 : Bytes)
    (hd1 : isValidSuiteLabel d1) (hd2 : isValidSuiteLabel d2)
    (hne : d1 ≠ d2) :
    deriveSeedPreimage d1 sk1 e1 m1 ≠ deriveSeedPreimage d2 sk2 e2 m2 := by
  intro heq
  unfold deriveSeedPreimage at heq
  simp only [List.append_assoc] at heq
  have ⟨hdEq, _⟩ := valid_labels_prefix_free hd1 hd2 heq
  exact hne hdEq

-- ===========================================================================
-- Abstract Classical Component Specification (`ClassicalScheme`)
-- ===========================================================================

/--
Abstract specification of a `ClassicalScheme` implementation.
Captures every functional, admission, ordering, and security property.
-/
structure ClassicalSpec where
  name : String
  publicKeyLen : Nat
  secretKeyLen : Nat
  signatureLen : Nat
  maxTranscriptFieldLen : Option Nat
  publicKeyIsValid : Bytes → Bool
  derive : Bytes → Except CoreError (Bytes × Bytes)
  publicKeyFromSecret : Bytes → Except CoreError Bytes
  signHedged : Bytes → Bytes → Bytes → Option Bytes → Except CoreError Bytes
  signDeterministic : Bytes → Bytes → Bytes → Bytes → Except CoreError Bytes
  verify : Bytes → Bytes → Bytes → Bytes → Choice
  -- Required structural invariants:
  publicKeyValid_implies_len : ∀ pk, publicKeyIsValid pk = true → pk.length = publicKeyLen
  verify_requires_valid_pk : ∀ pk msg label sig,
    (verify pk msg label sig).toBool = true → publicKeyIsValid pk = true
  verify_requires_sig_len : ∀ pk msg label sig,
    (verify pk msg label sig).toBool = true → sig.length = signatureLen
  verify_rejects_oversized_transcript : ∀ pk msg label sig limit,
    maxTranscriptFieldLen = some limit →
    (msg.length > limit ∨ label.length > limit) →
    (verify pk msg label sig).toBool = false
  derive_produces_valid_keypair : ∀ seed sk pk,
    seed.length = 32 →
    derive seed = .ok (sk, pk) →
    sk.length = secretKeyLen ∧ pk.length = publicKeyLen ∧
    publicKeyIsValid pk = true ∧ publicKeyFromSecret sk = .ok pk
  sign_entropy_failure_fails_closed : ∀ sk msg label,
    sk.length = secretKeyLen →
    (∀ limit, maxTranscriptFieldLen = some limit → msg.length ≤ limit ∧ label.length ≤ limit) →
    (signHedged sk msg label none = .error .entropyFailure ∨
     ∃ sig, signHedged sk msg label none = .ok sig ∧
            signHedged sk msg label none = signDeterministic sk msg [] label)
  correctness_deterministic : ∀ sk pk msg nonce label sig,
    publicKeyFromSecret sk = .ok pk →
    publicKeyIsValid pk = true →
    signDeterministic sk msg nonce label = .ok sig →
    (verify pk msg label sig).toBool = true
  correctness_hedged : ∀ sk pk msg label rnd sig,
    publicKeyFromSecret sk = .ok pk →
    publicKeyIsValid pk = true →
    signHedged sk msg label (some rnd) = .ok sig →
    (verify pk msg label sig).toBool = true

-- ===========================================================================
-- Strict RFC 8032 Ed25519 Verification Predicate (F-02 / QPA-01)
-- ===========================================================================

/--
Abstract group model of Ed25519 strict RFC 8032 verification rules:
- `isCanonicalPoint` models RFC 8032 §5.1.3 (`decompress` succeeds AND
  `compress(decompress(b)) = b`, rejecting `y ≥ p` and `x = 0` with sign bit 1).
- `isSmallOrder` models the 8-torsion subgroup (`[8]P = O`).
- `isCanonicalScalar` models `s < L`.
- `cofactorlessEq` models exact `[s]B = R + [k]A` (NOT `[8][s]B = [8]R + [8][k]A`).
-/
structure Ed25519StrictPredicate where
  isCanonicalPoint : Bytes → Bool
  isSmallOrder : Bytes → Bool
  isCanonicalScalar : Bytes → Bool
  cofactorlessEq : Bytes → Bytes → Bytes → Bytes → Bool

def Ed25519StrictPredicate.admitsPublicKey (e : Ed25519StrictPredicate) (pk : Bytes) : Bool :=
  pk.length == 32 && e.isCanonicalPoint pk && !e.isSmallOrder pk

def Ed25519StrictPredicate.verifyStrict (e : Ed25519StrictPredicate) (pk msg sig : Bytes) : Choice :=
  if pk.length != 32 || sig.length != 64 then
    Choice.mkFalse
  else
    let rBytes := sig.take 32
    let sBytes := sig.drop 32
    if !e.isCanonicalScalar sBytes then Choice.mkFalse
    else if !e.isCanonicalPoint pk then Choice.mkFalse
    else if !e.isCanonicalPoint rBytes then Choice.mkFalse
    else if e.isSmallOrder pk || e.isSmallOrder rBytes then Choice.mkFalse
    else ⟨e.cofactorlessEq pk rBytes sBytes msg⟩

/--
**Theorem (F-02 / QPA-01)**:
Under strict RFC 8032 verification, any accepted signature MUST have:
1. Canonical, non-small-order `A` (so `admitsPublicKey pk = true`),
2. Canonical, non-small-order `R`,
3. Canonical `s < L`, and
4. Cofactorless `[s]B = R + [k]A`.
-/
theorem ed25519_strict_accept_implies_all_guards (e : Ed25519StrictPredicate) (pk msg sig : Bytes)
    (h : (e.verifyStrict pk msg sig).toBool = true) :
    e.admitsPublicKey pk = true ∧
    e.isCanonicalPoint (sig.take 32) = true ∧
    e.isSmallOrder (sig.take 32) = false ∧
    e.isCanonicalScalar (sig.drop 32) = true ∧
    e.cofactorlessEq pk (sig.take 32) (sig.drop 32) msg = true := by
  unfold Ed25519StrictPredicate.verifyStrict Choice.toBool at h
  unfold Ed25519StrictPredicate.admitsPublicKey
  by_cases hlen : pk.length != 32 || sig.length != 64
  · simp [hlen, Choice.mkFalse] at h
  · simp only [hlen, Bool.false_eq_true, ↓reduceIte] at h
    by_cases hs : !e.isCanonicalScalar (sig.drop 32)
    · simp [hs, Choice.mkFalse] at h
    · simp only [hs, Bool.false_eq_true, ↓reduceIte] at h
      by_cases hpk : !e.isCanonicalPoint pk
      · simp [hpk, Choice.mkFalse] at h
      · simp only [hpk, Bool.false_eq_true, ↓reduceIte] at h
        by_cases hr : !e.isCanonicalPoint (sig.take 32)
        · simp [hr, Choice.mkFalse] at h
        · simp only [hr, Bool.false_eq_true, ↓reduceIte] at h
          by_cases hso : e.isSmallOrder pk || e.isSmallOrder (sig.take 32)
          · simp [hso, Choice.mkFalse] at h
          · simp only [hso, Bool.false_eq_true, ↓reduceIte] at h
            have hpklen : pk.length = 32 := by
              cases h1 : (pk.length != 32)
              · exact of_decide_eq_true (by simpa [bne] using h1)
              · simp [h1] at hlen
            have hs' : e.isCanonicalScalar (sig.drop 32) = true := by
              cases h1 : e.isCanonicalScalar (sig.drop 32)
              · simp [h1] at hs
              · rfl
            have hpk' : e.isCanonicalPoint pk = true := by
              cases h1 : e.isCanonicalPoint pk
              · simp [h1] at hpk
              · rfl
            have hr' : e.isCanonicalPoint (sig.take 32) = true := by
              cases h1 : e.isCanonicalPoint (sig.take 32)
              · simp [h1] at hr
              · rfl
            have hso1 : e.isSmallOrder pk = false := by
              cases h1 : e.isSmallOrder pk
              · rfl
              · simp [h1] at hso
            have hso2 : e.isSmallOrder (sig.take 32) = false := by
              cases h1 : e.isSmallOrder (sig.take 32)
              · rfl
              · simp [h1] at hso
            simp [hpklen, hpk', hr', hs', hso1, hso2, h]

-- ===========================================================================
-- Sr25519 Identity-Key Rejection & Transcript Bound (QPA-02 / QPA-09)
-- ===========================================================================

def sr25519MaxTranscriptFieldLen : Nat := 0xFFFFFFFF

structure Sr25519Predicate where
  isValidRistretto : Bytes → Bool
  isIdentity : Bytes → Bool
  verifySchnorrkel : Bytes → Bytes → Bytes → Bytes → Bool

def Sr25519Predicate.admitsPublicKey (s : Sr25519Predicate) (pk : Bytes) : Bool :=
  pk.length == 32 && s.isValidRistretto pk && !s.isIdentity pk

def Sr25519Predicate.verifyChecked (s : Sr25519Predicate) (pk msg label sig : Bytes) : Choice :=
  if label.length > sr25519MaxTranscriptFieldLen || msg.length > sr25519MaxTranscriptFieldLen then
    Choice.mkFalse
  else if !s.admitsPublicKey pk || sig.length != 64 then
    Choice.mkFalse
  else
    ⟨s.verifySchnorrkel pk msg label sig⟩

theorem sr25519_rejects_identity_and_oversized (s : Sr25519Predicate) (pk msg label sig : Bytes)
    (h : (s.verifyChecked pk msg label sig).toBool = true) :
    s.isIdentity pk = false ∧
    s.isValidRistretto pk = true ∧
    label.length ≤ sr25519MaxTranscriptFieldLen ∧
    msg.length ≤ sr25519MaxTranscriptFieldLen := by
  unfold Sr25519Predicate.verifyChecked Sr25519Predicate.admitsPublicKey Choice.toBool at h
  split at h
  · simp [Choice.mkFalse] at h
  · rename_i hlen
    split at h
    · simp [Choice.mkFalse] at h
    · rename_i hbad
      have h1 : label.length ≤ sr25519MaxTranscriptFieldLen ∧
          msg.length ≤ sr25519MaxTranscriptFieldLen := by
        simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at hlen
        omega
      have h2 : s.isValidRistretto pk = true ∧ s.isIdentity pk = false := by
        simp only [Bool.or_eq_true, Bool.not_eq_true', Bool.and_eq_false_iff,
          Bool.not_eq_false', not_or] at hbad
        cases hv : s.isValidRistretto pk <;> cases hi : s.isIdentity pk <;> simp_all
      exact ⟨h2.2, h2.1, h1.1, h1.2⟩

-- ===========================================================================
-- Abstract Stateless Post-Quantum Component Specification (`PqScheme`)
-- ===========================================================================

structure PqSpec where
  name : String
  publicKeyLen : Nat
  secretKeyLen : Nat
  signatureLen : Nat
  seedLen : Nat
  isDeterministic : Bool
  derive : Bytes → Except CoreError (Bytes × Bytes)
  publicKeyFromSecret : Bytes → Except CoreError Bytes
  signHedged : Bytes → Bytes → Option Bytes → Except CoreError Bytes
  signDeterministic : Bytes → Bytes → Bytes → Except CoreError Bytes
  verify : Bytes → Bytes → Bytes → Choice
  -- Required invariants:
  verify_requires_pk_len : ∀ pk msg sig,
    (verify pk msg sig).toBool = true → pk.length = publicKeyLen
  verify_requires_sig_len : ∀ pk msg sig,
    (verify pk msg sig).toBool = true → sig.length = signatureLen
  derive_produces_valid_keypair : ∀ seed sk pk,
    seed.length = seedLen →
    derive seed = .ok (sk, pk) →
    sk.length = secretKeyLen ∧ pk.length = publicKeyLen ∧
    publicKeyFromSecret sk = .ok pk
  sign_checks_lengths_before_entropy : ∀ sk msg,
    sk.length ≠ secretKeyLen →
    signHedged sk msg none = .error (.badLength secretKeyLen sk.length)
  sign_entropy_failure_fails_closed : ∀ sk msg,
    sk.length = secretKeyLen →
    signHedged sk msg none = .error .entropyFailure
  correctness_deterministic : ∀ sk pk msg nonce sig,
    publicKeyFromSecret sk = .ok pk →
    signDeterministic sk msg nonce = .ok sig →
    (verify pk msg sig).toBool = true
  correctness_hedged : ∀ sk pk msg rnd sig,
    publicKeyFromSecret sk = .ok pk →
    signHedged sk msg (some rnd) = .ok sig →
    (verify pk msg sig).toBool = true

-- ===========================================================================
-- Concrete Pinned Parameter Tables (NIST FIPS 204 / Draft FIPS 206 / SHRINCS)
-- ===========================================================================

structure ComponentSizes where
  pkLen : Nat
  skLen : Nat
  sigLen : Nat
  deriving DecidableEq, Repr

def ed25519Sizes : ComponentSizes := ⟨32, 64, 64⟩
def sr25519Sizes : ComponentSizes := ⟨32, 64, 64⟩
def mldsa44Sizes : ComponentSizes := ⟨1312, 2560, 2420⟩
def falcon512Sizes : ComponentSizes := ⟨897, 1345, 666⟩
def minFalcon512SigLen : Nat := 600

theorem falcon512_fits_delta_byte :
    minFalcon512SigLen ≤ falcon512Sizes.sigLen ∧
    falcon512Sizes.sigLen ≤ minFalcon512SigLen + 255 := by
  decide

/-- SHRINCS bundle geometry (`shrincs/bundle.rs`). -/
def shrincsBundleLen : Nat := 164
def shrincsStatefulPkLen : Nat := 68
def shrincsCommitmentLen : Nat := 32
def shrincsStatelessMaterialOffset : Nat := 100
def shrincsStatelessMaterialLen : Nat := 64
def shrincsExportedSkLen : Nat := 264

/--
**Requirement IF-05**: `max_signatures_from_vk` MUST reject `maxSignatures = 0`
and `maxSignatures > 4096` (`LEAF_CAPACITY_LIMIT`), never returning an unbounded
`u32` that could defeat `encoding_path`'s decode-order ceiling.
-/
def validateMaxSignaturesFromVk (bundle : Bytes) : Except CoreError UInt32 :=
  if bundle.length ≠ shrincsBundleLen then
    .error (.badLength shrincsBundleLen bundle.length)
  else
    match u32FromBeBytes ((bundle.drop 64).take 4) with
    | none => .error .componentFailure
    | some maxSig =>
      if maxSig.toNat < 1 ∨ maxSig.toNat > ShrincsProfile.leafCapacityLimit.toNat then
        .error .componentFailure
      else
        .ok maxSig

theorem validateMaxSignaturesFromVk_in_range (bundle : Bytes) (m : UInt32)
    (h : validateMaxSignaturesFromVk bundle = .ok m) :
    1 ≤ m.toNat ∧ m.toNat ≤ ShrincsProfile.leafCapacityLimit.toNat := by
  unfold validateMaxSignaturesFromVk at h
  split at h; · contradiction
  cases hdec : u32FromBeBytes ((bundle.drop 64).take 4) with
  | none => simp [hdec] at h
  | some v =>
    simp only [hdec] at h
    split at h; · contradiction
    rename_i hcond
    simp only [Except.ok.injEq] at h
    subst h
    omega

end PQHybridSign.Component
