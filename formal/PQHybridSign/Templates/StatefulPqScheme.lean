-- SPDX-License-Identifier: AGPL-3.0-or-later
import PQHybridSign.Core.Types
import PQHybridSign.Core.Domain
import PQHybridSign.Core.Encoding
import PQHybridSign.Core.Stateful

/-!
# Compile-Enforced Integration Template: New Stateful Post-Quantum Scheme

To integrate a new stateful (or hybrid stateful+stateless) PQ scheme (e.g., XMSS,
LMS, a new SHRINCS profile) into `pqhybridsign`, an implementer MUST instantiate
`StatefulPqSchemeTemplate`. Lean statically checks concrete operations and
behavioral obligations (no self-certified `Bool` flags):

1. **Bounded Leaf Capacity (`1 ≤ leafCapacity ≤ 4096`)**: Prevents unbounded
   auth-path decode DoS (IF-05) and matches `LeafBitmap`'s 4096-bit capacity.
2. **Positive Finite Stateless Budget**: Explicit hard cap (`> 0`) keyed strictly
   to the stateless key material (`statelessKeyMaterial`), never to a rotation
   epoch or commitment (QPA-04).
3. **Commit-Before-Sign Enforcement (`signStateful`)**: Every stateful signature
   flows through `LeafJournal` commit + `KeyIdentity` lockstep BEFORE releasing
   signature bytes (`signStateful_no_commit_no_sig`, `signStateful_strictly_monotonic`).
4. **Mandatory `precheck` on Stateless Sign & Verify (IF-07)**: Both `signStateless`
   (before budget spend!) and `verifyStateless` reject invalid action contexts/messages.
5. **Non-Zero Rotation Target (IF-06)**: Both `signRotation` (before budget spend!)
   and `verifyRotation` reject any `RotationPayload` with `!p.isInstallable`.
6. **Fresh Prefix-Free Domain Separator**: `schemeDomain` is valid NUL-terminated
   and prefix-free against `Domain.allHashDomains`.
-/

namespace PQHybridSign.Templates

open PQHybridSign
open PQHybridSign.Domain
open PQHybridSign.Encoding
open PQHybridSign.Stateful

structure StatefulPqSchemeTemplate where
  name : String
  verifyPublicKeyLen : Nat
  exportedSecretKeyLen : Nat
  commitmentLen : Nat
  statelessMaterialLen : Nat
  maxStatefulLeafCapacity : UInt32
  statelessBudgetCap : Nat
  pathProfile : PathProfile
  /-- Extract bounded `maxSignatures` from a verify public key (IF-05). -/
  maxSignaturesFromVk : Bytes → Except CoreError UInt32
  /-- Extract stateless key material (`pkSeed || root`) for `BudgetKey` derivation. -/
  statelessKeyMaterial : Bytes → Except CoreError Bytes
  /-- Precheck predicate run before stateless signing and stateless verification (IF-07). -/
  precheck : Bytes → Bool
  /-- Dedicated NUL-terminated domain separator for this stateful scheme. -/
  schemeDomain : Bytes
  /-- Derive the verify public key from an exported secret key blob. -/
  deriveVerifyKey : Bytes → Option Bytes
  /-- Concrete stateful signing operation coupled to `sk`, `SignerState`, and `JournalState`. -/
  signStateful :
    Bytes → SignerState → JournalState → Bool → Bool → Bytes →
    Except StatefulSignError (Nat × SignerState × JournalState × Bytes) × JournalState
  /-- Concrete stateful signature verification. -/
  verifyStateful : Bytes → Bytes → Bytes → Choice
  /-- Concrete stateless few-time signing coupled to `sk` and budget `(consumed, readOk, writeOk)`. -/
  signStateless : Bytes → Nat → Bool → Bool → Bytes → Except CoreError (Nat × Bytes)
  /-- Concrete stateless signature verification. -/
  verifyStateless : Bytes → Bytes → Bytes → Choice
  /-- Concrete rotation authorization signing coupled to `sk` and stateless budget. -/
  signRotation : Bytes → Nat → Bool → Bool → RotationPayload → Except CoreError (Nat × Bytes)
  /-- Concrete rotation authorization verification. -/
  verifyRotation : Bytes → RotationPayload → Bytes → Choice
  /-- Proof: `commitmentLen = 32`. -/
  commitment_is_32 : commitmentLen = 32
  /-- Proof: leaf capacity is strictly within `1..=4096` (IF-05 / `LeafBitmap` parity). -/
  capacity_in_bounds :
    1 ≤ maxStatefulLeafCapacity.toNat ∧
    maxStatefulLeafCapacity.toNat ≤ ShrincsProfile.leafCapacityLimit.toNat
  /-- Proof: `deriveVerifyKey` produces exact `verifyPublicKeyLen`-byte keys. -/
  deriveVerifyKey_len : ∀ sk vk,
    deriveVerifyKey sk = some vk → vk.length = verifyPublicKeyLen
  /-- Proof: `maxSignaturesFromVk` ALWAYS enforces `1..=maxStatefulLeafCapacity` (IF-05). -/
  vk_max_sigs_bounded : ∀ vk m,
    maxSignaturesFromVk vk = .ok m →
    1 ≤ m.toNat ∧ m.toNat ≤ maxStatefulLeafCapacity.toNat
  /-- Proof: stateless material has fixed length `statelessMaterialLen > 0`. -/
  material_len_pos : statelessMaterialLen > 0
  material_len_exact : ∀ vk mat,
    statelessKeyMaterial vk = .ok mat → mat.length = statelessMaterialLen
  /-- Proof: stateless budget is strictly positive. -/
  budget_pos : statelessBudgetCap > 0
  /-- Proof: scheme domain is valid NUL-terminated and prefix-free against all hash domains. -/
  domain_valid : isValidSuiteLabel schemeDomain
  domain_prefix_free : isPrefixFreeAgainst schemeDomain allHashDomains
  /-- Behavioral obligation #3a: `signStateful` NEVER releases a signature when journal commit fails. -/
  signStateful_no_commit_no_sig : ∀ sk s j signOk msg res,
    (signStateful sk s j false signOk msg).1 ≠ .ok res ∧
    (signStateful sk s j false signOk msg).2 = j
  /-- Behavioral obligation #3b: every successful `signStateful` advances leaf and journal in lockstep. -/
  signStateful_strictly_monotonic : ∀ sk s s' j j' leaf commitOk signOk msg sig,
    (signStateful sk s j commitOk signOk msg).1 = .ok (leaf, s', j', sig) →
    leaf = j.nextLeaf ∧ s'.nextLeaf = leaf + 1 ∧ j'.nextLeaf = leaf + 1 ∧ leaf < s.capacity
  /-- Behavioral obligation #3c: stateful sign-then-verify correctness. -/
  signStateful_verify_correct : ∀ sk vk s s' j j' leaf commitOk signOk msg sig,
    deriveVerifyKey sk = some vk →
    (signStateful sk s j commitOk signOk msg).1 = .ok (leaf, s', j', sig) →
    (verifyStateful vk msg sig).toBool = true
  /-- Behavioral obligation #3d: `verifyStateful` rejects wrong verify-key lengths. -/
  verifyStateful_rejects_bad_vk_len : ∀ vk msg sig,
    vk.length ≠ verifyPublicKeyLen →
    verifyStateful vk msg sig = Choice.mkFalse
  /-- Behavioral obligation #3e: `verifyStateful` rejects signatures outside wire bounds. -/
  verifyStateful_rejects_bad_sig_len : ∀ vk msg sig,
    sig.length < pathProfile.fixedStatefulLen ∨
    sig.length > pathProfile.statefulLen maxStatefulLeafCapacity →
    verifyStateful vk msg sig = Choice.mkFalse
  /-- Behavioral obligation #4a: `signStateless` rejects invalid messages via `precheck` BEFORE budget spend. -/
  signStateless_enforces_precheck : ∀ sk consumed readOk writeOk msg,
    precheck msg = false →
    signStateless sk consumed readOk writeOk msg = .error .componentFailure
  /-- Behavioral obligation #4b: `signStateless` respects `statelessBudgetCap` and fails closed on store error. -/
  signStateless_respects_budget : ∀ sk consumed readOk writeOk msg next sig,
    signStateless sk consumed readOk writeOk msg = .ok (next, sig) →
    readOk = true ∧ writeOk = true ∧ next = consumed + 1 ∧ next ≤ statelessBudgetCap
  /-- Behavioral obligation #4c: stateless sign-then-verify correctness. -/
  signStateless_verify_correct : ∀ sk vk consumed readOk writeOk msg next sig,
    deriveVerifyKey sk = some vk →
    signStateless sk consumed readOk writeOk msg = .ok (next, sig) →
    (verifyStateless vk msg sig).toBool = true
  /-- Behavioral obligation #4d: `verifyStateless` rejects invalid messages via `precheck` (IF-07). -/
  verifyStateless_enforces_precheck : ∀ vk msg sig,
    precheck msg = false →
    verifyStateless vk msg sig = Choice.mkFalse
  /-- Behavioral obligation #4e: `verifyStateless` rejects wrong verify-key lengths. -/
  verifyStateless_rejects_bad_vk_len : ∀ vk msg sig,
    vk.length ≠ verifyPublicKeyLen →
    verifyStateless vk msg sig = Choice.mkFalse
  /-- Behavioral obligation #4f: `verifyStateless` rejects wrong signature lengths. -/
  verifyStateless_rejects_bad_sig_len : ∀ vk msg sig,
    sig.length ≠ pathProfile.statelessLen →
    verifyStateless vk msg sig = Choice.mkFalse
  /-- Behavioral obligation #5a: `signRotation` rejects all-zero `next_commitment` (IF-06). -/
  signRotation_rejects_zero_target : ∀ sk consumed readOk writeOk p,
    p.isInstallable = false →
    signRotation sk consumed readOk writeOk p = .error .componentFailure
  /-- Behavioral obligation #5b: rotation sign-then-verify correctness. -/
  signRotation_verify_correct : ∀ sk vk consumed readOk writeOk p next sig,
    deriveVerifyKey sk = some vk →
    signRotation sk consumed readOk writeOk p = .ok (next, sig) →
    (verifyRotation vk p sig).toBool = true
  /-- Behavioral obligation #5c: `verifyRotation` rejects all-zero `next_commitment` (IF-06). -/
  verifyRotation_rejects_zero_target : ∀ vk p sig,
    p.nextCommitment == List.replicate 32 0 →
    verifyRotation vk p sig = Choice.mkFalse
  /-- Behavioral obligation #5d: `verifyRotation` rejects wrong verify-key lengths. -/
  verifyRotation_rejects_bad_vk_len : ∀ vk p sig,
    vk.length ≠ verifyPublicKeyLen →
    verifyRotation vk p sig = Choice.mkFalse
  /-- Behavioral obligation #5e: `verifyRotation` rejects wrong signature lengths. -/
  verifyRotation_rejects_bad_sig_len : ∀ vk p sig,
    sig.length ≠ pathProfile.statelessLen →
    verifyRotation vk p sig = Choice.mkFalse

/--
**Theorem (IF-05 Decode-Ceiling Guarantee for Any Conforming Stateful PQ Scheme)**:
Any `maxSig` returned by `t.maxSignaturesFromVk` is guaranteed to lie within
`1..=4096`, preventing unbounded authentication-path decoding.
-/
theorem StatefulPqSchemeTemplate.vk_max_sigs_within_global_limit
    (t : StatefulPqSchemeTemplate) (vk : Bytes) (m : UInt32)
    (h : t.maxSignaturesFromVk vk = .ok m) :
    1 ≤ m.toNat ∧ m.toNat ≤ ShrincsProfile.leafCapacityLimit.toNat := by
  have hm := t.vk_max_sigs_bounded vk m h
  have hc := t.capacity_in_bounds
  omega

end PQHybridSign.Templates
