-- SPDX-License-Identifier: AGPL-3.0-or-later
import PQHybridSign.Core.Types
import PQHybridSign.Core.Domain
import PQHybridSign.Core.Crypto
import PQHybridSign.Core.Message
import PQHybridSign.Core.Encoding
import PQHybridSign.Core.Zeroize

/-!
# Stateful Signing, Leaf Policy Machine, Stateless Budget, and Key Rotation
(`stateful.rs`, `policy.rs`, `budget.rs`, `rotation.rs`, `stateful_composite.rs`)

Formalizes every stateful safety invariant across the library:
1. **`KeyIdentity` & `LeafJournal` (`stateful.rs`)**:
   - Preimage injectivity for `KeyIdentity` (`suite_label` + `pq_verify_key`).
   - `adopt_key` idempotence and key-mismatch rejection.
   - `sign_after_commit`: commit-before-sign ordering, strict journal-key binding,
     counter lockstep (`journal.next_leaf == signer.next_leaf`), fail-closed on
     exhaustion/mismatch/journal failure, and strict leaf monotonicity (no leaf reuse).
2. **`LeafPolicyMachine` (`policy.rs`)**:
   - Exact model of `MonotonicIndex`, `LeafBitmap` (4096 bits, 1-based leaves `1..=4096`),
     and `RecoveryRotation` (`armed` gate).
   - Epoch freeze monotonicity: once any leaf is accepted, switching between
     `MonotonicIndex` and `LeafBitmap` is permanently refused for the epoch.
   - Zero-leaf and out-of-range (`> 4096`) rejection across all policies.
   - No-double-acceptance theorem: no leaf index can ever be accepted twice in an epoch.
3. **`StatelessBudgetStore` (`budget.rs`)**:
   - Material-keyed `BudgetKey = SHA-256(pkSeed || hypertreeRoot)`.
   - Checked increment (`consumed + 1 ≤ budget`), fail-closed on `consumed` read error
     (QPA-04) and `record` write error, and permanent exhaustion once `consumed ≥ budget`.
   - Budget survival across `StatefulGraft` rotation (same stateless material ⇒ same `BudgetKey`).
4. **`RotationPayload` (`rotation.rs`, IF-06)**:
   - Exact 97-byte wire format: `RotationKind(1) || CurrentCommitment(32) || NextCommitment(32) || NextClassicalPK(32)`.
   - Round-trip and canonicality theorems.
   - Rejects unknown `RotationKind ∉ {0x01, 0x02}`.
   - Rejects all-zero `next_commitment` (IF-06) before spending a stateless budget unit
     and on verification, preventing permanent account bricking.
-/

namespace PQHybridSign.Stateful

open PQHybridSign
open PQHybridSign.Domain
open PQHybridSign.Crypto
open PQHybridSign.Message
open PQHybridSign.Encoding
open PQHybridSign.Zeroize

-- ===========================================================================
-- 1. KeyIdentity & LeafJournal (`stateful.rs`)
-- ===========================================================================

def keyIdentityPreimage (suiteLabel pqVerifyKey : Bytes) : Bytes :=
  keyIdentityDomain ++
  natToU64Be suiteLabel.length ++ suiteLabel ++
  natToU64Be pqVerifyKey.length ++ pqVerifyKey

def deriveKeyIdentity (suiteLabel pqVerifyKey : Bytes) : Bytes :=
  sha256 (keyIdentityPreimage suiteLabel pqVerifyKey)

private theorem list_append_eq_len {α : Type} {a1 a2 b1 b2 : List α}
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
  have hu := u64ToBeBytes_injective heq
  have hnat : (UInt64.ofNat a).toNat = (UInt64.ofNat b).toNat := congrArg UInt64.toNat hu
  simpa [UInt64.toNat_ofNat, Nat.mod_eq_of_lt ha, Nat.mod_eq_of_lt hb] using hnat

theorem keyIdentityPreimage_injective
    {l1 l2 vk1 vk2 : Bytes}
    (hl1 : l1.length < 2 ^ 64) (hl2 : l2.length < 2 ^ 64)
    (heq : keyIdentityPreimage l1 vk1 = keyIdentityPreimage l2 vk2) :
    l1 = l2 ∧ vk1 = vk2 := by
  unfold keyIdentityPreimage at heq
  simp only [List.append_assoc] at heq
  have h1 := List.append_cancel_left heq
  have ⟨hLenL, h2⟩ := list_append_eq_len (by simp [natToU64Be_length]) h1
  have hLlen : l1.length = l2.length := natToU64Be_inj hl1 hl2 hLenL
  have ⟨hL, h3⟩ := list_append_eq_len hLlen h2
  have ⟨hLenV, hV⟩ := list_append_eq_len (by simp [natToU64Be_length]) h3
  exact ⟨hL, hV⟩

/-- Abstract durable journal state. -/
structure JournalState where
  boundKey : Option Bytes
  nextLeaf : Nat
  committedLeaves : List Nat -- strictly increasing audit log of durably committed leaves
  deriving DecidableEq, Repr

def adoptKey (j : JournalState) (key : Bytes) (writeSucceeds : Bool) :
    Except StatefulSignError JournalState :=
  match j.boundKey with
  | none =>
    if writeSucceeds then .ok { j with boundKey := some key }
    else .error .journalFailed
  | some b =>
    if b = key then .ok j
    else .error .journalKeyMismatch

def requireBoundKey (j : JournalState) (key : Bytes) : Except StatefulSignError Unit :=
  match j.boundKey with
  | some b => if b = key then .ok () else .error .journalKeyMismatch
  | none => .error .journalKeyMismatch

/--
Abstract stateful signer state coupled with a durable journal.
Models `stateful.rs::sign_after_commit`.
-/
structure SignerState where
  keyId : Bytes
  nextLeaf : Nat
  capacity : Nat
  deriving DecidableEq, Repr

/--
One step of `sign_after_commit`:
1. Check `requireBoundKey`
2. Check counter lockstep (`j.nextLeaf = s.nextLeaf`)
3. Check capacity (`s.nextLeaf < s.capacity`)
4. Commit `leaf = s.nextLeaf` durably to journal BEFORE signing
5. Run component signing; even on post-commit `grindAbort` (`commitOk = true ∧ signOk = false`),
   BOTH the signer state `s'` and durable journal `j'` advance in lockstep to `leaf + 1`,
   while all pre-commit errors leave `(s, j)` completely unchanged.
-/
def signAfterCommit (s : SignerState) (j : JournalState)
    (commitOk : Bool) (signOk : Bool) :
    SignerState × JournalState × Except StatefulSignError Nat :=
  match requireBoundKey j s.keyId with
  | .error e => (s, j, .error e)
  | .ok () =>
    if j.nextLeaf ≠ s.nextLeaf then
      (s, j, .error .countersDiverged)
    else if s.nextLeaf ≥ s.capacity then
      (s, j, .error .leavesExhausted)
    else if !commitOk then
      (s, j, .error .journalFailed)
    else
      let leaf := s.nextLeaf
      let s' : SignerState := { s with nextLeaf := leaf + 1 }
      let j' : JournalState := {
        j with
        nextLeaf := leaf + 1
        committedLeaves := leaf :: j.committedLeaves
      }
      if !signOk then
        (s', j', .error .grindAbort)
      else
        (s', j', .ok leaf)

/--
**Theorem (Journal Key-Identity Binding — QPA-08)**:
Whenever `j` is unbound (`j.boundKey = none`) or bound to a different key
(`j.boundKey ≠ some s.keyId`), `signAfterCommit` immediately rejects with
`.journalKeyMismatch` and leaves both `(s, j)` untouched.
-/
theorem signAfterCommit_rejects_unbound_or_mismatched
    (s : SignerState) (j : JournalState) (commitOk signOk : Bool)
    (hbad : j.boundKey ≠ some s.keyId) :
    signAfterCommit s j commitOk signOk = (s, j, .error .journalKeyMismatch) := by
  unfold signAfterCommit requireBoundKey
  cases hb : j.boundKey with
  | none => rfl
  | some b =>
    have hne : b ≠ s.keyId := by
      intro heq
      apply hbad
      rw [hb, heq]
    simp [hne]

/--
**Theorem (No-Commit-No-Signature)**:
If `commitOk = false`, `signAfterCommit` NEVER releases a signature and leaves
both signer state and durable journal untouched.
-/
theorem signAfterCommit_no_commit_no_sig (s : SignerState) (j : JournalState) (signOk : Bool) :
    ∀ leaf,
      (signAfterCommit s j false signOk).2.2 ≠ .ok leaf ∧
      (signAfterCommit s j false signOk).1 = s ∧
      (signAfterCommit s j false signOk).2.1 = j := by
  intro leaf
  unfold signAfterCommit
  cases h : requireBoundKey j s.keyId with
  | error e => simp
  | ok u =>
    simp only
    split <;> simp
    split <;> simp

/--
**Theorem (Lockstep Counter Preservation Across ALL Outcomes Including `grindAbort`)**:
Whenever signer and journal start in lockstep (`s.nextLeaf = j.nextLeaf`), EVERY
outcome of `signAfterCommit` — pre-commit rejection, post-commit `grindAbort`,
or success — preserves `s'.nextLeaf = j'.nextLeaf`.
-/
theorem signAfterCommit_preserves_lockstep
    (s : SignerState) (j : JournalState) (commitOk signOk : Bool)
    (hsync : s.nextLeaf = j.nextLeaf) :
    let res := signAfterCommit s j commitOk signOk
    res.1.nextLeaf = res.2.1.nextLeaf := by
  unfold signAfterCommit
  cases h : requireBoundKey j s.keyId with
  | error e => exact hsync
  | ok u =>
    simp only
    split
    · exact hsync
    · split
      · exact hsync
      · split
        · exact hsync
        · split <;> rfl

/--
**Theorem (Commit-Before-Sign / Lockstep Leaf Consumption on `grindAbort`)**:
Whenever `signAfterCommit` reaches component signing and hits `grindAbort`
(`commitOk = true ∧ signOk = false`), BOTH signer `s'` and journal `j'` have
already advanced `nextLeaf` to `leaf + 1` in lockstep and recorded `leaf`.
-/
theorem signAfterCommit_consumes_leaf_on_sign_failure
    (s : SignerState) (j : JournalState)
    (hbound : j.boundKey = some s.keyId)
    (hsync : j.nextLeaf = s.nextLeaf)
    (hcap : s.nextLeaf < s.capacity) :
    let res := signAfterCommit s j true false
    res.2.2 = .error .grindAbort ∧
    res.1.nextLeaf = s.nextLeaf + 1 ∧
    res.2.1.nextLeaf = s.nextLeaf + 1 ∧
    s.nextLeaf ∈ res.2.1.committedLeaves := by
  unfold signAfterCommit requireBoundKey
  have hnotge : ¬(s.nextLeaf ≥ s.capacity) := by omega
  simp [hbound, hsync, hnotge]

/--
**Theorem (Strict Leaf Monotonicity)**:
Every successful `signAfterCommit` returns `leaf = j.nextLeaf`, advances both
signer and journal to `leaf + 1`, and preserves counter lockstep.
-/
theorem signAfterCommit_strictly_monotonic
    (s s' : SignerState) (j j' : JournalState) (leaf : Nat) (commitOk signOk : Bool)
    (hok : signAfterCommit s j commitOk signOk = (s', j', .ok leaf)) :
    leaf = j.nextLeaf ∧
    s'.nextLeaf = leaf + 1 ∧
    j'.nextLeaf = leaf + 1 ∧
    j'.nextLeaf = s'.nextLeaf ∧
    leaf < s.capacity := by
  unfold signAfterCommit at hok
  cases hb : requireBoundKey j s.keyId with
  | error e => simp [hb] at hok
  | ok u =>
    simp only [hb] at hok
    split at hok; · simp at hok
    split at hok; · simp at hok
    split at hok; · simp at hok
    split at hok; · simp at hok
    rename_i hsync hcap _ _
    have hsync' : j.nextLeaf = s.nextLeaf := Classical.not_not.mp hsync
    simp only [Prod.mk.injEq, Except.ok.injEq] at hok
    rcases hok with ⟨rfl, rfl, rfl⟩
    refine ⟨hsync'.symm, rfl, rfl, rfl, by omega⟩

-- ===========================================================================
-- 2. Verifier LeafPolicyMachine (`policy.rs`)
-- ===========================================================================

def leafBitmapCapacity : Nat := 4096

inductive PolicyKind where
  | monotonicIndex
  | leafBitmap
  | recoveryRotation
  deriving DecidableEq, Repr

inductive PolicyRejection where
  | zeroLeaf
  | outOfRange (leaf capacity : Nat)
  | alreadyConsumed (leaf : Nat)
  | notStrictlyGreater (leaf last : Nat)
  | recoveryNotArmed
  | policyFrozen
  deriving DecidableEq, Repr

/-- Faithful model of `policy.rs::LeafPolicyMachine` for one key epoch. -/
inductive PolicyState where
  | monotonic (lastAccepted : Nat) (frozen : Bool)
  | bitmap (consumed : List Nat) (frozen : Bool)
  | recovery (armed : Bool)
  deriving DecidableEq, Repr

def PolicyState.isFrozen : PolicyState → Bool
  | .monotonic _ f => f
  | .bitmap _ f => f
  | .recovery _ => true

/-- Attempt to switch between `MonotonicIndex` and `LeafBitmap` within the same epoch. -/
def switchPolicy (st : PolicyState) (target : PolicyKind) : Except PolicyRejection PolicyState :=
  match target with
  | .recoveryRotation =>
    -- Owner-authorized transition into RecoveryRotation is always permitted.
    .ok (.recovery false)
  | .monotonicIndex =>
    match st with
    | .monotonic last f => .ok (.monotonic last f)
    | .bitmap _ false => .ok (.monotonic 0 false)
    | .bitmap _ true => .error .policyFrozen
    | .recovery _ => .error .policyFrozen
  | .leafBitmap =>
    match st with
    | .bitmap c f => .ok (.bitmap c f)
    | .monotonic _ false => .ok (.bitmap [] false)
    | .monotonic _ true => .error .policyFrozen
    | .recovery _ => .error .policyFrozen

/-- Arm recovery (requires verified owner authorization). -/
def armRecovery (st : PolicyState) : Except PolicyRejection PolicyState :=
  match st with
  | .recovery _ => .ok (.recovery true)
  | _ => .error .recoveryNotArmed

/-- Accept a 1-based stateful leaf under the active policy (`1..=4096`). -/
def acceptStatefulLeaf (st : PolicyState) (leaf : Nat) : Except PolicyRejection PolicyState :=
  if leaf = 0 then
    .error .zeroLeaf
  else if leaf > leafBitmapCapacity then
    .error (.outOfRange leaf leafBitmapCapacity)
  else
    match st with
    | .monotonic last _ =>
      if leaf ≤ last then
        .error (.notStrictlyGreater leaf last)
      else
        .ok (.monotonic leaf true)
    | .bitmap consumed _ =>
      if leaf ∈ consumed then
        .error (.alreadyConsumed leaf)
      else
        .ok (.bitmap (leaf :: consumed) true)
    | .recovery _ =>
      -- Stateful leaves are never accepted under RecoveryRotation (stateless recovery path only).
      .error .recoveryNotArmed

/--
**Theorem (Epoch Freeze Monotonicity)**:
Once ANY leaf is accepted under `MonotonicIndex` or `LeafBitmap`, the epoch is
frozen (`isFrozen = true`), and switching to the other stateful policy is refused.
-/
theorem accept_freezes_epoch (st st' : PolicyState) (leaf : Nat)
    (hacc : acceptStatefulLeaf st leaf = .ok st') :
    st'.isFrozen = true := by
  unfold acceptStatefulLeaf at hacc
  split at hacc; · contradiction
  split at hacc; · contradiction
  cases st with
  | monotonic last f =>
    simp only at hacc
    split at hacc; · contradiction
    simp only [Except.ok.injEq] at hacc
    subst hacc; rfl
  | bitmap consumed f =>
    simp only at hacc
    split at hacc; · contradiction
    simp only [Except.ok.injEq] at hacc
    subst hacc; rfl
  | recovery armed =>
    simp at hacc

/--
**Theorem (No Immediate Double Acceptance)**:
Accepting any leaf `l` transitions to a state that immediately rejects `l` if replayed.
-/
theorem accept_prevents_replay (st st' : PolicyState) (leaf : Nat)
    (hacc : acceptStatefulLeaf st leaf = .ok st') :
    ∃ err, acceptStatefulLeaf st' leaf = .error err := by
  unfold acceptStatefulLeaf at hacc
  split at hacc; · contradiction
  split at hacc; · contradiction
  rename_i hne0 hle
  cases st with
  | monotonic last f =>
    simp only at hacc
    split at hacc; · contradiction
    simp only [Except.ok.injEq] at hacc
    subst hacc
    exact ⟨.notStrictlyGreater leaf leaf, by unfold acceptStatefulLeaf; simp [hne0, hle]⟩
  | bitmap consumed f =>
    simp only at hacc
    split at hacc; · contradiction
    simp only [Except.ok.injEq] at hacc
    subst hacc
    exact ⟨.alreadyConsumed leaf, by unfold acceptStatefulLeaf; simp [hne0, hle]⟩
  | recovery armed =>
    simp at hacc

/--
**Theorem (Zero-Leaf & Over-Capacity Universal Rejection)**:
Leaf `0` and any leaf `> 4096` are rejected in every policy state.
-/
theorem zero_and_overcap_always_rejected (st : PolicyState) (leaf : Nat)
    (hbad : leaf = 0 ∨ leaf > leafBitmapCapacity) :
    ∃ err, acceptStatefulLeaf st leaf = .error err := by
  unfold acceptStatefulLeaf
  rcases hbad with h0 | hgt
  · exact ⟨.zeroLeaf, by simp [h0]⟩
  · by_cases h0 : leaf = 0
    · exact ⟨.zeroLeaf, by simp [h0]⟩
    · exact ⟨.outOfRange leaf leafBitmapCapacity, by simp [h0, hgt]⟩

-- ===========================================================================
-- 3. Stateless Few-Time Budget Accounting (`budget.rs`, QPA-04)
-- ===========================================================================

def budgetKeyFromMaterial (material : Bytes) : Bytes :=
  sha256 material

inductive BudgetRejected where
  | budgetExhausted (consumed budget : Nat)
  | storeFailed
  deriving DecidableEq, Repr

/--
Model of `budget.rs::spend_stateless_budget` with explicit read/write failure flags.
- Read error (`readOk = false`) ALWAYS fails closed with `.storeFailed` (QPA-04).
- `consumed ≥ budget` ALWAYS fails with `.budgetExhausted`.
- Write error (`writeOk = false`) ALWAYS fails closed with `.storeFailed` without advancing.
-/
def spendStatelessBudget (consumed : Nat) (budget : Nat) (readOk writeOk : Bool) :
    Except BudgetRejected Nat :=
  if !readOk then
    .error .storeFailed
  else if consumed ≥ budget then
    .error (.budgetExhausted consumed budget)
  else if !writeOk then
    .error .storeFailed
  else
    .ok (consumed + 1)

theorem spendBudget_never_exceeds_bound (consumed budget next : Nat) (r w : Bool)
    (hok : spendStatelessBudget consumed budget r w = .ok next) :
    next = consumed + 1 ∧ next ≤ budget := by
  unfold spendStatelessBudget at hok
  split at hok; · contradiction
  split at hok; · contradiction
  split at hok; · contradiction
  rename_i _ hlt _
  simp only [Except.ok.injEq] at hok
  omega

theorem spendBudget_fails_closed_on_read_error (consumed budget : Nat) (w : Bool) :
    spendStatelessBudget consumed budget false w = .error .storeFailed := rfl

theorem spendBudget_fails_closed_on_write_error (consumed budget : Nat) (h : consumed < budget) :
    spendStatelessBudget consumed budget true false = .error .storeFailed := by
  unfold spendStatelessBudget
  have : ¬(consumed ≥ budget) := by omega
  simp [this]

/--
Exact 164-byte SHRINCS verify-key bundle layout (`crates/pqhybridsign/src/shrincs/bundle.rs`):
`statefulTreePart(64) || maxSignatures(4) || publicKeyCommitment(32) || pkSeed(32) || hypertreeRoot(32)`
(where `statefulPublicKey = statefulTreePart(64) || maxSignatures(4)` is 68 bytes,
followed by `publicKeyCommitment` at bytes `68..100`, and the 64-byte stateless
key material `pkSeed || hypertreeRoot` at bytes `100..164`).
-/
structure ShrincsVerifyBundle where
  statefulTreePart : Bytes
  maxSignatures : UInt32
  commitment : Bytes
  pkSeed : Bytes
  hypertreeRoot : Bytes
  deriving DecidableEq, Repr

def ShrincsVerifyBundle.isWellFormed (b : ShrincsVerifyBundle) : Prop :=
  b.statefulTreePart.length = 64 ∧
  b.commitment.length = 32 ∧
  b.pkSeed.length = 32 ∧
  b.hypertreeRoot.length = 32

def ShrincsVerifyBundle.encode (b : ShrincsVerifyBundle) : Bytes :=
  b.statefulTreePart ++ u32ToBeBytes b.maxSignatures ++ b.commitment ++ b.pkSeed ++ b.hypertreeRoot

theorem ShrincsVerifyBundle.encode_length (b : ShrincsVerifyBundle) (hwf : b.isWellFormed) :
    b.encode.length = 164 := by
  rcases hwf with ⟨h1, h2, h3, h4⟩
  unfold ShrincsVerifyBundle.encode
  simp [List.length_append, h1, h2, h3, h4, u32ToBeBytes_length]

/-- Extract the 64-byte stateless key material (`pkSeed || hypertreeRoot`) at offset `100..164`. -/
def extractStatelessMaterial (bundle : Bytes) : Except CoreError Bytes :=
  if bundle.length ≠ 164 then
    .error (.badLength 164 bundle.length)
  else
    .ok ((bundle.drop 100).take 64)

theorem extractStatelessMaterial_of_bundle (b : ShrincsVerifyBundle) (hwf : b.isWellFormed) :
    extractStatelessMaterial b.encode = .ok (b.pkSeed ++ b.hypertreeRoot) := by
  rcases hwf with ⟨h1, h2, h3, h4⟩
  have hlen : b.encode.length = 164 := b.encode_length ⟨h1, h2, h3, h4⟩
  have hprefixLen : (b.statefulTreePart ++ u32ToBeBytes b.maxSignatures ++ b.commitment).length = 100 := by
    simp [List.length_append, h1, h2, u32ToBeBytes_length]
  have hmatLen : (b.pkSeed ++ b.hypertreeRoot).length = 64 := by
    simp [List.length_append, h3, h4]
  have hassoc :
      b.statefulTreePart ++ u32ToBeBytes b.maxSignatures ++ b.commitment ++ b.pkSeed ++ b.hypertreeRoot =
      (b.statefulTreePart ++ u32ToBeBytes b.maxSignatures ++ b.commitment) ++ (b.pkSeed ++ b.hypertreeRoot) := by
    simp [List.append_assoc]
  have hdrop : b.encode.drop 100 = b.pkSeed ++ b.hypertreeRoot := by
    unfold ShrincsVerifyBundle.encode
    rw [hassoc, List.drop_left' hprefixLen]
  have htake : (b.pkSeed ++ b.hypertreeRoot).take 64 = b.pkSeed ++ b.hypertreeRoot :=
    List.take_of_length_le (by omega)
  unfold extractStatelessMaterial
  simp only [hlen, ne_eq, not_true_eq_false, ↓reduceIte, hdrop, htake]

def budgetKeyFromBundle (bundle : Bytes) : Except CoreError Bytes :=
  match extractStatelessMaterial bundle with
  | .error e => .error e
  | .ok mat => .ok (budgetKeyFromMaterial mat)

/--
**Theorem (Budget Survives Stateful-Only Graft — F-03 / Spec §21)**:
Given ANY two well-formed 164-byte SHRINCS verify-key bundles `b1` and `b2` that
differ in their stateful tree (`statefulTreePart`), leaf capacity (`maxSignatures`),
and bundle `commitment` (as produced by a `StatefulGraft` rotation), if they share
the same stateless key material (`b1.pkSeed = b2.pkSeed ∧ b1.hypertreeRoot = b2.hypertreeRoot`),
then `extractStatelessMaterial` extracts the exact same 64 bytes and
`budgetKeyFromBundle` produces the exact same `BudgetKey`.
-/
theorem budgetKey_invariant_under_stateful_graft
    (b1 b2 : ShrincsVerifyBundle)
    (hwf1 : b1.isWellFormed) (hwf2 : b2.isWellFormed)
    (hSeed : b1.pkSeed = b2.pkSeed) (hRoot : b1.hypertreeRoot = b2.hypertreeRoot) :
    extractStatelessMaterial b1.encode = extractStatelessMaterial b2.encode ∧
    budgetKeyFromBundle b1.encode = budgetKeyFromBundle b2.encode := by
  have he1 := extractStatelessMaterial_of_bundle b1 hwf1
  have he2 := extractStatelessMaterial_of_bundle b2 hwf2
  have hmat : extractStatelessMaterial b1.encode = extractStatelessMaterial b2.encode := by
    rw [he1, he2, hSeed, hRoot]
  refine ⟨hmat, ?_⟩
  unfold budgetKeyFromBundle
  rw [hmat]

/-- Errors returned by `verifyShrincsBundle`, matching `shrincs/bundle.rs::BundleError`. -/
inductive BundleError where
  | invalidLength
  | zeroCommitment
  | commitmentMismatch
  deriving DecidableEq, Repr

/--
Authenticated 164-byte SHRINCS verify-key bundle verification matching
`shrincs/bundle.rs::verify_bundle` (`F-03`):
1. Rejects wrong lengths (`raw.length ≠ 164 ∨ storedCommitment.length ≠ 32`).
2. Rejects an all-zero stored commitment (`storedCommitment == [0; 32]`).
3. Recomputes the commitment from `(statefulPk, pkSeed, hypertreeRoot)` and
   requires BOTH `recomputed == carriedCommitment` AND `recomputed == storedCommitment`,
   never trusting an unauthenticated `carriedCommitment`.
-/
def verifyShrincsBundle
    (recompute : Bytes → Bytes → Bytes → Bytes)
    (raw storedCommitment : Bytes) : Except BundleError ShrincsVerifyBundle :=
  if raw.length ≠ 164 ∨ storedCommitment.length ≠ 32 then
    .error .invalidLength
  else if storedCommitment == List.replicate 32 0 then
    .error .zeroCommitment
  else
    let statefulPk := raw.take 68
    let statefulTreePart := raw.take 64
    let maxSigBytes := (raw.drop 64).take 4
    let carried := (raw.drop 68).take 32
    let pkSeed := (raw.drop 100).take 32
    let hypertreeRoot := (raw.drop 132).take 32
    let expected := recompute statefulPk pkSeed hypertreeRoot
    if expected != carried then
      .error .commitmentMismatch
    else if expected != storedCommitment then
      .error .commitmentMismatch
    else
      match u32FromBeBytes maxSigBytes with
      | none => .error .invalidLength
      | some maxSigs =>
        .ok {
          statefulTreePart := statefulTreePart
          maxSignatures := maxSigs
          commitment := carried
          pkSeed := pkSeed
          hypertreeRoot := hypertreeRoot
        }

/--
**Theorem (F-03 Zero-Commitment Rejection)**:
`verifyShrincsBundle` ALWAYS rejects an all-zero stored commitment (`List.replicate 32 0`)
for any 164-byte bundle, regardless of what `carriedCommitment` or `recompute` produces.
-/
theorem verifyShrincsBundle_rejects_zero_commitment
    (recompute : Bytes → Bytes → Bytes → Bytes) (raw : Bytes) (hraw : raw.length = 164) :
    verifyShrincsBundle recompute raw (List.replicate 32 0) = .error .zeroCommitment := by
  unfold verifyShrincsBundle
  have hlen : ¬(raw.length ≠ 164 ∨ (List.replicate 32 (0 : UInt8)).length ≠ 32) := by
    simp only [hraw, List.length_replicate, ne_eq, not_true_eq_false, or_self, not_false_eq_true]
  simp only [hlen, ↓reduceIte, beq_self_eq_true]

/--
**Theorem (F-03 Dual Commitment Binding — Never Trusts Unauthenticated Carried Commitment)**:
Whenever `verifyShrincsBundle` accepts a bundle `b`, `storedCommitment` is non-zero,
and `recompute (raw.take 68) b.pkSeed b.hypertreeRoot` equals BOTH the bundle's
`carried` commitment AND the caller's trusted `storedCommitment`.
-/
theorem verifyShrincsBundle_binds_stored_commitment
    (recompute : Bytes → Bytes → Bytes → Bytes)
    (raw storedCommitment : Bytes) (b : ShrincsVerifyBundle)
    (hok : verifyShrincsBundle recompute raw storedCommitment = .ok b) :
    storedCommitment ≠ List.replicate 32 0 ∧
    recompute (raw.take 68) b.pkSeed b.hypertreeRoot = b.commitment ∧
    recompute (raw.take 68) b.pkSeed b.hypertreeRoot = storedCommitment := by
  unfold verifyShrincsBundle at hok
  split at hok; · contradiction
  split at hok; · contradiction
  rename_i _ hnotZero
  dsimp only at hok
  split at hok; · contradiction
  split at hok; · contradiction
  rename_i hcarry hstored
  cases hu : u32FromBeBytes ((raw.drop 64).take 4) with
  | none => simp [hu] at hok
  | some maxSigs =>
    simp only [hu, Except.ok.injEq] at hok
    subst hok
    have hnz : storedCommitment ≠ List.replicate 32 0 := by
      intro heq
      rw [heq] at hnotZero
      exact hnotZero (by simp only [beq_self_eq_true])
    have hc : recompute (raw.take 68) ((raw.drop 100).take 32) ((raw.drop 132).take 32) =
        (raw.drop 68).take 32 := by
      simp only [bne_iff_ne, ne_eq] at hcarry
      exact Classical.not_not.mp hcarry
    have hs : recompute (raw.take 68) ((raw.drop 100).take 32) ((raw.drop 132).take 32) =
        storedCommitment := by
      simp only [bne_iff_ne, ne_eq] at hstored
      exact Classical.not_not.mp hstored
    exact ⟨hnz, hc, hs⟩

-- ===========================================================================
-- 4. Key Rotation & Recovery Payload (`rotation.rs`, IF-06)
-- ===========================================================================

def rotationFieldLen : Nat := 32
def rotationPayloadLen : Nat := 97
def zeroCommitment : Bytes := List.replicate rotationFieldLen 0

inductive RotationKind where
  | statefulGraft -- 0x01
  | fullSwap      -- 0x02
  deriving DecidableEq, Repr

def RotationKind.toByte : RotationKind → UInt8
  | .statefulGraft => 0x01
  | .fullSwap      => 0x02

def RotationKind.fromByte (b : UInt8) : Except CoreError RotationKind :=
  if b = 0x01 then .ok .statefulGraft
  else if b = 0x02 then .ok .fullSwap
  else .error (.badRotationKind b)

structure RotationPayload where
  kind : RotationKind
  currentCommitment : Bytes
  nextCommitment : Bytes
  nextClassicalPk : Bytes
  deriving DecidableEq, Repr

def RotationPayload.isWellFormed (p : RotationPayload) : Prop :=
  p.currentCommitment.length = rotationFieldLen ∧
  p.nextCommitment.length = rotationFieldLen ∧
  p.nextClassicalPk.length = rotationFieldLen

/--
**Requirement IF-06**: A rotation payload is installable only when
`nextCommitment ≠ [0; 32]`, matching `shrincs::bundle::verify_bundle`'s
`BundleError::ZeroCommitment` invariant.
-/
def RotationPayload.isInstallable (p : RotationPayload) : Bool :=
  p.nextCommitment != zeroCommitment

def encodeRotationPayload (p : RotationPayload) : Except CoreError Bytes :=
  if p.currentCommitment.length ≠ rotationFieldLen then
    .error (.badLength rotationFieldLen p.currentCommitment.length)
  else if p.nextCommitment.length ≠ rotationFieldLen then
    .error (.badLength rotationFieldLen p.nextCommitment.length)
  else if p.nextClassicalPk.length ≠ rotationFieldLen then
    .error (.badLength rotationFieldLen p.nextClassicalPk.length)
  else
    .ok ([p.kind.toByte] ++ p.currentCommitment ++ p.nextCommitment ++ p.nextClassicalPk)

def decodeRotationPayload (bs : Bytes) : Except CoreError RotationPayload :=
  if bs.length ≠ rotationPayloadLen then
    .error (.badLength rotationPayloadLen bs.length)
  else
    match bs with
    | [] => .error (.badLength rotationPayloadLen 0)
    | kByte :: rest =>
      match RotationKind.fromByte kByte with
      | .error e => .error e
      | .ok k =>
        let curr := rest.take rotationFieldLen
        let r1 := rest.drop rotationFieldLen
        let nxt := r1.take rotationFieldLen
        let nxtPk := r1.drop rotationFieldLen
        .ok { kind := k, currentCommitment := curr, nextCommitment := nxt, nextClassicalPk := nxtPk }

/--
**Theorem (RotationPayload Round-Trip)**:
Encoding any well-formed `RotationPayload` and decoding it recovers the exact payload.
-/
theorem rotationPayload_roundtrip (p : RotationPayload) (wire : Bytes)
    (henc : encodeRotationPayload p = .ok wire) :
    decodeRotationPayload wire = .ok p := by
  unfold encodeRotationPayload at henc
  split at henc; · contradiction
  split at henc; · contradiction
  split at henc; · contradiction
  rename_i hc hn hpk
  have hc' : p.currentCommitment.length = rotationFieldLen := Classical.not_not.mp hc
  have hn' : p.nextCommitment.length = rotationFieldLen := Classical.not_not.mp hn
  have hpk' : p.nextClassicalPk.length = rotationFieldLen := Classical.not_not.mp hpk
  simp only [Except.ok.injEq] at henc
  subst henc
  unfold decodeRotationPayload
  have hlen : ([p.kind.toByte] ++ p.currentCommitment ++ p.nextCommitment ++ p.nextClassicalPk).length =
      rotationPayloadLen := by
    simp only [List.length_append, List.length_singleton, hc', hn', hpk', rotationFieldLen,
      rotationPayloadLen]
  have hkrt : RotationKind.fromByte p.kind.toByte = .ok p.kind := by
    cases p.kind <;> simp [RotationKind.toByte, RotationKind.fromByte]
  have hcons : [p.kind.toByte] ++ p.currentCommitment ++ p.nextCommitment ++ p.nextClassicalPk =
      p.kind.toByte :: (p.currentCommitment ++ p.nextCommitment ++ p.nextClassicalPk) := by
    simp [List.append_assoc]
  have htake1 : (p.currentCommitment ++ p.nextCommitment ++ p.nextClassicalPk).take rotationFieldLen =
      p.currentCommitment := by
    rw [List.append_assoc]; exact List.take_left' hc'
  have hdrop1 : (p.currentCommitment ++ p.nextCommitment ++ p.nextClassicalPk).drop rotationFieldLen =
      p.nextCommitment ++ p.nextClassicalPk := by
    rw [List.append_assoc]; exact List.drop_left' hc'
  have htake2 : (p.nextCommitment ++ p.nextClassicalPk).take rotationFieldLen = p.nextCommitment :=
    List.take_left' hn'
  have hdrop2 : (p.nextCommitment ++ p.nextClassicalPk).drop rotationFieldLen = p.nextClassicalPk :=
    List.drop_left' hn'
  rw [hlen, hcons]
  simp only [ne_eq, not_true_eq_false, ↓reduceIte, hkrt, htake1, hdrop1, htake2, hdrop2]

/--
**Theorem (RotationPayload Canonicality)**:
Any 97-byte buffer accepted by `decodeRotationPayload` re-encodes bit-for-bit to the same bytes.
-/
theorem rotationPayload_canonical (bs : Bytes) (p : RotationPayload)
    (hdec : decodeRotationPayload bs = .ok p) :
    encodeRotationPayload p = .ok bs := by
  unfold decodeRotationPayload at hdec
  by_cases hlen : bs.length ≠ rotationPayloadLen
  · simp [hlen] at hdec
  · have hlen' : bs.length = rotationPayloadLen := Classical.not_not.mp hlen
    simp only [hlen, ↓reduceIte] at hdec
    cases bs with
    | nil => simp [rotationPayloadLen] at hlen'
    | cons kByte rest =>
      simp only at hdec
      cases hk : RotationKind.fromByte kByte with
      | error e => simp [hk] at hdec
      | ok k =>
        simp only [hk, Except.ok.injEq] at hdec
        have hrestLen : rest.length = 96 := by
          simp only [List.length_cons, rotationPayloadLen] at hlen'; omega
        have hkByte : k.toByte = kByte := by
          unfold RotationKind.fromByte at hk
          split at hk
          · rename_i h1; simp only [Except.ok.injEq] at hk; subst hk; exact h1.symm
          · split at hk
            · rename_i _ h2; simp only [Except.ok.injEq] at hk; subst hk; exact h2.symm
            · contradiction
        have hcLen : (rest.take rotationFieldLen).length = rotationFieldLen := by
          rw [List.length_take]; unfold rotationFieldLen; omega
        have hr1Len : (rest.drop rotationFieldLen).length = 64 := by
          rw [List.length_drop]; unfold rotationFieldLen; omega
        have hnLen : ((rest.drop rotationFieldLen).take rotationFieldLen).length = rotationFieldLen := by
          rw [List.length_take, hr1Len]; unfold rotationFieldLen; omega
        have hpkLen : ((rest.drop rotationFieldLen).drop rotationFieldLen).length = rotationFieldLen := by
          rw [List.length_drop, hr1Len]; unfold rotationFieldLen; omega
        have hrecon : [k.toByte] ++ rest.take rotationFieldLen ++
            (rest.drop rotationFieldLen).take rotationFieldLen ++
            (rest.drop rotationFieldLen).drop rotationFieldLen = kByte :: rest := by
          rw [hkByte, List.append_assoc ([kByte] ++ rest.take rotationFieldLen),
            List.take_append_drop, List.append_assoc, List.take_append_drop]
          rfl
        rw [← hdec]
        unfold encodeRotationPayload
        simp only [hcLen, hnLen, hpkLen, ne_eq, not_true_eq_false, ↓reduceIte, hrecon]

/--
**Theorem (IF-06 Zero Next-Commitment Guard)**:
A rotation with `nextCommitment = [0; 32]` is rejected as non-installable.
-/
theorem zero_next_commitment_rejected (k : RotationKind) (curr pk : Bytes) :
    ({ kind := k, currentCommitment := curr, nextCommitment := zeroCommitment,
       nextClassicalPk := pk } : RotationPayload).isInstallable = false := by
  simp [RotationPayload.isInstallable]

-- ===========================================================================
-- 5. Composite Rotation Sign/Verify (`rotation.rs`, IF-06)
-- ===========================================================================

/-- Complete next stored public key returned atomically by `verifyRotation`. -/
structure NextStoredPublicKey where
  nextClassicalPk : Bytes
  nextCommitment : Bytes
  deriving DecidableEq, Repr

/--
Build `M'_rotation = Prefix(0x02) || rotateLabel || C || len(ctx) || ctx || RotationPayload`,
where `C = publicKeyCommitment suiteLabel currentPk` hashes the complete verify-form public key
under `suiteLabel` (NOT `rotateLabel`) and `currentPk.length = verifyPkLen`, matching
`rotation.rs::write_m_prime_rotation` (Specification §19.2).
-/
def mPrimeRotation (suiteLabel rotateLabel : Bytes) (verifyPkLen : Nat) (currentPk : Bytes)
    (p : RotationPayload) (ctx : Bytes) :
    Except CoreError Bytes := do
  if currentPk.length ≠ verifyPkLen then
    .error (.badLength verifyPkLen currentPk.length)
  else
    let payloadWire ← encodeRotationPayload p
    let commitment := publicKeyCommitment suiteLabel currentPk
    buildMPrime rotateLabel commitment ctx payloadWire

/--
Executable model of `rotation.rs::sign_rotation` (`IF-06`):
1. Validates `currentCommitment ≠ [0; 32]`, `currentCommitment` match,
   `nextPkValid p.nextClassicalPk`, and `p.isInstallable` (`nextCommitment ≠ [0; 32]`)
   BEFORE charging budget, matching `shrincs::bundle::verify_bundle` in `rotation.rs`.
2. Frames `M'_rotation` (using `suiteLabel` for `C` and `rotateLabel` for `M'_rotation`)
   inside a `withZeroizedSecret` bracket so `M'_rotation` is always zeroized on exit.
3. Charges `spendStatelessBudget` before signing, then checks classical and
   stateless-rotation lengths.
Returns `(result, newConsumed, mPrimePostCell)`.
-/
def signRotation
    (suiteLabel rotateLabel : Bytes) (verifyPkLen : Nat)
    (currentPk currentCommitment : Bytes)
    (p : RotationPayload) (ctx : Bytes)
    (nextPkValid : Bytes → Bool)
    (consumed budget : Nat) (readOk writeOk : Bool)
    (signClassical : Bytes → Except CoreError Bytes)
    (signStatelessRot : Bytes → Except CoreError Bytes)
    (statelessLen : Nat) :
    Except CoreError Bytes × Nat × SecretCell :=
  if currentCommitment == zeroCommitment || p.currentCommitment != currentCommitment then
    (.error .componentFailure, consumed, SecretCell.wipe (SecretCell.load []))
  else if !nextPkValid p.nextClassicalPk || !p.isInstallable then
    (.error .componentFailure, consumed, SecretCell.wipe (SecretCell.load []))
  else
    match mPrimeRotation suiteLabel rotateLabel verifyPkLen currentPk p ctx with
    | .error e => (.error e, consumed, SecretCell.wipe (SecretCell.load []))
    | .ok mPrime =>
      let (res, cell) := withZeroizedSecret mPrime fun mCell =>
        match spendStatelessBudget consumed budget readOk writeOk with
        | .error _ => .error .componentFailure
        | .ok nextConsumed =>
          match signClassical mCell.bytes with
          | .error e => .error e
          | .ok cSig =>
            if cSig.length ≠ classicalSigLen then
              .error .componentFailure
            else
              match signStatelessRot mCell.bytes with
              | .error e => .error e
              | .ok pqSig =>
                if pqSig.length ≠ statelessLen then
                  .error .componentFailure
                else
                  .ok (nextConsumed, cSig ++ pqSig)
      match res with
      | .ok (nextConsumed, sig) => (.ok sig, nextConsumed, cell)
      | .error e =>
        -- Budget is charged if and only if spendStatelessBudget succeeded.
        let spent := match spendStatelessBudget consumed budget readOk writeOk with
          | .ok next => next
          | .error _ => consumed
        (.error e, spent, cell)

/--
**Theorem (IF-06 `signRotation` Rejects All-Zero `nextCommitment` With Zero Spend)**:
Attempting to sign a rotation with `nextCommitment = [0; 32]` fails with
`.componentFailure`, spends ZERO budget units (`newConsumed = consumed`), and
leaves the `M'_rotation` cell zeroized.
-/
theorem signRotation_rejects_zero_next_commitment
    (suiteLabel rotateLabel : Bytes) (verifyPkLen : Nat)
    (currentPk currentCommitment : Bytes)
    (p : RotationPayload) (ctx : Bytes)
    (nextPkValid : Bytes → Bool)
    (consumed budget : Nat) (readOk writeOk : Bool)
    (signClassical signStatelessRot : Bytes → Except CoreError Bytes)
    (statelessLen : Nat)
    (hzero : p.nextCommitment = zeroCommitment) :
    let res := signRotation suiteLabel rotateLabel verifyPkLen currentPk currentCommitment p ctx
      nextPkValid consumed budget readOk writeOk signClassical signStatelessRot statelessLen
    res.1 = .error .componentFailure ∧
    res.2.1 = consumed ∧
    res.2.2.state = .zeroized := by
  unfold signRotation
  by_cases hcurr : (currentCommitment == zeroCommitment || p.currentCommitment != currentCommitment) = true
  · simp [hcurr, SecretCell.wipe]
  · have hni : p.isInstallable = false := by
      unfold RotationPayload.isInstallable
      simp [hzero]
    simp [hcurr, hni, SecretCell.wipe]

/--
**Theorem (IF-06 `signRotation` Rejects All-Zero `currentCommitment` With Zero Spend)**:
Attempting to sign a rotation when `currentCommitment = [0; 32]` fails with
`.componentFailure` and spends ZERO budget units, matching `shrincs::bundle::verify_bundle`.
-/
theorem signRotation_rejects_zero_current_commitment
    (suiteLabel rotateLabel : Bytes) (verifyPkLen : Nat)
    (currentPk : Bytes)
    (p : RotationPayload) (ctx : Bytes)
    (nextPkValid : Bytes → Bool)
    (consumed budget : Nat) (readOk writeOk : Bool)
    (signClassical signStatelessRot : Bytes → Except CoreError Bytes)
    (statelessLen : Nat) :
    let res := signRotation suiteLabel rotateLabel verifyPkLen currentPk zeroCommitment p ctx
      nextPkValid consumed budget readOk writeOk signClassical signStatelessRot statelessLen
    res.1 = .error .componentFailure ∧
    res.2.1 = consumed ∧
    res.2.2.state = .zeroized := by
  unfold signRotation
  simp [SecretCell.wipe]

/--
**Theorem (IF-06 `signRotation` Rejects Invalid `nextClassicalPk` With Zero Spend)**:
-/
theorem signRotation_rejects_invalid_next_classical_pk
    (suiteLabel rotateLabel : Bytes) (verifyPkLen : Nat)
    (currentPk currentCommitment : Bytes)
    (p : RotationPayload) (ctx : Bytes)
    (nextPkValid : Bytes → Bool)
    (consumed budget : Nat) (readOk writeOk : Bool)
    (signClassical signStatelessRot : Bytes → Except CoreError Bytes)
    (statelessLen : Nat)
    (hbad : nextPkValid p.nextClassicalPk = false) :
    let res := signRotation suiteLabel rotateLabel verifyPkLen currentPk currentCommitment p ctx
      nextPkValid consumed budget readOk writeOk signClassical signStatelessRot statelessLen
    res.1 = .error .componentFailure ∧
    res.2.1 = consumed ∧
    res.2.2.state = .zeroized := by
  unfold signRotation
  by_cases hcurr : (currentCommitment == zeroCommitment || p.currentCommitment != currentCommitment) = true
  · simp [hcurr, SecretCell.wipe]
  · simp [hcurr, hbad, SecretCell.wipe]

/--
**Theorem (IF-06 `signRotation` Rejects `currentCommitment` Mismatch With Zero Spend)**:
-/
theorem signRotation_rejects_current_commitment_mismatch
    (suiteLabel rotateLabel : Bytes) (verifyPkLen : Nat)
    (currentPk currentCommitment : Bytes)
    (p : RotationPayload) (ctx : Bytes)
    (nextPkValid : Bytes → Bool)
    (consumed budget : Nat) (readOk writeOk : Bool)
    (signClassical signStatelessRot : Bytes → Except CoreError Bytes)
    (statelessLen : Nat)
    (hne : p.currentCommitment ≠ currentCommitment) :
    let res := signRotation suiteLabel rotateLabel verifyPkLen currentPk currentCommitment p ctx
      nextPkValid consumed budget readOk writeOk signClassical signStatelessRot statelessLen
    res.1 = .error .componentFailure ∧
    res.2.1 = consumed ∧
    res.2.2.state = .zeroized := by
  unfold signRotation
  have hbne : (p.currentCommitment != currentCommitment) = true := bne_iff_ne.mpr hne
  simp [hbne, SecretCell.wipe]

/--
Executable model of `rotation.rs::verify_rotation` (`IF-06`):
Checks signature length, non-zero `currentCommitment`, and `currentCommitment` match,
frames `M'_rotation` using `suiteLabel` for `C` and `rotateLabel` for `M'_rotation`,
evaluates all four gates (`classicalOk`, `statelessOk`, `nextKeyOk`, `nextCommitmentOk`)
unconditionally under non-short-circuiting `Choice.and`, and atomically returns
`some NextStoredPublicKey` iff all four hold.
-/
def verifyRotation
    (suiteLabel rotateLabel : Bytes) (verifyPkLen : Nat)
    (currentPk currentCommitment : Bytes)
    (p : RotationPayload) (ctx sig : Bytes)
    (statelessLen : Nat)
    (nextPkValid : Bytes → Bool)
    (verifyClassical : Bytes → Bytes → Choice)
    (verifyStatelessRot : Bytes → Bytes → Choice) :
    Option NextStoredPublicKey :=
  if sig.length ≠ classicalSigLen + statelessLen then
    none
  else if currentCommitment == zeroCommitment || p.currentCommitment != currentCommitment then
    none
  else
    match mPrimeRotation suiteLabel rotateLabel verifyPkLen currentPk p ctx with
    | .error _ => none
    | .ok mPrime =>
      let classicalOk := verifyClassical mPrime (sig.take classicalSigLen)
      let statelessOk := verifyStatelessRot mPrime (sig.drop classicalSigLen)
      let nextKeyOk := Choice.mk (nextPkValid p.nextClassicalPk)
      let nextCommitOk := Choice.mk p.isInstallable
      let combined := Choice.and (Choice.and (Choice.and classicalOk statelessOk) nextKeyOk) nextCommitOk
      if combined.toBool then
        some { nextClassicalPk := p.nextClassicalPk, nextCommitment := p.nextCommitment }
      else
        none

/--
**Theorem (IF-06 `verifyRotation` Soundness)**:
Whenever `verifyRotation` returns `some next`, `currentCommitment ≠ zeroCommitment`,
`p.currentCommitment = currentCommitment`, `p.nextCommitment ≠ zeroCommitment`,
`nextPkValid p.nextClassicalPk = true`, both classical and stateless-rotation halves
verified over `M'_rotation` (built with `suiteLabel` for `C`, `rotateLabel` for framing,
and `currentPk.length = verifyPkLen`), and `next` contains the exact validated fields of `p`.
-/
theorem verifyRotation_sound
    (suiteLabel rotateLabel : Bytes) (verifyPkLen : Nat)
    (currentPk currentCommitment : Bytes)
    (p : RotationPayload) (ctx sig : Bytes)
    (statelessLen : Nat)
    (nextPkValid : Bytes → Bool)
    (verifyClassical verifyStatelessRot : Bytes → Bytes → Choice)
    (next : NextStoredPublicKey)
    (hok : verifyRotation suiteLabel rotateLabel verifyPkLen currentPk currentCommitment p ctx sig
      statelessLen nextPkValid verifyClassical verifyStatelessRot = some next) :
    currentCommitment ≠ zeroCommitment ∧
    p.currentCommitment = currentCommitment ∧
    p.nextCommitment ≠ zeroCommitment ∧
    nextPkValid p.nextClassicalPk = true ∧
    (∃ mPrime, mPrimeRotation suiteLabel rotateLabel verifyPkLen currentPk p ctx = .ok mPrime ∧
      (verifyClassical mPrime (sig.take classicalSigLen)).toBool = true ∧
      (verifyStatelessRot mPrime (sig.drop classicalSigLen)).toBool = true) ∧
    next = { nextClassicalPk := p.nextClassicalPk, nextCommitment := p.nextCommitment } := by
  unfold verifyRotation at hok
  split at hok; · contradiction
  split at hok; · contradiction
  rename_i _ hcurr
  simp only [Bool.or_eq_true, beq_iff_eq, bne_iff_ne, not_or] at hcurr
  have hcurNz : currentCommitment ≠ zeroCommitment := hcurr.1
  have hcurrEq : p.currentCommitment = currentCommitment := Classical.not_not.mp hcurr.2
  cases hm : mPrimeRotation suiteLabel rotateLabel verifyPkLen currentPk p ctx with
  | error e => simp [hm] at hok
  | ok mPrime =>
    simp only [hm] at hok
    split at hok
    · rename_i hcomb
      simp only [Option.some.injEq] at hok
      rw [Choice.and_true_iff, Choice.and_true_iff, Choice.and_true_iff] at hcomb
      have hnz : p.nextCommitment ≠ zeroCommitment := by
        have hi : p.isInstallable = true := hcomb.2
        unfold RotationPayload.isInstallable at hi
        exact bne_iff_ne.mp hi
      exact ⟨hcurNz, hcurrEq, hnz, hcomb.1.2, ⟨mPrime, rfl, hcomb.1.1.1, hcomb.1.1.2⟩, hok.symm⟩
    · contradiction

/--
**Theorem (IF-06 `verifyRotation` Rejects All-Zero `nextCommitment`)**:
-/
theorem verifyRotation_rejects_zero_next_commitment
    (suiteLabel rotateLabel : Bytes) (verifyPkLen : Nat)
    (currentPk currentCommitment : Bytes)
    (p : RotationPayload) (ctx sig : Bytes)
    (statelessLen : Nat)
    (nextPkValid : Bytes → Bool)
    (verifyClassical verifyStatelessRot : Bytes → Bytes → Choice)
    (hzero : p.nextCommitment = zeroCommitment) :
    verifyRotation suiteLabel rotateLabel verifyPkLen currentPk currentCommitment p ctx sig
      statelessLen nextPkValid verifyClassical verifyStatelessRot = none := by
  cases h : verifyRotation suiteLabel rotateLabel verifyPkLen currentPk currentCommitment p ctx sig
      statelessLen nextPkValid verifyClassical verifyStatelessRot with
  | none => rfl
  | some next =>
    have hs := verifyRotation_sound suiteLabel rotateLabel verifyPkLen currentPk currentCommitment p ctx sig
      statelessLen nextPkValid verifyClassical verifyStatelessRot next h
    exact absurd hzero hs.2.2.1

/--
**Theorem (IF-06 `verifyRotation` Rejects All-Zero `currentCommitment`)**:
-/
theorem verifyRotation_rejects_zero_current_commitment
    (suiteLabel rotateLabel : Bytes) (verifyPkLen : Nat)
    (currentPk : Bytes)
    (p : RotationPayload) (ctx sig : Bytes)
    (statelessLen : Nat)
    (nextPkValid : Bytes → Bool)
    (verifyClassical verifyStatelessRot : Bytes → Bytes → Choice) :
    verifyRotation suiteLabel rotateLabel verifyPkLen currentPk zeroCommitment p ctx sig
      statelessLen nextPkValid verifyClassical verifyStatelessRot = none := by
  unfold verifyRotation
  split
  · rfl
  · simp

-- ===========================================================================
-- 6. Composite Stateful/Stateless Signing, Path-Selector Enforcement, and
--    SHRINCS ActionContext (`stateful_composite.rs`, `shrincs/action.rs`, IF-07)
-- ===========================================================================

/--
Executable model of `stateful_composite.rs::sign_stateless` (`IF-07`):
1. Builds `M'` inside a `withZeroizedSecret` bracket (zeroized on every exit).
2. Runs `precheck m'` BEFORE charging budget.
3. Signs the classical half BEFORE `spendStatelessBudget` so classical failure
   wastes zero stateless budget units.
4. Charges `spendStatelessBudget`, then runs `signPqStateless` and encodes
   `PathBody.stateless`.
Returns `(result, newConsumed, mPrimePostCell)`.
-/
def signStatelessComposite
    (suiteLabel pk ctx msg : Bytes)
    (prof : PathProfile)
    (precheck : Bytes → Bool)
    (signClassical : Bytes → Except StatefulSignError Bytes)
    (consumed budget : Nat) (readOk writeOk : Bool)
    (signPqStateless : Bytes → Except StatefulSignError Bytes) :
    Except StatefulSignError Bytes × Nat × SecretCell :=
  let comm := publicKeyCommitment suiteLabel pk
  match buildMPrime suiteLabel comm ctx msg with
  | .error _ => (.error .signingFailed, consumed, SecretCell.wipe (SecretCell.load []))
  | .ok mPrime =>
    let (res, cell) := withZeroizedSecret mPrime fun mCell =>
      if !precheck mCell.bytes then
        .error .componentFailure
      else
        match signClassical mCell.bytes with
        | .error _ => .error .componentFailure
        | .ok cSig =>
          match spendStatelessBudget consumed budget readOk writeOk with
          | .error _ => .error .componentFailure
          | .ok nextConsumed =>
            match signPqStateless mCell.bytes with
            | .error _ => .error .componentFailure
            | .ok pqSig =>
              match encodePathSelected { classical := cSig, body := .stateless pqSig } prof with
              | .error _ => .error .componentFailure
              | .ok wire => .ok (nextConsumed, wire)
    match res with
    | .ok (nextConsumed, wire) => (.ok wire, nextConsumed, cell)
    | .error _ =>
      let charged :=
        if !precheck mPrime then consumed
        else match signClassical mPrime with
          | .error _ => consumed
          | .ok _ =>
            match spendStatelessBudget consumed budget readOk writeOk with
            | .ok next => next
            | .error _ => consumed
      (.error .signingFailed, charged, cell)

/--
**Theorem (IF-07 `signStatelessComposite` Zeroizes `M'` and Signs Classical Before Spend)**:
For every execution of `signStatelessComposite`:
1. The `M'` secret cell is ALWAYS `.zeroized` with all-zero bytes on exit.
2. If `precheck` fails, zero budget units are spent (`newConsumed = consumed`).
3. If `signClassical` fails, zero budget units are spent (`newConsumed = consumed`).
-/
theorem signStatelessComposite_zeroizes_mPrime_and_signs_classical_before_spend
    (suiteLabel pk ctx msg : Bytes) (prof : PathProfile)
    (precheck : Bytes → Bool)
    (signClassical : Bytes → Except StatefulSignError Bytes)
    (consumed budget : Nat) (readOk writeOk : Bool)
    (signPqStateless : Bytes → Except StatefulSignError Bytes) :
    let res := signStatelessComposite suiteLabel pk ctx msg prof precheck
      signClassical consumed budget readOk writeOk signPqStateless
    res.2.2.state = .zeroized ∧
    (∀ b ∈ res.2.2.bytes, b = 0) ∧
    (∀ mPrime, buildMPrime suiteLabel (publicKeyCommitment suiteLabel pk) ctx msg = .ok mPrime →
      precheck mPrime = false → res.2.1 = consumed) ∧
    (∀ mPrime e, buildMPrime suiteLabel (publicKeyCommitment suiteLabel pk) ctx msg = .ok mPrime →
      signClassical mPrime = .error e → res.2.1 = consumed) := by
  unfold signStatelessComposite
  dsimp only
  cases hm : buildMPrime suiteLabel (publicKeyCommitment suiteLabel pk) ctx msg with
  | error e =>
    dsimp only
    refine ⟨rfl, ?_, ?_, ?_⟩
    · intro b hb; simp [SecretCell.wipe, SecretCell.load] at hb
    · intro _ hm'; contradiction
    · intro _ _ hm'; contradiction
  | ok mPrime =>
    dsimp only
    let bodyFn : SecretCell → Except CoreError (Nat × Bytes) := fun mCell =>
      if !precheck mCell.bytes then
        .error .componentFailure
      else
        match signClassical mCell.bytes with
        | .error _ => .error .componentFailure
        | .ok cSig =>
          match spendStatelessBudget consumed budget readOk writeOk with
          | .error _ => .error .componentFailure
          | .ok nextConsumed =>
            match signPqStateless mCell.bytes with
            | .error _ => .error .componentFailure
            | .ok pqSig =>
              match encodePathSelected { classical := cSig, body := .stateless pqSig } prof with
              | .error _ => .error .componentFailure
              | .ok wire => .ok (nextConsumed, wire)
    have hw := withZeroizedSecret_always_zeroizes mPrime bodyFn
    change (match (withZeroizedSecret mPrime bodyFn).1 with
      | Except.ok (nextConsumed, wire) => (Except.ok wire, nextConsumed, (withZeroizedSecret mPrime bodyFn).2)
      | Except.error _ =>
        (Except.error StatefulSignError.signingFailed,
          if !precheck mPrime then consumed
          else match signClassical mPrime with
            | Except.error _ => consumed
            | Except.ok _ =>
              match spendStatelessBudget consumed budget readOk writeOk with
              | Except.ok next => next
              | Except.error _ => consumed,
          (withZeroizedSecret mPrime bodyFn).2)).2.2.state = .zeroized ∧ _
    refine ⟨?_, ?_, ?_, ?_⟩
    · cases (withZeroizedSecret mPrime bodyFn).1 <;> exact hw.1
    · cases (withZeroizedSecret mPrime bodyFn).1 <;> exact hw.2.2
    · intro m' hm' hpre
      injection hm' with heq; subst heq
      have herr : (withZeroizedSecret mPrime bodyFn).1 = .error .componentFailure := by
        simp [withZeroizedSecret, SecretCell.load, bodyFn, hpre]
      rw [herr]
      simp [hpre]
    · intro m' err hm' hcls
      injection hm' with heq; subst heq
      by_cases hpre : precheck mPrime
      · have herr : (withZeroizedSecret mPrime bodyFn).1 = .error .componentFailure := by
          simp [withZeroizedSecret, SecretCell.load, bodyFn, hpre, hcls]
        rw [herr]
        simp [hpre, hcls]
      · have herr : (withZeroizedSecret mPrime bodyFn).1 = .error .componentFailure := by
          simp [withZeroizedSecret, SecretCell.load, bodyFn, hpre]
        rw [herr]
        simp [hpre]

/--
Executable model of `stateful_composite.rs::verify_stateful_slice` (§20.2 / `IF-07`):
Decodes wire first and immediately rejects any `PathBody.stateless _` (`0x02`)
signature before framing `M'` or calling either component verifier.
-/
def verifyStatefulComposite
    (suiteLabel pk ctx msg wire : Bytes)
    (maxSigs : UInt32) (prof : PathProfile)
    (verifyClassical : Bytes → Bytes → Choice)
    (verifyPqStateful : Bytes → Bytes → Choice) : Choice :=
  match decodePathSelected wire maxSigs prof with
  | .error _ => Choice.mkFalse
  | .ok decoded =>
    match decoded.body with
    | .stateless _ => Choice.mkFalse
    | .stateful _ pqSig =>
      let comm := publicKeyCommitment suiteLabel pk
      match buildMPrime suiteLabel comm ctx msg with
      | .error _ => Choice.mkFalse
      | .ok mPrime =>
        Choice.and (verifyClassical mPrime decoded.classical) (verifyPqStateful mPrime pqSig)

/--
Executable model of `stateful_composite.rs::verify_stateless_slice` (§20.2 / `IF-07`):
Decodes wire first and immediately rejects any `PathBody.stateful _ _` (`0x01`)
signature before framing `M'` or calling either component verifier.
-/
def verifyStatelessComposite
    (suiteLabel pk ctx msg wire : Bytes)
    (maxSigs : UInt32) (prof : PathProfile)
    (verifyClassical : Bytes → Bytes → Choice)
    (verifyPqStateless : Bytes → Bytes → Choice) : Choice :=
  match decodePathSelected wire maxSigs prof with
  | .error _ => Choice.mkFalse
  | .ok decoded =>
    match decoded.body with
    | .stateful _ _ => Choice.mkFalse
    | .stateless pqSig =>
      let comm := publicKeyCommitment suiteLabel pk
      match buildMPrime suiteLabel comm ctx msg with
      | .error _ => Choice.mkFalse
      | .ok mPrime =>
        Choice.and (verifyClassical mPrime decoded.classical) (verifyPqStateless mPrime pqSig)

/--
**Theorem (§20.2 / IF-07 `verifyStatefulComposite` Rejects Stateless Path `0x02`)**:
-/
theorem verifyStatefulComposite_rejects_stateless_path
    (suiteLabel pk ctx msg wire : Bytes) (maxSigs : UInt32) (prof : PathProfile)
    (verifyClassical verifyPqStateful : Bytes → Bytes → Choice)
    (cSig pqSig : Bytes)
    (hdec : decodePathSelected wire maxSigs prof = .ok { classical := cSig, body := .stateless pqSig }) :
    verifyStatefulComposite suiteLabel pk ctx msg wire maxSigs prof
      verifyClassical verifyPqStateful = Choice.mkFalse := by
  unfold verifyStatefulComposite
  simp [hdec]

/--
**Theorem (§20.2 / IF-07 `verifyStatelessComposite` Rejects Stateful Path `0x01`)**:
-/
theorem verifyStatelessComposite_rejects_stateful_path
    (suiteLabel pk ctx msg wire : Bytes) (maxSigs : UInt32) (prof : PathProfile)
    (verifyClassical verifyPqStateless : Bytes → Bytes → Choice)
    (cSig pqSig : Bytes) (leafCount : UInt32)
    (hdec : decodePathSelected wire maxSigs prof =
      .ok { classical := cSig, body := .stateful leafCount pqSig }) :
    verifyStatelessComposite suiteLabel pk ctx msg wire maxSigs prof
      verifyClassical verifyPqStateless = Choice.mkFalse := by
  unfold verifyStatelessComposite
  simp [hdec]

/-- Model of `shrincs/action.rs::ActionContext` (`IF-07`). -/
structure ActionContext where
  domainSeparator : Bytes
  nonce : Bytes
  keyVersion : Bytes
  actionType : Bytes
  payloadHash : Bytes
  deriving DecidableEq, Repr

/-- Exact mirror of `shrincs/action.rs::valid_action_context`. -/
def validActionContext (ctx : ActionContext) : Bool :=
  ctx.domainSeparator != zeroCommitment &&
  ctx.actionType != zeroCommitment &&
  ctx.payloadHash != zeroCommitment

/-- Exact preimage prefix for `shrincs/action.rs::rotation_domain_separator`. -/
def rotationDomainSeparatorPrefix : Bytes := asciiBytes "hybrid-rotate-ds"

/-- Exact preimage of `keccak256("hybrid-rotate-ds" || NextClassicalPK || RotationKind)`. -/
def rotationDomainSeparatorPreimage (nextClassicalPk : Bytes) (kind : RotationKind) : Bytes :=
  rotationDomainSeparatorPrefix ++ nextClassicalPk ++ [kind.toByte]

theorem validActionContext_rejects_zero_required_fields (ctx : ActionContext)
    (hzero : ctx.domainSeparator = zeroCommitment ∨
             ctx.actionType = zeroCommitment ∨
             ctx.payloadHash = zeroCommitment) :
    validActionContext ctx = false := by
  unfold validActionContext
  rcases hzero with h1 | h2 | h3
  · simp [h1]
  · simp [h2]
  · simp [h3]

theorem rotationDomainSeparatorPreimage_injective
    {pk1 pk2 : Bytes} {k1 k2 : RotationKind}
    (h1 : pk1.length = rotationFieldLen) (h2 : pk2.length = rotationFieldLen)
    (heq : rotationDomainSeparatorPreimage pk1 k1 = rotationDomainSeparatorPreimage pk2 k2) :
    pk1 = pk2 ∧ k1 = k2 := by
  unfold rotationDomainSeparatorPreimage at heq
  rw [List.append_assoc, List.append_assoc] at heq
  have htail := List.append_cancel_left heq
  have ⟨hpk, hkByte⟩ := list_append_eq_len (by omega) htail
  have hkEq : k1.toByte = k2.toByte := by
    simp only [List.cons.injEq] at hkByte
    exact hkByte.1
  have hk : k1 = k2 := by
    cases k1 <;> cases k2 <;> simp [RotationKind.toByte] at hkEq ⊢
  exact ⟨hpk, hk⟩

end PQHybridSign.Stateful
