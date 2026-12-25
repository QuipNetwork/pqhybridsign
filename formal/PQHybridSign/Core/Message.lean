-- SPDX-License-Identifier: AGPL-3.0-or-later
import PQHybridSign.Core.Types
import PQHybridSign.Core.Domain
import PQHybridSign.Core.Crypto

/-!
# `M'` Message Framing and Public-Key Commitment (`message.rs`)

Formalizes specification section 7 and CertiK QPA-05 / QPA-12 / QPA-13:

```text
C  = SHA-256(KeyDomain || u64_be(len(Label)) || Label || u64_be(len(PK)) || PK)
M' = 0x02 || Label || C || u8(len(ctx)) || ctx || M
```

Proves:
1. **Commitment preimage injectivity** (for all inputs with length `< 2^64`):
   no two distinct `(label, pk)` pairs can produce the same hash input.
2. **Framing injectivity (BUFF / Strong Non-Separability)**:
   given valid NUL-terminated suite labels and 32-byte key commitments,
   `mPrime label1 c1 ctx1 msg1 = mPrime label2 c2 ctx2 msg2` implies
   `label1 = label2 ∧ c1 = c2 ∧ ctx1 = ctx2 ∧ msg1 = msg2`.
3. **Minimum frame length > 32 bytes** (QPA-13): no `M'` can ever equal the
   32-byte Edwards point encoding `H` hashed by RFC 9381 ECVRF.
4. **Storage-mode independence** (QPA-12): `alloc` and `no_alloc` (with
   caller scratch) compute the identical byte sequence whenever storage fits.
-/

namespace PQHybridSign.Message

open PQHybridSign
open PQHybridSign.Domain
open PQHybridSign.Crypto

def keyCommitmentLen : Nat := 32
def maxContextLen : Nat := 255
def stackMPrimeLimit : Nat := 512

/-- Exact preimage fed to SHA-256 in `message::public_key_commitment`. -/
def publicKeyCommitmentPreimage (label pk : Bytes) : Bytes :=
  keyCommitmentDomain ++ natToU64Be label.length ++ label ++ natToU64Be pk.length ++ pk

/-- `C = SHA-256(KeyDomain || u64_be(len(label)) || label || u64_be(len(pk)) || pk)`. -/
def publicKeyCommitment (label pk : Bytes) : Bytes :=
  sha256 (publicKeyCommitmentPreimage label pk)

/-- Exact length of `M'` (`message::m_prime_len`), failing closed on `ctx > 255`. -/
def mPrimeLen (label ctx msg : Bytes) : Except CoreError Nat :=
  if ctx.length > maxContextLen then
    .error .contextTooLong
  else
    .ok (1 + label.length + keyCommitmentLen + 1 + ctx.length + msg.length)

/-- Exact `M'` construction (`message::write_m_prime` / `message::m_prime`). -/
def buildMPrime (label commitment ctx msg : Bytes) : Except CoreError Bytes :=
  if commitment.length ≠ keyCommitmentLen then
    .error (.badLength keyCommitmentLen commitment.length)
  else if ctx.length > maxContextLen then
    .error .contextTooLong
  else
    .ok ([mPrimePrefix] ++ label ++ commitment ++ [UInt8.ofNat ctx.length] ++ ctx ++ msg)

/-- Storage-checked framing matching `message::with_frame_storage`. -/
def buildMPrimeWithLimit (maxTranscriptLen : Nat) (scratchCap : Option Nat) (hasAlloc : Bool)
    (label commitment ctx msg : Bytes) : Except CoreError Bytes :=
  match mPrimeLen label ctx msg with
  | .error e => .error e
  | .ok needed =>
    if needed > maxTranscriptLen then
      .error .transcriptTooLong
    else
      match scratchCap with
      | some cap =>
        if cap < needed then .error (.outputBufferTooSmall needed cap)
        else buildMPrime label commitment ctx msg
      | none =>
        if needed ≤ stackMPrimeLimit || hasAlloc then
          buildMPrime label commitment ctx msg
        else
          .error (.outputBufferTooSmall needed stackMPrimeLimit)

-- ===========================================================================
-- Helper lemmas for prefix-length-delimited concatenation injectivity
-- ===========================================================================

private theorem list_append_eq_of_eq_len {α : Type} {a1 a2 b1 b2 : List α}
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

private theorem natToU64Be_injective_lt {a b : Nat}
    (ha : a < 2 ^ 64) (hb : b < 2 ^ 64)
    (heq : natToU64Be a = natToU64Be b) : a = b := by
  have hu : UInt64.ofNat a = UInt64.ofNat b := u64ToBeBytes_injective heq
  have hnat : (UInt64.ofNat a).toNat = (UInt64.ofNat b).toNat := congrArg UInt64.toNat hu
  simpa [UInt64.toNat_ofNat, Nat.mod_eq_of_lt ha, Nat.mod_eq_of_lt hb] using hnat

-- ===========================================================================
-- Core Theorems
-- ===========================================================================

/--
**Theorem (QPA-05 / F-01 Key Commitment Preimage Injectivity)**:
For all labels and public keys of length `< 2^64`, the commitment preimage
uniquely determines both the suite label and the complete composite public key.
-/
theorem publicKeyCommitmentPreimage_injective
    {l1 l2 pk1 pk2 : Bytes}
    (hl1 : l1.length < 2 ^ 64) (hl2 : l2.length < 2 ^ 64)
    (hpk1 : pk1.length < 2 ^ 64) (hpk2 : pk2.length < 2 ^ 64)
    (heq : publicKeyCommitmentPreimage l1 pk1 = publicKeyCommitmentPreimage l2 pk2) :
    l1 = l2 ∧ pk1 = pk2 := by
  unfold publicKeyCommitmentPreimage at heq
  simp only [List.append_assoc] at heq
  have h1 := List.append_cancel_left heq
  have ⟨hlenL, hrest1⟩ :=
    list_append_eq_of_eq_len (by simp [natToU64Be_length]) h1
  have hLeq : l1.length = l2.length := natToU64Be_injective_lt hl1 hl2 hlenL
  have ⟨hL, hrest2⟩ := list_append_eq_of_eq_len hLeq hrest1
  have ⟨hlenPk, hPk⟩ :=
    list_append_eq_of_eq_len (by simp [natToU64Be_length]) hrest2
  have _ := natToU64Be_injective_lt hpk1 hpk2 hlenPk
  exact ⟨hL, hPk⟩

/--
**Theorem (BUFF / Strong Non-Separability of `M'` Framing)**:
For any valid NUL-terminated suite labels `l1, l2`, 32-byte key commitments
`c1, c2`, valid contexts `ctx1, ctx2` (≤ 255 bytes), and messages `m1, m2`,
equal `M'` frames imply identical `(label, commitment, ctx, msg)`.
No cross-suite, cross-key, or context/message boundary re-cut is possible.
-/
theorem buildMPrime_injective
    {l1 l2 c1 c2 ctx1 ctx2 m1 m2 out : Bytes}
    (hl1 : isValidSuiteLabel l1) (hl2 : isValidSuiteLabel l2)
    (h1 : buildMPrime l1 c1 ctx1 m1 = .ok out)
    (h2 : buildMPrime l2 c2 ctx2 m2 = .ok out) :
    l1 = l2 ∧ c1 = c2 ∧ ctx1 = ctx2 ∧ m1 = m2 := by
  unfold buildMPrime at h1 h2
  split at h1; · contradiction
  split at h1; · contradiction
  split at h2; · contradiction
  split at h2; · contradiction
  rename_i hc1 hctx1 hc2 hctx2
  have hc1' : c1.length = keyCommitmentLen := Classical.not_not.mp hc1
  have hc2' : c2.length = keyCommitmentLen := Classical.not_not.mp hc2
  have hctx1' : ctx1.length ≤ maxContextLen := Nat.le_of_not_lt hctx1
  have hctx2' : ctx2.length ≤ maxContextLen := Nat.le_of_not_lt hctx2
  simp only [Except.ok.injEq] at h1 h2
  have heq : ([mPrimePrefix] ++ l1 ++ c1 ++ [UInt8.ofNat ctx1.length] ++ ctx1 ++ m1) =
             ([mPrimePrefix] ++ l2 ++ c2 ++ [UInt8.ofNat ctx2.length] ++ ctx2 ++ m2) := by
    rw [h1, h2]
  simp only [List.append_assoc, List.cons_append, List.cons.injEq, true_and] at heq
  have ⟨hL, hrest1⟩ := valid_labels_prefix_free hl1 hl2 heq
  have ⟨hC, hrest2⟩ := list_append_eq_of_eq_len (by rw [hc1', hc2']) hrest1
  simp only [List.cons.injEq] at hrest2
  rcases hrest2 with ⟨hCtxByte, hrest3⟩
  have hCtxLenNat : ctx1.length = ctx2.length := by
    have hnat : (UInt8.ofNat ctx1.length).toNat = (UInt8.ofNat ctx2.length).toNat :=
      congrArg UInt8.toNat hCtxByte
    have hlt1 : ctx1.length < 256 := by unfold maxContextLen at hctx1'; omega
    have hlt2 : ctx2.length < 256 := by unfold maxContextLen at hctx2'; omega
    rw [uint8_toNat_ofNat_lt hlt1, uint8_toNat_ofNat_lt hlt2] at hnat
    exact hnat
  have ⟨hCtx, hM⟩ := list_append_eq_of_eq_len hCtxLenNat hrest3
  exact ⟨hL, hC, hCtx, hM⟩

/--
**Theorem (`mPrimeLen` exactness)**:
Whenever `buildMPrime` succeeds, the emitted byte length equals `mPrimeLen`.
-/
theorem buildMPrime_length_eq_mPrimeLen
    {label commitment ctx msg out : Bytes}
    (h : buildMPrime label commitment ctx msg = .ok out) :
    mPrimeLen label ctx msg = .ok out.length := by
  unfold buildMPrime at h
  split at h; · contradiction
  split at h; · contradiction
  rename_i hc hctx
  have hc' : commitment.length = keyCommitmentLen := Classical.not_not.mp hc
  simp only [Except.ok.injEq] at h
  unfold mPrimeLen
  simp only [hctx, ↓reduceIte, ← h, List.length_append, List.length_singleton, hc']

/--
**Theorem (QPA-13 Minimum Frame Length > 32 bytes)**:
Every valid `M'` is strictly longer than 32 bytes (at least 34 bytes), so an
Ed25519 composite signature's signed message can never collide with the 32-byte
compressed point `H` hashed by RFC 9381 ECVRF nonce generation.
-/
theorem mPrime_always_longer_than_32_bytes
    {label ctx msg : Bytes} {n : Nat}
    (h : mPrimeLen label ctx msg = .ok n) :
    n > 32 := by
  unfold mPrimeLen at h
  split at h; · contradiction
  simp only [Except.ok.injEq] at h
  unfold keyCommitmentLen at h
  omega

/--
**Theorem (QPA-12 Verifier Build Agreement)**:
When caller-provided scratch holds at least `mPrimeLen`, a `no_alloc` build
and an `alloc` build produce byte-for-byte identical `M'` frames.
-/
theorem buildMPrimeWithLimit_alloc_parity
    {maxT cap : Nat} {label commitment ctx msg : Bytes} {n : Nat}
    (hlen : mPrimeLen label ctx msg = .ok n)
    (hcap : cap ≥ n) :
    buildMPrimeWithLimit maxT (some cap) false label commitment ctx msg =
    buildMPrimeWithLimit maxT none true label commitment ctx msg := by
  unfold buildMPrimeWithLimit
  simp only [hlen]
  by_cases hgt : n > maxT
  · simp [hgt]
  · have hlt : ¬(cap < n) := Nat.not_lt.mpr hcap
    simp [hgt, hlt]

end PQHybridSign.Message
