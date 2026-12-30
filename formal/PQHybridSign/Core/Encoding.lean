-- SPDX-License-Identifier: AGPL-3.0-or-later
import PQHybridSign.Core.Types

/-!
# Wire Signature Encodings (`encoding_delta.rs` & `encoding_path.rs`)

Formalizes both composite wire encodings and proves:
1. **Delta encoding (`encoding_delta.rs`)**:
   - `ClassicalSig(64) || DeltaLen(1) || PqSig(min_len + DeltaLen)`
   - Round-trip theorem: `decodeDelta (encodeDelta sig minLen) minLen = .ok sig`
   - Canonicality theorem: `decodeDelta bytes minLen = .ok sig → encodeDelta sig minLen = .ok bytes`
   - Bounded-read property: accepted PQ length is always within `[minLen, minLen + 255]`.
2. **Path-selected encoding (`encoding_path.rs`)**:
   - `ClassicalSig(64) || PathSelector(1) || Body`
   - Strict 5-step decode order (reject bad header → unknown selector → `LeafCount ∉ [1, maxSignatures]` → short body → trailing bytes)
   - Round-trip theorem for both stateful (`0x01`) and stateless (`0x02`) variants
   - Canonicality theorem for both stateful and stateless variants
   - DoS prevention theorem: any declared `leafCount > maxSignatures` or `leafCount = 0` is rejected before slicing the authentication path.
-/

namespace PQHybridSign.Encoding

open PQHybridSign

def classicalSigLen : Nat := 64
def deltaLenField : Nat := 1
def selectorFieldLen : Nat := 1
def leafCountFieldLen : Nat := 4
def authPathNodeLen : Nat := 32
def selectorStateful : UInt8 := 0x01
def selectorStateless : UInt8 := 0x02

-- ===========================================================================
-- 1. Delta-Length Wire Encoding (`encoding_delta.rs`)
-- ===========================================================================

structure DeltaSig where
  classical : Bytes
  pq : Bytes
  deriving DecidableEq, Repr

def encodeDelta (sig : DeltaSig) (minLen : Nat) : Except CoreError Bytes :=
  if sig.classical.length ≠ classicalSigLen then
    .error (.badLength classicalSigLen sig.classical.length)
  else if sig.pq.length < minLen ∨ sig.pq.length > minLen + 255 then
    .error (.deltaLengthOutOfRange sig.pq.length minLen)
  else
    .ok (sig.classical ++ [UInt8.ofNat (sig.pq.length - minLen)] ++ sig.pq)

def decodeDelta (input : Bytes) (minLen : Nat) : Except CoreError DeltaSig :=
  let headerLen := classicalSigLen + deltaLenField
  if input.length < headerLen then
    .error (.badLength headerLen input.length)
  else
    match input.drop classicalSigLen with
    | [] => .error (.badLength headerLen input.length)
    | delta :: body =>
      let pqLen := minLen + delta.toNat
      if body.length < pqLen then
        .error (.badLength pqLen body.length)
      else if body.length > pqLen then
        .error (.trailingBytes (headerLen + pqLen) input.length)
      else
        .ok { classical := input.take classicalSigLen, pq := body }

/--
**Theorem (Delta Encoding Round-Trip)**:
Encoding any valid `DeltaSig` and decoding it with the same `minLen` recovers
the exact `DeltaSig`.
-/
theorem delta_roundtrip (sig : DeltaSig) (minLen : Nat) (wire : Bytes)
    (henc : encodeDelta sig minLen = .ok wire) :
    decodeDelta wire minLen = .ok sig := by
  unfold encodeDelta at henc
  split at henc; · contradiction
  split at henc; · contradiction
  rename_i hcl hrange
  have hcl' : sig.classical.length = classicalSigLen := Classical.not_not.mp hcl
  have hdiff : sig.pq.length - minLen < 256 := by omega
  simp only [Except.ok.injEq] at henc
  subst henc
  unfold decodeDelta
  have hwireLen : (sig.classical ++ [UInt8.ofNat (sig.pq.length - minLen)] ++ sig.pq).length =
      classicalSigLen + deltaLenField + sig.pq.length := by
    simp only [List.length_append, List.length_singleton, hcl', deltaLenField]
  have hnotshort : ¬((sig.classical ++ [UInt8.ofNat (sig.pq.length - minLen)] ++ sig.pq).length <
      classicalSigLen + deltaLenField) := by
    rw [hwireLen]; omega
  have htake : (sig.classical ++ [UInt8.ofNat (sig.pq.length - minLen)] ++ sig.pq).take classicalSigLen =
      sig.classical := by
    rw [List.append_assoc, List.take_left' hcl']
  have hdrop : (sig.classical ++ [UInt8.ofNat (sig.pq.length - minLen)] ++ sig.pq).drop classicalSigLen =
      UInt8.ofNat (sig.pq.length - minLen) :: sig.pq := by
    rw [List.append_assoc, List.drop_left' hcl', List.singleton_append]
  have hpqLen : minLen + (UInt8.ofNat (sig.pq.length - minLen)).toNat = sig.pq.length := by
    rw [uint8_toNat_ofNat_lt hdiff]; omega
  simp only [hnotshort, ↓reduceIte, hdrop, hpqLen, Nat.lt_irrefl, htake]

/--
**Theorem (Delta Encoding Canonicality / Non-Malleability)**:
Every accepted wire byte sequence has a unique canonical encoding — re-encoding
a decoded `DeltaSig` reproduces the exact input bytes bit-for-bit.
-/
theorem delta_canonical (input : Bytes) (minLen : Nat) (sig : DeltaSig)
    (hdec : decodeDelta input minLen = .ok sig) :
    encodeDelta sig minLen = .ok input := by
  unfold decodeDelta at hdec
  by_cases hshort : input.length < classicalSigLen + deltaLenField
  · simp [hshort] at hdec
  · simp only [hshort, ↓reduceIte] at hdec
    cases hdrop : input.drop classicalSigLen with
    | nil => simp [hdrop] at hdec
    | cons d body =>
      simp only [hdrop] at hdec
      split at hdec; · contradiction
      split at hdec; · contradiction
      rename_i hlt hgt
      simp only [Except.ok.injEq] at hdec
      have hbodyLen : body.length = minLen + d.toNat := by omega
      have hclLen : (input.take classicalSigLen).length = classicalSigLen := by
        rw [List.length_take]; unfold classicalSigLen deltaLenField at hshort; unfold classicalSigLen; omega
      have hrecon : input.take classicalSigLen ++ [d] ++ body = input := by
        rw [List.append_assoc, List.singleton_append, ← hdrop, List.take_append_drop]
      have hdlt : d.toNat ≤ 255 := by have := d.toNat_lt; omega
      rw [← hdec]
      unfold encodeDelta
      have hnotbad : ¬(body.length < minLen ∨ body.length > minLen + 255) := by
        rw [hbodyLen]; omega
      have hbyte : UInt8.ofNat (body.length - minLen) = d := by
        have hsub : body.length - minLen = d.toNat := by rw [hbodyLen]; omega
        rw [hsub]
        exact UInt8.ofNat_toNat
      simp only [hclLen, ne_eq, not_true_eq_false, ↓reduceIte, hnotbad, hbyte, hrecon]

/--
**Theorem (Delta Bounded-Read Property)**:
Any `DeltaSig` decoded by `decodeDelta` has PQ length strictly in `[minLen, minLen + 255]`.
-/
theorem delta_decode_bounded (input : Bytes) (minLen : Nat) (sig : DeltaSig)
    (hdec : decodeDelta input minLen = .ok sig) :
    minLen ≤ sig.pq.length ∧ sig.pq.length ≤ minLen + 255 := by
  have henc := delta_canonical input minLen sig hdec
  unfold encodeDelta at henc
  split at henc; · contradiction
  split at henc; · contradiction
  rename_i _ hrange
  omega

-- ===========================================================================
-- 2. Path-Selected Wire Encoding (`encoding_path.rs`)
-- ===========================================================================

structure PathProfile where
  fixedStatefulLen : Nat
  statelessLen : Nat
  deriving DecidableEq, Repr

def PathProfile.statefulLen (p : PathProfile) (leafCount : UInt32) : Nat :=
  p.fixedStatefulLen + leafCount.toNat * authPathNodeLen

inductive PathBody where
  | stateful (leafCount : UInt32) (signature : Bytes)
  | stateless (signature : Bytes)
  deriving DecidableEq, Repr

structure PathSelectedSig where
  classical : Bytes
  body : PathBody
  deriving DecidableEq, Repr

def encodePathSelected (sig : PathSelectedSig) (profile : PathProfile) : Except CoreError Bytes :=
  if sig.classical.length ≠ classicalSigLen then
    .error (.badLength classicalSigLen sig.classical.length)
  else
    match sig.body with
    | .stateful leafCount bodySig =>
      if leafCount.toNat < 1 then
        .error (.leafCountOutOfRange leafCount 0xFFFFFFFF)
      else if bodySig.length ≠ profile.statefulLen leafCount then
        .error (.badLength (profile.statefulLen leafCount) bodySig.length)
      else
        .ok (sig.classical ++ [selectorStateful] ++ u32ToBeBytes leafCount ++ bodySig)
    | .stateless bodySig =>
      if bodySig.length ≠ profile.statelessLen then
        .error (.badLength profile.statelessLen bodySig.length)
      else
        .ok (sig.classical ++ [selectorStateless] ++ bodySig)

def decodePathSelected (input : Bytes) (trustedMaxSignatures : UInt32) (profile : PathProfile) :
    Except CoreError PathSelectedSig :=
  let headerLen := classicalSigLen + selectorFieldLen
  if input.length < headerLen then
    .error (.badLength headerLen input.length)
  else
    match input.drop classicalSigLen with
    | [] => .error (.badLength headerLen input.length)
    | selector :: rest =>
      let classical := input.take classicalSigLen
      if selector = selectorStateful then
        if rest.length < leafCountFieldLen then
          .error (.badLength leafCountFieldLen rest.length)
        else
          match u32FromBeBytes (rest.take leafCountFieldLen) with
          | none => .error (.badLength leafCountFieldLen rest.length)
          | some leafCount =>
            if leafCount.toNat < 1 ∨ leafCount.toNat > trustedMaxSignatures.toNat then
              .error (.leafCountOutOfRange leafCount trustedMaxSignatures)
            else
              let sigLen := profile.statefulLen leafCount
              let body := rest.drop leafCountFieldLen
              if body.length < sigLen then
                .error (.badLength sigLen body.length)
              else if body.length > sigLen then
                .error (.trailingBytes (headerLen + leafCountFieldLen + sigLen) input.length)
              else
                .ok { classical := classical, body := .stateful leafCount body }
      else if selector = selectorStateless then
        if rest.length < profile.statelessLen then
          .error (.badLength profile.statelessLen rest.length)
        else if rest.length > profile.statelessLen then
          .error (.trailingBytes (headerLen + profile.statelessLen) input.length)
        else
          .ok { classical := classical, body := .stateless rest }
      else
        .error (.badPathSelector selector)

/--
**Theorem (Path-Selected Stateful Round-Trip)**:
Encoding a valid stateful signature with `1 ≤ leafCount ≤ maxSignatures` and
decoding it under `maxSignatures` recovers the exact signature.
-/
theorem path_selected_stateful_roundtrip
    (classical bodySig wire : Bytes) (leafCount maxSig : UInt32) (profile : PathProfile)
    (hbound : leafCount.toNat ≤ maxSig.toNat)
    (henc : encodePathSelected { classical := classical, body := .stateful leafCount bodySig } profile = .ok wire) :
    decodePathSelected wire maxSig profile =
      .ok { classical := classical, body := .stateful leafCount bodySig } := by
  unfold encodePathSelected at henc
  dsimp only at henc
  split at henc; · contradiction
  split at henc; · contradiction
  split at henc; · contradiction
  rename_i hcl hlc hbl
  have hcl' : classical.length = classicalSigLen := Classical.not_not.mp hcl
  have hbl' : bodySig.length = profile.statefulLen leafCount := Classical.not_not.mp hbl
  simp only [Except.ok.injEq] at henc
  subst henc
  unfold decodePathSelected
  have hlenTotal : (classical ++ [selectorStateful] ++ u32ToBeBytes leafCount ++ bodySig).length =
      classicalSigLen + selectorFieldLen + leafCountFieldLen + bodySig.length := by
    simp only [List.length_append, List.length_singleton, hcl', selectorFieldLen,
      leafCountFieldLen, u32ToBeBytes_length]
  have hnotshort1 : ¬((classical ++ [selectorStateful] ++ u32ToBeBytes leafCount ++ bodySig).length <
      classicalSigLen + selectorFieldLen) := by rw [hlenTotal]; omega
  have htakeC : (classical ++ [selectorStateful] ++ u32ToBeBytes leafCount ++ bodySig).take classicalSigLen = classical := by
    simp only [List.append_assoc]
    exact List.take_left' hcl'
  have hdrop : (classical ++ [selectorStateful] ++ u32ToBeBytes leafCount ++ bodySig).drop classicalSigLen =
      selectorStateful :: (u32ToBeBytes leafCount ++ bodySig) := by
    simp only [List.append_assoc, List.drop_left' hcl', List.cons_append, List.nil_append]
  have hnotshort2 : ¬((u32ToBeBytes leafCount ++ bodySig).length < leafCountFieldLen) := by
    simp only [List.length_append, u32ToBeBytes_length, leafCountFieldLen]
    omega
  have htakeL : (u32ToBeBytes leafCount ++ bodySig).take leafCountFieldLen = u32ToBeBytes leafCount := by
    exact List.take_left' (by simp [u32ToBeBytes_length, leafCountFieldLen])
  have hdropL : (u32ToBeBytes leafCount ++ bodySig).drop leafCountFieldLen = bodySig := by
    exact List.drop_left' (by simp [u32ToBeBytes_length, leafCountFieldLen])
  have hnotoor : ¬(leafCount.toNat < 1 ∨ leafCount.toNat > maxSig.toNat) := by omega
  simp only [hnotshort1, ↓reduceIte, hdrop, hnotshort2, htakeL, u32_be_roundtrip,
    hnotoor, hdropL, hbl', Nat.lt_irrefl, htakeC]

/--
**Theorem (Path-Selected Stateless Round-Trip)**:
Encoding a valid stateless signature and decoding it recovers the exact signature.
-/
theorem path_selected_stateless_roundtrip
    (classical bodySig wire : Bytes) (maxSig : UInt32) (profile : PathProfile)
    (henc : encodePathSelected { classical := classical, body := .stateless bodySig } profile = .ok wire) :
    decodePathSelected wire maxSig profile =
      .ok { classical := classical, body := .stateless bodySig } := by
  unfold encodePathSelected at henc
  dsimp only at henc
  split at henc; · contradiction
  split at henc; · contradiction
  rename_i hcl hbl
  have hcl' : classical.length = classicalSigLen := Classical.not_not.mp hcl
  have hbl' : bodySig.length = profile.statelessLen := Classical.not_not.mp hbl
  simp only [Except.ok.injEq] at henc
  subst henc
  unfold decodePathSelected
  have hnotshort : ¬((classical ++ [selectorStateless] ++ bodySig).length <
      classicalSigLen + selectorFieldLen) := by
    simp only [List.length_append, List.length_singleton, hcl', selectorFieldLen]
    omega
  have htakeC : (classical ++ [selectorStateless] ++ bodySig).take classicalSigLen = classical := by
    rw [List.append_assoc]; exact List.take_left' hcl'
  have hdrop : (classical ++ [selectorStateless] ++ bodySig).drop classicalSigLen =
      selectorStateless :: bodySig := by
    rw [List.append_assoc, List.drop_left' hcl', List.singleton_append]
  have hne : selectorStateless ≠ selectorStateful := by decide
  simp only [hnotshort, ↓reduceIte, hdrop, hne, hbl', Nat.lt_irrefl, htakeC]

/--
**Theorem (Path-Selected Canonicality / Non-Malleability)**:
Any wire byte sequence accepted by `decodePathSelected` re-encodes to the exact
same wire byte sequence bit-for-bit.
-/
theorem path_selected_canonical
    (input : Bytes) (maxSig : UInt32) (profile : PathProfile) (sig : PathSelectedSig)
    (hdec : decodePathSelected input maxSig profile = .ok sig) :
    encodePathSelected sig profile = .ok input := by
  unfold decodePathSelected at hdec
  by_cases hshort : input.length < classicalSigLen + selectorFieldLen
  · simp [hshort] at hdec
  · simp only [hshort, ↓reduceIte] at hdec
    cases hdrop : input.drop classicalSigLen with
    | nil => simp [hdrop] at hdec
    | cons sel rest =>
      simp only [hdrop] at hdec
      have hclLen : (input.take classicalSigLen).length = classicalSigLen := by
        rw [List.length_take]; unfold classicalSigLen selectorFieldLen at hshort; unfold classicalSigLen; omega
      by_cases hsel1 : sel = selectorStateful
      · subst hsel1
        simp only [↓reduceIte] at hdec
        by_cases hshort2 : rest.length < leafCountFieldLen
        · simp [hshort2] at hdec
        · simp only [hshort2, ↓reduceIte] at hdec
          cases hu32 : u32FromBeBytes (rest.take leafCountFieldLen) with
          | none => simp [hu32] at hdec
          | some lc =>
            simp only [hu32] at hdec
            split at hdec; · contradiction
            split at hdec; · contradiction
            split at hdec; · contradiction
            rename_i hoor hlt hgt
            simp only [Except.ok.injEq] at hdec
            have hbodyLen : (rest.drop leafCountFieldLen).length = profile.statefulLen lc := by omega
            have hlcge : ¬(lc.toNat < 1) := by omega
            have hu32bytes : u32ToBeBytes lc = rest.take leafCountFieldLen :=
              u32_be_from_roundtrip _ lc hu32
            have hrecon : input.take classicalSigLen ++ [selectorStateful] ++ u32ToBeBytes lc ++
                rest.drop leafCountFieldLen = input := by
              rw [hu32bytes, List.append_assoc (input.take classicalSigLen ++ [selectorStateful]),
                List.take_append_drop, List.append_assoc, List.singleton_append, ← hdrop,
                List.take_append_drop]
            rw [← hdec]
            unfold encodePathSelected
            simp only [hclLen, ne_eq, not_true_eq_false, ↓reduceIte, hlcge, hbodyLen, hrecon]
      · simp only [hsel1, ↓reduceIte] at hdec
        by_cases hsel2 : sel = selectorStateless
        · subst hsel2
          simp only [↓reduceIte] at hdec
          split at hdec; · contradiction
          split at hdec; · contradiction
          rename_i hlt hgt
          simp only [Except.ok.injEq] at hdec
          have hrestLen : rest.length = profile.statelessLen := by omega
          have hrecon : input.take classicalSigLen ++ [selectorStateless] ++ rest = input := by
            rw [List.append_assoc, List.singleton_append, ← hdrop, List.take_append_drop]
          rw [← hdec]
          unfold encodePathSelected
          simp only [hclLen, ne_eq, not_true_eq_false, ↓reduceIte, hrestLen, hrecon]
        · simp [hsel2] at hdec

/--
**Theorem (Path-Selected Decode-Order DoS Bound)**:
For any input carrying `PathSelector = 0x01` whose declared `LeafCount` is `0`
or strictly greater than `trustedMaxSignatures`, `decodePathSelected` returns
`.error (.leafCountOutOfRange leafCount trustedMaxSignatures)` regardless of
trailing payload bytes.
-/
theorem path_selected_rejects_out_of_range_leaf_before_body
    (classical rest : Bytes) (leafCount maxSig : UInt32) (profile : PathProfile)
    (hcl : classical.length = classicalSigLen)
    (hoor : leafCount.toNat < 1 ∨ leafCount.toNat > maxSig.toNat) :
    decodePathSelected (classical ++ [selectorStateful] ++ u32ToBeBytes leafCount ++ rest) maxSig profile =
      .error (.leafCountOutOfRange leafCount maxSig) := by
  unfold decodePathSelected
  have hnotshort1 : ¬((classical ++ [selectorStateful] ++ u32ToBeBytes leafCount ++ rest).length <
      classicalSigLen + selectorFieldLen) := by
    simp only [List.length_append, List.length_singleton, hcl, selectorFieldLen, u32ToBeBytes_length]
    omega
  have hdrop : (classical ++ [selectorStateful] ++ u32ToBeBytes leafCount ++ rest).drop classicalSigLen =
      selectorStateful :: (u32ToBeBytes leafCount ++ rest) := by
    simp only [List.append_assoc, List.drop_left' hcl, List.cons_append, List.nil_append]
  have hnotshort2 : ¬((u32ToBeBytes leafCount ++ rest).length < leafCountFieldLen) := by
    simp only [List.length_append, u32ToBeBytes_length, leafCountFieldLen]
    omega
  have htakeL : (u32ToBeBytes leafCount ++ rest).take leafCountFieldLen = u32ToBeBytes leafCount := by
    exact List.take_left' (by simp [u32ToBeBytes_length, leafCountFieldLen])
  simp only [hnotshort1, ↓reduceIte, hdrop, hnotshort2, htakeL, u32_be_roundtrip, hoor]

/--
**Theorem (Path-Selected Unknown Selector Rejection)**:
Any selector byte other than `0x01` or `0x02` is rejected with `BadPathSelector`.
-/
theorem path_selected_rejects_unknown_selector
    (classical rest : Bytes) (sel : UInt8) (maxSig : UInt32) (profile : PathProfile)
    (hcl : classical.length = classicalSigLen)
    (hne1 : sel ≠ selectorStateful) (hne2 : sel ≠ selectorStateless) :
    decodePathSelected (classical ++ [sel] ++ rest) maxSig profile =
      .error (.badPathSelector sel) := by
  unfold decodePathSelected
  have hnotshort : ¬((classical ++ [sel] ++ rest).length < classicalSigLen + selectorFieldLen) := by
    simp only [List.length_append, List.length_singleton, hcl, selectorFieldLen]
    omega
  have hdrop : (classical ++ [sel] ++ rest).drop classicalSigLen = sel :: rest := by
    rw [List.append_assoc, List.drop_left' hcl, List.singleton_append]
  simp only [hnotshort, ↓reduceIte, hdrop, hne1, hne2]

end PQHybridSign.Encoding
