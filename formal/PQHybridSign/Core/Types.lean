-- SPDX-License-Identifier: AGPL-3.0-or-later

/-!
# Core Types and Constants for `pqhybridsign`

This module defines the foundational data types, error taxonomy, constant-time
`Choice` algebra, suite identifiers, SHRINCS profile geometries, and integer
encoding helpers shared across the formal specification.
-/

namespace PQHybridSign

/-- Canonical byte sequence representation used in specifications and proofs. -/
abbrev Bytes := List UInt8

/-- Convert an ASCII string literal into its exact byte list (kernel-reducible). -/
def asciiBytes (s : String) : Bytes :=
  s.toList.map fun c => UInt8.ofNat c.toNat

/-- Convert a `List UInt8` to a lowercase hexadecimal string. -/
def toHex (bs : Bytes) : String :=
  let hexDigit (n : UInt8) : Char :=
    if n < 10 then Char.ofNat (48 + n.toNat) else Char.ofNat (87 + n.toNat)
  String.ofList <| bs.flatMap fun b =>
    [hexDigit (b >>> (4 : UInt8)), hexDigit (b &&& (0x0f : UInt8))]

/-- Parse a single hexadecimal character into its 4-bit nibble. -/
def fromHexChar (c : Char) : Option UInt8 :=
  let n := c.toNat
  if 48 ≤ n ∧ n ≤ 57 then some (UInt8.ofNat (n - 48))
  else if 97 ≤ n ∧ n ≤ 102 then some (UInt8.ofNat (n - 87))
  else if 65 ≤ n ∧ n ≤ 70 then some (UInt8.ofNat (n - 55))
  else none

/-- Parse an even-length hexadecimal string into bytes. -/
def fromHex (s : String) : Option Bytes :=
  let rec go : List Char → Option Bytes
    | [] => some []
    | a :: b :: rest => do
      let hi ← fromHexChar a
      let lo ← fromHexChar b
      let tail ← go rest
      pure (((hi <<< 4) ||| lo) :: tail)
    | [_] => none
  go s.toList

/-- Encode a `UInt32` in big-endian (4 bytes). -/
def u32ToBeBytes (n : UInt32) : Bytes :=
  [ UInt8.ofNat (n.toNat / 16777216)
  , UInt8.ofNat (n.toNat / 65536)
  , UInt8.ofNat (n.toNat / 256)
  , UInt8.ofNat n.toNat ]

/-- Decode 4 big-endian bytes into a `UInt32`. -/
def u32FromBeBytes : Bytes → Option UInt32
  | [b0, b1, b2, b3] =>
      some (UInt32.ofNat (b0.toNat * 16777216 + b1.toNat * 65536 + b2.toNat * 256 + b3.toNat))
  | _ => none

/-- Encode a `UInt64` in big-endian (8 bytes). -/
def u64ToBeBytes (n : UInt64) : Bytes :=
  [ UInt8.ofNat (n.toNat / 72057594037927936)
  , UInt8.ofNat (n.toNat / 281474976710656)
  , UInt8.ofNat (n.toNat / 1099511627776)
  , UInt8.ofNat (n.toNat / 4294967296)
  , UInt8.ofNat (n.toNat / 16777216)
  , UInt8.ofNat (n.toNat / 65536)
  , UInt8.ofNat (n.toNat / 256)
  , UInt8.ofNat n.toNat ]

/-- Encode a `Nat` as 8-byte big-endian `u64` (matching `(len as u64).to_be_bytes()`). -/
def natToU64Be (n : Nat) : Bytes :=
  u64ToBeBytes (UInt64.ofNat n)

/-- Encode a `UInt16` in little-endian (2 bytes). -/
def u16ToLeBytes (n : UInt16) : Bytes :=
  [ UInt8.ofNat n.toNat
  , UInt8.ofNat (n.toNat / 256) ]

/-- Encode a `UInt32` in little-endian (4 bytes). -/
def u32ToLeBytes (n : UInt32) : Bytes :=
  [ UInt8.ofNat n.toNat
  , UInt8.ofNat (n.toNat / 256)
  , UInt8.ofNat (n.toNat / 65536)
  , UInt8.ofNat (n.toNat / 16777216) ]

/-- Encode a `UInt64` in little-endian (8 bytes). -/
def u64ToLeBytes (n : UInt64) : Bytes :=
  [ UInt8.ofNat n.toNat
  , UInt8.ofNat (n.toNat / 256)
  , UInt8.ofNat (n.toNat / 65536)
  , UInt8.ofNat (n.toNat / 16777216)
  , UInt8.ofNat (n.toNat / 4294967296)
  , UInt8.ofNat (n.toNat / 1099511627776)
  , UInt8.ofNat (n.toNat / 281474976710656)
  , UInt8.ofNat (n.toNat / 72057594037927936) ]

theorem u32ToBeBytes_length (n : UInt32) : (u32ToBeBytes n).length = 4 := rfl

theorem u64ToBeBytes_length (n : UInt64) : (u64ToBeBytes n).length = 8 := rfl

theorem natToU64Be_length (n : Nat) : (natToU64Be n).length = 8 := rfl

private theorem uint8_ofNat_toNat_mod (n : Nat) : (UInt8.ofNat n).toNat = n % 256 := by
  show (BitVec.ofNat 8 n).toNat = n % 256
  rw [BitVec.toNat_ofNat]

theorem uint8_toNat_ofNat_lt {n : Nat} (h : n < 256) : (UInt8.ofNat n).toNat = n := by
  rw [uint8_ofNat_toNat_mod, Nat.mod_eq_of_lt h]

theorem u32_be_roundtrip (n : UInt32) : u32FromBeBytes (u32ToBeBytes n) = some n := by
  simp only [u32ToBeBytes, u32FromBeBytes, Option.some.injEq]
  cases n with
  | ofBitVec bv =>
    unfold UInt32.ofNat
    congr 1
    apply BitVec.eq_of_toNat_eq
    show (BitVec.ofNat 32 _).toNat = bv.toNat
    rw [BitVec.toNat_ofNat]
    simp only [uint8_ofNat_toNat_mod]
    have hlt : bv.toNat < 4294967296 := bv.isLt
    change (bv.toNat / 16777216 % 256 * 16777216 + bv.toNat / 65536 % 256 * 65536 +
            bv.toNat / 256 % 256 * 256 + bv.toNat % 256) % 2 ^ 32 = bv.toNat
    omega

theorem u32_be_from_roundtrip (bs : Bytes) (n : UInt32) (h : u32FromBeBytes bs = some n) :
    u32ToBeBytes n = bs := by
  match bs with
  | [b0, b1, b2, b3] =>
    simp only [u32FromBeBytes, Option.some.injEq] at h
    subst h
    have hb0 := b0.toNat_lt
    have hb1 := b1.toNat_lt
    have hb2 := b2.toNat_lt
    have hb3 := b3.toNat_lt
    have hval : (UInt32.ofNat (b0.toNat * 16777216 + b1.toNat * 65536 + b2.toNat * 256 + b3.toNat)).toNat =
        b0.toNat * 16777216 + b1.toNat * 65536 + b2.toNat * 256 + b3.toNat := by
      show (BitVec.ofNat 32 _).toNat = _
      rw [BitVec.toNat_ofNat]
      exact Nat.mod_eq_of_lt (by omega)
    simp only [u32ToBeBytes, hval, List.cons.injEq, and_true]
    have mkEq : ∀ (k : Nat) (b : UInt8), k % 256 = b.toNat → UInt8.ofNat k = b := by
      intro k b hk
      cases b with
      | ofBitVec bv =>
        unfold UInt8.ofNat
        congr 1
        apply BitVec.eq_of_toNat_eq
        show (BitVec.ofNat 8 k).toNat = bv.toNat
        rw [BitVec.toNat_ofNat]
        exact hk
    refine ⟨mkEq _ _ (by omega), mkEq _ _ (by omega), mkEq _ _ (by omega), mkEq _ _ (by omega)⟩
  | [] | [_] | [_, _] | [_, _, _] | _ :: _ :: _ :: _ :: _ :: _ =>
    simp [u32FromBeBytes] at h

theorem u32ToBeBytes_injective {a b : UInt32} (h : u32ToBeBytes a = u32ToBeBytes b) : a = b := by
  have h' : u32FromBeBytes (u32ToBeBytes a) = u32FromBeBytes (u32ToBeBytes b) := by rw [h]
  rw [u32_be_roundtrip, u32_be_roundtrip] at h'
  exact Option.some.inj h'

theorem u64ToBeBytes_injective {a b : UInt64} (h : u64ToBeBytes a = u64ToBeBytes b) : a = b := by
  simp only [u64ToBeBytes, List.cons.injEq, and_true] at h
  rcases h with ⟨h0, h1, h2, h3, h4, h5, h6, h7⟩
  have c0 := congrArg UInt8.toNat h0
  have c1 := congrArg UInt8.toNat h1
  have c2 := congrArg UInt8.toNat h2
  have c3 := congrArg UInt8.toNat h3
  have c4 := congrArg UInt8.toNat h4
  have c5 := congrArg UInt8.toNat h5
  have c6 := congrArg UInt8.toNat h6
  have c7 := congrArg UInt8.toNat h7
  simp only [uint8_ofNat_toNat_mod] at c0 c1 c2 c3 c4 c5 c6 c7
  have ha : a.toNat < 18446744073709551616 := a.toNat_lt
  have hb : b.toNat < 18446744073709551616 := b.toNat_lt
  have hnat : a.toNat = b.toNat := by omega
  cases a with
  | ofBitVec bva =>
    cases b with
    | ofBitVec bvb =>
      congr 1
      exact BitVec.eq_of_toNat_eq hnat

/--
Constant-time boolean abstraction matching `subtle::Choice`.
Bitwise conjunction (`Choice.and`) models non-short-circuiting evaluation
of both classical and post-quantum verifiers.
-/
structure Choice where
  val : Bool
  deriving DecidableEq, Repr

namespace Choice

def mkFalse : Choice := ⟨false⟩
def mkTrue : Choice := ⟨true⟩
def and (a b : Choice) : Choice := ⟨a.val && b.val⟩
def toBool (c : Choice) : Bool := c.val

theorem and_comm (a b : Choice) : Choice.and a b = Choice.and b a := by
  cases a; cases b; simp [Choice.and, Bool.and_comm]

theorem and_true_iff (a b : Choice) :
    (Choice.and a b).toBool = true ↔ a.toBool = true ∧ b.toBool = true := by
  cases a; cases b; simp [Choice.and, Choice.toBool]

end Choice

/--
Core library error taxonomy matching `crates/pqhybridsign/src/error.rs`.
-/
inductive CoreError where
  | badLength (expected actual : Nat)
  | contextTooLong
  | transcriptTooLong
  | outputBufferTooSmall (needed actual : Nat)
  | badPathSelector (selector : UInt8)
  | leafCountOutOfRange (leafCount maxSignatures : UInt32)
  | trailingBytes (expected actual : Nat)
  | componentFailure
  | entropyFailure
  | invalidProof
  | badRotationKind (kind : UInt8)
  | deltaLengthOutOfRange (actualLen minLen : Nat)
  | statelessBudgetExhausted
  | budgetStoreFailed
  | invalidMnemonic
  | invalidDerivationPath
  | hdIndexOutOfRange (index : UInt32)
  deriving DecidableEq, Repr

/--
Stateful signing error taxonomy matching `crates/pqhybridsign/src/stateful.rs`.
-/
inductive StatefulSignError where
  | leavesExhausted
  | grindAbort
  | journalFailed
  | countersDiverged
  | journalKeyMismatch
  | statelessBudgetExhausted
  | budgetStoreFailed
  | transcriptTooLong
  | signingFailed
  deriving DecidableEq, Repr

/--
The four mutually exclusive SHRINCS compile-time profiles.
Matches `crates/pqhybridsign/Cargo.toml` and `crates/pqhybridsign/src/shrincs/scheme.rs`.
-/
inductive ShrincsProfile where
  | p256s
  | p256sSha2
  | p128sQ18
  | p128sQ20
  deriving DecidableEq, Repr

namespace ShrincsProfile

def name : ShrincsProfile → String
  | .p256s     => "shrincs-256s"
  | .p256sSha2 => "shrincs-256s-sha2"
  | .p128sQ18  => "shrincs-128s-q18"
  | .p128sQ20  => "shrincs-128s-q20"

/-- Specification section 21: `2^18` under `profile-128s-q18`, `2^20` otherwise. -/
def statelessBudget : ShrincsProfile → UInt64
  | .p128sQ18 => (1 : UInt64) <<< 18
  | _         => (1 : UInt64) <<< 20

/-- Maximum one-time leaf capacity (`MAX_STATEFUL_SIGNATURES_LIMIT`). -/
def leafCapacityLimit : UInt32 := 4096

theorem statelessBudget_pos (p : ShrincsProfile) : p.statelessBudget > 0 := by
  cases p <;> decide

theorem statelessBudget_q18 : ShrincsProfile.p128sQ18.statelessBudget = 262144 := rfl
theorem statelessBudget_256s : ShrincsProfile.p256s.statelessBudget = 1048576 := rfl

end ShrincsProfile

/-- The six hybrid suites shipped in the workspace. -/
inductive SuiteId where
  | edMl44
  | edFn512
  | srMl44
  | srFn512
  | edSh
  | srSh
  deriving DecidableEq, Repr

namespace SuiteId

def all : List SuiteId := [.edMl44, .edFn512, .srMl44, .srFn512, .edSh, .srSh]

/-- Stable ABI numeric code (`Suite::code`). -/
def abiCode : SuiteId → UInt8
  | .edMl44  => 1
  | .edFn512 => 2
  | .srMl44  => 3
  | .srFn512 => 4
  | .edSh    => 5
  | .srSh    => 6

/-- Stable ABI string name (`Suite::name`). -/
def abiName : SuiteId → String
  | .edMl44  => "ED-ML-44"
  | .edFn512 => "ED-FN-512"
  | .srMl44  => "SR-ML-44"
  | .srFn512 => "SR-FN-512"
  | .edSh    => "ED-SH"
  | .srSh    => "SR-SH"

def isStateful : SuiteId → Bool
  | .edSh | .srSh => true
  | _             => false

def isDelta : SuiteId → Bool
  | .edFn512 | .srFn512 => true
  | _                   => false

/-- Canonical NUL-terminated suite label under the given SHRINCS profile. -/
def label (p : ShrincsProfile) : SuiteId → Bytes
  | .edMl44  => asciiBytes "hybrid-ed25519-mldsa44-v1" ++ [0]
  | .edFn512 => asciiBytes "hybrid-ed25519-falcon512-v1" ++ [0]
  | .srMl44  => asciiBytes "hybrid-sr25519-mldsa44-v1" ++ [0]
  | .srFn512 => asciiBytes "hybrid-sr25519-falcon512-v1" ++ [0]
  | .edSh    => asciiBytes ("hybrid-ed25519-" ++ p.name ++ "-v1") ++ [0]
  | .srSh    => asciiBytes ("hybrid-sr25519-" ++ p.name ++ "-v1") ++ [0]

/-- Canonical NUL-terminated rotation domain label for stateful suites. -/
def rotateLabel (p : ShrincsProfile) : SuiteId → Option Bytes
  | .edSh => some (asciiBytes ("hybrid-ed25519-" ++ p.name ++ "-rotate-v1") ++ [0])
  | .srSh => some (asciiBytes ("hybrid-sr25519-" ++ p.name ++ "-rotate-v1") ++ [0])
  | _     => none

/-- QUIP HD v1 provisional algorithm level (`mnemonic::HybridSuite::pq_algorithm`). -/
def quipHdAlgorithm : SuiteId → Option UInt32
  | .edMl44  => some 0x102
  | .edFn512 => some 0x202
  | .srMl44  => some 0x302
  | .srFn512 => some 0x402
  | .edSh    => none
  | .srSh    => none

theorem abiCode_injective : Function.Injective abiCode := by
  intro a b h
  cases a <;> cases b <;> first | rfl | contradiction

theorem abiName_injective : Function.Injective abiName := by
  intro a b h
  cases a <;> cases b <;> first | rfl | contradiction

theorem quipHdAlgorithm_injective_on_stateless {a b : SuiteId} {x : UInt32}
    (ha : a.quipHdAlgorithm = some x) (hb : b.quipHdAlgorithm = some x) : a = b := by
  cases a <;> cases b <;> simp [quipHdAlgorithm] at ha hb <;> subst_vars <;>
    first | rfl | exact absurd hb (by decide)

end SuiteId

end PQHybridSign
