-- SPDX-License-Identifier: AGPL-3.0-or-later
import PQHybridSign.Core.Types
import PQHybridSign.Core.Encoding
import PQHybridSign.Core.Component
import PQHybridSign.Core.Vrf

/-!
# Cross-Language Bindings Specification (`pqhybridsign-abi`, `-cffi`, `-py`, `-wasm`)

Formalizes the shared ABI contract and language-binding safety invariants:
1. **Stable Suite Codes & Names (`pqhybridsign-abi/src/suite.rs`)**:
   - Bijections `SuiteId ↔ u8 (1..=6)` and `SuiteId ↔ String ("ED-ML-44".."SR-SH")`.
   - Entry-point family separation: stateless entry points refuse stateful suites (`WrongEntryPointForSuite = 16`), and stateful entry points refuse stateless suites.
2. **Stable Error Code Vocabulary (`pqhybridsign-abi/src/error.rs` & `pqhybridsign-cffi/src/error.rs`)**:
   - Codes `1..=25` with retired code `4` permanently unassigned.
   - CFFI boundary codes `100` (`NULL_POINTER`), `101` (`PANIC`), `102` (`ALIASED_BUFFERS`).
   - Exact injectivity theorem proving no two distinct error variants collide.
3. **Exact Wire-Size Tables for All 6 Suites & All 4 SHRINCS Profiles**:
   - Key lengths, signature lengths, VRF proof lengths, and exact stateful/stateless length formulas.
4. **No-Spend-On-Short-`sig_out` Pre-Flight Contract (IF-11)**:
   - Proves that checking `sig_out.length < exactRequiredSigLen` BEFORE calling `sign_stateful` / `sign_stateless` guarantees zero leaves consumed and zero stateless budget units spent when `OutputBufferTooSmall` is returned.
5. **CFFI Pointer-Overlap Guard (`ranges_overlap`, IF-10)**:
   - Exact interval-overlap predicate proving symmetry, non-empty self-overlap, and zero-length non-overlap.
-/

namespace PQHybridSign.Bindings

open PQHybridSign
open PQHybridSign.Encoding
open PQHybridSign.Component
open PQHybridSign.Vrf

-- ===========================================================================
-- 1. Stable Error Codes (`AbiError` 1..=25, retired 4; CFFI 100..=102)
-- ===========================================================================

inductive AbiErrorCode where
  | badLength
  | contextTooLong
  | outputBufferTooSmall
  -- 4 is retired (was SoftJunctionRejected)
  | badPathSelector
  | leafCountOutOfRange
  | trailingBytes
  | componentFailure
  | badRotationKind
  | deltaLengthOutOfRange
  | leavesExhausted
  | grindAbort
  | journalFailed
  | signingFailed
  | invalidSuite
  | wrongEntryPointForSuite
  | countersDiverged
  | journalKeyMismatch
  | statelessBudgetExhausted
  | budgetStoreFailed
  | invalidMnemonic
  | invalidProof
  | hdIndexOutOfRange
  | invalidDerivationPath
  | entropyFailure
  deriving DecidableEq, Repr

def AbiErrorCode.toUInt8 : AbiErrorCode → UInt8
  | .badLength                => 1
  | .contextTooLong           => 2
  | .outputBufferTooSmall     => 3
  | .badPathSelector          => 5
  | .leafCountOutOfRange      => 6
  | .trailingBytes            => 7
  | .componentFailure         => 8
  | .badRotationKind          => 9
  | .deltaLengthOutOfRange    => 10
  | .leavesExhausted          => 11
  | .grindAbort               => 12
  | .journalFailed            => 13
  | .signingFailed            => 14
  | .invalidSuite             => 15
  | .wrongEntryPointForSuite  => 16
  | .countersDiverged         => 17
  | .journalKeyMismatch       => 18
  | .statelessBudgetExhausted => 19
  | .budgetStoreFailed        => 20
  | .invalidMnemonic          => 21
  | .invalidProof             => 22
  | .hdIndexOutOfRange        => 23
  | .invalidDerivationPath    => 24
  | .entropyFailure           => 25

def allAbiErrorCodes : List AbiErrorCode := [
  .badLength, .contextTooLong, .outputBufferTooSmall,
  .badPathSelector, .leafCountOutOfRange, .trailingBytes,
  .componentFailure, .badRotationKind, .deltaLengthOutOfRange,
  .leavesExhausted, .grindAbort, .journalFailed, .signingFailed,
  .invalidSuite, .wrongEntryPointForSuite, .countersDiverged,
  .journalKeyMismatch, .statelessBudgetExhausted, .budgetStoreFailed,
  .invalidMnemonic, .invalidProof, .hdIndexOutOfRange,
  .invalidDerivationPath, .entropyFailure
]

inductive CffiErrorCode where
  | ok
  | abi (e : AbiErrorCode)
  | nullPointer
  | panicCaught
  | aliasedBuffers
  deriving DecidableEq, Repr

def CffiErrorCode.toNat : CffiErrorCode → Nat
  | .ok             => 0
  | .abi e          => e.toUInt8.toNat
  | .nullPointer    => 100
  | .panicCaught    => 101
  | .aliasedBuffers => 102

theorem abiErrorCode_injective : Function.Injective AbiErrorCode.toUInt8 := by
  intro a b h
  cases a <;> cases b <;> first | rfl | exact absurd h (by decide)

theorem abiErrorCode_4_retired :
    ∀ e : AbiErrorCode, e.toUInt8 ≠ 4 := by
  intro e
  cases e <;> decide

theorem cffiErrorCode_injective : Function.Injective CffiErrorCode.toNat := by
  intro a b h
  cases a with
  | ok =>
    cases b with
    | ok => rfl
    | abi e => cases e <;> simp [CffiErrorCode.toNat, AbiErrorCode.toUInt8] at h
    | nullPointer | panicCaught | aliasedBuffers => simp [CffiErrorCode.toNat] at h
  | abi e1 =>
    cases b with
    | ok => cases e1 <;> simp [CffiErrorCode.toNat, AbiErrorCode.toUInt8] at h
    | abi e2 =>
      have h8 : e1.toUInt8 = e2.toUInt8 := by
        cases e1 <;> cases e2 <;> simp [CffiErrorCode.toNat, AbiErrorCode.toUInt8] at h ⊢
      exact congrArg CffiErrorCode.abi (abiErrorCode_injective h8)
    | nullPointer | panicCaught | aliasedBuffers =>
      cases e1 <;> simp [CffiErrorCode.toNat, AbiErrorCode.toUInt8] at h
  | nullPointer =>
    cases b with
    | nullPointer => rfl
    | abi e => cases e <;> simp [CffiErrorCode.toNat, AbiErrorCode.toUInt8] at h
    | ok | panicCaught | aliasedBuffers => simp [CffiErrorCode.toNat] at h
  | panicCaught =>
    cases b with
    | panicCaught => rfl
    | abi e => cases e <;> simp [CffiErrorCode.toNat, AbiErrorCode.toUInt8] at h
    | ok | nullPointer | aliasedBuffers => simp [CffiErrorCode.toNat] at h
  | aliasedBuffers =>
    cases b with
    | aliasedBuffers => rfl
    | abi e => cases e <;> simp [CffiErrorCode.toNat, AbiErrorCode.toUInt8] at h
    | ok | nullPointer | panicCaught => simp [CffiErrorCode.toNat] at h

-- ===========================================================================
-- 2. Suite Lookup & Entry-Point Family Isolation
-- ===========================================================================

def suiteFromCode (code : UInt8) : Except AbiErrorCode SuiteId :=
  match code with
  | 1 => .ok .edMl44
  | 2 => .ok .edFn512
  | 3 => .ok .srMl44
  | 4 => .ok .srFn512
  | 5 => .ok .edSh
  | 6 => .ok .srSh
  | _ => .error .invalidSuite

def suiteFromName (name : String) : Except AbiErrorCode SuiteId :=
  if name = "ED-ML-44" then .ok .edMl44
  else if name = "ED-FN-512" then .ok .edFn512
  else if name = "SR-ML-44" then .ok .srMl44
  else if name = "SR-FN-512" then .ok .srFn512
  else if name = "ED-SH" then .ok .edSh
  else if name = "SR-SH" then .ok .srSh
  else .error .invalidSuite

theorem suite_code_roundtrip (s : SuiteId) : suiteFromCode s.abiCode = .ok s := by
  cases s <;> rfl

theorem suite_name_roundtrip (s : SuiteId) : suiteFromName s.abiName = .ok s := by
  cases s <;> simp [suiteFromName, SuiteId.abiName]

theorem legacy_h1_rejected : suiteFromName "H1" = .error .invalidSuite := by
  simp [suiteFromName]

inductive EntryPointKind where
  | stateless
  | stateful
  deriving DecidableEq, Repr

def checkEntryPoint (kind : EntryPointKind) (s : SuiteId) : Except AbiErrorCode Unit :=
  match kind, s.isStateful with
  | .stateless, false => .ok ()
  | .stateful, true   => .ok ()
  | _, _              => .error .wrongEntryPointForSuite

theorem stateful_suites_isolated_from_stateless_entry :
    checkEntryPoint .stateless .edSh = .error .wrongEntryPointForSuite ∧
    checkEntryPoint .stateless .srSh = .error .wrongEntryPointForSuite ∧
    checkEntryPoint .stateful .edMl44 = .error .wrongEntryPointForSuite ∧
    checkEntryPoint .stateful .edFn512 = .error .wrongEntryPointForSuite ∧
    checkEntryPoint .stateful .srMl44 = .error .wrongEntryPointForSuite ∧
    checkEntryPoint .stateful .srFn512 = .error .wrongEntryPointForSuite := by
  simp [checkEntryPoint, SuiteId.isStateful]

-- ===========================================================================
-- 3. Pinned Wire-Size Tables for All 6 Suites & SHRINCS Profiles
-- ===========================================================================

structure SuiteWireSizes where
  pkLen : Nat
  skLen : Nat
  minSigLen : Nat
  maxSigLen : Nat
  vrfProofMaxLen : Nat
  deriving DecidableEq, Repr

/-- Exact SHRINCS profile fixed-stateful and stateless signature sizes (`shrincs/scheme.rs` + `hashsigs-rs 0.2.1`). -/
def shrincsPathProfile : ShrincsProfile → PathProfile
  | .p256s     =>
    let wots := 32 + 4 + 64 * 32
    let fors := 32 + 4 + (22 - 1) * (32 + 14 * 32)
    let ht   := 8 * (32 + wots + 8 * 32)
    { fixedStatefulLen := wots, statelessLen := fors + ht }
  | .p256sSha2 =>
    let wots := 32 + 4 + 64 * 32
    let fors := 32 + 4 + (22 - 1) * (32 + 14 * 32)
    let ht   := 8 * (32 + wots + 8 * 32)
    { fixedStatefulLen := wots, statelessLen := fors + ht }
  | .p128sQ18  =>
    let wots := 32 + 4 + 32 * 32
    let fors := 32 + 4 + (6 - 1) * (32 + 24 * 32)
    let ht   := 1 * (32 + wots + 18 * 32)
    { fixedStatefulLen := wots, statelessLen := fors + ht }
  | .p128sQ20  =>
    let wots := 32 + 4 + 32 * 32
    let fors := 32 + 4 + (6 - 1) * (32 + 24 * 32)
    let ht   := 1 * (32 + wots + 18 * 32)
    { fixedStatefulLen := wots, statelessLen := fors + ht }

def suiteWireSizes (p : ShrincsProfile) : SuiteId → SuiteWireSizes
  | .edMl44 =>
    { pkLen := 32 + 1312
    , skLen := 64 + 2560
    , minSigLen := 64 + 2420
    , maxSigLen := 64 + 2420
    , vrfProofMaxLen := preOutputLen + ed25519VrfProofLen + 2420 }
  | .edFn512 =>
    { pkLen := 32 + 897
    , skLen := 64 + 1345
    , minSigLen := 64 + 1 + 600
    , maxSigLen := 64 + 1 + 666
    , vrfProofMaxLen := preOutputLen + ed25519VrfProofLen + 1 + 666 }
  | .srMl44 =>
    { pkLen := 32 + 1312
    , skLen := 64 + 2560
    , minSigLen := 64 + 2420
    , maxSigLen := 64 + 2420
    , vrfProofMaxLen := preOutputLen + sr25519VrfProofLen + 2420 }
  | .srFn512 =>
    { pkLen := 32 + 897
    , skLen := 64 + 1345
    , minSigLen := 64 + 1 + 600
    , maxSigLen := 64 + 1 + 666
    , vrfProofMaxLen := preOutputLen + sr25519VrfProofLen + 1 + 666 }
  | .edSh =>
    let prof := shrincsPathProfile p
    let maxState := classicalSigLen + selectorFieldLen + leafCountFieldLen +
                    prof.statefulLen ShrincsProfile.leafCapacityLimit
    let statel := classicalSigLen + selectorFieldLen + prof.statelessLen
    { pkLen := 32 + shrincsBundleLen
    , skLen := 64 + shrincsExportedSkLen + leafCountFieldLen + shrincsBundleLen
    , minSigLen := classicalSigLen + selectorFieldLen + leafCountFieldLen + prof.statefulLen 1
    , maxSigLen := max maxState statel
    , vrfProofMaxLen := preOutputLen + ed25519VrfProofLen + prof.statelessLen }
  | .srSh =>
    let prof := shrincsPathProfile p
    let maxState := classicalSigLen + selectorFieldLen + leafCountFieldLen +
                    prof.statefulLen ShrincsProfile.leafCapacityLimit
    let statel := classicalSigLen + selectorFieldLen + prof.statelessLen
    { pkLen := 32 + shrincsBundleLen
    , skLen := 64 + shrincsExportedSkLen + leafCountFieldLen + shrincsBundleLen
    , minSigLen := classicalSigLen + selectorFieldLen + leafCountFieldLen + prof.statefulLen 1
    , maxSigLen := max maxState statel
    , vrfProofMaxLen := preOutputLen + sr25519VrfProofLen + prof.statelessLen }

theorem stateless_suite_exact_wire_sizes :
    (suiteWireSizes .p256s .edMl44).pkLen = 1344 ∧
    (suiteWireSizes .p256s .edMl44).skLen = 2624 ∧
    (suiteWireSizes .p256s .edMl44).maxSigLen = 2484 ∧
    (suiteWireSizes .p256s .edFn512).pkLen = 929 ∧
    (suiteWireSizes .p256s .edFn512).skLen = 1409 ∧
    (suiteWireSizes .p256s .edFn512).maxSigLen = 731 ∧
    (suiteWireSizes .p256s .edSh).pkLen = 196 ∧
    (suiteWireSizes .p256s .edSh).skLen = 496 := by
  decide

-- ===========================================================================
-- 4. Pre-Flight `sig_out` Sizing Guard (IF-11)
-- ===========================================================================

/-- Exact required `sig_out` length for a stateful signature at `nextLeaf` (0-based). -/
def exactStatefulSigLen (fixedStatefulLen : Nat) (nextLeaf : Nat) : Nat :=
  classicalSigLen + selectorFieldLen + leafCountFieldLen + fixedStatefulLen +
  authPathNodeLen * (nextLeaf + 1)

/-- Exact required `sig_out` length for a stateless signature. -/
def exactStatelessSigLen (statelessLen : Nat) : Nat :=
  classicalSigLen + selectorFieldLen + statelessLen

/--
Whether an ABI signing error occurs AFTER a leaf or stateless budget unit has
already been durably committed (`grindAbort` and post-commit `signingFailed`),
matching `Stateful.lean:signAfterCommit_consumes_leaf_on_sign_failure` and
`pqhybridsign-abi/src/stateful_suites.rs`.
-/
def AbiErrorCode.isPostCommitSpend : AbiErrorCode → Bool
  | .grindAbort    => true
  | .signingFailed => true
  | _              => false

/--
Pre-flight ABI guard (IF-11): verifies `sigOutCap ≥ needed` BEFORE spending a leaf
or stateless budget unit. Returns `(result, unitsSpent)`.
- If `sigOutCap < needed`: returns `(.error .outputBufferTooSmall, 0)` (zero spend).
- Once preflight passes, `.ok` spends 1 unit; post-commit errors (`.grindAbort`,
  `.signingFailed`) faithfully preserve the 1 spent unit; pre-commit errors spend 0.
-/
def abiSignPreflight (sigOutCap needed : Nat) (spendAndSign : Except AbiErrorCode Bytes) :
    Except AbiErrorCode Bytes × Nat :=
  if sigOutCap < needed then
    (.error .outputBufferTooSmall, 0)
  else
    match spendAndSign with
    | .ok sig => (.ok sig, 1)
    | .error e => (.error e, if e.isPostCommitSpend then 1 else 0)

/-- Stateful ABI sign preflight wired directly to `exactStatefulSigLen` (`stateful_suites.rs:218`). -/
def abiStatefulSignPreflight (prof : PathProfile) (nextLeaf sigOutCap : Nat)
    (spendAndSign : Except AbiErrorCode Bytes) : Except AbiErrorCode Bytes × Nat :=
  abiSignPreflight sigOutCap (exactStatefulSigLen prof.fixedStatefulLen nextLeaf) spendAndSign

/-- Stateless ABI sign preflight wired directly to `exactStatelessSigLen` (`stateful_suites.rs:426`). -/
def abiStatelessSignPreflight (prof : PathProfile) (sigOutCap : Nat)
    (spendAndSign : Except AbiErrorCode Bytes) : Except AbiErrorCode Bytes × Nat :=
  abiSignPreflight sigOutCap (exactStatelessSigLen prof.statelessLen) spendAndSign

/--
**Theorem (IF-11 Zero-Spend on Short `sig_out`)**:
Whenever `sigOutCap < needed`, `abiSignPreflight` fails with `OutputBufferTooSmall`
and spends ZERO one-time leaves / ZERO FORS-C stateless budget units.
-/
theorem abiSignPreflight_spends_nothing_when_short
    (sigOutCap needed : Nat) (spendAndSign : Except AbiErrorCode Bytes)
    (hshort : sigOutCap < needed) :
    abiSignPreflight sigOutCap needed spendAndSign = (.error .outputBufferTooSmall, 0) := by
  unfold abiSignPreflight
  simp [hshort]

theorem abiStatefulSignPreflight_spends_nothing_when_short
    (prof : PathProfile) (nextLeaf sigOutCap : Nat) (spendAndSign : Except AbiErrorCode Bytes)
    (hshort : sigOutCap < exactStatefulSigLen prof.fixedStatefulLen nextLeaf) :
    abiStatefulSignPreflight prof nextLeaf sigOutCap spendAndSign = (.error .outputBufferTooSmall, 0) :=
  abiSignPreflight_spends_nothing_when_short sigOutCap _ spendAndSign hshort

theorem abiStatelessSignPreflight_spends_nothing_when_short
    (prof : PathProfile) (sigOutCap : Nat) (spendAndSign : Except AbiErrorCode Bytes)
    (hshort : sigOutCap < exactStatelessSigLen prof.statelessLen) :
    abiStatelessSignPreflight prof sigOutCap spendAndSign = (.error .outputBufferTooSmall, 0) :=
  abiSignPreflight_spends_nothing_when_short sigOutCap _ spendAndSign hshort

/--
**Theorem (Post-Commit Spend Accounting on `GrindAbort`)**:
When `sigOutCap` satisfies `exactStatefulSigLen`, a post-commit `grindAbort`
faithfully accounts for the 1 leaf durably committed before the grind bound was hit.
-/
theorem abiStatefulSignPreflight_preserves_spend_on_grindAbort
    (prof : PathProfile) (nextLeaf sigOutCap : Nat)
    (hcap : sigOutCap ≥ exactStatefulSigLen prof.fixedStatefulLen nextLeaf) :
    abiStatefulSignPreflight prof nextLeaf sigOutCap (.error .grindAbort) = (.error .grindAbort, 1) := by
  unfold abiStatefulSignPreflight abiSignPreflight AbiErrorCode.isPostCommitSpend
  have hnotlt : ¬(sigOutCap < exactStatefulSigLen prof.fixedStatefulLen nextLeaf) := by omega
  simp [hnotlt]

-- ===========================================================================
-- 5. CFFI Pointer-Aliasing Predicate (`ranges_overlap`, IF-10)
-- ===========================================================================

/-- Half-open address range `[base, base + len)` overlap test (matches `cffi::ranges_overlap`). -/
def rangesOverlap (aBase aLen bBase bLen : Nat) : Bool :=
  if aLen = 0 || bLen = 0 then false
  else aBase < bBase + bLen && bBase < aBase + aLen

theorem rangesOverlap_symm (aBase aLen bBase bLen : Nat) :
    rangesOverlap aBase aLen bBase bLen = rangesOverlap bBase bLen aBase aLen := by
  unfold rangesOverlap
  by_cases ha : aLen = 0 <;> by_cases hb : bLen = 0 <;> simp [ha, hb, Bool.and_comm]

theorem rangesOverlap_self_nonempty (base len : Nat) (h : len > 0) :
    rangesOverlap base len base len = true := by
  unfold rangesOverlap
  have hne : len ≠ 0 := by omega
  simp [hne, h]

theorem rangesOverlap_empty_false (aBase bBase bLen : Nat) :
    rangesOverlap aBase 0 bBase bLen = false := by
  unfold rangesOverlap
  simp

/-- A raw C pointer/length pair passed to `cffi::check_no_aliasing`. -/
structure CffiBufferRange where
  ptr : Nat
  len : Nat
  isNull : Bool
  deriving DecidableEq, Repr

/-- Upper bound `isize::MAX` on 64-bit platforms (`2^63 - 1`). -/
def cffiMaxSliceLen : Nat := (1 <<< 63) - 1

private def anyNullNonEmpty (rs : List CffiBufferRange) : Bool :=
  rs.any (fun r => r.len > 0 && r.isNull)

private def anyOversized (rs : List CffiBufferRange) : Bool :=
  rs.any (fun r => r.len > cffiMaxSliceLen)

private def outputsOverlapAux : List CffiBufferRange → List CffiBufferRange → Bool
  | [], _ => false
  | o :: rest, inputs =>
    rest.any (fun other => rangesOverlap o.ptr o.len other.ptr other.len) ||
    inputs.any (fun inp => rangesOverlap o.ptr o.len inp.ptr inp.len) ||
    outputsOverlapAux rest inputs

/--
Exact model of `crates/pqhybridsign-cffi/src/ffi.rs::check_no_aliasing` (`IF-10`):
1. Null-with-nonzero-length across ALL inputs and outputs returns `nullPointer` first.
2. Any length exceeding `isize::MAX` returns `badLength`.
3. Any overlap between an output and another output or any input returns `aliasedBuffers`.
-/
def checkNoAliasing (inputs outputs : List CffiBufferRange) : Except CffiErrorCode Unit :=
  if anyNullNonEmpty inputs || anyNullNonEmpty outputs then
    .error .nullPointer
  else if anyOversized inputs || anyOversized outputs then
    .error (.abi .badLength)
  else if outputsOverlapAux outputs inputs then
    .error .aliasedBuffers
  else
    .ok ()

/--
**Theorem (IF-10 Null-First Precedence in `checkNoAliasing`)**:
Whenever ANY input or output range is null with nonzero length, `checkNoAliasing`
ALWAYS returns `.error .nullPointer` — never `.error .aliasedBuffers` or
`.error .badLength` — even if two null pointers share address `0` or lengths
exceed `isize::MAX`.
-/
theorem checkNoAliasing_null_precedes_overlap
    (inputs outputs : List CffiBufferRange)
    (hnull : (∃ r ∈ inputs, r.len > 0 ∧ r.isNull = true) ∨
             (∃ r ∈ outputs, r.len > 0 ∧ r.isNull = true)) :
    checkNoAliasing inputs outputs = .error .nullPointer := by
  unfold checkNoAliasing
  have hcond : (anyNullNonEmpty inputs || anyNullNonEmpty outputs) = true := by
    rcases hnull with ⟨r, hmem, hpos, hisNull⟩ | ⟨r, hmem, hpos, hisNull⟩
    · have h1 : anyNullNonEmpty inputs = true := by
        unfold anyNullNonEmpty
        exact List.any_eq_true.mpr ⟨r, hmem, by simp [hpos, hisNull]⟩
      simp [h1]
    · have h2 : anyNullNonEmpty outputs = true := by
        unfold anyNullNonEmpty
        exact List.any_eq_true.mpr ⟨r, hmem, by simp [hpos, hisNull]⟩
      simp [h2]
  simp [hcond]

private theorem outputsOverlapAux_true_of_input_overlap
    (inputs outputs : List CffiBufferRange) (o inp : CffiBufferRange)
    (ho : o ∈ outputs) (hin : inp ∈ inputs)
    (hov : rangesOverlap o.ptr o.len inp.ptr inp.len = true) :
    outputsOverlapAux outputs inputs = true := by
  induction outputs with
  | nil => simp at ho
  | cons hd tl ih =>
    unfold outputsOverlapAux
    rcases List.mem_cons.mp ho with rfl | htl
    · have h1 : inputs.any (fun i => rangesOverlap o.ptr o.len i.ptr i.len) = true :=
        List.any_eq_true.mpr ⟨inp, hin, hov⟩
      simp [h1]
    · have hrec := ih htl
      simp [hrec]

/--
**Theorem (IF-10 Overlap Rejection in `checkNoAliasing`)**:
When all inputs and outputs are non-null (or zero-length) and within `isize::MAX`,
any overlapping `(output, input)` pair causes `checkNoAliasing` to return
`.error .aliasedBuffers`.
-/
theorem checkNoAliasing_rejects_overlap
    (inputs outputs : List CffiBufferRange) (o inp : CffiBufferRange)
    (hNoNullIn : anyNullNonEmpty inputs = false)
    (hNoNullOut : anyNullNonEmpty outputs = false)
    (hNoOverIn : anyOversized inputs = false)
    (hNoOverOut : anyOversized outputs = false)
    (ho : o ∈ outputs) (hin : inp ∈ inputs)
    (hov : rangesOverlap o.ptr o.len inp.ptr inp.len = true) :
    checkNoAliasing inputs outputs = .error .aliasedBuffers := by
  unfold checkNoAliasing
  have h1 := outputsOverlapAux_true_of_input_overlap inputs outputs o inp ho hin hov
  simp [hNoNullIn, hNoNullOut, hNoOverIn, hNoOverOut, h1]

end PQHybridSign.Bindings
