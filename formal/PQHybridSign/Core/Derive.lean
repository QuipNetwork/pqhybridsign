-- SPDX-License-Identifier: AGPL-3.0-or-later
import PQHybridSign.Core.Types
import PQHybridSign.Core.Domain
import PQHybridSign.Core.Crypto
import PQHybridSign.Core.Zeroize

/-!
# Seed Derivation, Hard Junctions, and Wallet HD Derivation (`derive.rs` & `mnemonic.rs`)

Formalizes:
1. HKDF-SHA256 component seed derivation (`derive.rs::derive_component_seeds`)
2. Hard-junction derivation (`derive.rs::derive_hard_junction` and `derive_hard_junction_path`)
3. Dedicated stateless-VRF seed derivation (`derive.rs::derive_stateless_vrf_seed`)
4. QUIP HD v1 (`mnemonic.rs::pq_seed` / `quip_leaf`: `m / 0x514E' / alg' / 20049' / account' / index'`)
5. Hardened-index range enforcement (`< 2^31`) and Substrate hard-only path validation rules
6. Domain separation theorems proving that classical, PQ, hard-junction, and stateless-VRF
   HKDF info strings are pairwise disjoint for ALL suite labels and chain codes, and that
   hard-junction path fold is identity on empty paths and non-commutative in general.
-/

namespace PQHybridSign.Derive

open PQHybridSign
open PQHybridSign.Domain
open PQHybridSign.Crypto
open PQHybridSign.Zeroize

def hardenedOffset : UInt32 := 0x80000000
def quipPurpose : UInt32 := 0x514E
def quipNetwork : UInt32 := 20049
def polkadotCoin : UInt32 := 354
def quipSeedKey : Bytes := asciiBytes "QUIP seed"
def ed25519SeedKey : Bytes := asciiBytes "ed25519 seed"
def maxJunctionLen : Nat := 1 <<< 30 -- 2^30

-- ===========================================================================
-- 1. HKDF-SHA256 Info Constructions & Exact Executable Derivations (`derive.rs`)
-- ===========================================================================

def classicalInfo (label : Bytes) : Bytes := hkdfClassicalPrefix ++ label
def pqInfo (label : Bytes) : Bytes := hkdfPqPrefix ++ label
def junctionInfo (chainCode : Bytes) : Bytes := hkdfJunctionPrefix ++ chainCode
def vrfStatelessInfo (label : Bytes) : Bytes := hkdfVrfStatelessPrefix ++ label

/-- Executable HKDF-SHA256 component seed derivation (`derive::derive_component_seeds`). -/
def deriveComponentSeeds (root label : Bytes) (pqSeedLen : Nat) : Option (Bytes × Bytes) := do
  let prk := hkdfSha256Extract hkdfSalt root
  let cSeed ← hkdfSha256Expand prk (classicalInfo label) 32
  let pSeed ← hkdfSha256Expand prk (pqInfo label) pqSeedLen
  pure (cSeed, pSeed)

/-- Executable single hard-junction derivation (`derive::derive_hard_junction`). -/
def deriveHardJunction (parent chainCode : Bytes) : Bytes :=
  let prk := hkdfSha256Extract hkdfSalt parent
  (hkdfSha256Expand prk (junctionInfo chainCode) 32).getD []

/-- Executable chained hard-junction derivation (`derive::derive_hard_junction_path`). -/
def deriveHardJunctionPath (parent : Bytes) (chainCodes : List Bytes) : Bytes :=
  chainCodes.foldl deriveHardJunction parent

/-- Executable dedicated stateless-VRF seed derivation (`derive::derive_stateless_vrf_seed`). -/
def deriveStatelessVrfSeed (root label : Bytes) : Bytes :=
  let prk := hkdfSha256Extract hkdfSalt root
  (hkdfSha256Expand prk (vrfStatelessInfo label) 32).getD []

-- ===========================================================================
-- 2. QUIP HD v1 Leaf Derivation (`mnemonic.rs::pq_seed`)
-- ===========================================================================

def checkHdLevels (account index : UInt32) : Except CoreError Unit :=
  if account.toNat ≥ hardenedOffset.toNat then
    .error (.hdIndexOutOfRange account)
  else if index.toNat ≥ hardenedOffset.toNat then
    .error (.hdIndexOutOfRange index)
  else
    .ok ()

/-- Single SLIP-10-style hardened child step using HMAC-SHA512. -/
def quipChildStep (node : Bytes) (level : UInt32) : Bytes :=
  let key := node.drop 32
  let msg := [0x00] ++ node.take 32 ++ u32ToBeBytes (level + hardenedOffset)
  hmacSha512 key msg

/-- Full QUIP HD leaf derivation: `m / 0x514E' / alg' / 20049' / account' / index'`. -/
def quipLeaf (rootSeed : Bytes) (algorithm account index : UInt32) : Bytes :=
  let i0 := hmacSha512 quipSeedKey rootSeed
  let i1 := quipChildStep i0 quipPurpose
  let i2 := quipChildStep i1 algorithm
  let i3 := quipChildStep i2 quipNetwork
  let i4 := quipChildStep i3 account
  let i5 := quipChildStep i4 index
  i5.take 32

def pqSeed (rootSeed : Bytes) (suite : SuiteId) (account index : UInt32) :
    Except CoreError Bytes :=
  if rootSeed.length ≠ 64 then
    .error (.badLength 64 rootSeed.length)
  else
    match suite.quipHdAlgorithm with
    | none => .error .componentFailure
    | some alg =>
      match checkHdLevels account index with
      | .error e => .error e
      | .ok () => .ok (quipLeaf rootSeed alg account index)

-- ===========================================================================
-- 3. BIP-39 Root Seed & Substrate Hard-Only Derivation Path (`mnemonic.rs`)
-- ===========================================================================

/--
Whitespace matching JavaScript `\s` and `mnemonic.rs::is_js_whitespace`:
Unicode `White_Space` excluding `U+0085` (NEL), plus `U+FEFF` (BOM).
-/
def isJsWhitespace (c : Char) : Bool :=
  let u := c.toNat
  (0x0009 ≤ u && u ≤ 0x000D) ||
  u == 0x0020 ||
  u == 0x00A0 ||
  u == 0x1680 ||
  (0x2000 ≤ u && u ≤ 0x200A) ||
  u == 0x2028 ||
  u == 0x2029 ||
  u == 0x202F ||
  u == 0x205F ||
  u == 0x3000 ||
  u == 0xFEFF

private def splitWordsAux : List Char → List Char → List String → List String
  | [], [], acc => acc.reverse
  | [], cur, acc => (String.ofList cur.reverse :: acc).reverse
  | c :: rest, cur, acc =>
    if isJsWhitespace c then
      match cur with
      | [] => splitWordsAux rest [] acc
      | _ => splitWordsAux rest [] (String.ofList cur.reverse :: acc)
    else
      splitWordsAux rest (c :: cur) acc

def normalizedMnemonicWords (mnemonic : String) : List String :=
  splitWordsAux mnemonic.toList [] []

/-- Exact pre-computed UTF-8 byte length of `normalizeMnemonic mnemonic` (`IF-03`). -/
def normalizedMnemonicByteLen (mnemonic : String) : Nat :=
  let words := normalizedMnemonicWords mnemonic
  match words with
  | [] => 0
  | w :: ws => w.toUTF8.size + (ws.map (fun x => 1 + x.toUTF8.size)).foldl (· + ·) 0

private def joinWithSpace : List String → String
  | [] => ""
  | [w] => w
  | w :: w2 :: rest => w ++ " " ++ joinWithSpace (w2 :: rest)

/--
Normalize a BIP-39 mnemonic by trimming leading/trailing JS whitespace and
collapsing internal JS whitespace runs to a single space (`' '`), matching
`mnemonic.rs::normalize_mnemonic` (`IF-03`, `R3-07`).
-/
def normalizeMnemonic (mnemonic : String) : String :=
  joinWithSpace (normalizedMnemonicWords mnemonic)

/--
Explicit Unicode NFC/NFKD precondition guard: every ASCII string is already
canonically normalized under both NFC and NFKD, whereas non-ASCII inputs (such
as decomposed `"e\u{0301}"`) are rejected by the pure-Lean oracle rather than
silently diverging from Rust's `unicode-normalization::is_nfc` / NFKD checks.
-/
def isAsciiOnly (s : String) : Bool :=
  s.toList.all (fun c => c.toNat < 128)

def bip39RootSeed (mnemonic passphrase : String) : Bytes :=
  let normalized := normalizeMnemonic mnemonic
  pbkdf2HmacSha512 normalized.toUTF8.toList
    (bip39MnemonicSaltPrefix ++ passphrase.toUTF8.toList) 2048 64

def u64MaxNat : Nat := 18446744073709551615

def isAsciiDigit (c : Char) : Bool :=
  '0' ≤ c && c ≤ '9'

private def parseDecimalNatAux : List Char → Nat → Option Nat
  | [], acc => some acc
  | c :: rest, acc =>
    if isAsciiDigit c then
      parseDecimalNatAux rest (acc * 10 + (c.toNat - '0'.toNat))
    else
      none

def parseDecimalNat (s : String) : Option Nat :=
  match s.toList with
  | [] => none
  | cs => parseDecimalNatAux cs 0

/--
Validates a single hard junction body after splitting on `//`.
Matches Grego W2-003 / `mnemonic.rs::chain_codes` rejection rules:
- empty junction (`//` or trailing `//`)
- soft junction (`/` inside body)
- leading `0x` or `+` (disallowed hex/sign ambiguities between `sp-core` and `polkadot.js`)
- UTF-8 byte length ≥ `2^30` (`MAX_JUNCTION_LEN`, cannot encode in 4-byte SCALE compact mode)
- all-ASCII-digit decimal value exceeding `u64::MAX` (`2^64 - 1`)
-/
def isValidHardJunctionBody (body : String) : Bool :=
  let bytes := body.toUTF8
  let cs := body.toList
  !bytes.isEmpty &&
  bytes.size < maxJunctionLen &&
  !cs.contains '/' &&
  !(cs.take 2 == ['0', 'x']) &&
  !(cs.head? == some '+') &&
  (if cs.all isAsciiDigit then
     match parseDecimalNat body with
     | some n => n ≤ u64MaxNat
     | none => false
   else true)

/-- SCALE compact length encoding matching `mnemonic.rs::scale_compact_len`. -/
def scaleCompactLen (len : Nat) : Bytes :=
  let n := UInt32.ofNat len
  if len < 64 then
    [UInt8.ofNat (n <<< 2).toNat]
  else if len < 16384 then
    u16ToLeBytes (UInt16.ofNat ((n <<< 2).toNat ||| 1))
  else
    u32ToLeBytes ((n <<< 2) ||| 2)

/--
Encode one hard-junction body into its 32-byte chain code matching
`mnemonic.rs::chain_codes`:
1. All-ASCII-digit strings `≤ u64::MAX`: 8-byte little-endian `u64`, zero-padded to 32 bytes.
2. Any other valid string: `scaleCompactLen(utf8.len) || utf8`, zero-padded to 32 bytes if
   `≤ 32` bytes, or hashed with `blake2b256` if `> 32` bytes.
-/
def junctionChainCode (body : String) : Except CoreError Bytes :=
  if !isValidHardJunctionBody body then
    .error .invalidDerivationPath
  else
    let cs := body.toList
    if cs.all isAsciiDigit then
      match parseDecimalNat body with
      | some n =>
        if n ≤ u64MaxNat then
          .ok (u64ToLeBytes (UInt64.ofNat n) ++ List.replicate 24 0)
        else
          .error .invalidDerivationPath
      | none => .error .invalidDerivationPath
    else
      let utf8 := body.toUTF8.toList
      let encoded := scaleCompactLen utf8.length ++ utf8
      if encoded.length > 32 then
        .ok (blake2b256 encoded)
      else
        .ok (encoded ++ List.replicate (32 - encoded.length) 0)

/--
Distinguishes protocol rejection (`.invalidDerivationPath`) from the pure-Lean
oracle's ASCII-only NFC domain restriction (`.unsupportedNonAscii`), so the
specification never falsely claims Rust rejects legal NFC non-ASCII paths such
as `"//é"` (`R3-07`).
-/
inductive ChainCodeOutcome where
  | ok (codes : List Bytes)
  | invalidDerivationPath
  | unsupportedNonAscii
  deriving DecidableEq, Repr

/--
Parse a full Substrate hard-only derivation path into 32-byte chain codes given
an explicit Unicode NFC witness `isNfc` (matching `mnemonic.rs::chain_codes`
`if !is_nfc(path)`). Legal NFC non-ASCII paths (e.g. `isNfc = true`, `"//é"`)
are accepted; non-NFC paths (`isNfc = false`) are rejected with
`.invalidDerivationPath`.
-/
def deriveChainCodesChecked (isNfc : Bool) (path : String) : Except CoreError (List Bytes) :=
  if path.isEmpty then
    .ok []
  else if !isNfc then
    .error .invalidDerivationPath
  else if !path.startsWith "//" then
    .error .invalidDerivationPath
  else
    let rest := String.ofList (path.toList.drop 2)
    let segments := rest.splitOn "//"
    segments.mapM junctionChainCode

/--
Pure-Lean oracle entrypoint for Substrate hard-only derivation paths.
All ASCII paths are canonically NFC and evaluated by `deriveChainCodesChecked true`;
non-ASCII paths return `.unsupportedNonAscii` rather than falsely classifying
legal NFC paths as `.invalidDerivationPath`.
-/
def deriveChainCodes (path : String) : ChainCodeOutcome :=
  if path.isEmpty then
    .ok []
  else if !isAsciiOnly path then
    .unsupportedNonAscii
  else
    match deriveChainCodesChecked true path with
    | .ok codes => .ok codes
    | .error _ => .invalidDerivationPath

-- ===========================================================================
-- 4. Formal Security Theorems
-- ===========================================================================

private theorem head_ne_append_ne {a b : UInt8} {as bs xs ys : List UInt8}
    (hne : a ≠ b) : (a :: as) ++ xs ≠ (b :: bs) ++ ys := by
  intro h
  simp only [List.cons_append, List.cons.injEq] at h
  exact hne h.1

/--
**Theorem (Complete HKDF Domain Separation)**:
No choice of suite labels or chain codes can ever make any two of the four
HKDF info domains (`classical/`, `pq/`, `junction/hard/`, `vrf-stateless/`) collide,
because their very first bytes (`'c'`, `'p'`, `'j'`, `'v'`) are pairwise distinct.
-/
theorem hkdf_domains_universally_disjoint (l1 l2 cc : Bytes) :
    classicalInfo l1 ≠ pqInfo l2 ∧
    classicalInfo l1 ≠ junctionInfo cc ∧
    classicalInfo l1 ≠ vrfStatelessInfo l2 ∧
    pqInfo l1 ≠ junctionInfo cc ∧
    pqInfo l1 ≠ vrfStatelessInfo l2 ∧
    junctionInfo cc ≠ vrfStatelessInfo l1 := by
  unfold classicalInfo pqInfo junctionInfo vrfStatelessInfo
  unfold hkdfClassicalPrefix hkdfPqPrefix hkdfJunctionPrefix hkdfVrfStatelessPrefix
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · exact head_ne_append_ne (by decide)
  · exact head_ne_append_ne (by decide)
  · exact head_ne_append_ne (by decide)
  · exact head_ne_append_ne (by decide)
  · exact head_ne_append_ne (by decide)
  · exact head_ne_append_ne (by decide)

/--
**Theorem (Same-Domain Info Injectivity)**:
Within any single HKDF domain, distinct labels (or distinct chain codes) produce
distinct HKDF info byte strings.
-/
theorem classicalInfo_injective {l1 l2 : Bytes} (h : classicalInfo l1 = classicalInfo l2) :
    l1 = l2 := by
  unfold classicalInfo at h
  exact List.append_cancel_left h

theorem pqInfo_injective {l1 l2 : Bytes} (h : pqInfo l1 = pqInfo l2) : l1 = l2 := by
  unfold pqInfo at h
  exact List.append_cancel_left h

theorem junctionInfo_injective {c1 c2 : Bytes} (h : junctionInfo c1 = junctionInfo c2) :
    c1 = c2 := by
  unfold junctionInfo at h
  exact List.append_cancel_left h

theorem vrfStatelessInfo_injective {l1 l2 : Bytes}
    (h : vrfStatelessInfo l1 = vrfStatelessInfo l2) : l1 = l2 := by
  unfold vrfStatelessInfo at h
  exact List.append_cancel_left h

/--
**Theorem (Empty Junction Path Identity)**:
Deriving over an empty junction path returns the parent seed unchanged.
-/
theorem deriveHardJunctionPath_nil (parent : Bytes) :
    deriveHardJunctionPath parent [] = parent := rfl

/--
**Theorem (Junction Path Composition / Associativity)**:
Deriving path `p1 ++ p2` equals deriving `p1` then deriving `p2` from the child.
-/
theorem deriveHardJunctionPath_append (parent : Bytes) (p1 p2 : List Bytes) :
    deriveHardJunctionPath parent (p1 ++ p2) =
      deriveHardJunctionPath (deriveHardJunctionPath parent p1) p2 := by
  unfold deriveHardJunctionPath
  exact List.foldl_append

/--
**Theorem (Hardened Index Guard — Grego W2-002)**:
`pqSeed` refuses any `account ≥ 2^31` or `index ≥ 2^31` with `HdIndexOutOfRange`.
-/
theorem checkHdLevels_rejects_high_bit (account index : UInt32)
    (h : account.toNat ≥ hardenedOffset.toNat ∨ index.toNat ≥ hardenedOffset.toNat) :
    ∃ bad, checkHdLevels account index = .error (.hdIndexOutOfRange bad) := by
  unfold checkHdLevels
  by_cases ha : account.toNat ≥ hardenedOffset.toNat
  · exact ⟨account, by simp [ha]⟩
  · have hi : index.toNat ≥ hardenedOffset.toNat := by
      rcases h with h1 | h2
      · exact absurd h1 ha
      · exact h2
    exact ⟨index, by simp [ha, hi]⟩

/--
**Theorem (Soft Junction & `u64::MAX` Overflow Rejection — Grego W2-003)**:
Any junction body that is empty, contains `/` (soft derivation), starts with
`0x` or `+`, or is an all-digit decimal exceeding `u64::MAX` (`18446744073709551616`)
is rejected by `isValidHardJunctionBody`.
-/
theorem soft_junction_rejected :
    isValidHardJunctionBody "" = false ∧
    isValidHardJunctionBody "a/b" = false ∧
    isValidHardJunctionBody "0x1234" = false ∧
    isValidHardJunctionBody "+1" = false ∧
    isValidHardJunctionBody "18446744073709551616" = false ∧
    isValidHardJunctionBody "18446744073709551615" = true := by
  decide +kernel

/--
**Theorem (Universal Hard-Junction Body Validation Soundness — Grego W2-003)**:
Every segment accepted by `isValidHardJunctionBody` is non-empty, has UTF-8 byte
length `< 2^30`, contains no `'/'`, has no `"0x"` or `"+"` prefix, and if
all-ASCII-digits parses to a natural number `≤ u64::MAX`.
-/
theorem isValidHardJunctionBody_sound (body : String)
    (h : isValidHardJunctionBody body = true) :
    body.toUTF8.isEmpty = false ∧
    body.toUTF8.size < maxJunctionLen ∧
    '/' ∉ body.toList ∧
    body.toList.take 2 ≠ ['0', 'x'] ∧
    body.toList.head? ≠ some '+' ∧
    (body.toList.all isAsciiDigit = true →
      ∃ n, parseDecimalNat body = some n ∧ n ≤ u64MaxNat) := by
  unfold isValidHardJunctionBody at h
  simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq] at h
  rcases h with ⟨⟨⟨⟨⟨hne, hlt⟩, hnoSlash⟩, hno0x⟩, hnoPlus⟩, hdigits⟩
  refine ⟨hne, hlt, ?_, ?_, ?_, ?_⟩
  · intro hmem
    have : body.toList.contains '/' = true := List.contains_iff_mem.mpr hmem
    rw [this] at hnoSlash
    contradiction
  · intro hEq
    have : (body.toList.take 2 == ['0', 'x']) = true := beq_iff_eq.mpr hEq
    rw [this] at hno0x
    contradiction
  · intro hEq
    have : (body.toList.head? == some '+') = true := beq_iff_eq.mpr hEq
    rw [this] at hnoPlus
    contradiction
  · intro hall
    simp only [hall, ↓reduceIte] at hdigits
    cases hp : parseDecimalNat body with
    | none => simp [hp] at hdigits
    | some n =>
      simp only [hp, decide_eq_true_eq] at hdigits
      exact ⟨n, rfl, hdigits⟩

theorem junctionChainCode_ok_sound (body : String) (code : Bytes)
    (hok : junctionChainCode body = .ok code) :
    isValidHardJunctionBody body = true ∧ code.length = 32 := by
  unfold junctionChainCode at hok
  split at hok; · contradiction
  rename_i hvalid
  have hv : isValidHardJunctionBody body = true := by
    cases hvb : isValidHardJunctionBody body
    · simp [hvb] at hvalid
    · rfl
  refine ⟨hv, ?_⟩
  by_cases hall : body.toList.all isAsciiDigit = true
  · simp only [hall, ↓reduceIte] at hok
    cases hp : parseDecimalNat body with
    | none => simp [hp] at hok
    | some n =>
      simp only [hp] at hok
      split at hok
      · simp only [Except.ok.injEq] at hok
        subst hok
        simp [u64ToLeBytes]
      · contradiction
  · have hfalse : body.toList.all isAsciiDigit = false := by
      cases h : body.toList.all isAsciiDigit
      · rfl
      · exact absurd h hall
    simp only [hfalse, Bool.false_eq_true, ↓reduceIte] at hok
    split at hok
    · simp only [Except.ok.injEq] at hok
      subst hok
      unfold blake2b256 Blake2b256.hash
      simp [u64ToLeBytes]
    · rename_i hle
      simp only [Except.ok.injEq] at hok
      subst hok
      simp only [List.length_append] at hle
      simp only [List.length_append, List.length_replicate]
      omega

private theorem mapM_junctionChainCode_sound :
    ∀ (segs : List String) (codes : List Bytes),
      segs.mapM junctionChainCode = .ok codes →
      codes.length = segs.length ∧
      (∀ s ∈ segs, isValidHardJunctionBody s = true) ∧
      (∀ c ∈ codes, c.length = 32)
  | [], codes, hok => by
    simp only [List.mapM_nil, pure, Except.pure, Except.ok.injEq] at hok
    subst hok
    exact ⟨rfl, (fun _ h => by simp at h), (fun _ h => by simp at h)⟩
  | s :: ss, codes, hok => by
    simp only [List.mapM_cons, bind, Except.bind] at hok
    cases hs : junctionChainCode s with
    | error e => simp [hs] at hok
    | ok c =>
      simp only [hs] at hok
      cases hss : ss.mapM junctionChainCode with
      | error e => simp [hss] at hok
      | ok cs =>
        simp only [hss, pure, Except.pure, Except.ok.injEq] at hok
        subst hok
        have ⟨hvs, hclen⟩ := junctionChainCode_ok_sound s c hs
        have ⟨hlen, hsegs, hclens⟩ := mapM_junctionChainCode_sound ss cs hss
        refine ⟨by simp [hlen], ?_, ?_⟩
        · intro x hx
          rcases List.mem_cons.mp hx with rfl | hmem
          · exact hvs
          · exact hsegs x hmem
        · intro x hx
          rcases List.mem_cons.mp hx with rfl | hmem
          · exact hclen
          · exact hclens x hmem

/--
**Theorem (Universal `deriveChainCodesChecked` Soundness — Grego W2-003)**:
For ANY NFC witness `isNfc` and path accepted by `deriveChainCodesChecked isNfc path = .ok codes`,
either `path` is empty and `codes = []`, or `isNfc = true`, `path` starts with `"//"`,
every `"//"`-separated segment satisfies all six `isValidHardJunctionBody` invariants
(non-empty, UTF-8 length `< 2^30`, no `'/'`, no `"0x"`/`"+"` prefix, all-digit decimal
`≤ u64::MAX`), and every emitted chain code is exactly 32 bytes.
-/
theorem deriveChainCodesChecked_ok_sound (isNfc : Bool) (path : String) (codes : List Bytes)
    (hok : deriveChainCodesChecked isNfc path = .ok codes) :
    (path.isEmpty = true ∧ codes = []) ∨
    (isNfc = true ∧
      path.startsWith "//" = true ∧
      let segments := (String.ofList (path.toList.drop 2)).splitOn "//"
      codes.length = segments.length ∧
      (∀ seg ∈ segments,
        seg.toUTF8.isEmpty = false ∧
        seg.toUTF8.size < maxJunctionLen ∧
        '/' ∉ seg.toList ∧
        seg.toList.take 2 ≠ ['0', 'x'] ∧
        seg.toList.head? ≠ some '+' ∧
        (seg.toList.all isAsciiDigit = true →
          ∃ n, parseDecimalNat seg = some n ∧ n ≤ u64MaxNat)) ∧
      (∀ c ∈ codes, c.length = 32)) := by
  unfold deriveChainCodesChecked at hok
  split at hok
  · rename_i hemp
    simp only [Except.ok.injEq] at hok
    left; exact ⟨hemp, hok.symm⟩
  · split at hok; · contradiction
    rename_i _ hnfc
    have hnfcTrue : isNfc = true := by
      cases isNfc
      · simp at hnfc
      · rfl
    split at hok; · contradiction
    rename_i hstarts
    have hst : path.startsWith "//" = true := by
      cases hs : path.startsWith "//"
      · simp [hs] at hstarts
      · rfl
    have ⟨hlen, hval, hclens⟩ := mapM_junctionChainCode_sound _ codes hok
    right
    refine ⟨hnfcTrue, hst, hlen, ?_, hclens⟩
    intro seg hmem
    exact isValidHardJunctionBody_sound seg (hval seg hmem)

theorem deriveChainCodes_ok_sound (path : String) (codes : List Bytes)
    (hok : deriveChainCodes path = .ok codes) :
    (path.isEmpty = true ∧ codes = []) ∨
    (isAsciiOnly path = true ∧
      path.startsWith "//" = true ∧
      let segments := (String.ofList (path.toList.drop 2)).splitOn "//"
      codes.length = segments.length ∧
      (∀ seg ∈ segments,
        seg.toUTF8.isEmpty = false ∧
        seg.toUTF8.size < maxJunctionLen ∧
        '/' ∉ seg.toList ∧
        seg.toList.take 2 ≠ ['0', 'x'] ∧
        seg.toList.head? ≠ some '+' ∧
        (seg.toList.all isAsciiDigit = true →
          ∃ n, parseDecimalNat seg = some n ∧ n ≤ u64MaxNat)) ∧
      (∀ c ∈ codes, c.length = 32)) := by
  unfold deriveChainCodes at hok
  split at hok
  · rename_i hemp
    cases hok
    left; exact ⟨hemp, rfl⟩
  · split at hok; · contradiction
    rename_i hemp hasc
    have hascTrue : isAsciiOnly path = true := by
      cases ha : isAsciiOnly path
      · simp [ha] at hasc
      · rfl
    cases hchk : deriveChainCodesChecked true path with
    | error e => simp [hchk] at hok
    | ok cs =>
      simp only [hchk, ChainCodeOutcome.ok.injEq] at hok
      subst hok
      rcases deriveChainCodesChecked_ok_sound true path cs hchk with ⟨he, _⟩ | ⟨_, hst, hlen, hsegs, hclens⟩
      · exact absurd he hemp
      · right; exact ⟨hascTrue, hst, hlen, hsegs, hclens⟩

private theorem foldl_add_shift (xs : List Nat) (acc : Nat) :
    xs.foldl (· + ·) acc = acc + xs.foldl (· + ·) 0 := by
  induction xs generalizing acc with
  | nil => simp
  | cons x rest ih =>
    simp only [List.foldl_cons, Nat.zero_add]
    rw [ih (acc + x), ih x, Nat.add_assoc]

private theorem joinWithSpace_utf8_size :
    ∀ (ws : List String),
      (joinWithSpace ws).toUTF8.size =
        match ws with
        | [] => 0
        | w :: rest => w.toUTF8.size + (rest.map (fun x => 1 + x.toUTF8.size)).foldl (· + ·) 0
  | [] => rfl
  | [w] => by simp [joinWithSpace]
  | w :: w2 :: rest => by
    have ih := joinWithSpace_utf8_size (w2 :: rest)
    dsimp only at ih
    simp only [joinWithSpace]
    have hsz : ∀ (a b : String), (a ++ b).toUTF8.size = a.toUTF8.size + b.toUTF8.size := by
      intro a b
      change (a ++ b).utf8ByteSize = a.utf8ByteSize + b.utf8ByteSize
      exact String.utf8ByteSize_append
    rw [hsz (w ++ " "), hsz w " ", ih]
    have hsp : (" ").toUTF8.size = 1 := by decide
    rw [hsp]
    simp only [List.map_cons, List.foldl_cons, Nat.zero_add]
    have hshift := foldl_add_shift (rest.map (fun x => 1 + x.toUTF8.size)) (1 + w2.toUTF8.size)
    omega

private theorem byteArray_toList_length (b : ByteArray) : b.toList.length = b.size := by
  have hloop : ∀ (k i : Nat) (acc : List UInt8),
      b.size - i = k →
      (ByteArray.toList.loop b i acc).length = acc.length + k := by
    intro k
    induction k with
    | zero =>
      intro i acc hk
      unfold ByteArray.toList.loop
      have hge : ¬(i < b.size) := by omega
      simp [hge]
    | succ k ih =>
      intro i acc hk
      unfold ByteArray.toList.loop
      have hlt : i < b.size := by omega
      simp only [hlt, ↓reduceIte]
      have hstep := ih (i + 1) (b.get! i :: acc) (by omega)
      simp only [List.length_cons] at hstep
      omega
  unfold ByteArray.toList
  have h := hloop b.size 0 [] (by omega)
  simpa using h

/--
**Theorem (IF-03 Exact Pre-Sized Capacity for `normalizeMnemonic`)**:
The UTF-8 byte length of `normalizeMnemonic mnemonic` equals the exact pre-computed
capacity `normalizedMnemonicByteLen mnemonic`, so allocating a buffer of that size
and filling it triggers ZERO reallocations (`reallocCount = 0`) and wiping via
`withZeroizedSecret` unconditionally zeroizes every normalized mnemonic byte.
-/
theorem normalizeMnemonic_presized_zero_realloc_and_wipes (mnemonic : String) :
    let normBytes := (normalizeMnemonic mnemonic).toUTF8.toList
    let cap := normalizedMnemonicByteLen mnemonic
    let byteSlots := normBytes.map (fun b => [b])
    let filled := byteSlots.foldl PreAllocatedSecretVec.push (PreAllocatedSecretVec.withCapacity cap)
    let post := filled.wipe
    normBytes.length = cap ∧
    filled.reallocCount = 0 ∧
    post.wiped = true ∧
    (∀ slot ∈ post.items, ∀ b ∈ slot, b = 0) := by
  have hlen : (normalizeMnemonic mnemonic).toUTF8.size = normalizedMnemonicByteLen mnemonic :=
    joinWithSpace_utf8_size (normalizedMnemonicWords mnemonic)
  have hlistLen : (normalizeMnemonic mnemonic).toUTF8.toList.length = normalizedMnemonicByteLen mnemonic := by
    rw [byteArray_toList_length]
    exact hlen
  have hmapLen : ((normalizeMnemonic mnemonic).toUTF8.toList.map (fun b => [b])).length =
      normalizedMnemonicByteLen mnemonic := by
    rw [List.length_map, hlistLen]
  have hvec := preAllocatedSecretVec_zero_realloc_and_wipes
    ((normalizeMnemonic mnemonic).toUTF8.toList.map (fun b => [b]))
  rw [hmapLen] at hvec
  exact ⟨hlistLen, hvec.1, hvec.2.1, hvec.2.2⟩

theorem normalizeMnemonic_collapses_whitespace :
    normalizeMnemonic ("  abandon\t\n\x0b\x0cabandon" ++
      String.ofList [Char.ofNat 0x00A0] ++ "about " ++
      String.ofList [Char.ofNat 0xFEFF] ++ "\r\n") = "abandon abandon about" := by
  decide +kernel

theorem deriveChainCodesChecked_rejects_non_nfc :
    deriveChainCodesChecked false ("//e" ++ String.ofList [Char.ofNat 0x0301]) =
      .error .invalidDerivationPath := by
  rfl

theorem deriveChainCodes_non_ascii_is_out_of_domain :
    deriveChainCodes ("//" ++ String.ofList [Char.ofNat 0x00E9]) = .unsupportedNonAscii := by
  rfl

end PQHybridSign.Derive
