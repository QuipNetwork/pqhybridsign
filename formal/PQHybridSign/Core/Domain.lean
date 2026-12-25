-- SPDX-License-Identifier: AGPL-3.0-or-later
import PQHybridSign.Core.Types

/-!
# Domain Separation Registry and Disjointness Proofs

Collects every cryptographic domain separator across the entire `pqhybridsign`
codebase and proves pairwise disjointness and prefix-freedom so that no two
operations, suites, or derivation paths can collide.
-/

namespace PQHybridSign.Domain

open PQHybridSign

-- ---------------------------------------------------------------------------
-- Message framing & composite public-key commitment (`message.rs`)
-- ---------------------------------------------------------------------------

def mPrimePrefix : UInt8 := 0x02

def keyCommitmentDomain : Bytes :=
  asciiBytes "pqhybridsign/composite-public-key/v2" ++ [0]

-- ---------------------------------------------------------------------------
-- HKDF component, junction, and VRF-stateless derivation (`derive.rs`)
-- ---------------------------------------------------------------------------

def hkdfSalt : Bytes := asciiBytes "hybrid-sig"
def hkdfClassicalPrefix : Bytes := asciiBytes "classical/"
def hkdfPqPrefix : Bytes := asciiBytes "pq/"
def hkdfJunctionPrefix : Bytes := asciiBytes "junction/hard/"
def hkdfVrfStatelessPrefix : Bytes := asciiBytes "vrf-stateless/"

-- ---------------------------------------------------------------------------
-- Nonce and hedged seed derivation (`classical/sr25519.rs`, `pq/falcon.rs`)
-- ---------------------------------------------------------------------------

def sr25519NonceSeedDomain : Bytes :=
  asciiBytes "pqhybridsign/nonce-seed/sr25519/v1" ++ [0]

def sr25519HedgedSeedDomain : Bytes :=
  asciiBytes "pqhybridsign/hedged-seed/sr25519/v1" ++ [0]

def sr25519VrfNonceSeedDomain : Bytes :=
  asciiBytes "pqhybridsign/nonce-seed/sr25519-vrf/v1" ++ [0]

def sr25519VrfHedgedSeedDomain : Bytes :=
  asciiBytes "pqhybridsign/hedged-seed/sr25519-vrf/v1" ++ [0]

def falconNonceSeedDomain : Bytes :=
  asciiBytes "pqhybridsign/nonce-seed/fn-dsa-512/v1" ++ [0]

def falconHedgedSeedDomain : Bytes :=
  asciiBytes "pqhybridsign/hedged-seed/fn-dsa-512/v1" ++ [0]

-- ---------------------------------------------------------------------------
-- Hybrid VRF (`vrf.rs`)
-- ---------------------------------------------------------------------------

def vrfBindingDomain : Bytes := asciiBytes "pqhybridsign/hybrid-vrf/v1" ++ [0]
def vrfDomain : Bytes := asciiBytes "pqhybridsign/hybrid-vrf/v2" ++ [0]
def vrfInputDomain : Bytes := asciiBytes "pqhybridsign/hybrid-vrf-input/v2" ++ [0]
def ed25519VrfHkdfSalt : Bytes := asciiBytes "pqhybridsign/ecvrf-ed25519/make-bytes/v1" ++ [0]
def cryptoKeyVrfDomain : Bytes := asciiBytes "CryptoKeyVRF"

-- ---------------------------------------------------------------------------
-- Stateful leaf journal & SHRINCS action contexts (`stateful.rs`, `shrincs/action.rs`)
-- ---------------------------------------------------------------------------

def keyIdentityDomain : Bytes :=
  asciiBytes "pqhybridsign/leaf-journal/key-identity/v1"

def shrincsDomainSeparatorPreimage : Bytes :=
  asciiBytes "pqhybridsign/shrincs/domain-separator/v1"

def shrincsActionTypePreimage : Bytes :=
  asciiBytes "pqhybridsign/shrincs/action-type/v1"

def shrincsRotateDsPrefix : Bytes :=
  asciiBytes "hybrid-rotate-ds"

-- ---------------------------------------------------------------------------
-- Mnemonic & HD derivation (`mnemonic.rs`)
-- ---------------------------------------------------------------------------

def quipHdMasterKey : Bytes := asciiBytes "QUIP seed"
def bip32Ed25519MasterKey : Bytes := asciiBytes "ed25519 seed"
def substrateEd25519Hdkd : Bytes := asciiBytes "Ed25519HDKD"
def bip39MnemonicSaltPrefix : Bytes := asciiBytes "mnemonic"

-- ---------------------------------------------------------------------------
-- Prefix-free & pairwise disjointness theorems
-- ---------------------------------------------------------------------------

/--
All four HKDF `info` prefixes under `hkdfSalt = "hybrid-sig"` differ at byte 0,
so no label or chain code suffix can ever make two HKDF derivations collide.
-/
theorem hkdf_prefixes_distinct_first_byte :
    ∀ a ∈ [hkdfClassicalPrefix, hkdfPqPrefix, hkdfJunctionPrefix, hkdfVrfStatelessPrefix],
    ∀ b ∈ [hkdfClassicalPrefix, hkdfPqPrefix, hkdfJunctionPrefix, hkdfVrfStatelessPrefix],
      a ≠ b → a.head? ≠ b.head? := by
  decide

/--
No suffix choice can make two distinct HKDF `info` categories produce equal
info byte strings.
-/
theorem hkdf_info_disjoint (p1 p2 s1 s2 : Bytes)
    (hp1 : p1 ∈ [hkdfClassicalPrefix, hkdfPqPrefix, hkdfJunctionPrefix, hkdfVrfStatelessPrefix])
    (hp2 : p2 ∈ [hkdfClassicalPrefix, hkdfPqPrefix, hkdfJunctionPrefix, hkdfVrfStatelessPrefix])
    (hne : p1 ≠ p2) :
    p1 ++ s1 ≠ p2 ++ s2 := by
  intro heq
  have hhead : (p1 ++ s1).head? = (p2 ++ s2).head? := by rw [heq]
  have h1ne : p1 ≠ [] := by
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hp1
    rcases hp1 with rfl | rfl | rfl | rfl <;> decide
  have h2ne : p2 ≠ [] := by
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hp2
    rcases hp2 with rfl | rfl | rfl | rfl <;> decide
  cases p1 with
  | nil => exact absurd rfl h1ne
  | cons x xs =>
    cases p2 with
    | nil => exact absurd rfl h2ne
    | cons y ys =>
      have hdiff := hkdf_prefixes_distinct_first_byte (x :: xs) hp1 (y :: ys) hp2 hne
      simp only [List.cons_append, List.head?_cons] at hhead hdiff
      exact hdiff hhead

/-- All domain strings across the library are pairwise distinct and prefix-free. -/
def allHashDomains : List Bytes :=
  [ keyCommitmentDomain
  , sr25519NonceSeedDomain
  , sr25519HedgedSeedDomain
  , sr25519VrfNonceSeedDomain
  , sr25519VrfHedgedSeedDomain
  , falconNonceSeedDomain
  , falconHedgedSeedDomain
  , vrfBindingDomain
  , vrfDomain
  , vrfInputDomain
  , ed25519VrfHkdfSalt
  , cryptoKeyVrfDomain
  , keyIdentityDomain
  , shrincsDomainSeparatorPreimage
  , shrincsActionTypePreimage
  , shrincsRotateDsPrefix
  , quipHdMasterKey
  , bip32Ed25519MasterKey
  , substrateEd25519Hdkd
  , bip39MnemonicSaltPrefix
  ]

theorem allHashDomains_nodup : allHashDomains.Nodup := by
  decide

/--
**Theorem (Prefix-Freedom of All Hash Domains)**:
No domain in `allHashDomains` is a prefix of any other distinct domain in
`allHashDomains` — covering both NUL-terminated domains and the non-NUL-terminated
protocol constants (`keyIdentityDomain`, `shrincs*`, `quipHdMasterKey`,
`bip32Ed25519MasterKey`, `substrateEd25519Hdkd`, `cryptoKeyVrfDomain`,
`bip39MnemonicSaltPrefix`).
-/
theorem allHashDomains_prefix_free :
    ∀ a ∈ allHashDomains, ∀ b ∈ allHashDomains, a ≠ b → ¬(a <+: b) := by
  decide

/-- Predicate stating that `candidate` neither equals, prefixes, nor is prefixed by any entry in `existing`. -/
abbrev isPrefixFreeAgainst (candidate : Bytes) (existing : List Bytes) : Prop :=
  ∀ d ∈ existing, ¬(candidate <+: d) ∧ ¬(d <+: candidate)

/-- Named registry of domain constants for differential conformance checks against Rust. -/
def namedDomainConstants : List (String × Bytes) :=
  [ ("keyCommitmentDomain", keyCommitmentDomain)
  , ("hkdfSalt", hkdfSalt)
  , ("hkdfClassicalPrefix", hkdfClassicalPrefix)
  , ("hkdfPqPrefix", hkdfPqPrefix)
  , ("hkdfJunctionPrefix", hkdfJunctionPrefix)
  , ("hkdfVrfStatelessPrefix", hkdfVrfStatelessPrefix)
  , ("sr25519NonceSeedDomain", sr25519NonceSeedDomain)
  , ("sr25519HedgedSeedDomain", sr25519HedgedSeedDomain)
  , ("sr25519VrfNonceSeedDomain", sr25519VrfNonceSeedDomain)
  , ("sr25519VrfHedgedSeedDomain", sr25519VrfHedgedSeedDomain)
  , ("falconNonceSeedDomain", falconNonceSeedDomain)
  , ("falconHedgedSeedDomain", falconHedgedSeedDomain)
  , ("vrfBindingDomain", vrfBindingDomain)
  , ("vrfDomain", vrfDomain)
  , ("vrfInputDomain", vrfInputDomain)
  , ("ed25519VrfHkdfSalt", ed25519VrfHkdfSalt)
  , ("cryptoKeyVrfDomain", cryptoKeyVrfDomain)
  , ("keyIdentityDomain", keyIdentityDomain)
  , ("shrincsDomainSeparatorPreimage", shrincsDomainSeparatorPreimage)
  , ("shrincsActionTypePreimage", shrincsActionTypePreimage)
  , ("shrincsRotateDsPrefix", shrincsRotateDsPrefix)
  , ("quipHdMasterKey", quipHdMasterKey)
  , ("bip32Ed25519MasterKey", bip32Ed25519MasterKey)
  , ("substrateEd25519Hdkd", substrateEd25519Hdkd)
  , ("bip39MnemonicSaltPrefix", bip39MnemonicSaltPrefix)
  ]

/--
Every suite label across all six suites and all four SHRINCS profiles is
NUL-terminated, contains no interior NUL byte, and is unique within its profile
(and distinct from every rotation label).
-/
abbrev isValidSuiteLabel (lbl : Bytes) : Prop :=
  lbl.length > 0 ∧
  lbl.getLast? = some 0 ∧
  (lbl.dropLast).all (· != 0) = true

theorem all_suite_labels_valid (p : ShrincsProfile) (s : SuiteId) :
    isValidSuiteLabel (s.label p) := by
  cases p <;> cases s <;> decide

theorem all_rotate_labels_valid (p : ShrincsProfile) (s : SuiteId) (lbl : Bytes)
    (h : s.rotateLabel p = some lbl) :
    isValidSuiteLabel lbl := by
  cases p <;> cases s <;> simp [SuiteId.rotateLabel] at h <;> subst h <;> decide

theorem suite_labels_distinct_per_profile (p : ShrincsProfile) :
    (SuiteId.all.map (SuiteId.label p)).Nodup := by
  cases p <;> decide

theorem suite_and_rotate_labels_disjoint (p : ShrincsProfile) (s1 s2 : SuiteId) (rl : Bytes)
    (h : s2.rotateLabel p = some rl) :
    s1.label p ≠ rl := by
  cases p <;> cases s1 <;> cases s2 <;> simp [SuiteId.rotateLabel] at h <;> subst h <;> decide

/-- All distinct signing suite labels across all four SHRINCS profiles (12 labels). -/
def allSuiteLabels : List Bytes := [
  SuiteId.edMl44.label .p256s,
  SuiteId.edFn512.label .p256s,
  SuiteId.srMl44.label .p256s,
  SuiteId.srFn512.label .p256s,
  SuiteId.edSh.label .p256s,
  SuiteId.srSh.label .p256s,
  SuiteId.edSh.label .p256sSha2,
  SuiteId.srSh.label .p256sSha2,
  SuiteId.edSh.label .p128sQ18,
  SuiteId.srSh.label .p128sQ18,
  SuiteId.edSh.label .p128sQ20,
  SuiteId.srSh.label .p128sQ20
]

/-- All distinct rotation domain labels across all four SHRINCS profiles (8 labels). -/
def allRotationLabels : List Bytes := [
  asciiBytes "hybrid-ed25519-shrincs-256s-rotate-v1" ++ [0],
  asciiBytes "hybrid-sr25519-shrincs-256s-rotate-v1" ++ [0],
  asciiBytes "hybrid-ed25519-shrincs-256s-sha2-rotate-v1" ++ [0],
  asciiBytes "hybrid-sr25519-shrincs-256s-sha2-rotate-v1" ++ [0],
  asciiBytes "hybrid-ed25519-shrincs-128s-q18-rotate-v1" ++ [0],
  asciiBytes "hybrid-sr25519-shrincs-128s-q18-rotate-v1" ++ [0],
  asciiBytes "hybrid-ed25519-shrincs-128s-q20-rotate-v1" ++ [0],
  asciiBytes "hybrid-sr25519-shrincs-128s-q20-rotate-v1" ++ [0]
]

theorem all_suite_labels_pairwise_disjoint : allSuiteLabels.Nodup := by
  decide

theorem all_rotation_labels_pairwise_disjoint : allRotationLabels.Nodup := by
  decide

theorem allSuiteLabels_valid (lbl : Bytes) (h : lbl ∈ allSuiteLabels) :
    isValidSuiteLabel lbl := by
  unfold allSuiteLabels at h
  simp only [List.mem_cons, List.not_mem_nil, or_false] at h
  rcases h with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide

/--
No suite label is a prefix of another distinct suite label (guaranteed by the
unique terminating NUL byte).
-/
theorem valid_labels_prefix_free {l1 l2 rest1 rest2 : Bytes}
    (h1 : isValidSuiteLabel l1) (h2 : isValidSuiteLabel l2)
    (heq : l1 ++ rest1 = l2 ++ rest2) :
    l1 = l2 ∧ rest1 = rest2 := by
  rcases h1 with ⟨hlen1, hlast1, hno1⟩
  rcases h2 with ⟨hlen2, hlast2, hno2⟩
  have split_last : ∀ (l : Bytes), l.length > 0 → l.getLast? = some 0 → l = l.dropLast ++ [0] := by
    intro l
    induction l with
    | nil => intro hpos; simp at hpos
    | cons a as ih =>
      intro _ hlast
      cases as with
      | nil =>
        simp at hlast
        subst hlast
        rfl
      | cons b bs =>
        have hpos' : (b :: bs).length > 0 := by simp
        have hlast' : (b :: bs).getLast? = some 0 := by simpa using hlast
        have hrec := ih hpos' hlast'
        simp only [List.dropLast_cons_of_ne_nil (List.cons_ne_nil b bs), List.cons_append]
        exact congrArg (a :: ·) hrec
  have e1 := split_last l1 hlen1 hlast1
  have e2 := split_last l2 hlen2 hlast2
  have noZero : ∀ (xs : Bytes), xs.all (· != 0) = true → ∀ x ∈ xs, x ≠ 0 := by
    intro xs hall x hx h0
    have := List.all_eq_true.mp hall x hx
    subst h0
    simp at this
  have nz1 := noZero l1.dropLast hno1
  have nz2 := noZero l2.dropLast hno2
  -- Prove by induction on two zero-free prefixes that `p1 ++ 0 :: r1 = p2 ++ 0 :: r2` implies `p1 = p2 ∧ r1 = r2`.
  have aux : ∀ (p1 p2 r1 r2 : Bytes),
      (∀ x ∈ p1, x ≠ 0) → (∀ x ∈ p2, x ≠ 0) →
      p1 ++ (0 :: r1) = p2 ++ (0 :: r2) →
      p1 = p2 ∧ r1 = r2 := by
    intro p1
    induction p1 with
    | nil =>
      intro p2 r1 r2 _ hp2 h
      cases p2 with
      | nil =>
        simp at h
        exact ⟨rfl, h⟩
      | cons y ys =>
        simp at h
        exact absurd h.1.symm (hp2 y (List.mem_cons_self ..))
    | cons x xs ih =>
      intro p2 r1 r2 hp1 hp2 h
      cases p2 with
      | nil =>
        simp at h
        exact absurd h.1 (hp1 x (List.mem_cons_self ..))
      | cons y ys =>
        simp at h
        rcases h with ⟨hxy, htail⟩
        have ⟨hxs, hr⟩ := ih ys r1 r2
          (fun a ha => hp1 a (List.mem_cons_of_mem x ha))
          (fun a ha => hp2 a (List.mem_cons_of_mem y ha))
          htail
        exact ⟨by rw [hxy, hxs], hr⟩
  rw [e1, e2] at heq
  simp only [List.append_assoc, List.singleton_append] at heq
  have ⟨hd, hr⟩ := aux l1.dropLast l2.dropLast rest1 rest2 nz1 nz2 heq
  exact ⟨by rw [e1, e2, hd], hr⟩

end PQHybridSign.Domain
