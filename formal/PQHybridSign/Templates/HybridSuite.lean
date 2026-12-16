-- SPDX-License-Identifier: AGPL-3.0-or-later
import PQHybridSign.Core.Types
import PQHybridSign.Core.Domain
import PQHybridSign.Core.Message
import PQHybridSign.Core.Composite
import PQHybridSign.Bindings.Abi
import PQHybridSign.Templates.ClassicalScheme
import PQHybridSign.Templates.PqScheme
import PQHybridSign.Templates.StatefulPqScheme

/-!
# Compile-Enforced Integration Templates: Stateless & Stateful Hybrid Suites

Combines certified component templates into first-class stateless (`HybridSuiteTemplate`)
and stateful (`StatefulHybridSuiteTemplate`) hybrid suites with compile-checked
guarantees for:
1. **Fresh Prefix-Free Labels**: Valid NUL-terminated suite (and rotation) labels
   disjoint from all existing suite labels and rotation labels across all four
   SHRINCS profiles AND prefix-free against `Domain.allHashDomains`.
2. **Fresh ABI Registration**: Stable `abiCode` not in `1..=6`, and stable `abiName`
   disjoint from `"ED-ML-44".."SR-SH"`.
3. **Optional QUIP HD Algorithm ID** (stateless suites): Distinct from
   `{0x102, 0x202, 0x302, 0x402}` and `< 2^31`.
4. **Automatic Cross-Suite `M'` & HKDF Separation**: Derived directly from
   `Message.buildMPrime_injective` and `Domain.valid_labels_prefix_free`.
-/

namespace PQHybridSign.Templates

open PQHybridSign
open PQHybridSign.Domain
open PQHybridSign.Message
open PQHybridSign.Composite
open PQHybridSign.Bindings

def existingSuiteAbiCodes : List UInt8 := [1, 2, 3, 4, 5, 6]
def existingSuiteAbiNames : List String :=
  ["ED-ML-44", "ED-FN-512", "SR-ML-44", "SR-FN-512", "ED-SH", "SR-SH"]
def existingQuipHdAlgorithms : List UInt32 := [0x102, 0x202, 0x302, 0x402]

structure HybridSuiteTemplate where
  /-- Certified classical component template. -/
  classical : ClassicalSchemeTemplate
  /-- Certified post-quantum component template. -/
  pq : PqSchemeTemplate
  /-- Canonical NUL-terminated suite label (e.g., `"hybrid-ed25519-mldsa65-v1\0"`). -/
  suiteLabel : Bytes
  /-- New stable ABI integer code (must not collide with `1..=6`). -/
  abiCode : UInt8
  /-- New stable ABI string name (must not collide with `"ED-ML-44".."SR-SH"`). -/
  abiName : String
  /-- Optional QUIP HD v1 algorithm level (`< 2^31`, distinct from `0x102..0x402`). -/
  quipHdAlg : Option UInt32
  /-- Proof: suite label is valid NUL-terminated, fresh, and prefix-free against all hash domains. -/
  label_valid : isValidSuiteLabel suiteLabel
  label_fresh_signing : suiteLabel ∉ allSuiteLabels
  label_fresh_rotation : suiteLabel ∉ allRotationLabels
  label_prefix_free_hash : isPrefixFreeAgainst suiteLabel allHashDomains
  /-- Proof: ABI code is non-zero and disjoint from existing suite codes `1..=6`. -/
  abiCode_nonzero : abiCode ≠ 0
  abiCode_fresh : abiCode ∉ existingSuiteAbiCodes
  /-- Proof: ABI name is non-empty and disjoint from existing suite names. -/
  abiName_nonempty : abiName ≠ ""
  abiName_fresh : abiName ∉ existingSuiteAbiNames
  /-- Proof: if QUIP HD algorithm is assigned, it is `< 2^31` and disjoint from existing ones. -/
  quipHdAlg_valid : ∀ alg, quipHdAlg = some alg →
    alg.toNat < 0x80000000 ∧ alg ∉ existingQuipHdAlgorithms

/--
**Theorem (Cross-Suite Frame Disjointness)**:
No `M'` frame built for a newly integrated `HybridSuiteTemplate` can ever collide
with an `M'` frame built for ANY existing suite in `allSuiteLabels`, regardless of
public keys, contexts, or messages.
-/
theorem HybridSuiteTemplate.mPrime_disjoint_from_existing_suites
    (t : HybridSuiteTemplate) {existingLabel : Bytes}
    (hex : existingLabel ∈ allSuiteLabels)
    (c1 c2 ctx1 ctx2 m1 m2 out : Bytes)
    (h1 : buildMPrime t.suiteLabel c1 ctx1 m1 = .ok out)
    (h2 : buildMPrime existingLabel c2 ctx2 m2 = .ok out) :
    False := by
  have hvalidEx : isValidSuiteLabel existingLabel := allSuiteLabels_valid existingLabel hex
  have ⟨hEq, _, _, _⟩ := buildMPrime_injective t.label_valid hvalidEx h1 h2
  exact t.label_fresh_signing (hEq ▸ hex)

/--
**Theorem (Cross-Suite HKDF Component Seed Disjointness)**:
Because `t.suiteLabel` is disjoint from `allSuiteLabels`, its HKDF `classical/`
and `pq/` info strings are provably distinct from every existing suite's info strings.
-/
theorem HybridSuiteTemplate.hkdf_classical_info_disjoint_from_existing
    (t : HybridSuiteTemplate) {existingLabel : Bytes}
    (hex : existingLabel ∈ allSuiteLabels) :
    hkdfClassicalPrefix ++ t.suiteLabel ≠ hkdfClassicalPrefix ++ existingLabel := by
  intro h
  have hEq := List.append_cancel_left h
  exact t.label_fresh_signing (hEq ▸ hex)

theorem HybridSuiteTemplate.hkdf_pq_info_disjoint_from_existing
    (t : HybridSuiteTemplate) {existingLabel : Bytes}
    (hex : existingLabel ∈ allSuiteLabels) :
    hkdfPqPrefix ++ t.suiteLabel ≠ hkdfPqPrefix ++ existingLabel := by
  intro h
  have hEq := List.append_cancel_left h
  exact t.label_fresh_signing (hEq ▸ hex)

-- ===========================================================================
-- Stateful Hybrid Suite Integration Template (`ED-SH` / `SR-SH` counterpart)
-- ===========================================================================

structure StatefulHybridSuiteTemplate where
  /-- Certified classical component template. -/
  classical : ClassicalSchemeTemplate
  /-- Certified stateful post-quantum component template. -/
  pq : StatefulPqSchemeTemplate
  /-- Canonical NUL-terminated signing suite label. -/
  suiteLabel : Bytes
  /-- Dedicated NUL-terminated rotation domain label (distinct from `suiteLabel`). -/
  rotateLabel : Bytes
  /-- New stable ABI integer code (must not collide with `1..=6`). -/
  abiCode : UInt8
  /-- New stable ABI string name (must not collide with `"ED-ML-44".."SR-SH"`). -/
  abiName : String
  /-- Proof: signing and rotation labels are valid, distinct, fresh, and prefix-free against all hash domains. -/
  label_valid : isValidSuiteLabel suiteLabel
  rotate_label_valid : isValidSuiteLabel rotateLabel
  labels_distinct : suiteLabel ≠ rotateLabel
  label_fresh_signing : suiteLabel ∉ allSuiteLabels
  label_fresh_rotation : suiteLabel ∉ allRotationLabels
  label_prefix_free_hash : isPrefixFreeAgainst suiteLabel allHashDomains
  rotate_fresh_signing : rotateLabel ∉ allSuiteLabels
  rotate_fresh_rotation : rotateLabel ∉ allRotationLabels
  rotate_prefix_free_hash : isPrefixFreeAgainst rotateLabel allHashDomains
  /-- Proof: ABI code and name are fresh. -/
  abiCode_nonzero : abiCode ≠ 0
  abiCode_fresh : abiCode ∉ existingSuiteAbiCodes
  abiName_nonempty : abiName ≠ ""
  abiName_fresh : abiName ∉ existingSuiteAbiNames

theorem StatefulHybridSuiteTemplate.signing_and_rotation_mPrime_disjoint
    (t : StatefulHybridSuiteTemplate)
    (c1 c2 ctx1 ctx2 m1 m2 out : Bytes)
    (h1 : buildMPrime t.suiteLabel c1 ctx1 m1 = .ok out)
    (h2 : buildMPrime t.rotateLabel c2 ctx2 m2 = .ok out) :
    False := by
  have ⟨hEq, _, _, _⟩ := buildMPrime_injective t.label_valid t.rotate_label_valid h1 h2
  exact t.labels_distinct hEq

theorem StatefulHybridSuiteTemplate.mPrime_disjoint_from_existing_suites
    (t : StatefulHybridSuiteTemplate) {existingLabel : Bytes}
    (hex : existingLabel ∈ allSuiteLabels)
    (c1 c2 ctx1 ctx2 m1 m2 out : Bytes)
    (h1 : buildMPrime t.suiteLabel c1 ctx1 m1 = .ok out)
    (h2 : buildMPrime existingLabel c2 ctx2 m2 = .ok out) :
    False := by
  have hvalidEx : isValidSuiteLabel existingLabel := allSuiteLabels_valid existingLabel hex
  have ⟨hEq, _, _, _⟩ := buildMPrime_injective t.label_valid hvalidEx h1 h2
  exact t.label_fresh_signing (hEq ▸ hex)

end PQHybridSign.Templates
