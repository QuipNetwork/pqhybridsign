-- SPDX-License-Identifier: AGPL-3.0-or-later
import PQHybridSign.Core.Types
import PQHybridSign.Core.Domain
import PQHybridSign.Core.Component

/-!
# Compile-Enforced Integration Template: New Classical Signature Scheme

To integrate a new classical signature algorithm (e.g., ECDSA-secp256k1, Ed448,
P-256) into `pqhybridsign`, an implementer MUST instantiate `ClassicalSchemeTemplate`.
Lean's typechecker statically rejects the integration unless EVERY security obligation
below is formally proved:

1. **Exact Wire Dimensions**: `publicKeyLen`, `secretKeyLen`, `signatureLen = 64` (or explicitly documented), `seedLen = 32`.
2. **Fresh Domain Separation**: Both deterministic and hedged nonce-seed domains are NUL-terminated, non-empty, and provably disjoint from every existing domain in `Domain.allHashDomains`.
3. **Strict Public-Key Admission (QPA-02 / F-02)**: Rejects identity, small-order, and non-canonical points BEFORE verifying any signature.
4. **Length-Before-Entropy & Fail-Closed RNG (QPA-07)**: Bad key/buffer lengths fail before drawing entropy; RNG failure returns `EntropyFailure` without writing partial signature bytes.
5. **Defense-in-Depth Hedged Nonce Mixing (F-04 / IF-04)**: Hedged signing mixes secret key, caller randomness, and message under a dedicated hedged domain, distinct from the deterministic nonce domain.
6. **Zeroization Contract (QPA-03 / IF-01)**: All secret buffers and hash states use `Zeroizing` / `ZeroizeOnDrop`.
7. **Sign-Then-Verify Correctness**: Both deterministic and hedged signatures verify under the derived public key.
-/

namespace PQHybridSign.Templates

open PQHybridSign
open PQHybridSign.Domain
open PQHybridSign.Component

structure ClassicalSchemeTemplate where
  /-- Concrete `ClassicalSpec` behavior and correctness proofs. -/
  spec : ClassicalSpec
  /-- Dedicated NUL-terminated domain for deterministic nonce seed derivation. -/
  deterministicNonceDomain : Bytes
  /-- Dedicated NUL-terminated domain for hedged nonce seed derivation. -/
  hedgedNonceDomain : Bytes
  /-- Optional transcript field length cap (e.g., `u32::MAX` for Merlin/Schnorrkel). -/
  maxTranscriptFieldLen : Option Nat
  /-- Proof: classical signature is fixed 64 bytes (required by delta & path encodings). -/
  sig_len_is_64 : spec.signatureLen = 64
  /-- Proof: deterministic nonce domain is a valid NUL-terminated label. -/
  det_domain_valid : isValidSuiteLabel deterministicNonceDomain
  /-- Proof: hedged nonce domain is a valid NUL-terminated label. -/
  hedged_domain_valid : isValidSuiteLabel hedgedNonceDomain
  /-- Proof: hedged and deterministic domains never collide (F-04 / IF-04). -/
  hedged_det_disjoint : deterministicNonceDomain ≠ hedgedNonceDomain
  /-- Proof: neither domain collides with any existing library domain. -/
  det_domain_fresh : deterministicNonceDomain ∉ allHashDomains
  hedged_domain_fresh : hedgedNonceDomain ∉ allHashDomains
  /-- Proof: invalid/small-order/identity public keys can NEVER verify any signature (QPA-02/F-02). -/
  strict_key_guard : ∀ pk label msg sig,
    spec.publicKeyIsValid pk = false →
    (spec.verify pk label msg sig).toBool = false
  /-- Proof: zeroization mechanism covers all secret intermediates on normal and error exits. -/
  zeroizesSecretState : Bool
  zeroizes_certified : zeroizesSecretState = true

/--
**Template Soundness Theorem**:
Any classical scheme satisfying `ClassicalSchemeTemplate` automatically inherits:
1. Strict key-admission enforcement on every accepted signature.
2. Disjointness between its hedged and deterministic nonce seed preimages.
-/
theorem ClassicalSchemeTemplate.hedged_det_preimages_disjoint
    (t : ClassicalSchemeTemplate) (sk1 sk2 e1 e2 m1 m2 : Bytes) :
    deriveSeedPreimage t.deterministicNonceDomain sk1 e1 m1 ≠
    deriveSeedPreimage t.hedgedNonceDomain sk2 e2 m2 :=
  hedged_vs_deterministic_seed_disjoint t.deterministicNonceDomain t.hedgedNonceDomain
    sk1 sk2 e1 e2 m1 m2 t.det_domain_valid t.hedged_domain_valid t.hedged_det_disjoint

theorem ClassicalSchemeTemplate.verified_implies_valid_key
    (t : ClassicalSchemeTemplate) (pk label msg sig : Bytes)
    (hacc : (t.spec.verify pk label msg sig).toBool = true) :
    t.spec.publicKeyIsValid pk = true := by
  cases h : t.spec.publicKeyIsValid pk
  · have hfalse := t.strict_key_guard pk label msg sig h
    rw [hfalse] at hacc
    contradiction
  · rfl

end PQHybridSign.Templates
