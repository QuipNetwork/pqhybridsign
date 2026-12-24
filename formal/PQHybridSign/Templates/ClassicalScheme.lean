-- SPDX-License-Identifier: AGPL-3.0-or-later
import PQHybridSign.Core.Types
import PQHybridSign.Core.Domain
import PQHybridSign.Core.Component

/-!
# Compile-Enforced Integration Template: New Classical Signature Scheme

To integrate a new classical signature algorithm (e.g., ECDSA-secp256k1, Ed448,
P-256) into `pqhybridsign`, an implementer MUST instantiate `ClassicalSchemeTemplate`.
Lean's typechecker statically rejects the integration unless EVERY behavioral
security obligation below is formally proved:

1. **Exact Wire Dimensions**: `publicKeyLen`, `secretKeyLen`, `signatureLen = 64`.
2. **Explicit Nonce Strategy (`ClassicalNonceStrategy`)**:
   - Either `.wrapperHedged` where `spec.signHedged` and `spec.signDeterministic`
     provably factor through `deriveHedgedSeedWithLabel` / `deriveComponentSeed`
     under valid, distinct, fresh, prefix-free domains (`isPrefixFreeAgainst ... allHashDomains`),
   - Or `.primitiveDeterministic` (RFC 8032 Ed25519-style) where `spec.signHedged`
     provably agrees with `spec.signDeterministic` without unhedged RNG passthrough.
3. **Strict Public-Key Admission (QPA-02 / F-02)**: Rejects identity, small-order,
   and non-canonical points BEFORE verifying any signature (with exact `(pk, msg, label, sig)` order).
4. **Length-Before-Entropy & Fail-Closed RNG (QPA-07)**: Enforced directly by
   `ClassicalSpec.sign_checks_lengths_before_entropy` and `sign_entropy_failure_fails_closed`.
5. **Transcript Bound Parity (QPA-09)**: Template `maxTranscriptFieldLen` equals
   `spec.maxTranscriptFieldLen`.
6. **Sign-Then-Verify Correctness**: Both deterministic and hedged signatures verify
   under the derived public key.
-/

namespace PQHybridSign.Templates

open PQHybridSign
open PQHybridSign.Domain
open PQHybridSign.Component

/-- Nonce-derivation strategy bound directly to `spec.signHedged` and `spec.signDeterministic`. -/
inductive ClassicalNonceStrategy (spec : ClassicalSpec) where
  | wrapperHedged
      (deterministicNonceDomain : Bytes)
      (hedgedNonceDomain : Bytes)
      (signFromSeed : Bytes → Bytes → Bytes → Bytes → Except CoreError Bytes)
      (det_domain_valid : isValidSuiteLabel deterministicNonceDomain)
      (hedged_domain_valid : isValidSuiteLabel hedgedNonceDomain)
      (hedged_det_disjoint : deterministicNonceDomain ≠ hedgedNonceDomain)
      (det_domain_prefix_free : isPrefixFreeAgainst deterministicNonceDomain allHashDomains)
      (hedged_domain_prefix_free : isPrefixFreeAgainst hedgedNonceDomain allHashDomains)
      (hedged_factors :
        ∀ sk msg label rnd,
          sk.length = spec.secretKeyLen →
          (∀ limit, spec.maxTranscriptFieldLen = some limit → msg.length ≤ limit ∧ label.length ≤ limit) →
          spec.signHedged sk msg label (some rnd) =
            signFromSeed sk msg label (deriveHedgedSeedWithLabel hedgedNonceDomain sk rnd label msg))
      (det_factors :
        ∀ sk msg nonce label,
          sk.length = spec.secretKeyLen →
          (∀ limit, spec.maxTranscriptFieldLen = some limit → msg.length ≤ limit ∧ label.length ≤ limit) →
          spec.signDeterministic sk msg nonce label =
            signFromSeed sk msg label (deriveComponentSeed deterministicNonceDomain sk nonce msg))
  | primitiveDeterministic
      (hedged_matches_det :
        ∀ sk msg label rng,
          sk.length = spec.secretKeyLen →
          (∀ limit, spec.maxTranscriptFieldLen = some limit → msg.length ≤ limit ∧ label.length ≤ limit) →
          spec.signHedged sk msg label rng = spec.signDeterministic sk msg [] label)

structure ClassicalSchemeTemplate where
  /-- Concrete `ClassicalSpec` behavior and correctness proofs. -/
  spec : ClassicalSpec
  /-- Explicit nonce strategy proving no unhedged RNG passthrough (F-04 / IF-04). -/
  nonceStrategy : ClassicalNonceStrategy spec
  /-- Optional transcript field length cap (e.g., `u32::MAX` for Merlin/Schnorrkel). -/
  maxTranscriptFieldLen : Option Nat
  /-- Proof: declared transcript cap matches `spec.maxTranscriptFieldLen`. -/
  maxTranscriptFieldLen_matches : spec.maxTranscriptFieldLen = maxTranscriptFieldLen
  /-- Proof: classical signature is fixed 64 bytes (required by delta & path encodings). -/
  sig_len_is_64 : spec.signatureLen = 64
  /-- Proof: invalid/small-order/identity public keys can NEVER verify any signature (QPA-02/F-02). -/
  strict_key_guard : ∀ pk msg label sig,
    spec.publicKeyIsValid pk = false →
    (spec.verify pk msg label sig).toBool = false

/--
**Template Soundness Theorem (Strict Key Admission)**:
Any accepted signature from a `ClassicalSchemeTemplate` guarantees a valid
admitted public key (using exact `(pk, msg, label, sig)` argument order).
-/
theorem ClassicalSchemeTemplate.verified_implies_valid_key
    (t : ClassicalSchemeTemplate) (pk msg label sig : Bytes)
    (hacc : (t.spec.verify pk msg label sig).toBool = true) :
    t.spec.publicKeyIsValid pk = true := by
  cases h : t.spec.publicKeyIsValid pk
  · have hfalse := t.strict_key_guard pk msg label sig h
    rw [hfalse] at hacc
    contradiction
  · rfl

/--
**Template Soundness Theorem (Hedged vs Deterministic Preimage Disjointness)**:
Any wrapper-hedged `ClassicalSchemeTemplate` guarantees that its 4-field hedged
seed preimages never collide with its 3-field deterministic seed preimages.
-/
theorem ClassicalSchemeTemplate.wrapperHedged_preimages_disjoint
    (t : ClassicalSchemeTemplate)
    {detDom hedgedDom : Bytes} {sfs hdv hhv hdisj hdpf hhpf hhf hdf}
    (_h : t.nonceStrategy = .wrapperHedged detDom hedgedDom sfs hdv hhv hdisj hdpf hhpf hhf hdf)
    (sk1 sk2 rnd1 label1 e2 m1 m2 : Bytes) :
    deriveHedgedSeedWithLabelPreimage hedgedDom sk1 rnd1 label1 m1 ≠
    deriveSeedPreimage detDom sk2 e2 m2 :=
  hedged_with_label_vs_det_seed_disjoint hedgedDom detDom sk1 sk2 rnd1 label1 e2 m1 m2
    hhv hdv (Ne.symm hdisj)

end PQHybridSign.Templates
