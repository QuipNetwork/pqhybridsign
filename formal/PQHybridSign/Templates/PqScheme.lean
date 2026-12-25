-- SPDX-License-Identifier: AGPL-3.0-or-later
import PQHybridSign.Core.Types
import PQHybridSign.Core.Domain
import PQHybridSign.Core.Component

/-!
# Compile-Enforced Integration Template: New Stateless Post-Quantum Scheme

To integrate a new stateless post-quantum signature scheme (e.g., ML-DSA-65,
ML-DSA-87, FN-DSA-1024, SLH-DSA-SHA2-128s) into `pqhybridsign`, an implementer
MUST instantiate `PqSchemeTemplate`. Lean statically checks:

1. **Exact Component Sizes & Encoding Compatibility**:
   - Fixed-length (`.fixed n`): `spec.minSignatureLen = n ∧ spec.maxSignatureLen = n`.
   - Variable-length 1-byte delta (`.delta minL maxL hRange`):
     `spec.minSignatureLen = minL ∧ spec.maxSignatureLen = maxL` with `minL ≤ maxL ≤ minL + 255`,
     faithfully supporting variable-length schemes such as `Falcon512` (`600..=666`).
2. **Explicit Nonce Strategy (`PqNonceStrategy`)**:
   - Either `.wrapperHedged` where `spec.signHedged` and `spec.signDeterministic`
     provably factor through `deriveComponentSeed` under valid, distinct, prefix-free
     domains (`isPrefixFreeAgainst ... allHashDomains`), preventing unhedged RNG passthrough (F-04),
   - Or `.primitiveInternal` for standards (such as FIPS 204 ML-DSA or FIPS 205 SLH-DSA)
     whose specification defines internal hedged/deterministic signing: the template
     still requires an explicit internal PRF key extractor (`prfKeyLen > 0`),
     injective `(k, rnd, msg)` preimage construction, and factorization of
     `signWithInternalRnd` through `signFromInternalSeed sk msg (internalPrf (internalPrfPreimage (extractPrfKey sk) rnd msg))`,
     so raw unhedged RNG passthrough cannot instantiate `.primitiveInternal` (F-04).
3. **Length-Before-Entropy & Fail-Closed RNG (QPA-07)**: Enforced directly by
   `PqSpec.sign_checks_lengths_before_entropy` and `sign_entropy_failure_fails_closed`.
4. **Correctness & Canonical Verification**: Valid signatures verify within
   `[minSignatureLen, maxSignatureLen]`; wrong key/signature lengths are always rejected.
-/

namespace PQHybridSign.Templates

open PQHybridSign
open PQHybridSign.Domain
open PQHybridSign.Component

inductive PqWireEncoding where
  | fixed (sigLen : Nat)
  | delta (minLen maxLen : Nat) (hRange : minLen ≤ maxLen ∧ maxLen ≤ minLen + 255)

/-- Explicit PQ nonce strategy bound directly to `spec.signHedged` and `spec.signDeterministic`. -/
inductive PqNonceStrategy (spec : PqSpec) where
  | wrapperHedged
      (deterministicNonceDomain : Bytes)
      (hedgedNonceDomain : Bytes)
      (signFromSeed : Bytes → Bytes → Bytes → Except CoreError Bytes)
      (det_domain_valid : isValidSuiteLabel deterministicNonceDomain)
      (hedged_domain_valid : isValidSuiteLabel hedgedNonceDomain)
      (hedged_det_disjoint : deterministicNonceDomain ≠ hedgedNonceDomain)
      (det_domain_prefix_free : isPrefixFreeAgainst deterministicNonceDomain allHashDomains)
      (hedged_domain_prefix_free : isPrefixFreeAgainst hedgedNonceDomain allHashDomains)
      (hedged_factors :
        ∀ sk msg rnd,
          sk.length = spec.secretKeyLen →
          spec.signHedged sk msg (some rnd) =
            signFromSeed sk msg (deriveComponentSeed hedgedNonceDomain sk rnd msg))
      (det_factors :
        ∀ sk msg nonce,
          sk.length = spec.secretKeyLen →
          spec.signDeterministic sk msg nonce =
            signFromSeed sk msg (deriveComponentSeed deterministicNonceDomain sk nonce msg))
  | primitiveInternal
      (prfKeyLen : Nat)
      (prfKeyLen_pos : prfKeyLen > 0)
      (extractPrfKey : Bytes → Bytes)
      (extractPrfKey_len : ∀ sk, sk.length = spec.secretKeyLen → (extractPrfKey sk).length = prfKeyLen)
      (internalPrfPreimage : Bytes → Bytes → Bytes → Bytes)
      (internalPrf : Bytes → Bytes)
      (signFromInternalSeed : Bytes → Bytes → Bytes → Except CoreError Bytes)
      (signWithInternalRnd : Bytes → Bytes → Bytes → Except CoreError Bytes)
      (internal_prf_factors :
        ∀ sk msg rnd,
          sk.length = spec.secretKeyLen →
          signWithInternalRnd sk msg rnd =
            signFromInternalSeed sk msg
              (internalPrf (internalPrfPreimage (extractPrfKey sk) rnd msg)))
      (preimage_injective :
        ∀ k1 k2 r1 r2 m1 m2,
          k1.length = prfKeyLen →
          k2.length = prfKeyLen →
          r1.length = 32 →
          r2.length = 32 →
          internalPrfPreimage k1 r1 m1 = internalPrfPreimage k2 r2 m2 →
          k1 = k2 ∧ r1 = r2 ∧ m1 = m2)
      (det_uses_zero_rnd :
        ∀ sk msg nonce,
          sk.length = spec.secretKeyLen →
          spec.signDeterministic sk msg nonce =
            signWithInternalRnd sk msg (List.replicate 32 0))
      (hedged_uses_internal_prf :
        ∀ sk msg rnd,
          sk.length = spec.secretKeyLen →
          spec.signHedged sk msg (some rnd) =
            signWithInternalRnd sk msg rnd)
      (det_ignores_nonce :
        ∀ sk msg n1 n2,
          spec.signDeterministic sk msg n1 = spec.signDeterministic sk msg n2)

structure PqSchemeTemplate where
  /-- Concrete `PqSpec` behavior and correctness proofs. -/
  spec : PqSpec
  /-- Wire encoding (fixed or 1-byte delta). -/
  encoding : PqWireEncoding
  /-- Nonce-derivation strategy (wrapper-hedged or FIPS-internal). -/
  nonceStrategy : PqNonceStrategy spec
  /-- Proof: encoding bounds match `spec.minSignatureLen` and `spec.maxSignatureLen`. -/
  encoding_matches_spec :
    match encoding with
    | .fixed n => spec.minSignatureLen = n ∧ spec.maxSignatureLen = n
    | .delta minL maxL _ => spec.minSignatureLen = minL ∧ spec.maxSignatureLen = maxL

theorem PqSchemeTemplate.delta_fits_single_byte (t : PqSchemeTemplate)
    {minL maxL : Nat} {hR : minL ≤ maxL ∧ maxL ≤ minL + 255}
    (_h : t.encoding = .delta minL maxL hR) :
    maxL - minL < 256 := by
  omega

theorem PqSchemeTemplate.wrapperHedged_preimages_disjoint
    (t : PqSchemeTemplate)
    {detDom hedgedDom : Bytes} {sfs hdv hhv hdisj hdpf hhpf hhf hdf}
    (_h : t.nonceStrategy = .wrapperHedged detDom hedgedDom sfs hdv hhv hdisj hdpf hhpf hhf hdf)
    (sk1 sk2 e1 e2 m1 m2 : Bytes) :
    deriveSeedPreimage detDom sk1 e1 m1 ≠
    deriveSeedPreimage hedgedDom sk2 e2 m2 :=
  hedged_vs_deterministic_seed_disjoint detDom hedgedDom sk1 sk2 e1 e2 m1 m2 hdv hhv hdisj

theorem PqSchemeTemplate.primitiveInternal_det_matches_zero_hedged
    (t : PqSchemeTemplate)
    {prfKeyLen hpos extractPrfKey hExtractLen preimage prf signFromSeed signWithInternalRnd
      hFactors hInj hdet hhedged hign}
    (_h : t.nonceStrategy = .primitiveInternal prfKeyLen hpos extractPrfKey hExtractLen
      preimage prf signFromSeed signWithInternalRnd hFactors hInj hdet hhedged hign)
    (sk msg nonce : Bytes) (hsk : sk.length = t.spec.secretKeyLen) :
    t.spec.signDeterministic sk msg nonce =
      t.spec.signHedged sk msg (some (List.replicate 32 0)) := by
  rw [hdet sk msg nonce hsk, hhedged sk msg (List.replicate 32 0) hsk]

/--
**Theorem (F-04 Stuck-RNG Non-Collision for `primitiveInternal`)**:
Even if the caller's RNG is completely stuck (`r` fixed, `r.length = 32`), signing
two distinct messages `m1 ≠ m2` under a valid secret key `sk` NEVER feeds identical
preimages into the primitive's internal PRF.
-/
theorem PqSchemeTemplate.primitiveInternal_distinct_msgs_distinct_preimages
    (t : PqSchemeTemplate)
    {prfKeyLen hpos extractPrfKey hExtractLen preimage prf signFromSeed signWithInternalRnd
      hFactors hInj hdet hhedged hign}
    (_h : t.nonceStrategy = .primitiveInternal prfKeyLen hpos extractPrfKey hExtractLen
      preimage prf signFromSeed signWithInternalRnd hFactors hInj hdet hhedged hign)
    (sk r m1 m2 : Bytes)
    (hsk : sk.length = t.spec.secretKeyLen) (hr : r.length = 32) (hne : m1 ≠ m2) :
    preimage (extractPrfKey sk) r m1 ≠ preimage (extractPrfKey sk) r m2 := by
  intro heq
  have hk := hExtractLen sk hsk
  have ⟨_, _, hm⟩ := hInj (extractPrfKey sk) (extractPrfKey sk) r r m1 m2 hk hk hr hr heq
  exact hne hm

end PQHybridSign.Templates
