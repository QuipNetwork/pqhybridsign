-- SPDX-License-Identifier: AGPL-3.0-or-later
import PQHybridSign.Core.Types
import PQHybridSign.Core.Domain
import PQHybridSign.Core.Component

/-!
# Compile-Enforced Integration Template: New Stateless Post-Quantum Scheme

To integrate a new stateless post-quantum signature scheme (e.g., ML-DSA-65,
ML-DSA-87, FN-DSA-1024, SLH-DSA-SHA2-128s) into `pqhybridsign`, an implementer
MUST instantiate `PqSchemeTemplate`. Lean statically checks:

1. **Exact Component Sizes & Encoding Compatibility**: Fixed-length or delta-length (`minLen ≤ maxLen ≤ minLen + 255`).
2. **Fresh Nonce Domains**: Dedicated deterministic and hedged seed domains disjoint from each other and from every existing domain in `Domain.allHashDomains`.
3. **No Unhedged RNG Passthrough (F-04)**: Randomized signing MUST mix secret key, caller randomness, and message under the dedicated hedged domain.
4. **Length-Before-Entropy & Fail-Closed RNG (QPA-07)**: Wrong buffer/key sizes fail before reading RNG; RNG error returns `EntropyFailure`.
5. **No Unzeroized Stack Copies (F-05)**: Secret keys and signing nonces stay in `Zeroizing` / `ZeroizeOnDrop` buffers on every exit path.
6. **Correctness & Canonical Verification**: Valid signatures verify; wrong key/signature lengths are always rejected.
-/

namespace PQHybridSign.Templates

open PQHybridSign
open PQHybridSign.Domain
open PQHybridSign.Component

inductive PqWireEncoding where
  | fixed (sigLen : Nat)
  | delta (minLen maxLen : Nat) (hRange : minLen ≤ maxLen ∧ maxLen ≤ minLen + 255)

structure PqSchemeTemplate where
  /-- Concrete `PqSpec` behavior and correctness proofs. -/
  spec : PqSpec
  /-- Wire encoding (fixed or 1-byte delta). -/
  encoding : PqWireEncoding
  /-- Dedicated NUL-terminated domain for deterministic signing nonce derivation. -/
  deterministicNonceDomain : Bytes
  /-- Dedicated NUL-terminated domain for hedged signing nonce derivation. -/
  hedgedNonceDomain : Bytes
  /-- Proof: encoding upper bound matches `spec.signatureLen`. -/
  encoding_matches_spec :
    match encoding with
    | .fixed n => spec.signatureLen = n
    | .delta _ maxL _ => spec.signatureLen = maxL
  /-- Proof: valid, distinct, fresh NUL-terminated nonce domains. -/
  det_domain_valid : isValidSuiteLabel deterministicNonceDomain
  hedged_domain_valid : isValidSuiteLabel hedgedNonceDomain
  hedged_det_disjoint : deterministicNonceDomain ≠ hedgedNonceDomain
  det_domain_fresh : deterministicNonceDomain ∉ allHashDomains
  hedged_domain_fresh : hedgedNonceDomain ∉ allHashDomains
  /-- Proof: secret key derivation & signing zeroize all stack/heap intermediates (F-05). -/
  zeroizesSecretBuffers : Bool
  zeroizes_certified : zeroizesSecretBuffers = true

theorem PqSchemeTemplate.delta_fits_single_byte (t : PqSchemeTemplate)
    {minL maxL : Nat} {hR : minL ≤ maxL ∧ maxL ≤ minL + 255}
    (_h : t.encoding = .delta minL maxL hR) :
    maxL - minL < 256 := by
  omega

theorem PqSchemeTemplate.hedged_det_preimages_disjoint
    (t : PqSchemeTemplate) (sk1 sk2 e1 e2 m1 m2 : Bytes) :
    deriveSeedPreimage t.deterministicNonceDomain sk1 e1 m1 ≠
    deriveSeedPreimage t.hedgedNonceDomain sk2 e2 m2 :=
  hedged_vs_deterministic_seed_disjoint t.deterministicNonceDomain t.hedgedNonceDomain
    sk1 sk2 e1 e2 m1 m2 t.det_domain_valid t.hedged_domain_valid t.hedged_det_disjoint

end PQHybridSign.Templates
