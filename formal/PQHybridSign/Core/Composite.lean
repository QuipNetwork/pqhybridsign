-- SPDX-License-Identifier: AGPL-3.0-or-later
import PQHybridSign.Core.Types
import PQHybridSign.Core.Domain
import PQHybridSign.Core.Message
import PQHybridSign.Core.Encoding
import PQHybridSign.Core.Component

/-!
# Stateless Composite Hybrid Signature Schemes (`composite.rs`, `composite_delta.rs`)

Formalizes both fixed-length (`EdMl44`, `SrMl44`) and delta-length (`EdFn512`, `SrFn512`)
composite sign and verify pipelines, proving:
1. **Correctness**: Any valid keypair signs and verifies under BOTH fixed (`signFixed_verify_correct`)
   and delta (`signDelta_verify_correct`) pipelines.
2. **Hybrid EUF-CMA Reduction**: Accepting a composite signature implies BOTH the classical
   verifier AND the post-quantum verifier accepted on the exact same key-bound `M'` frame
   with the exact parameter order `(pkC, mPrime, s.label, sigC)` matching `composite.rs` and
   `composite_delta.rs` (no short-circuiting, no single-component bypass).
3. **Strong Non-Separability / BUFF (QPA-05 / F-01)**: Under collision-resistant SHA-256,
   a valid composite signature uniquely binds `(suiteLabel, pkClassical, pkPq, ctx, msg)`.
   Swapping either key half, the suite label, or the context invalidates verification.
4. **Decode-Before-Framing Ordering (QPA-10)**: Malformed lengths, wrong delta bounds,
   and oversized transcripts are rejected before calling component verifiers.
5. **Fail-Closed Entropy & Output-Buffer Zeroing on Error (QPA-07)**: Any signing failure
   leaves the output buffer zeroed (`allZero`), never releasing a half-signed classical or
   post-quantum signature.
-/

namespace PQHybridSign.Composite

open PQHybridSign
open PQHybridSign.Domain
open PQHybridSign.Message
open PQHybridSign.Encoding
open PQHybridSign.Component

/-- Abstract stateless hybrid suite combining a classical and a PQ scheme. -/
structure StatelessSuiteSpec where
  suiteId : SuiteId
  label : Bytes
  label_valid : isValidSuiteLabel label
  classical : ClassicalSpec
  pq : PqSpec
  classical_sig_is_64 : classical.signatureLen = 64
  minPqSigLen : Option Nat -- `none` for fixed-length, `some minLen` for delta-length

def StatelessSuiteSpec.publicKeyLen (s : StatelessSuiteSpec) : Nat :=
  s.classical.publicKeyLen + s.pq.publicKeyLen

def StatelessSuiteSpec.secretKeyLen (s : StatelessSuiteSpec) : Nat :=
  s.classical.secretKeyLen + s.pq.secretKeyLen

def StatelessSuiteSpec.fixedSignatureLen (s : StatelessSuiteSpec) : Nat :=
  s.classical.signatureLen + s.pq.signatureLen

/--
Abstract `clear_on_error` wrapper matching `composite.rs::clear_on_error`.
Returns the written bytes on success, or an all-zero buffer of the same capacity on error.
-/
def clearOnError (bufCap : Nat) (action : Except CoreError Bytes) :
    Except CoreError Bytes × Bytes :=
  match action with
  | .ok out => (.ok out, out)
  | .error e => (.error e, List.replicate bufCap 0)

theorem clearOnError_zeroes_on_error (bufCap : Nat) (action : Except CoreError Bytes) (e : CoreError)
    (herr : action = .error e) :
    (clearOnError bufCap action).2 = List.replicate bufCap 0 := by
  simp [clearOnError, herr]

/-- Fixed-length composite sign (matching `composite::sign_fixed` / `composite.rs:283`). -/
def signFixed (s : StatelessSuiteSpec) (sk pk ctx msg : Bytes)
    (rngC rngPq : Option Bytes) : Except CoreError Bytes :=
  if sk.length ≠ s.secretKeyLen then
    .error (.badLength s.secretKeyLen sk.length)
  else if pk.length ≠ s.publicKeyLen then
    .error (.badLength s.publicKeyLen pk.length)
  else
    let comm := publicKeyCommitment s.label pk
    match buildMPrime s.label comm ctx msg with
    | .error e => .error e
    | .ok mPrime =>
      let skC := sk.take s.classical.secretKeyLen
      let skP := sk.drop s.classical.secretKeyLen
      match s.classical.signHedged skC mPrime s.label rngC with
      | .error e => .error e
      | .ok sigC =>
        match s.pq.signHedged skP mPrime rngPq with
        | .error e => .error e
        | .ok sigP =>
          if sigC.length ≠ s.classical.signatureLen then
            .error (.badLength s.classical.signatureLen sigC.length)
          else if sigP.length ≠ s.pq.signatureLen then
            .error (.badLength s.pq.signatureLen sigP.length)
          else
            .ok (sigC ++ sigP)

/--
Delta-length composite sign (matching `composite_delta::sign_with_scratch` /
`composite_delta.rs:146`): signs `mPrime` with both components, encodes the
variable-length PQ signature via `encodeDelta` (checking `minLen ≤ sigP.length ≤ minLen + 255`
and emitting `sigC(64) || deltaByte(1) || sigP`), and fails closed on any error.
-/
def signDelta (s : StatelessSuiteSpec) (minLen : Nat) (sk pk ctx msg : Bytes)
    (rngC rngPq : Option Bytes) : Except CoreError Bytes :=
  if sk.length ≠ s.secretKeyLen then
    .error (.badLength s.secretKeyLen sk.length)
  else if pk.length ≠ s.publicKeyLen then
    .error (.badLength s.publicKeyLen pk.length)
  else
    let comm := publicKeyCommitment s.label pk
    match buildMPrime s.label comm ctx msg with
    | .error e => .error e
    | .ok mPrime =>
      let skC := sk.take s.classical.secretKeyLen
      let skP := sk.drop s.classical.secretKeyLen
      match s.classical.signHedged skC mPrime s.label rngC with
      | .error e => .error e
      | .ok sigC =>
        match s.pq.signHedged skP mPrime rngPq with
        | .error e => .error e
        | .ok sigP =>
          encodeDelta { classical := sigC, pq := sigP } minLen

/--
Fixed-length composite verify (matching `composite::verify_fixed` / `composite.rs:434`):
checks lengths BEFORE building `M'`, then combines classical and PQ `Choice`
via non-short-circuiting `Choice.and`.
-/
def verifyFixed (s : StatelessSuiteSpec) (pk ctx msg sig : Bytes) : Except CoreError Choice :=
  if pk.length ≠ s.publicKeyLen then
    .error (.badLength s.publicKeyLen pk.length)
  else if sig.length ≠ s.fixedSignatureLen then
    .error (.badLength s.fixedSignatureLen sig.length)
  else
    let comm := publicKeyCommitment s.label pk
    match buildMPrime s.label comm ctx msg with
    | .error e => .error e
    | .ok mPrime =>
      let pkC := pk.take s.classical.publicKeyLen
      let pkP := pk.drop s.classical.publicKeyLen
      let sigC := sig.take s.classical.signatureLen
      let sigP := sig.drop s.classical.signatureLen
      let cOk := s.classical.verify pkC mPrime s.label sigC
      let pOk := s.pq.verify pkP mPrime sigP
      .ok (Choice.and cOk pOk)

/-- Delta-length composite verify (matching `composite_delta::verify` / `composite_delta.rs:286`). -/
def verifyDelta (s : StatelessSuiteSpec) (minLen : Nat) (pk ctx msg sig : Bytes) :
    Except CoreError Choice :=
  if pk.length ≠ s.publicKeyLen then
    .error (.badLength s.publicKeyLen pk.length)
  else
    match decodeDelta sig minLen with
    | .error e => .error e
    | .ok decoded =>
      let comm := publicKeyCommitment s.label pk
      match buildMPrime s.label comm ctx msg with
      | .error e => .error e
      | .ok mPrime =>
        let pkC := pk.take s.classical.publicKeyLen
        let pkP := pk.drop s.classical.publicKeyLen
        let cOk := s.classical.verify pkC mPrime s.label decoded.classical
        let pOk := s.pq.verify pkP mPrime decoded.pq
        .ok (Choice.and cOk pOk)

/--
**Theorem (Hybrid EUF-CMA Reduction — Fixed-Length)**:
Whenever `verifyFixed` accepts a signature (`Choice.toBool = true`), BOTH the
classical verifier (invoked on `(pkC, mPrime, s.label, sigC)`) AND the post-quantum
verifier accepted on the exact same key-committed `M'` frame.
-/
theorem verifyFixed_requires_both_components
    (s : StatelessSuiteSpec) (pk ctx msg sig : Bytes) (ch : Choice)
    (hv : verifyFixed s pk ctx msg sig = .ok ch)
    (hacc : ch.toBool = true) :
    ∃ mPrime,
      buildMPrime s.label (publicKeyCommitment s.label pk) ctx msg = .ok mPrime ∧
      (s.classical.verify (pk.take s.classical.publicKeyLen) mPrime s.label
        (sig.take s.classical.signatureLen)).toBool = true ∧
      (s.pq.verify (pk.drop s.classical.publicKeyLen) mPrime
        (sig.drop s.classical.signatureLen)).toBool = true := by
  unfold verifyFixed at hv
  split at hv; · contradiction
  split at hv; · contradiction
  cases hm : buildMPrime s.label (publicKeyCommitment s.label pk) ctx msg with
  | error e => simp [hm] at hv
  | ok mPrime =>
    simp only [hm, Except.ok.injEq] at hv
    subst hv
    have hboth := (Choice.and_true_iff _ _).mp hacc
    exact ⟨mPrime, rfl, hboth.1, hboth.2⟩

/--
**Theorem (Hybrid EUF-CMA Reduction — Delta-Length)**:
Whenever `verifyDelta` accepts a wire signature, `decodeDelta` succeeded canonically
AND both the classical verifier (invoked on `(pkC, mPrime, s.label, decoded.classical)`)
and PQ verifier accepted on the exact same `M'` frame.
-/
theorem verifyDelta_requires_both_components
    (s : StatelessSuiteSpec) (minLen : Nat) (pk ctx msg sig : Bytes) (ch : Choice)
    (hv : verifyDelta s minLen pk ctx msg sig = .ok ch)
    (hacc : ch.toBool = true) :
    ∃ decoded mPrime,
      decodeDelta sig minLen = .ok decoded ∧
      buildMPrime s.label (publicKeyCommitment s.label pk) ctx msg = .ok mPrime ∧
      (s.classical.verify (pk.take s.classical.publicKeyLen) mPrime s.label decoded.classical).toBool = true ∧
      (s.pq.verify (pk.drop s.classical.publicKeyLen) mPrime decoded.pq).toBool = true := by
  unfold verifyDelta at hv
  split at hv; · contradiction
  cases hd : decodeDelta sig minLen with
  | error e => simp [hd] at hv
  | ok decoded =>
    simp only [hd] at hv
    cases hm : buildMPrime s.label (publicKeyCommitment s.label pk) ctx msg with
    | error e => simp [hm] at hv
    | ok mPrime =>
      simp only [hm, Except.ok.injEq] at hv
      subst hv
      have hboth := (Choice.and_true_iff _ _).mp hacc
      exact ⟨decoded, mPrime, rfl, rfl, hboth.1, hboth.2⟩

/--
**Theorem (Fixed-Length Sign-Then-Verify Correctness)**:
Signing with a well-formed composite keypair and verifying under the matching
public key always succeeds and returns `Choice.mkTrue`.
-/
theorem signFixed_verify_correct
    (s : StatelessSuiteSpec) (sk pk ctx msg wire : Bytes) (rngC rngPq : Bytes)
    (hpkC : s.classical.publicKeyFromSecret (sk.take s.classical.secretKeyLen) =
            .ok (pk.take s.classical.publicKeyLen))
    (hpkValid : s.classical.publicKeyIsValid (pk.take s.classical.publicKeyLen) = true)
    (hpkP : s.pq.publicKeyFromSecret (sk.drop s.classical.secretKeyLen) =
            .ok (pk.drop s.classical.publicKeyLen))
    (hsign : signFixed s sk pk ctx msg (some rngC) (some rngPq) = .ok wire) :
    verifyFixed s pk ctx msg wire = .ok Choice.mkTrue := by
  unfold signFixed at hsign
  split at hsign; · contradiction
  split at hsign; · contradiction
  rename_i hsk hpk
  cases hm : buildMPrime s.label (publicKeyCommitment s.label pk) ctx msg with
  | error e => simp [hm] at hsign
  | ok mPrime =>
    simp only [hm] at hsign
    cases hsc : s.classical.signHedged (sk.take s.classical.secretKeyLen) mPrime s.label (some rngC) with
    | error e => simp [hsc] at hsign
    | ok sigC =>
      simp only [hsc] at hsign
      cases hsp : s.pq.signHedged (sk.drop s.classical.secretKeyLen) mPrime (some rngPq) with
      | error e => simp [hsp] at hsign
      | ok sigP =>
        simp only [hsp] at hsign
        split at hsign; · contradiction
        split at hsign; · contradiction
        rename_i hclen hplen
        have hclen' : sigC.length = s.classical.signatureLen := Classical.not_not.mp hclen
        have hplen' : sigP.length = s.pq.signatureLen := Classical.not_not.mp hplen
        simp only [Except.ok.injEq] at hsign
        subst hsign
        unfold verifyFixed
        have hwireLen : (sigC ++ sigP).length = s.fixedSignatureLen := by
          unfold StatelessSuiteSpec.fixedSignatureLen
          simp [hclen', hplen']
        have htake : (sigC ++ sigP).take s.classical.signatureLen = sigC := List.take_left' hclen'
        have hdrop : (sigC ++ sigP).drop s.classical.signatureLen = sigP := List.drop_left' hclen'
        have hcOk := s.classical.correctness_hedged _ _ mPrime s.label rngC sigC hpkC hpkValid hsc
        have hpOk := s.pq.correctness_hedged _ _ mPrime rngPq sigP hpkP hsp
        simp only [hpk, hwireLen, ne_eq, not_true_eq_false, ↓reduceIte, hm, htake, hdrop]
        have hEq : Choice.and
            (s.classical.verify (pk.take s.classical.publicKeyLen) mPrime s.label sigC)
            (s.pq.verify (pk.drop s.classical.publicKeyLen) mPrime sigP) = Choice.mkTrue := by
          cases h1 : s.classical.verify (pk.take s.classical.publicKeyLen) mPrime s.label sigC with
          | mk v1 =>
            cases h2 : s.pq.verify (pk.drop s.classical.publicKeyLen) mPrime sigP with
            | mk v2 =>
              simp only [h1, Choice.toBool] at hcOk
              simp only [h2, Choice.toBool] at hpOk
              subst hcOk; subst hpOk
              rfl
        rw [hEq]

/--
**Theorem (Delta-Length Sign-Then-Verify Correctness)**:
Signing with a well-formed composite keypair under the delta-length pipeline
(`signDelta`, e.g., `ED-FN-512` / `SR-FN-512`) and verifying with `verifyDelta`
always succeeds and returns `Choice.mkTrue`.
-/
theorem signDelta_verify_correct
    (s : StatelessSuiteSpec) (minLen : Nat) (sk pk ctx msg wire : Bytes) (rngC rngPq : Bytes)
    (hpkC : s.classical.publicKeyFromSecret (sk.take s.classical.secretKeyLen) =
            .ok (pk.take s.classical.publicKeyLen))
    (hpkValid : s.classical.publicKeyIsValid (pk.take s.classical.publicKeyLen) = true)
    (hpkP : s.pq.publicKeyFromSecret (sk.drop s.classical.secretKeyLen) =
            .ok (pk.drop s.classical.publicKeyLen))
    (hsign : signDelta s minLen sk pk ctx msg (some rngC) (some rngPq) = .ok wire) :
    verifyDelta s minLen pk ctx msg wire = .ok Choice.mkTrue := by
  unfold signDelta at hsign
  split at hsign; · contradiction
  split at hsign; · contradiction
  rename_i hsk hpk
  cases hm : buildMPrime s.label (publicKeyCommitment s.label pk) ctx msg with
  | error e => simp [hm] at hsign
  | ok mPrime =>
    simp only [hm] at hsign
    cases hsc : s.classical.signHedged (sk.take s.classical.secretKeyLen) mPrime s.label (some rngC) with
    | error e => simp [hsc] at hsign
    | ok sigC =>
      simp only [hsc] at hsign
      cases hsp : s.pq.signHedged (sk.drop s.classical.secretKeyLen) mPrime (some rngPq) with
      | error e => simp [hsp] at hsign
      | ok sigP =>
        simp only [hsp] at hsign
        have hdec : decodeDelta wire minLen = .ok { classical := sigC, pq := sigP } :=
          delta_roundtrip { classical := sigC, pq := sigP } minLen wire hsign
        have hcOk := s.classical.correctness_hedged _ _ mPrime s.label rngC sigC hpkC hpkValid hsc
        have hpOk := s.pq.correctness_hedged _ _ mPrime rngPq sigP hpkP hsp
        unfold verifyDelta
        simp only [hpk, ↓reduceIte, hdec, hm]
        have hEq : Choice.and
            (s.classical.verify (pk.take s.classical.publicKeyLen) mPrime s.label sigC)
            (s.pq.verify (pk.drop s.classical.publicKeyLen) mPrime sigP) = Choice.mkTrue := by
          cases h1 : s.classical.verify (pk.take s.classical.publicKeyLen) mPrime s.label sigC with
          | mk v1 =>
            cases h2 : s.pq.verify (pk.drop s.classical.publicKeyLen) mPrime sigP with
            | mk v2 =>
              simp only [h1, Choice.toBool] at hcOk
              simp only [h2, Choice.toBool] at hpOk
              subst hcOk; subst hpOk
              rfl
        rw [hEq]

/--
**Theorem (Strong Non-Separability / BUFF — QPA-05 / F-01)**:
If two composite signatures verify under the same `M'` bytes (for valid suite labels
and public keys shorter than `2^64`), then either:
- the suite labels, public keys, contexts, and messages are ALL identical, OR
- we have found a concrete SHA-256 collision on distinct commitment preimages.
-/
theorem strong_non_separability
    {l1 l2 pk1 pk2 ctx1 ctx2 msg1 msg2 mPrime : Bytes}
    (hl1 : isValidSuiteLabel l1) (hl2 : isValidSuiteLabel l2)
    (hl1_lt : l1.length < 2 ^ 64) (hl2_lt : l2.length < 2 ^ 64)
    (hpk1_lt : pk1.length < 2 ^ 64) (hpk2_lt : pk2.length < 2 ^ 64)
    (h1 : buildMPrime l1 (publicKeyCommitment l1 pk1) ctx1 msg1 = .ok mPrime)
    (h2 : buildMPrime l2 (publicKeyCommitment l2 pk2) ctx2 msg2 = .ok mPrime) :
    (l1 = l2 ∧ pk1 = pk2 ∧ ctx1 = ctx2 ∧ msg1 = msg2) ∨
    (publicKeyCommitmentPreimage l1 pk1 ≠ publicKeyCommitmentPreimage l2 pk2 ∧
     Crypto.sha256 (publicKeyCommitmentPreimage l1 pk1) =
     Crypto.sha256 (publicKeyCommitmentPreimage l2 pk2)) := by
  have ⟨hL, hC, hCtx, hM⟩ := buildMPrime_injective hl1 hl2 h1 h2
  by_cases hpre : publicKeyCommitmentPreimage l1 pk1 = publicKeyCommitmentPreimage l2 pk2
  · have ⟨_, hPk⟩ := publicKeyCommitmentPreimage_injective hl1_lt hl2_lt hpk1_lt hpk2_lt hpre
    exact Or.inl ⟨hL, hPk, hCtx, hM⟩
  · exact Or.inr ⟨hpre, hC⟩

/--
**Theorem (Decode-Before-Framing Ordering — QPA-10)**:
`verifyDelta` rejects a malformed wire encoding (e.g. truncated header or trailing bytes)
with the exact `decodeDelta` error even if `ctx.length > 255`, proving framing does not
allocate or build `M'` on invalid wire input.
-/
theorem verifyDelta_decodes_before_framing
    (s : StatelessSuiteSpec) (minLen : Nat) (pk ctx msg sig : Bytes) (err : CoreError)
    (hpk : pk.length = s.publicKeyLen)
    (hbad : decodeDelta sig minLen = .error err) :
    verifyDelta s minLen pk ctx msg sig = .error err := by
  unfold verifyDelta
  simp [hpk, hbad]

end PQHybridSign.Composite
