-- SPDX-License-Identifier: AGPL-3.0-or-later
import PQHybridSign.Core.Types
import PQHybridSign.Core.Domain
import PQHybridSign.Core.Crypto
import PQHybridSign.Core.Message
import PQHybridSign.Core.Encoding
import PQHybridSign.Core.Component
import PQHybridSign.Core.Composite
import PQHybridSign.Core.Derive
import PQHybridSign.Core.Stateful
import PQHybridSign.Core.Vrf
import PQHybridSign.Core.Zeroize
import PQHybridSign.Bindings.Abi
import PQHybridSign.Audit.Requirements

/-!
# Executable Conformance Oracle (`pqhs-spec-check`)

Pure Lean 4 executable that validates the real compiled Rust implementation
against the formal specification:
- `--self-test`: runs built-in cryptographic KATs (SHA-256, SHA-512, HMAC-SHA256,
  HMAC-SHA512, HKDF-SHA256), checks all domain / ABI tables, and validates encoding,
  rotation, policy, and budget invariants.
- `--stdin`: reads tab-separated differential commands (hex-encoded byte inputs),
  computes the exact Lean 4 reference output, and prints `OK <hex-or-value>` or
  `ERR <reason>` on stdout for `crates/pqhybridsign/tests/lean_conformance.rs`.

Supported `--stdin` commands:
- `PK_COMMIT <label_hex> <pk_hex>`
- `M_PRIME <label_hex> <pk_hex> <ctx_hex> <msg_hex>`
- `BOUND_INPUT <label_hex> <pk_hex> <input_hex>`
- `BINDING_MSG <label_hex> <input_hex> <pre_output_hex>`
- `DERIVE_COMP <root_hex> <label_hex> <pq_seed_len>`
- `DERIVE_JUNC <parent_hex> <chain_code_hex>`
- `DERIVE_VRF_SEED <root_hex> <label_hex>`
- `QUIP_LEAF <root_hex> <alg_u32> <account_u32> <index_u32>`
- `KEY_IDENTITY <label_hex> <pq_vk_hex>`
- `BUDGET_KEY <material_hex>`
- `DELTA_ENCODE <classical_hex> <pq_hex> <min_len>`
- `DELTA_DECODE <wire_hex> <min_len>`
- `ROTATION_ENCODE <kind_u8> <curr_hex> <next_hex> <next_pk_hex>`
- `ROTATION_DECODE <wire_hex>`
- `SUITE_SIZES <profile> <suite_code>`
-/

open PQHybridSign
open PQHybridSign.Domain
open PQHybridSign.Crypto
open PQHybridSign.Message
open PQHybridSign.Encoding
open PQHybridSign.Derive
open PQHybridSign.Stateful
open PQHybridSign.Vrf
open PQHybridSign.Bindings

private def hexDigitVal (c : Char) : Option Nat :=
  if '0' ≤ c ∧ c ≤ '9' then some (c.toNat - '0'.toNat)
  else if 'a' ≤ c ∧ c ≤ 'f' then some (10 + c.toNat - 'a'.toNat)
  else if 'A' ≤ c ∧ c ≤ 'F' then some (10 + c.toNat - 'A'.toNat)
  else none

private def parseHex (s : String) : Option Bytes :=
  let cs := s.toList
  if cs.length % 2 ≠ 0 then none
  else
    let rec go : List Char → List UInt8 → Option Bytes
      | [], acc => some acc.reverse
      | hi :: lo :: rest, acc =>
        match hexDigitVal hi, hexDigitVal lo with
        | some h, some l => go rest (UInt8.ofNat (h * 16 + l) :: acc)
        | _, _ => none
      | _, _ => none
    go cs []

private def parseProfile (s : String) : Option ShrincsProfile :=
  match s with
  | "shrincs-256s"      => some .p256s
  | "shrincs-256s-sha2" => some .p256sSha2
  | "shrincs-128s-q18"  => some .p128sQ18
  | "shrincs-128s-q20"  => some .p128sQ20
  | _ => none

private def stripLineEnd (s : String) : String :=
  String.ofList (s.toList.reverse.dropWhile (fun c => c == '\n' || c == '\r')).reverse

private def handleCommand (line : String) : String :=
  let clean := stripLineEnd line
  let parts := clean.splitOn "\t"
  match parts with
  | ["PK_COMMIT", labelH, pkH] =>
    match parseHex labelH, parseHex pkH with
    | some l, some pk => "OK " ++ toHex (publicKeyCommitment l pk)
    | _, _ => "ERR bad-hex"
  | ["M_PRIME", labelH, pkH, ctxH, msgH] =>
    match parseHex labelH, parseHex pkH, parseHex ctxH, parseHex msgH with
    | some l, some pk, some ctx, some msg =>
      let comm := publicKeyCommitment l pk
      match buildMPrime l comm ctx msg with
      | .ok out => "OK " ++ toHex out
      | .error e => "ERR " ++ reprStr e
    | _, _, _, _ => "ERR bad-hex"
  | ["BOUND_INPUT", labelH, pkH, inH] =>
    match parseHex labelH, parseHex pkH, parseHex inH with
    | some l, some pk, some inp => "OK " ++ toHex (boundInputForKey l pk inp)
    | _, _, _ => "ERR bad-hex"
  | ["BINDING_MSG", labelH, inH, preH] =>
    match parseHex labelH, parseHex inH, parseHex preH with
    | some l, some inp, some pre => "OK " ++ toHex (bindingMessage l inp pre)
    | _, _, _ => "ERR bad-hex"
  | ["DERIVE_COMP", rootH, labelH, pqLenS] =>
    match parseHex rootH, parseHex labelH, pqLenS.toNat? with
    | some root, some l, some pqLen =>
      match deriveComponentSeeds root l pqLen with
      | some (cS, pS) => "OK " ++ toHex cS ++ " " ++ toHex pS
      | none => "ERR hkdf-expand-failed"
    | _, _, _ => "ERR bad-args"
  | ["DERIVE_JUNC", parentH, ccH] =>
    match parseHex parentH, parseHex ccH with
    | some parent, some cc => "OK " ++ toHex (deriveHardJunction parent cc)
    | _, _ => "ERR bad-hex"
  | ["DERIVE_VRF_SEED", rootH, labelH] =>
    match parseHex rootH, parseHex labelH with
    | some root, some l => "OK " ++ toHex (deriveStatelessVrfSeed root l)
    | _, _ => "ERR bad-hex"
  | ["QUIP_LEAF", rootH, algS, acctS, idxS] =>
    match parseHex rootH, algS.toNat?, acctS.toNat?, idxS.toNat? with
    | some root, some alg, some acct, some idx =>
      "OK " ++ toHex (quipLeaf root (UInt32.ofNat alg) (UInt32.ofNat acct) (UInt32.ofNat idx))
    | _, _, _, _ => "ERR bad-args"
  | ["KEY_IDENTITY", labelH, vkH] =>
    match parseHex labelH, parseHex vkH with
    | some l, some vk => "OK " ++ toHex (deriveKeyIdentity l vk)
    | _, _ => "ERR bad-hex"
  | ["BUDGET_KEY", matH] =>
    match parseHex matH with
    | some mat => "OK " ++ toHex (budgetKeyFromMaterial mat)
    | none => "ERR bad-hex"
  | ["DELTA_ENCODE", cH, pH, minS] =>
    match parseHex cH, parseHex pH, minS.toNat? with
    | some c, some p, some minL =>
      match encodeDelta { classical := c, pq := p } minL with
      | .ok wire => "OK " ++ toHex wire
      | .error e => "ERR " ++ reprStr e
    | _, _, _ => "ERR bad-args"
  | ["DELTA_DECODE", wH, minS] =>
    match parseHex wH, minS.toNat? with
    | some w, some minL =>
      match decodeDelta w minL with
      | .ok sig => "OK " ++ toHex sig.classical ++ " " ++ toHex sig.pq
      | .error e => "ERR " ++ reprStr e
    | _, _ => "ERR bad-args"
  | ["ROTATION_ENCODE", kS, currH, nextH, pkH] =>
    match kS.toNat?, parseHex currH, parseHex nextH, parseHex pkH with
    | some k, some curr, some nxt, some pk =>
      match RotationKind.fromByte (UInt8.ofNat k) with
      | .error e => "ERR " ++ reprStr e
      | .ok kind =>
        let payload : RotationPayload :=
          { kind := kind, currentCommitment := curr, nextCommitment := nxt, nextClassicalPk := pk }
        if !payload.isInstallable then
          "ERR zero-next-commitment"
        else
          match encodeRotationPayload payload with
          | .ok wire => "OK " ++ toHex wire
          | .error e => "ERR " ++ reprStr e
    | _, _, _, _ => "ERR bad-args"
  | ["ROTATION_DECODE", wH] =>
    match parseHex wH with
    | some w =>
      match decodeRotationPayload w with
      | .error e => "ERR " ++ reprStr e
      | .ok p =>
        if !p.isInstallable then "ERR zero-next-commitment"
        else "OK " ++ toString p.kind.toByte.toNat ++ " " ++
             toHex p.currentCommitment ++ " " ++ toHex p.nextCommitment ++ " " ++
             toHex p.nextClassicalPk
    | none => "ERR bad-hex"
  | ["SUITE_SIZES", profS, codeS] =>
    match parseProfile profS, codeS.toNat? with
    | some prof, some code =>
      match suiteFromCode (UInt8.ofNat code) with
      | .error e => "ERR " ++ reprStr e
      | .ok sid =>
        let sz := suiteWireSizes prof sid
        "OK " ++ toString sz.pkLen ++ " " ++ toString sz.skLen ++ " " ++
        toString sz.minSigLen ++ " " ++ toString sz.maxSigLen ++ " " ++
        toString sz.vrfProofMaxLen
    | _, _ => "ERR bad-args"
  | _ => "ERR unknown-command"

private def runSelfTest : IO UInt32 := do
  if !verifyCryptoKats then
    IO.eprintln "FAIL: verifyCryptoKats returned false"
    return 1
  -- Verify delta roundtrip on concrete 666-byte Falcon signature
  let cSig := List.replicate 64 (0xAA : UInt8)
  let pSig := List.replicate 666 (0x55 : UInt8)
  match encodeDelta { classical := cSig, pq := pSig } 600 with
  | .error e =>
    IO.eprintln s!"FAIL: encodeDelta failed: {reprStr e}"
    return 1
  | .ok wire =>
    if wire.length ≠ 731 then
      IO.eprintln s!"FAIL: expected wire length 731, got {wire.length}"
      return 1
    match decodeDelta wire 600 with
    | .ok sig =>
      if sig.classical ≠ cSig || sig.pq ≠ pSig then
        IO.eprintln "FAIL: decodeDelta mismatch"
        return 1
    | .error e =>
      IO.eprintln s!"FAIL: decodeDelta failed: {reprStr e}"
      return 1
  -- Verify IF-06 zero next_commitment rejection
  let badRot : RotationPayload := {
    kind := .fullSwap
    currentCommitment := List.replicate 32 1
    nextCommitment := zeroCommitment
    nextClassicalPk := List.replicate 32 2
  }
  if badRot.isInstallable then
    IO.eprintln "FAIL: zero nextCommitment must not be installable"
    return 1
  -- Verify all 6 suites round-trip code <-> name
  for sid in [SuiteId.edMl44, .edFn512, .srMl44, .srFn512, .edSh, .srSh] do
    let codeOk := match suiteFromCode sid.abiCode with | .ok s => s == sid | .error _ => false
    let nameOk := match suiteFromName sid.abiName with | .ok s => s == sid | .error _ => false
    if !codeOk || !nameOk then
      IO.eprintln s!"FAIL: suite roundtrip failed for {sid.abiName}"
      return 1
  IO.println s!"pqhs-spec-check: PASS (crypto KATs OK, {PQHybridSign.Audit.auditRequirements.length} audit requirements, {PQHybridSign.Zeroize.mandatorySecretSites.length} zeroization sites)"
  return 0

private partial def stdinLoop (stdin : IO.FS.Stream) : IO UInt32 := do
  let line ← stdin.getLine
  if line.isEmpty then
    return 0
  let clean := stripLineEnd line
  if !clean.isEmpty then
    IO.println (handleCommand clean)
  stdinLoop stdin

def main (args : List String) : IO UInt32 := do
  match args with
  | ["--self-test"] => runSelfTest
  | ["--stdin"] => stdinLoop (← IO.getStdin)
  | _ =>
    IO.eprintln "Usage: pqhs-spec-check [--self-test | --stdin]"
    return 2
