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
  HMAC-SHA512, HKDF-SHA256, BLAKE2b-256), checks all domain / ABI tables, and
  validates delta & path-selected encoding, rotation, `LeafPolicyMachine`, and
  stateless budget invariants.
- `--stdin`: reads tab-separated differential commands (hex-encoded byte inputs),
  computes the exact Lean 4 reference output, and prints `OK <hex-or-value>` or
  `ERR <reason>` on stdout for `crates/pqhybridsign/tests/lean_conformance.rs`
  and `crates/pqhybridsign-abi/tests/lean_conformance.rs`.

Supported `--stdin` commands:
- `PK_COMMIT <label_hex> <pk_hex>`
- `M_PRIME <label_hex> <pk_hex> <ctx_hex> <msg_hex>`
- `BOUND_INPUT <label_hex> <pk_hex> <input_hex>`
- `BINDING_MSG <label_hex> <input_hex> <pre_output_hex>`
- `DERIVE_COMP <root_hex> <label_hex> <pq_seed_len>`
- `DERIVE_JUNC <parent_hex> <chain_code_hex>`
- `DERIVE_VRF_SEED <root_hex> <label_hex>`
- `QUIP_LEAF <root_hex> <alg_u32> <account_u32> <index_u32>`
- `BIP39_SEED <mnemonic_hex> <passphrase_hex>`
- `CHAIN_CODES <path_hex>`
- `SUBSTRATE_ED25519 <entropy_hex> <password_hex> <path_hex>`
- `KEY_IDENTITY <label_hex> <pq_vk_hex>`
- `BUDGET_KEY <material_hex>`
- `DELTA_ENCODE <classical_hex> <pq_hex> <min_len>`
- `DELTA_DECODE <wire_hex> <min_len>`
- `PATH_ENCODE <profile> <selector_u8> <leaf_count_u32> <classical_hex> <pq_hex>`
- `PATH_DECODE <profile> <max_sigs_u32> <wire_hex>`
- `ROTATION_ENCODE <kind_u8> <curr_hex> <next_hex> <next_pk_hex>`
- `ROTATION_DECODE <wire_hex>`
- `ROTATION_INSTALLABLE <wire_hex>`
- `M_PRIME_ROTATION <suite_label_hex> <rotate_label_hex> <verify_pk_len> <current_pk_hex> <current_commitment_hex> <next_classical_pk_hex> <next_commitment_hex> <rotation_kind> <ctx_hex>`
- `NONCE_SEED <kind> <sk_hex> <extra_hex> <label_hex> <msg_hex>`
- `POLICY_TRACE <initial_kind> <ops_csv>`
- `BUDGET_TRACE <cap> <ops_csv>`
- `DOMAIN_CONSTANT <name>`
- `SUITE_SIZES <profile> <suite_code>`
- `SUITE_FROM_NAME <name>`
- `ABI_ERROR_CODES`
-/

open PQHybridSign
open PQHybridSign.Domain
open PQHybridSign.Crypto
open PQHybridSign.Message
open PQHybridSign.Encoding
open PQHybridSign.Component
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

private def parseUInt8Exact (s : String) : Option UInt8 :=
  match s.toNat? with
  | some n => if n ≤ 255 then some (UInt8.ofNat n) else none
  | none => none

private def parseUInt32Exact (s : String) : Option UInt32 :=
  match s.toNat? with
  | some n => if n ≤ 0xFFFFFFFF then some (UInt32.ofNat n) else none
  | none => none

private def parseProfile (s : String) : Option ShrincsProfile :=
  match s with
  | "shrincs-256s"      => some .p256s
  | "shrincs-256s-sha2" => some .p256sSha2
  | "shrincs-128s-q18"  => some .p128sQ18
  | "shrincs-128s-q20"  => some .p128sQ20
  | _ => none

private def profileToPathProfile (p : ShrincsProfile) : PathProfile :=
  shrincsPathProfile p

private def stripLineEnd (s : String) : String :=
  String.ofList (s.toList.reverse.dropWhile (fun c => c == '\n' || c == '\r')).reverse

private def abiErrorName : AbiErrorCode → String
  | .badLength                => "BadLength"
  | .contextTooLong           => "ContextTooLong"
  | .outputBufferTooSmall     => "OutputBufferTooSmall"
  | .badPathSelector          => "BadPathSelector"
  | .leafCountOutOfRange      => "LeafCountOutOfRange"
  | .trailingBytes            => "TrailingBytes"
  | .componentFailure         => "ComponentFailure"
  | .badRotationKind          => "BadRotationKind"
  | .deltaLengthOutOfRange    => "DeltaLengthOutOfRange"
  | .leavesExhausted          => "LeavesExhausted"
  | .grindAbort               => "GrindAbort"
  | .journalFailed            => "JournalFailed"
  | .signingFailed            => "SigningFailed"
  | .invalidSuite             => "InvalidSuite"
  | .wrongEntryPointForSuite  => "WrongEntryPointForSuite"
  | .countersDiverged         => "CountersDiverged"
  | .journalKeyMismatch       => "JournalKeyMismatch"
  | .statelessBudgetExhausted => "StatelessBudgetExhausted"
  | .budgetStoreFailed        => "BudgetStoreFailed"
  | .invalidMnemonic          => "InvalidMnemonic"
  | .invalidProof             => "InvalidProof"
  | .hdIndexOutOfRange        => "HdIndexOutOfRange"
  | .invalidDerivationPath    => "InvalidDerivationPath"
  | .entropyFailure           => "EntropyFailure"

private def runPolicyTrace (initKind : String) (opsCsv : String) : String :=
  let initState? : Option PolicyState :=
    match initKind with
    | "mono" => some (.monotonic 0 false)
    | "bmp"  => some (.bitmap [] false)
    | _      => none
  match initState? with
  | none => "ERR bad-init-policy"
  | some st0 =>
    let ops := if opsCsv.isEmpty then [] else opsCsv.splitOn ","
    let rec go (st : PolicyState) (rest : List String) (acc : List String) : String :=
      match rest with
      | [] => "OK " ++ String.intercalate "," acc.reverse
      | op :: more =>
        let parts := op.splitOn ":"
        match parts with
        | ["A", leafS] =>
          match leafS.toNat? with
          | none => "ERR bad-op"
          | some leaf =>
            match acceptStatefulLeaf st leaf with
            | .ok st' => go st' more ("OK" :: acc)
            | .error _ => go st more ("ERR" :: acc)
        | ["S", tgt] =>
          let pk? : Option PolicyKind :=
            match tgt with
            | "mono" => some .monotonicIndex
            | "bmp"  => some .leafBitmap
            | "rec"  => some .recoveryRotation
            | _      => none
          match pk? with
          | none => "ERR bad-op"
          | some pk =>
            match switchPolicy st pk with
            | .ok st' => go st' more ("OK" :: acc)
            | .error _ => go st more ("ERR" :: acc)
        | ["R"] =>
          match armRecovery st with
          | .ok st' => go st' more ("OK" :: acc)
          | .error _ => go st more ("ERR" :: acc)
        | _ => "ERR bad-op"
    go st0 ops []

private def runBudgetTrace (cap : Nat) (opsCsv : String) : String :=
  let ops := if opsCsv.isEmpty then [] else opsCsv.splitOn ","
  let rec go (consumed : Nat) (rest : List String) (acc : List String) : String :=
    match rest with
    | [] => "OK " ++ String.intercalate "," acc.reverse
    | op :: more =>
      match op.splitOn ":" with
      | ["S", rS, wS] =>
        let rOk? := if rS == "1" then some true else if rS == "0" then some false else none
        let wOk? := if wS == "1" then some true else if wS == "0" then some false else none
        match rOk?, wOk? with
        | some rOk, some wOk =>
          match spendStatelessBudget consumed cap rOk wOk with
          | .ok next => go next more (s!"OK:{next}" :: acc)
          | .error (.budgetExhausted _ _) => go consumed more ("ERR:exhausted" :: acc)
          | .error .storeFailed => go consumed more ("ERR:store" :: acc)
        | _, _ => "ERR bad-op"
      | _ => "ERR bad-op"
  go 0 ops []

private def substrateEd25519Derive (entropy password : Bytes) (path : String) :
    Except String Bytes := do
  -- Explicit ASCII/NFC precondition: reject non-ASCII password bytes rather
  -- than silently succeeding on decomposed UTF-8 that Rust rejects.
  if password.any (fun b => b.toNat ≥ 128) then
    throw "non-ascii-passphrase"
  let codes ← match deriveChainCodes path with
    | .ok cs => pure cs
    | .unsupportedNonAscii => throw "unsupported-non-ascii"
    | .invalidDerivationPath => throw "invalid-derivation-path"
  let fullSeed := pbkdf2HmacSha512 entropy (bip39MnemonicSaltPrefix ++ password) 2048 64
  let seed0 := fullSeed.take 32
  let prefixBytes := [UInt8.ofNat (substrateEd25519Hdkd.length <<< 2)] ++ substrateEd25519Hdkd
  let finalSeed := codes.foldl (fun seed cc => blake2b256 (prefixBytes ++ seed ++ cc)) seed0
  pure finalSeed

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
    match parseHex rootH, parseUInt32Exact algS, parseUInt32Exact acctS, parseUInt32Exact idxS with
    | some root, some alg, some acct, some idx =>
      match checkHdLevels acct idx with
      | .error e => "ERR " ++ reprStr e
      | .ok () => "OK " ++ toHex (quipLeaf root alg acct idx)
    | _, _, _, _ => "ERR bad-args"
  | ["BIP39_SEED", mnemH, passH] =>
    match parseHex mnemH, parseHex passH with
    | some mnemBytes, some passBytes =>
      if passBytes.any (fun b => b.toNat ≥ 128) then
        "ERR non-ascii-passphrase"
      else
        match String.fromUTF8? (ByteArray.mk mnemBytes.toArray),
              String.fromUTF8? (ByteArray.mk passBytes.toArray) with
        | some mnem, some pass =>
          -- Non-ASCII JS whitespace (e.g. U+00A0, U+FEFF) is collapsed by
          -- `normalizeMnemonic` to ASCII `' '`; guard non-ASCII word chars
          -- afterwards so NFKD-dependent words fail explicitly out-of-domain.
          let normalized := normalizeMnemonic mnem
          if !isAsciiOnly normalized then
            "ERR non-ascii-mnemonic"
          else
            "OK " ++ toHex (bip39RootSeed mnem pass)
        | _, _ => "ERR bad-utf8"
    | _, _ => "ERR bad-hex"
  | ["CHAIN_CODES", pathH] =>
    match parseHex pathH with
    | none => "ERR bad-hex"
    | some pathBytes =>
      match String.fromUTF8? (ByteArray.mk pathBytes.toArray) with
      | none => "ERR bad-utf8"
      | some pathStr =>
        match deriveChainCodes pathStr with
        | .unsupportedNonAscii => "ERR unsupported-non-ascii"
        | .invalidDerivationPath => "ERR invalid-derivation-path"
        | .ok codes =>
          if codes.isEmpty then "OK"
          else "OK " ++ String.intercalate " " (codes.map toHex)
  | ["CHAIN_CODES_NFC", nfcS, pathH] =>
    match parseHex pathH with
    | none => "ERR bad-hex"
    | some pathBytes =>
      match String.fromUTF8? (ByteArray.mk pathBytes.toArray) with
      | none => "ERR bad-utf8"
      | some pathStr =>
        let isNfc? := if nfcS == "1" then some true else if nfcS == "0" then some false else none
        match isNfc? with
        | none => "ERR bad-args"
        | some isNfc =>
          match deriveChainCodesChecked isNfc pathStr with
          | .error e => "ERR " ++ reprStr e
          | .ok codes =>
            if codes.isEmpty then "OK"
            else "OK " ++ String.intercalate " " (codes.map toHex)
  | ["SUBSTRATE_ED25519", entH, passH, pathH] =>
    match parseHex entH, parseHex passH, parseHex pathH with
    | some ent, some pass, some pathBytes =>
      match String.fromUTF8? (ByteArray.mk pathBytes.toArray) with
      | none => "ERR bad-utf8"
      | some pathStr =>
        match substrateEd25519Derive ent pass pathStr with
        | .error e => "ERR " ++ e
        | .ok seed => "OK " ++ toHex seed
    | _, _, _ => "ERR bad-hex"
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
  | ["PATH_ENCODE", profS, selS, leafS, cH, pH] =>
    match parseProfile profS, parseUInt8Exact selS, parseUInt32Exact leafS, parseHex cH, parseHex pH with
    | some prof, some sel, some leafCount, some c, some p =>
      let pp := profileToPathProfile prof
      if sel == selectorStateful then
        match encodePathSelected { classical := c, body := .stateful leafCount p } pp with
        | .ok wire => "OK " ++ toHex wire
        | .error e => "ERR " ++ reprStr e
      else if sel == selectorStateless then
        match encodePathSelected { classical := c, body := .stateless p } pp with
        | .ok wire => "OK " ++ toHex wire
        | .error e => "ERR " ++ reprStr e
      else
        "ERR bad-path-selector"
    | _, _, _, _, _ => "ERR bad-args"
  | ["PATH_DECODE", profS, maxS, wH] =>
    match parseProfile profS, parseUInt32Exact maxS, parseHex wH with
    | some prof, some maxSigs, some w =>
      let pp := profileToPathProfile prof
      match decodePathSelected w maxSigs pp with
      | .error e => "ERR " ++ reprStr e
      | .ok sig =>
        match sig.body with
        | .stateful lc body =>
          "OK 1 " ++ toString lc.toNat ++ " " ++ toHex sig.classical ++ " " ++ toHex body
        | .stateless body =>
          "OK 2 " ++ toHex sig.classical ++ " " ++ toHex body
    | _, _, _ => "ERR bad-args"
  | ["ROTATION_ENCODE", kS, currH, nextH, pkH] =>
    match parseUInt8Exact kS, parseHex currH, parseHex nextH, parseHex pkH with
    | some k, some curr, some nxt, some pk =>
      match RotationKind.fromByte k with
      | .error e => "ERR " ++ reprStr e
      | .ok kind =>
        let payload : RotationPayload :=
          { kind := kind, currentCommitment := curr, nextCommitment := nxt, nextClassicalPk := pk }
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
        "OK " ++ toString p.kind.toByte.toNat ++ " " ++
        toHex p.currentCommitment ++ " " ++ toHex p.nextCommitment ++ " " ++
        toHex p.nextClassicalPk
    | none => "ERR bad-hex"
  | ["ROTATION_INSTALLABLE", wH] =>
    match parseHex wH with
    | some w =>
      match decodeRotationPayload w with
      | .error e => "ERR " ++ reprStr e
      | .ok p =>
        if p.isInstallable then "OK true" else "ERR zero-next-commitment"
    | none => "ERR bad-hex"
  | ["M_PRIME_ROTATION", suiteLblH, rotLblH, pkLenS, curPkH, curCommH, nextPkH, nextCommH, kindS, ctxH] =>
    match parseHex suiteLblH, parseHex rotLblH, pkLenS.toNat?, parseHex curPkH,
          parseHex curCommH, parseHex nextPkH, parseHex nextCommH, parseUInt8Exact kindS,
          parseHex ctxH with
    | some suiteLbl, some rotLbl, some pkLen, some curPk,
      some curComm, some nextPk, some nextComm, some kByte, some ctx =>
      match RotationKind.fromByte kByte with
      | .error e => "ERR " ++ reprStr e
      | .ok kind =>
        let payload : RotationPayload := {
          kind := kind
          currentCommitment := curComm
          nextCommitment := nextComm
          nextClassicalPk := nextPk
        }
        match mPrimeRotation suiteLbl rotLbl pkLen curPk payload ctx with
        | .ok bs => "OK " ++ toHex bs
        | .error e => "ERR " ++ reprStr e
    | _, _, _, _, _, _, _, _, _ => "ERR bad-args"
  | ["NONCE_SEED", kind, skH, extraH, labelH, msgH] =>
    match parseHex skH, parseHex extraH, parseHex labelH, parseHex msgH with
    | some sk, some extra, some lbl, some msg =>
      match kind with
      | "sr25519-det" => "OK " ++ toHex (deriveComponentSeed sr25519NonceSeedDomain sk extra msg)
      | "sr25519-hedged" => "OK " ++ toHex (deriveHedgedSeedWithLabel sr25519HedgedSeedDomain sk extra lbl msg)
      | "sr25519-vrf-det" => "OK " ++ toHex ((sha512 (deriveVrfDetSeedPreimage sk lbl msg)).take 32)
      | "sr25519-vrf-hedged" => "OK " ++ toHex ((sha512 (deriveVrfHedgedSeedPreimage sk extra lbl msg)).take 32)
      | "falcon-det" => "OK " ++ toHex (deriveComponentSeed falconNonceSeedDomain sk extra msg)
      | "falcon-hedged" => "OK " ++ toHex (deriveComponentSeed falconHedgedSeedDomain sk extra msg)
      | _ => "ERR unknown-nonce-seed-kind"
    | _, _, _, _ => "ERR bad-hex"
  | ["POLICY_TRACE", initKind, opsCsv] =>
    runPolicyTrace initKind opsCsv
  | ["BUDGET_TRACE", capS, opsCsv] =>
    match capS.toNat? with
    | some cap => runBudgetTrace cap opsCsv
    | none => "ERR bad-args"
  | ["DOMAIN_CONSTANT", name] =>
    match namedDomainConstants.find? (fun p => p.1 == name) with
    | some (_, bytes) => "OK " ++ toHex bytes
    | none => "ERR unknown-domain"
  | ["SUITE_LABEL", profS, codeS] =>
    match parseProfile profS, parseUInt8Exact codeS with
    | some prof, some code =>
      match suiteFromCode code with
      | .error e => "ERR " ++ reprStr e
      | .ok sid => "OK " ++ toHex (sid.label prof)
    | _, _ => "ERR bad-args"
  | ["ROTATE_LABEL", profS, codeS] =>
    match parseProfile profS, parseUInt8Exact codeS with
    | some prof, some code =>
      match suiteFromCode code with
      | .error e => "ERR " ++ reprStr e
      | .ok sid =>
        match sid.rotateLabel prof with
        | some lbl => "OK " ++ toHex lbl
        | none => "ERR no-rotate-label"
    | _, _ => "ERR bad-args"
  | ["SUITE_SIZES", profS, codeS] =>
    match parseProfile profS, parseUInt8Exact codeS with
    | some prof, some code =>
      match suiteFromCode code with
      | .error e => "ERR " ++ reprStr e
      | .ok sid =>
        let sz := suiteWireSizes prof sid
        "OK " ++ toString sz.pkLen ++ " " ++ toString sz.skLen ++ " " ++
        toString sz.minSigLen ++ " " ++ toString sz.maxSigLen ++ " " ++
        toString sz.vrfProofMaxLen
    | _, _ => "ERR bad-args"
  | ["SUITE_FROM_NAME", name] =>
    match suiteFromName name with
    | .ok sid => "OK " ++ toString sid.abiCode.toNat
    | .error e => "ERR " ++ reprStr e
  | ["ABI_ERROR_CODES"] =>
    let pairs := allAbiErrorCodes.map (fun e => abiErrorName e ++ "=" ++ toString e.toUInt8.toNat)
    "OK " ++ String.intercalate " " pairs
  | _ => "ERR unknown-command"

private def runSelfTest : IO UInt32 := do
  -- 1. Cryptographic primitive KATs (SHA-256, SHA-512, HMAC-SHA256, HMAC-SHA512, HKDF-SHA256 TC1-3, BLAKE2b-256)
  if !verifyCryptoKats then
    IO.eprintln "FAIL: verifyCryptoKats returned false"
    return 1

  -- 2. Delta encoding roundtrip & out-of-range check
  let cSig := List.replicate 64 (0xAA : UInt8)
  for pqLen in [600, 666] do
    let pSig := List.replicate pqLen (0x55 : UInt8)
    match encodeDelta { classical := cSig, pq := pSig } 600 with
    | .error e =>
      IO.eprintln s!"FAIL: encodeDelta ({pqLen}) failed: {reprStr e}"
      return 1
    | .ok wire =>
      if wire.length ≠ 64 + 1 + pqLen then
        IO.eprintln s!"FAIL: unexpected delta wire length {wire.length}"
        return 1
      match decodeDelta wire 600 with
      | .ok sig =>
        if sig.classical ≠ cSig || sig.pq ≠ pSig then
          IO.eprintln "FAIL: decodeDelta mismatch"
          return 1
      | .error e =>
        IO.eprintln s!"FAIL: decodeDelta failed: {reprStr e}"
        return 1

  -- 3. Path-selected encoding roundtrip (stateful & stateless) + QPA-11 out-of-range LeafCount
  let pp := profileToPathProfile .p256s
  let statefulBody := List.replicate (pp.statefulLen 3) (0x33 : UInt8)
  match encodePathSelected { classical := cSig, body := .stateful 3 statefulBody } pp with
  | .error e =>
    IO.eprintln s!"FAIL: encodePathSelected stateful failed: {reprStr e}"
    return 1
  | .ok wire =>
    match decodePathSelected wire 16 pp with
    | .ok sig =>
      if sig.classical ≠ cSig || sig.body ≠ .stateful 3 statefulBody then
        IO.eprintln "FAIL: decodePathSelected stateful mismatch"
        return 1
    | .error e =>
      IO.eprintln s!"FAIL: decodePathSelected stateful failed: {reprStr e}"
      return 1
    -- QPA-11: LeafCount 3 > maxSignatures 2 must fail with leafCountOutOfRange
    match decodePathSelected wire 2 pp with
    | .error (.leafCountOutOfRange 3 2) => pure ()
    | other =>
      IO.eprintln s!"FAIL: expected leafCountOutOfRange 3 2, got {reprStr other}"
      return 1

  let statelessBody := List.replicate pp.statelessLen (0x44 : UInt8)
  match encodePathSelected { classical := cSig, body := .stateless statelessBody } pp with
  | .error e =>
    IO.eprintln s!"FAIL: encodePathSelected stateless failed: {reprStr e}"
    return 1
  | .ok wire =>
    match decodePathSelected wire 16 pp with
    | .ok sig =>
      if sig.classical ≠ cSig || sig.body ≠ .stateless statelessBody then
        IO.eprintln "FAIL: decodePathSelected stateless mismatch"
        return 1
    | .error e =>
      IO.eprintln s!"FAIL: decodePathSelected stateless failed: {reprStr e}"
      return 1

  -- 4. RotationPayload wire roundtrip (including zero nextCommitment) & IF-06 installability check
  let badRot : RotationPayload := {
    kind := .fullSwap
    currentCommitment := List.replicate 32 1
    nextCommitment := zeroCommitment
    nextClassicalPk := List.replicate 32 2
  }
  match encodeRotationPayload badRot with
  | .error e =>
    IO.eprintln s!"FAIL: encodeRotationPayload must succeed on raw wire: {reprStr e}"
    return 1
  | .ok wire =>
    match decodeRotationPayload wire with
    | .ok decoded =>
      if decoded ≠ badRot then
        IO.eprintln "FAIL: decodeRotationPayload mismatch"
        return 1
    | .error e =>
      IO.eprintln s!"FAIL: decodeRotationPayload failed: {reprStr e}"
      return 1
  if badRot.isInstallable then
    IO.eprintln "FAIL: zero nextCommitment must not be installable"
    return 1

  -- 4b. `mPrimeRotation` checks `verifyPkLen` and uses `suiteLabel` for `C` (not `rotateLabel`)
  let edShLbl := SuiteId.edSh.label .p256s
  let edShRotLbl := match SuiteId.edSh.rotateLabel .p256s with | some l => l | none => []
  let fakeVerifyPk := List.replicate 196 (0x5A : UInt8)
  match mPrimeRotation edShLbl edShRotLbl 196 (List.replicate 195 (0x5A : UInt8)) badRot [] with
  | .error (.badLength 196 195) => pure ()
  | other =>
    IO.eprintln s!"FAIL: mPrimeRotation must reject wrong verifyPkLen, got {reprStr other}"
    return 1
  match mPrimeRotation edShLbl edShRotLbl 196 fakeVerifyPk badRot [0x01, 0x02],
        mPrimeRotation edShRotLbl edShRotLbl 196 fakeVerifyPk badRot [0x01, 0x02] with
  | .ok mpGood, .ok mpWrongLbl =>
    if mpGood == mpWrongLbl then
      IO.eprintln "FAIL: mPrimeRotation must bind suiteLabel (not rotateLabel) into C"
      return 1
  | _, _ =>
    IO.eprintln "FAIL: mPrimeRotation self-test failed unexpectedly"
    return 1

  -- 5. LeafPolicyMachine invariants (zero/out-of-range, replay rejection, epoch freeze)
  let polOut := runPolicyTrace "mono" "A:0,A:4097,A:1,A:1,S:bmp,A:5,S:rec,A:6,R"
  if polOut != "OK ERR,ERR,OK,ERR,ERR,OK,OK,ERR,OK" then
    IO.eprintln s!"FAIL: policy self-test trace mismatch: {polOut}"
    return 1

  -- 6. Stateless budget invariants (normal spend, exhaustion, fail-closed on read/write error)
  let budOut := runBudgetTrace 2 "S:1:1,S:0:1,S:1:0,S:1:1,S:1:1"
  if budOut != "OK OK:1,ERR:store,ERR:store,OK:2,ERR:exhausted" then
    IO.eprintln s!"FAIL: budget self-test trace mismatch: {budOut}"
    return 1

  -- 7. Suite & ABI error code table checks
  for sid in [SuiteId.edMl44, .edFn512, .srMl44, .srFn512, .edSh, .srSh] do
    let codeOk := match suiteFromCode sid.abiCode with | .ok s => s == sid | .error _ => false
    let nameOk := match suiteFromName sid.abiName with | .ok s => s == sid | .error _ => false
    if !codeOk || !nameOk then
      IO.eprintln s!"FAIL: suite roundtrip failed for {sid.abiName}"
      return 1
  if allAbiErrorCodes.any (fun e => e.toUInt8 == 4) then
    IO.eprintln "FAIL: retired ABI error code 4 was reused"
    return 1

  IO.println s!"pqhs-spec-check: PASS (crypto KATs OK, encoding/rotation/policy/budget/ABI OK, {PQHybridSign.Audit.auditRequirements.length} audit requirements, {PQHybridSign.Zeroize.mandatorySecretSites.length} zeroization sites)"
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
