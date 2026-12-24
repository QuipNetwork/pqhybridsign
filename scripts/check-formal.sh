#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# End-to-end formal verification and differential conformance gate:
#   1. Builds the Lean 4 formalization (`formal/`) with warningAsError = true.
#   2. Scans `formal/**/*.lean` for forbidden escape hatches (raw/interpolated
#      string aware) and runs a Lean kernel/compiler `Environment.constants`
#      audit over EVERY module under `formal/`.
#   3. Confirms `#print axioms PQHybridSign.Audit.masterConformanceWitness`
#      depends ONLY on `[propext, Classical.choice, Quot.sound]`.
#   4. Runs the executable specification self-test (`pqhs-spec-check --self-test`).
#   5. Runs `PQHS_REQUIRE_LEAN_CONFORMANCE=1` differential conformance tests
#      across all four SHRINCS profiles (`pqhybridsign`) and `pqhybridsign-abi`.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

resolve_tool() {
  local override="$1"
  local name="$2"
  if [[ -n "$override" ]]; then
    if [[ ! -x "$override" ]]; then
      echo "error: configured ${name} binary is not executable: ${override}" >&2
      exit 1
    fi
    printf '%s\n' "$override"
    return 0
  fi
  if command -v "$name" >/dev/null 2>&1; then
    command -v "$name"
    return 0
  fi
  if [[ -x "${HOME}/.elan/bin/${name}" ]]; then
    printf '%s\n' "${HOME}/.elan/bin/${name}"
    return 0
  fi
  echo "error: could not find Lean 4 tool '${name}' in PATH or \${HOME}/.elan/bin" >&2
  exit 1
}

LAKE_BIN="$(resolve_tool "${LAKE_BIN:-}" lake)"
LEAN_BIN="$(resolve_tool "${LEAN_BIN:-}" lean)"

TOOLCHAIN_FILE="${REPO_ROOT}/formal/lean-toolchain"
TOOLCHAIN_SPEC="$(tr -d '[:space:]' < "${TOOLCHAIN_FILE}")"
EXPECTED_LEAN_VER="${TOOLCHAIN_SPEC#*:v}"
if [[ -z "${EXPECTED_LEAN_VER}" || "${EXPECTED_LEAN_VER}" == "${TOOLCHAIN_SPEC}" ]]; then
  echo "error: could not parse Lean version from ${TOOLCHAIN_FILE}: ${TOOLCHAIN_SPEC}" >&2
  exit 1
fi
if [[ -n "${LEAN_VERSION:-}" && "${LEAN_VERSION}" != "${EXPECTED_LEAN_VER}" ]]; then
  echo "error: LEAN_VERSION (${LEAN_VERSION}) does not match ${TOOLCHAIN_FILE} (${EXPECTED_LEAN_VER})" >&2
  exit 1
fi
ACTUAL_LEAN_VERSION_LINE="$(cd "${REPO_ROOT}/formal" && "${LEAN_BIN}" --version)"
if [[ "${ACTUAL_LEAN_VERSION_LINE}" != *"version ${EXPECTED_LEAN_VER},"* && "${ACTUAL_LEAN_VERSION_LINE}" != *"version ${EXPECTED_LEAN_VER})"* ]]; then
  echo "error: ${LEAN_BIN} --version does not match ${TOOLCHAIN_FILE} (${EXPECTED_LEAN_VER}): ${ACTUAL_LEAN_VERSION_LINE}" >&2
  exit 1
fi

echo "==> [1/5] Building Lean 4 formalization (${LAKE_BIN}, Lean v${EXPECTED_LEAN_VER}, warningAsError=true)"
(
  cd "${REPO_ROOT}/formal"
  "${LAKE_BIN}" build
)

echo "==> [2/5] Checking for forbidden escape hatches across formal/**/*.lean (lexer + Lean Environment audit)"
python3 - "${REPO_ROOT}/formal" <<'PY'
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])

def strip_lean_comments_and_strings(src: str) -> str:
    """
    Strip Lean 4 comments, character literals, ordinary strings, raw strings
    (`r#*"..."#*` with matched `#` counts, including zero-hash `r"..."`, and no
    backslash escaping), and interpolated strings (`s!"..."`, `m!"..."`,
    `f!"..."` while keeping `{...}` interpolation expressions in live code mode
    so embedded escape hatches are always scanned).
    """
    out: list[str] = []
    n = len(src)

    def scan_block_comment(i: int) -> int:
        depth = 1
        i += 2
        while i < n and depth > 0:
            ch = src[i]
            nxt = src[i + 1] if i + 1 < n else ""
            if ch == "/" and nxt == "-":
                depth += 1
                i += 2
            elif ch == "-" and nxt == "/":
                depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
        return i

    def scan_raw_string(i: int, hashes: int) -> int:
        # `i` points right after the opening `"` of `r#*"`.
        closing = '"' + ("#" * hashes)
        clen = len(closing)
        while i < n:
            if src.startswith(closing, i):
                return i + clen
            if src[i] == "\n":
                out.append("\n")
            i += 1
        return i

    def scan_string(i: int, interpolated: bool) -> int:
        # `i` points right after the opening `"`.
        while i < n:
            ch = src[i]
            if ch == "\\" and i + 1 < n:
                if src[i + 1] == "\n":
                    out.append("\n")
                i += 2
            elif ch == '"':
                return i + 1
            elif interpolated and ch == "{":
                out.append(" ")
                i = scan_code(i + 1, stop_on_rbrace=True)
                out.append(" ")
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
        return i

    def scan_code(i: int, stop_on_rbrace: bool) -> int:
        brace_depth = 0
        while i < n:
            ch = src[i]
            nxt = src[i + 1] if i + 1 < n else ""
            if stop_on_rbrace:
                if ch == "{":
                    brace_depth += 1
                    out.append(ch)
                    i += 1
                    continue
                if ch == "}":
                    if brace_depth == 0:
                        return i + 1
                    brace_depth -= 1
                    out.append(ch)
                    i += 1
                    continue
            if ch == "-" and nxt == "-":
                while i < n and src[i] != "\n":
                    i += 1
            elif ch == "/" and nxt == "-":
                i = scan_block_comment(i)
            elif ch == "r" and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] in ("_", "'", "?", "!"))):
                j = i + 1
                while j < n and src[j] == "#":
                    j += 1
                hashes = j - (i + 1)
                if j < n and src[j] == '"':
                    out.append(" ")
                    i = scan_raw_string(j + 1, hashes)
                else:
                    out.append(ch)
                    i += 1
            elif ch == "!" and nxt == '"':
                out.append(" ")
                i = scan_string(i + 2, interpolated=True)
            elif ch == '"':
                out.append(" ")
                i = scan_string(i + 1, interpolated=False)
            elif ch == "'" and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] in ("_", "'"))):
                # Skip Lean character literals ('x', '\"', '\'', '\xNN', '\uNNNN')
                # so '"' cannot toggle string scanning.
                if i + 2 < n and src[i + 1] == "\\":
                    j = i + 2
                    if j < n:
                        j += 1
                    while j < n and src[j] != "'" and src[j] != "\n":
                        j += 1
                    if j < n and src[j] == "'":
                        out.append(" ")
                        i = j + 1
                    else:
                        out.append(ch)
                        i += 1
                elif i + 2 < n and src[i + 1] != "\n" and src[i + 2] == "'":
                    out.append(" ")
                    i += 3
                else:
                    out.append(ch)
                    i += 1
            else:
                out.append(ch)
                i += 1
        return i

    scan_code(0, stop_on_rbrace=False)
    return "".join(out)

bad = []
pattern = re.compile(
    r"\b(sorry|sorryAx|admit|axiom|unsafe|implemented_by|extern|csimp|native_decide)\b"
)
for path in sorted(root.rglob("*.lean")):
    if ".lake" in path.relative_to(root).parts:
        continue
    cleaned = strip_lean_comments_and_strings(path.read_text(encoding="utf-8"))
    for lineno, line in enumerate(cleaned.splitlines(), start=1):
        m = pattern.search(line)
        if m:
            bad.append(f"{path}:{lineno}: forbidden token '{m.group(1)}'")

if bad:
    for item in bad:
        print(f"error: {item}", file=sys.stderr)
    sys.exit(1)

print("    OK: zero forbidden tokens (sorry/sorryAx/admit/axiom/unsafe/implemented_by/extern/csimp/native_decide) found.")
PY

# Kernel/compiler environment audit: import EVERY `*.lean` module under formal/
# (excluding `.lake/`) and inspect Lean's elaborated Environment.constants directly.
ENV_AUDIT_HEADER="$(
  python3 - "${REPO_ROOT}/formal" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
mods = []
for p in sorted(root.rglob("*.lean")):
    rel = p.relative_to(root)
    if ".lake" in rel.parts:
        continue
    mods.append(".".join(rel.with_suffix("").parts))
if not mods:
    print("error: no .lean modules found under formal/", file=sys.stderr)
    sys.exit(1)
for m in mods:
    print(f"import {m}")
names_lit = ", ".join(json.dumps(m) for m in mods)
print(f"private def ownFormalModuleNames : List String := [{names_lit}]")
PY
)"
(
  cd "${REPO_ROOT}/formal"
  {
    printf 'import Lean\n%s\n' "${ENV_AUDIT_HEADER}"
    cat <<'LEAN'
open Lean

private def isAutoInductiveCtorIdx (env : Environment) (name : Name) : Bool :=
  match name with
  | .str p "ctorIdx" =>
    match env.find? p with
    | some (.inductInfo _) => true
    | _ => false
  | _ => false

private def isAutoInductiveCtorIdxImpl (env : Environment) (name : Name) : Bool :=
  match name with
  | .str (.str p "ctorIdx") "_impl" =>
    match env.find? p with
    | some (.inductInfo _) => true
    | _ => false
  | _ => false

#eval show CoreM Unit from do
  let env ← getEnv
  let allowedAxioms : List Name := [``propext, ``Classical.choice, ``Quot.sound]
  let mut ownModIdxs : Array Nat := #[]
  for i in [:env.header.moduleNames.size] do
    let mname := env.header.moduleNames[i]!
    if ownFormalModuleNames.contains mname.toString then
      ownModIdxs := ownModIdxs.push i
  if ownModIdxs.isEmpty || ownModIdxs.size != ownFormalModuleNames.length then
    throwError s!"expected {ownFormalModuleNames.length} formal/ modules in environment, found {ownModIdxs.size}"
  let mut checked : Nat := 0
  let mut failures : Array String := #[]
  let csimpState := Compiler.CSimp.ext.getState env
  for (name, cinfo) in env.constants.map₁.toList do
    let isOwn := match env.getModuleIdxFor? name with
      | some idx => ownModIdxs.contains idx.toNat
      | none => false
    if isOwn then
      checked := checked + 1
      match cinfo with
      | .axiomInfo _ =>
        failures := failures.push s!"custom axiom declared: {name}"
      | _ => pure ()
      if cinfo.isUnsafe && !isAutoInductiveCtorIdxImpl env name then
        failures := failures.push s!"unsafe declaration: {name}"
      if let some impl := Compiler.getImplementedBy? env name then
        if !(isAutoInductiveCtorIdx env name && impl == .str name "_impl") then
          failures := failures.push s!"implemented_by override on {name} -> {impl}"
      if isExtern env name then
        failures := failures.push s!"extern declaration: {name}"
      if csimpState.map.contains name || csimpState.thmNames.contains name then
        failures := failures.push s!"csimp attribute on: {name}"
      if cinfo.type.hasSorry then
        failures := failures.push s!"sorry in type of {name}"
      if let some val := cinfo.value? then
        if val.hasSorry then
          failures := failures.push s!"sorry in value of {name}"
      let axioms ← collectAxioms name
      for ax in axioms do
        if !allowedAxioms.contains ax then
          failures := failures.push s!"disallowed axiom {ax} used by {name}"
  if !failures.isEmpty then
    throwError ("environment audit failed:\n" ++ String.intercalate "\n" failures.toList)
  IO.println s!"    OK: Lean kernel/compiler audit checked {checked} declarations across {ownModIdxs.size} formal/ modules (0 custom axioms, 0 sorry, 0 unsafe, 0 implemented_by, 0 extern, 0 csimp)."
LEAN
  } | "${LAKE_BIN}" env "${LEAN_BIN}" --stdin
)

echo "==> [3/5] Auditing #print axioms PQHybridSign.Audit.masterConformanceWitness"
AXIOM_OUT="$(
  cd "${REPO_ROOT}/formal"
  printf 'import PQHybridSign.Audit.Requirements\n#print axioms PQHybridSign.Audit.masterConformanceWitness\n' \
    | "${LAKE_BIN}" env "${LEAN_BIN}" --stdin
)"
echo "    ${AXIOM_OUT}"
EXPECTED_AXIOMS="'PQHybridSign.Audit.masterConformanceWitness' depends on axioms: [propext, Classical.choice, Quot.sound]"
if [[ "${AXIOM_OUT}" != "${EXPECTED_AXIOMS}" ]]; then
  echo "error: unexpected axiom set for masterConformanceWitness!" >&2
  echo "  expected: ${EXPECTED_AXIOMS}" >&2
  echo "  actual:   ${AXIOM_OUT}" >&2
  exit 1
fi

echo "==> [4/5] Running executable specification self-test (pqhs-spec-check --self-test)"
"${REPO_ROOT}/formal/.lake/build/bin/pqhs-spec-check" --self-test

echo "==> [5/5] Running Rust <-> Lean 4 differential conformance across all 4 SHRINCS profiles and pqhybridsign-abi"
PROFILES=(
  "profile-256s"
  "profile-256s-sha2"
  "profile-128s-q18"
  "profile-128s-q20"
)
for profile in "${PROFILES[@]}"; do
  echo "    -> pqhybridsign (${profile}, vrf, mnemonic)"
  PQHS_REQUIRE_LEAN_CONFORMANCE=1 cargo test \
    --manifest-path "${REPO_ROOT}/Cargo.toml" \
    --locked \
    -p pqhybridsign \
    --no-default-features \
    --features "std,mnemonic,vrf,${profile}" \
    --lib lean_internal_conformance
  PQHS_REQUIRE_LEAN_CONFORMANCE=1 cargo test \
    --manifest-path "${REPO_ROOT}/Cargo.toml" \
    --locked \
    -p pqhybridsign \
    --no-default-features \
    --features "std,mnemonic,vrf,${profile}" \
    --test lean_conformance
done

echo "    -> pqhybridsign-abi"
PQHS_REQUIRE_LEAN_CONFORMANCE=1 cargo test \
  --manifest-path "${REPO_ROOT}/Cargo.toml" \
  --locked \
  -p pqhybridsign-abi \
  --test lean_conformance

echo "check-formal: ALL CHECKS PASSED"
