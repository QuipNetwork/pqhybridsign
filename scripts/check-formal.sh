#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# End-to-end formal verification and differential conformance gate:
#   1. Builds the Lean 4 formalization (`formal/`) with zero errors.
#   2. Verifies zero `sorry` / custom `axiom` declarations in `formal/PQHybridSign/`
#      and confirms `#print axioms PQHybridSign.Audit.masterConformanceWitness`
#      depends ONLY on `[propext, Classical.choice, Quot.sound]`.
#   3. Runs the executable specification self-test (`pqhs-spec-check --self-test`).
#   4. Runs `PQHS_REQUIRE_LEAN_CONFORMANCE=1` differential conformance tests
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

echo "==> [2/5] Checking for forbidden escape hatches across formal/**/*.lean"
python3 - "${REPO_ROOT}/formal" <<'PY'
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])

def strip_lean_comments_and_strings(src: str) -> str:
    out = []
    i = 0
    n = len(src)
    block_depth = 0
    in_string = False
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "-":
                block_depth += 1
                i += 2
            elif ch == "-" and nxt == "/":
                block_depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
        elif in_string:
            if ch == "\\" and i + 1 < n:
                i += 2
            elif ch == '"':
                in_string = False
                i += 1
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
        else:
            if ch == "-" and nxt == "-":
                while i < n and src[i] != "\n":
                    i += 1
            elif ch == "/" and nxt == "-":
                block_depth = 1
                i += 2
            elif ch == '"':
                in_string = True
                i += 1
            elif ch == "'" and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] in ("_", "'"))):
                # Skip Lean character literals ('x', '\"', '\'', '\xNN', '\uNNNN')
                # so '"' cannot toggle `in_string` and blind the scanner.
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
    return "".join(out)

bad = []
pattern = re.compile(r"\b(sorry|sorryAx|admit|axiom|unsafe|implemented_by|extern)\b")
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

print("    OK: zero forbidden tokens (sorry/sorryAx/admit/axiom/unsafe/implemented_by/extern) found.")
PY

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
    --test lean_conformance
done

echo "    -> pqhybridsign-abi"
PQHS_REQUIRE_LEAN_CONFORMANCE=1 cargo test \
  --manifest-path "${REPO_ROOT}/Cargo.toml" \
  --locked \
  -p pqhybridsign-abi \
  --test lean_conformance

echo "check-formal: ALL CHECKS PASSED"
