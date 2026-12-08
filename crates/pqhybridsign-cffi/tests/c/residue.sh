#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Builds pqhybridsign-cffi with the release profile, the same command
# scripts/build-clib.sh ships the C library with, then links
# tests/c/residue.c against it twice, once against the static archive and
# once against the shared object, and runs both. Each run scans the
# process's own memory for secret key material the library left behind.
# Exits nonzero if either run finds residue that
# tests/c/residue-allowlist.txt does not name, or stack that a
# secret-handling call used and the library did not erase. Linux only: the
# scan reads /proc/self/maps and /proc/self/mem.
set -euo pipefail

crate_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
workspace_dir="$(cd "$crate_dir/../.." && pwd)"

cargo build --release --locked -p pqhybridsign-cffi --manifest-path "$workspace_dir/Cargo.toml"

target_dir="${CARGO_TARGET_DIR:-$workspace_dir/target}/release"
out_dir="$(mktemp -d)"
trap 'rm -rf "$out_dir"' EXIT

compile() {
    local output="$1"
    shift
    cc -std=c11 -O2 -Wall -Wextra -Werror \
        -I "$crate_dir/include" \
        "$crate_dir/tests/c/residue.c" \
        -o "$output" \
        "$@" \
        -lpthread -ldl -lm
}

# The archive and the shared object are named by path, as in run.sh, so
# each binary links the one this run means to test.
compile "$out_dir/residue_static" "$target_dir/libpqhybridsign_cffi.a"
compile "$out_dir/residue_shared" "$target_dir/libpqhybridsign_cffi.so" \
    "-Wl,-rpath,$target_dir"

status=0
for linkage in static shared; do
    echo "== residue check, $linkage library =="
    "$out_dir/residue_$linkage" "$crate_dir/tests/c/residue-allowlist.txt" || status=1
done
exit "$status"
