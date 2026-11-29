#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

# An unqualified pkgid fails if the lockfile contains multiple Dalek versions.
reviewed_id='registry+https://github.com/rust-lang/crates.io-index#curve25519-dalek@4.1.3'
if ! dalek_id=$(cargo pkgid --locked curve25519-dalek) || [[ "$dalek_id" != "$reviewed_id" ]]; then
    exec cargo deny --locked check
fi

# Inspect the cfg of the dependency itself for the native release target.
# Dalek 4.1.3 compiles the affected dispatch only with both simd and nightly.
cfg=$(cargo rustc --locked -p curve25519-dalek --lib --target x86_64-unknown-linux-gnu -- --print cfg)
if ! grep -Eq '^curve25519_dalek_backend="(serial|fiat|simd)"$' <<< "$cfg" ||
    { grep -Fxq 'curve25519_dalek_backend="simd"' <<< "$cfg" && grep -Fxq nightly <<< "$cfg"; }; then
    exec cargo deny --locked check
fi

# Keep the default policy strict for other builds. Apply the exception only
# to this scan, after checking the package and backend above.
policy=$(mktemp ./deny-ci.XXXXXXXX.toml)
trap 'rm -f "$policy"' EXIT
cat deny.toml > "$policy"
cat >> "$policy" <<'TOML'

[[advisories.ignore]]
id = "RUSTSEC-2026-0620"
reason = "The locked Dalek 4.1.3 build excludes the AVX-512 backend."
TOML
cargo deny --locked --config "$policy" check
