# Hybrid VRF v2 interoperability vectors

| File | Suite |
| --- | --- |
| `h1.json` | ED-ML-44 |
| `h2.json` | ED-FN-512 |
| `h3.json` | SR-ML-44 |
| `h4.json` | SR-FN-512 |
| `<profile>/h5.json` | ED-SH |
| `<profile>/h6.json` | SR-SH |

Decode each `_hex` field as bytes. For H1–H4, derive the suite key pair
from `master_seed_hex` and compare the complete public key with
`public_key_hex`. These four suites use the same public test seed as the
signature vectors.

Select v2 explicitly. For H1–H4, deterministic proving on `input_hex` must
reproduce `proof_hex` exactly, including the one-byte length delta on the FN-DSA suites.
Verify that proof against the complete public key and input. Deriving 32 bytes
with `output_context_hex` must return `output_hex`. A hedged prover can produce
different proof bytes and must derive the same output.

For H5 and H6, use the directory matching the build's `profile_name`. The four profiles are
`shrincs-256s`, `shrincs-256s-sha2`, `shrincs-128s-q18`, or `shrincs-128s-q20`.
Each fixture records the 32-byte SHRINCS profile identifier in `profile_id_hex`.
Call `vrf::derive_stateless_key` with `master_seed_hex` to derive the dedicated
VRF key. Its complete verify-form public key must match `public_key_hex`.
A verifier holding `stored_public_key_hex` authenticates the SHRINCS bundle
against that stored key before verifying the proof.

To reproduce the H5/H6 proof bytes, the generator initializes
`rand_chacha::ChaCha20Rng::from_seed` with the public `proof_rng_seed_hex`
at stream and word position zero, then calls `vrf_v2::sign_stateless` once
with an empty test budget. This spends one unit. H5's classical VRF is
deterministic. H6 uses the supplied randomness for its classical proof.
Bindings that supply their own randomness can verify the published proof
and compare the derived 32-byte output.

To check the intermediate values, take the decoded bytes of the corresponding
`_hex` fields. Here `H` is SHA-256, `||` concatenates bytes, `F(x)` prefixes
`x` with its length in bytes as an unsigned 64-bit big-endian integer, and
`\0` denotes one NUL byte. The suite label includes its trailing NUL.

```text
key_commitment = H("pqhybridsign/composite-public-key/v2\0" || F(label) || F(public_key))
bound_input    = H("pqhybridsign/hybrid-vrf-input/v2\0" || F(label) || key_commitment || F(input))
vrf_domain     = "pqhybridsign/hybrid-vrf/v2\0"
pre_output     = proof[0..32]
binding_message = H("pqhybridsign/hybrid-vrf/v1\0" || F(vrf_domain) || F(bound_input) || pre_output)
```

The classical VRF evaluates `bound_input` under `vrf_domain`. The
post-quantum component signs `binding_message`. Its outer hash prefix is
shared with v1, and the framed `vrf_domain` selects v2.

Run the conformance test from the repository root.

```sh
cargo test --locked -p pqhybridsign --features vrf --test vrf_v2_vectors
```

To regenerate the four lattice JSON files, run the ignored generator explicitly.
Set `PQHS_VECTOR_OUT_DIR` to write them to a separate directory for comparison.

```sh
cargo test --locked -p pqhybridsign --features vrf --test vrf_v2_vectors -- --ignored --exact generate_lattice_vrf_v2_vectors
```

To regenerate and compare H5/H6 for every profile, run the following from
the repository root. Each profile writes to its own subdirectory. Ordinary
tests verify the committed public fixtures without regenerating keys.

```sh
(
  set -eu
  generated=$(mktemp -d)
  trap 'rm -rf "$generated"' EXIT
  for p in 256s 256s-sha2 128s-q18 128s-q20; do
    PQHS_VECTOR_OUT_DIR="$generated" cargo test --locked -p pqhybridsign --release \
      --no-default-features --features "vrf,profile-$p" --test vrf_v2_vectors \
      -- shrincs:: --include-ignored --test-threads=2
    for f in h5.json h6.json; do
      cmp "crates/pqhybridsign/tests/vectors/vrf/v2/shrincs-$p/$f" "$generated/shrincs-$p/$f"
    done
  done
)
```
