# Hybrid VRF vectors

Each file holds one proof and the values that lead to it. Another
library can use the files to check its own transcript.

| File | Suite |
| --- | --- |
| `h1.json` | ED-ML-44 |
| `h2.json` | ED-FN-512 |
| `h3.json` | SR-ML-44 |
| `h4.json` | SR-FN-512 |
| `shrincs-<profile>/h5.json` | ED-SH |
| `shrincs-<profile>/h6.json` | SR-SH |

Decode each `_hex` field as bytes.

## Transcript

`H` is SHA-256 and `||` joins bytes. `F(x)` is `x` after its length in bytes
as an unsigned 64-bit big-endian integer. `\0` is one null byte. The suite
label in `label_hex` includes its trailing null byte.

```text
key_commitment  = H("pqhybridsign/composite-public-key/v2\0" || F(label) || F(public_key))
bound_input     = H("pqhybridsign/hybrid-vrf-input/v2\0" || F(label) || key_commitment || F(input))
vrf_domain      = "pqhybridsign/hybrid-vrf/v2\0"
pre_output      = proof[0..32]
binding_message = H("pqhybridsign/hybrid-vrf/v1\0" || F(vrf_domain) || F(bound_input) || pre_output)
```

The classical VRF evaluates `bound_input` under `vrf_domain`. The
post-quantum component signs `binding_message`. Each domain string is a
constant. Each file records `key_commitment_hex`, `bound_input_hex`,
`pre_output_hex` and `binding_message_hex`.

Verify `proof_hex` against `public_key_hex` and `input_hex`. Then derive 32
bytes with `output_context_hex`. The result is `output_hex`.

## H1 to H4

Derive the key pair from `root_seed_hex`. The public key is `public_key_hex`.
The seed is the seed of the signature vectors in `tests/vectors/`.

The deterministic prover reproduces `proof_hex` byte for byte. On the FN-DSA
suites, the proof includes the one-byte length delta. A randomized prover can
give different proof bytes, but the output stays `output_hex`.

## H5 and H6

Use the directory of the SHRINCS profile in the build: `shrincs-256s`,
`shrincs-256s-sha2`, `shrincs-128s-q18` or `shrincs-128s-q20`. Each file
records the profile in `profile_name` and `profile_id_hex`.

`vrf::derive_stateless_key` derives the dedicated VRF key from
`root_seed_hex`. Its verify-form public key is `public_key_hex`. A verifier
that holds `stored_public_key_hex` authenticates the SHRINCS bundle against
it before it verifies the proof.

The generator seeds `rand_chacha::ChaCha20Rng` with `proof_rng_seed_hex` and
calls `vrf::sign_stateless` one time with an empty budget. This call uses one
budget unit. A prover with other randomness gives different proof bytes and
the same output.

## Commands

Run the test from the repository root.

```sh
cargo test --locked -p pqhybridsign --features vrf --test vrf_vectors
```

Write the H1 to H4 files again.

```sh
cargo test --locked -p pqhybridsign --features vrf --test vrf_vectors \
  -- --ignored --exact generate_lattice_vectors
```

Write the H5 and H6 files of one profile again. Use a release build.

```sh
cargo test --locked -p pqhybridsign --release --no-default-features \
  --features "vrf,profile-256s" --test vrf_vectors -- shrincs:: --ignored
```

Set `PQHS_VECTOR_OUT_DIR` to write the files to another directory.
