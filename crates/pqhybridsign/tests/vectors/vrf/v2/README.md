# Hybrid VRF v2 interoperability vectors

| File | Suite |
| --- | --- |
| `h1.json` | ED-ML-44 |
| `h2.json` | ED-FN-512 |
| `h3.json` | SR-ML-44 |
| `h4.json` | SR-FN-512 |

Decode each `_hex` field as bytes. Derive the suite key pair from
`master_seed_hex` and compare the complete public key with `public_key_hex`.
The public test seed is the same one used by the H1–H4 signature vectors.

Select v2 explicitly. Deterministic proving on `input_hex` must reproduce
`proof_hex` exactly, including the one-byte length delta on the FN-DSA suites.
Verify that proof against the complete public key and input. Deriving 32 bytes
with `output_context_hex` must return `output_hex`. A hedged prover can produce
different proof bytes and must derive the same output.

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

To regenerate the four JSON files, run the ignored generator explicitly.
Set `PQHS_VECTOR_OUT_DIR` to write them to a separate directory for comparison.

```sh
cargo test --locked -p pqhybridsign --features vrf --test vrf_v2_vectors -- --ignored --exact generate_lattice_vrf_v2_vectors
```
