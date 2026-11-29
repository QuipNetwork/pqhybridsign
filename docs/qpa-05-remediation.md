# QPA-05: composite identity binding

Rust and the C, Python and JavaScript bindings expose opt-in v2 signatures.
Unversioned calls use v1. The SDK and deployments that accept v1 for new
authorizations still require migration.

## V2 lattice transcript

The complete public key is the exact suite encoding, with the classical key
first and the post-quantum key second. Define the commitment as:

```text
key_commitment = SHA-256(
    "pqhybridsign/composite-public-key/v2\0" ||
    u64_be(len(label)) || label || u64_be(len(public_key)) || public_key
)
M_v2 = 0x02 || label || key_commitment || u8(len(ctx)) || ctx || message
```

`label` includes its trailing NUL. Both components sign `M_v2`; verification
recomputes the commitment from the supplied complete public key. The v2
signing-key constructor derives both public components from the supplied
secrets and refuses a mismatch. It uses a caller-provided scratch buffer for
the public key, so this does not require an allocator. Existing key derivation
and suite labels are unchanged. The encoding of the signature halves is also
unchanged, so an enclosing protocol must select the signature version
explicitly. V2 verification never falls back to v1.

The v2 transcript needs 32 more bytes than v1. Without `alloc`, the existing
512-byte transcript buffer therefore allows 32 fewer bytes of context and
message combined. The commitment assumes SHA-256 collision resistance and
requires protocol and cryptographic review before deployment.

## V2 stateful transcript

Stateful v2 signing uses the same `M_v2` construction above, with the complete
verify-form composite public key `ClassicalPK || PqVerifyKey`. For SHRINCS,
the post-quantum part is the full 164-byte bundle, including its commitment,
not merely the smaller stored commitment. Verification must authenticate that
bundle against the trusted stored key as before.

Before signing, the implementation derives the classical public key and the
full post-quantum verify key from the secret components, then checks that the
derived post-quantum key equals the cached verify key. This check includes
imported keys and precedes spending a leaf or stateless budget. V1 and v2 use
the same journals and stateless budgets for the same key material; selecting
v2 cannot reset either counter. Both v2 verification paths reject v1, and the
existing v1 verification paths reject v2.

## V2 VRF

The opt-in `vrf_v2` API covers fixed and delta lattice suites and the
stateless path of stateful suites. With `label` and `key_commitment` defined
above, it constructs the classical VRF input as:

```text
bound_input = SHA-256(
    "pqhybridsign/hybrid-vrf-input/v2\0" ||
    u64_be(len(label)) || label || key_commitment ||
    u64_be(len(input)) || input
)
vrf_label = "pqhybridsign/hybrid-vrf/v2\0"
```

The existing classical VRF is evaluated with `vrf_label` and `bound_input`.
The post-quantum signature binds its pre-output and `bound_input` using the
existing `vrf::binding_message(vrf_label, bound_input, pre_output)` framing;
that function retains its internal `pqhybridsign/hybrid-vrf/v1\0` hash
domain, in addition to the explicitly supplied v2 label. Proof encoding is
unchanged, so the surrounding protocol must select v1 or v2 explicitly. The
signing API requires a validated v2 signing key and the verifier computes the
commitment from the supplied complete public key. V1 and v2 proofs are not
interchangeable.

Output bytes still come from the verified classical VRF pre-output, not from
the potentially grindable post-quantum signature. V2 changes the classical
domain and input, so its outputs are incompatible with v1, and changing the
post-quantum key changes the output even when the classical key is unchanged.
Choosing among composite keys after the input is known can therefore provide
additional output choices; consensus integrations must fix the complete key
before the relevant input becomes predictable. Activation, historical proof
verification and the key registration rules require protocol review. This
construction also requires independent cryptographic review before deployment.

Stateful suites commit to the complete verify-form key, including the full
SHRINCS bundle. Verification must authenticate that bundle against the trusted
stored key, as for v1. Signing requires a dedicated VRF key and re-derives its
complete verify key to validate the cached bundle before any proof is produced
or budget is spent. It uses the same stateless budget and no stateful leaf;
switching between v1 and v2 must not reset the budget. Key validation can be
costly for the 128s profiles.

## V2 rotation

`rotation::sign_rotation_v2` and `verify_rotation_v2` bind the current
complete verify-form public key using the same commitment as ordinary v2
signatures, with the suite's ordinary `LABEL`. The signed frame is:

```text
0x02 || ROTATE_LABEL || key_commitment || u8(len(ctx)) || ctx || RotationPayload
```

The rotation label remains the classical component's domain, and the PQ
component continues to use its rotation-specific action context. The
payload and signature encodings are unchanged; a protocol must explicitly
select v1 or v2 and must authenticate the current verify bundle against its
trusted stored key. V2 does not fall back to v1. Before charging the existing
pre-rotation stateless budget, the signer derives the complete public key,
checks the cached PQ bundle and checks the payload's current commitment.
V1 and v2 rotation and stateless signing share the same budget for the same
stateless material. The application remains responsible for activation,
replay protection and atomic installation of the returned next key. This
construction requires independent cryptographic and protocol review.

## Selecting a signature version in the bindings

The shared Rust ABI exposes `SignatureVersion::V2.sign` and
`SignatureVersion::V2.verify` and their deterministic, stateful, stateless,
handle and stored-key counterparts. Lattice signers derive both public
components directly from the supplied secret. SHRINCS signers validate the
cached bundle and share their journal or budget across versions.

| Binding | Sign | Verify |
|---|---|---|
| C | `pqhs_sign_versioned(PQHS_SIGNATURE_V2, ...)` | `pqhs_verify_versioned(PQHS_SIGNATURE_V2, ...)` |
| Python | `sign(suite, sk, msg, ctx, version="v2")` | `verify(suite, pk, msg, ctx, sig, version="v2")` |
| npm / Wasm | `signVersioned("v2", suite, sk, msg, ctx)` | `verifyVersioned("v2", suite, pk, msg, ctx, sig)` |

The matching selector applies to deterministic signing and both SHRINCS paths.
For SHRINCS, ordinary verification accepts the stateful path. Use the
stateless-path verifier for few-time signatures. Both paths have a stored-key
verifier that authenticates the supplied bundle. Persist the advanced key
after a stateful signing attempt according to the binding's contract.

## Remaining work

- Migrate SDK signature callers and define activation and historical verification
  for each deployment. VRF binding APIs still use v1. Rotation remains a core Rust API.
- Review the transcript and implementation, update interoperability vectors,
  and run the complete release and cross-target validation before closure.
