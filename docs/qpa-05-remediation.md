# QPA-05: composite identity binding

This work is in progress. The v2 lattice entry points are separate from the
existing v1 APIs; the default APIs, bindings, SDK, stateful signatures,
rotation and VRFs have not been migrated. QPA-05 must not be considered
resolved for those paths or for any deployment still accepting v1.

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

## Remaining work

- Specify and implement identity binding for stateful signatures, including
  validation of imported secret and verify-key pairs without disturbing
  durable leaf and stateless-budget accounting.
- Specify and implement v2 VRF and rotation behavior, including VRF output
  compatibility. The v1 VRF also admits a new post-quantum binding over an
  observed classical proof.
- Expose explicit version selection through the bindings and SDK, and decide
  activation and historical-verification rules for each deployment.
- Review the transcript and implementation, update interoperability vectors,
  and run the complete release and cross-target validation before closure.
