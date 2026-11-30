# QPA-05: composite identity binding

The opt-in v2 signature implementation is complete in `pqhybridsign` and the
Polkadot SDK crypto primitives. QPA-05 remains open. Unversioned signing and
verification still use v1. See [Remaining work](#remaining-work) for the
deployment and validation steps required for closure.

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

## Signature interoperability vectors

The published H1–H6 v2 signature vectors are pinned to commit
`d4aaddfc`. The four lattice vectors (H1–H4) are at the top level.
[Browse the pinned vectors.](https://gitlab.com/quip.network/pqhybridsign/-/tree/d4aaddfcbaab10fb28207685fc0af82068521776/crates/pqhybridsign/tests/vectors/v2)

For H5 (ED-SH) and H6 (SR-SH), select the profile compiled into the verifier.
Each file contains a stateful signature and a stateless signature, each
with its own message, context and signed transcript.

| SHRINCS profile | H5 (ED-SH) | H6 (SR-SH) |
|---|---|---|
| 128s-q18 | [H5][h5-128s-q18] | [H6][h6-128s-q18] |
| 128s-q20 | [H5][h5-128s-q20] | [H6][h6-128s-q20] |
| 256s | [H5][h5-256s] | [H6][h6-256s] |
| 256s-sha2 | [H5][h5-256s-sha2] | [H6][h6-256s-sha2] |

[h5-128s-q18]: https://gitlab.com/quip.network/pqhybridsign/-/blob/d4aaddfcbaab10fb28207685fc0af82068521776/crates/pqhybridsign/tests/vectors/v2/shrincs-128s-q18/h5.json
[h6-128s-q18]: https://gitlab.com/quip.network/pqhybridsign/-/blob/d4aaddfcbaab10fb28207685fc0af82068521776/crates/pqhybridsign/tests/vectors/v2/shrincs-128s-q18/h6.json
[h5-128s-q20]: https://gitlab.com/quip.network/pqhybridsign/-/blob/d4aaddfcbaab10fb28207685fc0af82068521776/crates/pqhybridsign/tests/vectors/v2/shrincs-128s-q20/h5.json
[h6-128s-q20]: https://gitlab.com/quip.network/pqhybridsign/-/blob/d4aaddfcbaab10fb28207685fc0af82068521776/crates/pqhybridsign/tests/vectors/v2/shrincs-128s-q20/h6.json
[h5-256s]: https://gitlab.com/quip.network/pqhybridsign/-/blob/d4aaddfcbaab10fb28207685fc0af82068521776/crates/pqhybridsign/tests/vectors/v2/shrincs-256s/h5.json
[h6-256s]: https://gitlab.com/quip.network/pqhybridsign/-/blob/d4aaddfcbaab10fb28207685fc0af82068521776/crates/pqhybridsign/tests/vectors/v2/shrincs-256s/h6.json
[h5-256s-sha2]: https://gitlab.com/quip.network/pqhybridsign/-/blob/d4aaddfcbaab10fb28207685fc0af82068521776/crates/pqhybridsign/tests/vectors/v2/shrincs-256s-sha2/h5.json
[h6-256s-sha2]: https://gitlab.com/quip.network/pqhybridsign/-/blob/d4aaddfcbaab10fb28207685fc0af82068521776/crates/pqhybridsign/tests/vectors/v2/shrincs-256s-sha2/h6.json

To verify H5 or H6, authenticate the SHRINCS bundle in `public_key_hex`
against `stored_public_key_hex`. Compute `key_commitment_hex` from the full
196-byte verify-form key, then reconstruct `transcript_hex` for each path
using the v2 construction above. For reproducible signing, start with the
file's public test seed, an empty journal and an empty stateless budget.
The first stateful signature reserves journal index 0 and encodes the
one-based `stateful_leaf_index` of 1. Stateless signing consumes one budget
unit and leaves the journal cursor at 1.

Run these commands from the repository root with the desired profile.
The first verifies the checked-in signatures. The second regenerates both
files. CI regenerates them in a temporary directory and compares the bytes.

```sh
PROFILE=profile-256s
cargo test --locked -p pqhybridsign --release --no-default-features \
  --features "$PROFILE" --test stateful_v2_vectors
cargo test --locked -p pqhybridsign --release --no-default-features \
  --features "$PROFILE" --test stateful_v2_vectors -- --ignored --test-threads=2
```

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

## SDK runtime activation

Polkadot SDK commit `c2fd204d47` exposes opt-in v2 signing and verification
through `HybridSignatureSchemeV2` for the four lattice suites. In an ordinary
SDK build, hybrid `Pair` callers continue to sign and verify with v1.

Each deployment must define an activation boundary. Starting at that boundary,
sign new authorizations with v2 and require v2 for verification. Retain v1
for historical verification of authorizations governed by pre-activation
rules. Select the verifier from trusted runtime history. A failed v2 check
must reject the authorization without retrying v1.

### Quip fresh local devnet

The `local-v2` chain selects v2 at genesis (block 0). Block 1 and every
subsequent block require v2 for H4 signed extrinsics, H4 BABE seals and H2
GRANDPA votes. This fresh chain has no pre-activation authorizations.
The validator build sets `quip_local_v2_genesis` in the native node and the
embedded Wasm. Its chain spec has a separate chain ID and network protocol
ID, and the binary requires `--chain local-v2`. The local browser and Python
transaction signers select the same H4 transcript. The dedicated build and
launch commands are in the `quip-validator` README under “Fresh local devnet
with v2 hybrid signatures.”

On 2026-11-30 the installed node started an Alice-only chain at genesis
`0x291675de85e51906e812838747abc0fa4e46241413ee6ccb500d26b85fa791b5`.
Against that genesis state, the runtime returned `InvalidTransaction::BadProof`
for a correctly signed v1 `system.remark` and accepted the same call, account,
nonce and genesis hash signed with v2. The transaction pool also rejected v1.
The v2 transaction `0x435d5d2e5a4170f7c352282d374d7744caeaf3986913404eae58952ad6902ceb`
finalized in block 6, `0x043519297fbaff78cb8dd635adcc6c825ee650a7f8691969aa604e86ec01308b`.
A separate non-authoring node imported and finalized block 1. The compiled
browser Wasm and Python signers produced identical v2 envelope bytes and
both rejected the historical v1 fixture.

## Verification on 2026-11-29

The SDK manifest and lockfile at `c2fd204d47` both pin the reviewed library
revision `bb395ac6471d`. The SDK's hybrid `Pair` implementation calls the
unversioned `sign_deterministic` and `verify` methods.

| Check | Result |
|---|---|
| Library QPA-05 regression tests, default features plus `vrf` | All 14 passed, covering lattice and stateful signatures, VRFs and rotation. The lattice tests confirmed v2 rejects mixed identities. |
| V2 lattice regression tests in the audited `alloc,std,vrf` configuration and with all default features disabled | All 3 passed in each configuration. |
| Signature bindings | The C ABI harness, all 6 Python signature-version cases and all 79 npm tests passed. |
| SDK crypto primitives and Substrate wrappers | All 77 tests passed, including bidirectional library/SDK interoperability and cross-version rejection for all four lattice suites. Both crates built for `wasm32-unknown-unknown` with default features disabled and `--cfg substrate_runtime`. |

## Closure check on 2026-11-30

All 24 GitLab jobs passed for library commit `81d578b`, including
`release:validate`, the profile and cross-target builds, and the Rust, C++,
Python and TypeScript artifact smoke tests. [Library pipeline #159](https://gitlab.com/quip.network/pqhybridsign/-/pipelines/3129512403)

The three v2 lattice regressions in the audited configuration and all four SDK
v2 interoperability tests passed again locally. At SDK commit `c2fd204d47`,
hybrid `Pair` still signs and verifies with v1. GitLab lists no pipeline for
that SDK commit.

## Remaining work

- For each deployment beyond the fresh local devnet, define and implement
  its activation boundary. Migrate authorization signers and verifiers,
  including callers of the unversioned
  bindings. Test the last pre-activation and first post-activation cases,
  rejection of v1 for new authorizations, and verification of historical v1
  data after activation.
- Complete independent cryptographic and protocol review of the transcript
  and implementation. Validate activation on each remaining runtime target.

The C binding exposes v2 VRFs through its versioned functions. Unversioned
VRF binding calls and the SDK's sr25519 VRF adapters use v1 (see QPA-06).
V2 rotation is available through the core Rust API.
