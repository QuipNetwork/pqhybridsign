# QPA-06 — Hybrid VRF proofs bound to the complete public key

**Status.** The opt-in v2 VRF is implemented and tested for H1–H6 in
`pqhybridsign` at `44d254c`. QPA-06 remains open for consensus integration,
deployment validation, and independent cryptographic and protocol review.
The SDK and validator observations below refer to `polkadot-sdk` at
`fae6bf7e14` and `quip-validator` at `be59879`.

## What v2 authenticates

CertiK found that a v1 hybrid VRF proof could be attributed to a composite
key whose two halves the original prover had never authorized together.
In v2, the prover commits to the suite label and complete verify-form public
key using SHA-256. The classical VRF evaluates the caller's input together
with that commitment under a v2 domain. The post-quantum signature covers
the resulting bound input and classical pre-output. The verifier recomputes
the commitment from the supplied public key and checks both components
before deriving output bytes from the classical pre-output. [Rust implementation](../crates/pqhybridsign/src/vrf_v2.rs)

H1–H4 provers derive or validate the complete public key from the signing
secret. H5–H6 provers validate the dedicated VRF key before spending from
its stateless budget. V1 and v2 share that budget. A verifier holding a
compact H5 or H6 stored key must authenticate the supplied SHRINCS bundle
against it to recover the complete verify-form key.

## Selecting the transcript

The proof encoding carries no version. The enclosing protocol must select
one version from trusted state for proving, verification, and output
derivation. Unversioned calls select v1. Switching to v2 changes the VRF
output even for the same key and input. A v2 verification failure is final.

| Interface | How to select v2 |
| --- | --- |
| Rust core and ABI | Use `pqhybridsign::vrf_v2` or `pqhybridsign_abi::VrfVersion::V2`. |
| C | Pass `PQHS_VRF_V2` to the `pqhs_vrf_*_versioned` functions. |
| Python | Pass `version="v2"` to the VRF operations, including `VrfStatelessKey.prove` for H5–H6. |
| Wasm npm package | Pass `"v2"` to the `Versioned` methods, including `key.proveVersioned` for H5–H6. |

## Validation evidence

The core regression tests cover mixed public-key halves, cross-version
rejection, and refusal to derive output from a rejected proof. The
H5–H6 cases also exercise budget continuity and authentication of the
SHRINCS bundle. [Lattice tests](../crates/pqhybridsign/tests/qpa05_vrf.rs)
and [SHRINCS tests](../crates/pqhybridsign/tests/qpa05_vrf_stateful.rs)

The checked-in vectors cover H1–H4 and H5–H6 for all four SHRINCS
profiles. C, Python, and both npm entry points reproduce the deterministic
H1–H4 proofs byte for byte. For H5–H6 they verify the published proof and
derive the published 32-byte output from both that proof and a fresh proof.
The binding runs used `shrincs-256s`, with both Wasm entry points exercised
under Node. The Rust fixture CI job regenerates and compares H5–H6 for
each profile. [Vector files and reproduction instructions](../crates/pqhybridsign/tests/vectors/vrf/v2/README.md)

Local validation at `44d254c` passed the native C suite, 263 Python tests,
103 npm tests, 610 Rust workspace tests, 427 VRF-enabled core tests, and
both Clippy checks. The Rust vector conformance suite also passed separately
under each of the four SHRINCS profiles.

## Remaining work

1. **Polkadot SDK.** The `sr25519_mldsa44` (H3) and `sr25519_fndsa512`
   (H4) adapters in `quip/primitives/crypto/src/substrate/` still call v1.
   Wire the v2 fixed and delta APIs through proving, verification, and
   output derivation. For H4 BABE, carry the same version through keystore
   signing, slot eligibility, header import, and runtime epoch randomness.
   Check the adapters against the H3/H4 vectors and verify that author and
   importer derive identical slot and randomness bytes for a given context.
2. **Quip validator.** Pin the integrated SDK and exercise the H4 BABE
   path on a fresh local devnet with v2 required from genesis. The QPA-05
   `local-v2` preset activates hybrid signatures only. Demonstrate that
   one node authors a v2 VRF-bearing block, a second node imports it, and
   a v1 proof is rejected for the same epoch. For any existing chain,
   define a consensus activation epoch, preserve v1 for earlier history,
   and test replay across that boundary before rollout.
3. **Authority registration.** Verify that genesis provisioning and
   session-key registration and rotation authorize the owner's complete
   BABE key before the relevant epoch input becomes predictable.
   `session.set_keys` already checks an ownership proof. Test that the
   check binds both halves to the owner and that an unauthorized pair
   cannot enter the authority set. Record the corresponding authorization
   evidence for keys supplied directly at genesis.
4. **Review and closure.** Obtain independent review of the v2 transcript,
   output derivation, and activation rules. Record the reviewed revisions
   and the consensus test evidence for each deployment claiming closure.
