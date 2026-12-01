# QPA-06 — Hybrid VRF proofs bound to the complete public key

**Status as of 2026-11-30.** The library implements the opt-in v2 VRF for
H1–H6. The fresh Alice-only `local-v2` devnet demonstrated H4 BABE VRF v2
from epoch 0. QPA-06 remains open for independent cryptographic and protocol
review. Activation and replay validation remain open for existing chains.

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

## Remediation checklist

- [x] **SDK integration.** At `f84aeaabda`, the H3 and H4 adapters support
  v2 proving, verification and output derivation. H4 BABE uses the same
  epoch-selected version for keystore signing, slot eligibility, header
  import and runtime randomness. [BABE activation policy and tests](https://gitlab.com/quip.network/polkadot-sdk/-/blob/f84aeaabda23e807b12be868eafbd65e273cb1c6/substrate/primitives/consensus/babe/src/lib.rs)
- [x] **Authority registration.** Runtime tests verify Alice's ownership of
  the complete H4 key installed at genesis. Session tests reject a proof for
  the wrong owner or a change to either key half, and confirm that an
  authorized rotation queues the new key one session before activation.
  [Validator ownership and rotation evidence](https://gitlab.com/quip.network/quip-validator/-/blob/f592df08fc6dccab46ad8229db5bcabf6795c923/docs/qpa-06-remediation.md#closure-scope)
- [x] **Two-node devnet run.** The validator node built at `a9a341d` pinned
  SDK `f84aeaabda` and library `5d8fc9b`. Alice authored v2 primary block 4.
  A separate full node imported the identical header and body and rejected a
  valid v1 proof for the same epoch and slot.
  [Validator run, hashes and reproduction steps](https://gitlab.com/quip.network/quip-validator/-/blob/f592df08fc6dccab46ad8229db5bcabf6795c923/docs/qpa-06-remediation.md)
- [ ] **Independent review.** Obtain cryptographic and protocol review of
  the v2 transcript, output derivation and activation rules. Record the
  reviewed revisions and the consensus evidence for each deployment in scope.
- [ ] **Existing chains.** For each rollout, document authorization of the
  deployment's authority keys, set the activation epoch, retain v1
  verification for earlier history and test replay across the boundary.
