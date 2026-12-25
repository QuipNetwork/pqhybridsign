# Internal audit findings that apply to `pqhybridsign` (October 2026)

Source: internal security review of `pqhybridsign` v0.1.0, dated 2026-12-15
(`pqhybridsign-security-audit-report.md` in this folder).

This file lists all 9 findings from the internal review because every finding
targets this repository. The CertiK October 2026 track (!30 and !31) fixes F-01
and F-03 rather than this branch.

## Applicable findings

| ID | Title | Severity | Why it applies to this repository |
|---|---|---|---|
| F-01 | Missing cross-component public-key binding in `M'` and `vrf::binding_message` | High | Targets `src/message.rs`, `src/composite.rs`, `src/composite_delta.rs`, `src/stateful_composite.rs`, and `src/vrf.rs`. Remediated in CertiK QPA-05 (!30) and QPA-06 (!31). |
| F-02 | Ed25519 ZIP-215 verification accepts small-order public keys and non-canonical encodings | High | Targets `Ed25519::verify` in `crates/pqhybridsign/src/classical/ed25519.rs`. |
| F-03 | `SecretKey::import` does not authenticate the cached `pq_verify_key` trailer | Medium | Targets `SecretKey::import` in `crates/pqhybridsign/src/stateful_composite.rs`. Remediated in CertiK QPA-05 (!30). |
| F-04 | Unhedged caller-RNG dependency in `Falcon512::sign` | Medium | Targets `Falcon512::sign` in `crates/pqhybridsign/src/pq/falcon.rs`. |
| F-05 | Unzeroized secret key material on stack in `MlDsa44::derive` and `derive_hard_junction` | Medium | Targets `MlDsa44::derive` in `crates/pqhybridsign/src/pq/mldsa44.rs` and `derive_hard_junction` in `crates/pqhybridsign/src/derive.rs`. |
| F-06 | Hedged `vrf::sign` and `vrf::sign_delta` always use deterministic PQ signing | Medium | Targets `vrf::sign` and `vrf::sign_delta` in `crates/pqhybridsign/src/vrf.rs`. |
| F-07 | `pqhybridsign-abi::verify` accepts `EdSh` and `SrSh` without stored-commitment verification | Low | Targets `crates/pqhybridsign-abi/src/verify.rs`. Documented design choice in `DESIGN.md`. |
| F-08 | `sign_deterministic` ignores `nonce` for `Ed25519` and `MlDsa44` | Low | Targets `crates/pqhybridsign/src/classical/ed25519.rs` and `crates/pqhybridsign/src/pq/mldsa44.rs`. Documented design choice in `DESIGN.md`. |
| F-09 | Wrong composite key-size documentation for `EdFn512` and `SrFn512` | Informational | Targets rustdoc comments in `crates/pqhybridsign/src/suites.rs`. |

## Findings that do not apply

None. Every finding applies.
