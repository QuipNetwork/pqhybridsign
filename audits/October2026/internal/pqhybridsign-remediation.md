# Internal audit remediation in `pqhybridsign` (October 2026)

This file records how `pqhybridsign` answers each finding in
`pqhybridsign-applicable.md`. Of the 9 applicable findings, this branch fixes
5 (one commit per finding), the CertiK October 2026 stack fixes 2 (F-01 and
F-03), and 2 remain documented design choices (F-07 and F-08).

## Basis

| Item | Value |
|---|---|
| Review | Internal security review of `pqhybridsign` (2026-12-15) |
| Remediation base | `91b962c`, the head of `audit-october-2026` |
| Remediation branch | `internal-october-2026` |

One dependency commit (`13a132c`) clears the `cargo-deny` advisory and
yanked-crate failures on `audit-october-2026`:

- It updates `serde_json` from `1.0.151` to `1.0.157` (published 2026-12-07,
  past the seven-day cooldown) to fix RUSTSEC-2026-0649, RUSTSEC-2026-0650, and
  RUSTSEC-2026-0659.
- It adds documented exceptions in `deny.toml` for RUSTSEC-2026-0620
  (`curve25519-dalek` 4.1.3 AVX-512 path, which builds on nightly Rust while
  this workspace builds on stable) and for the four yanked-crate advisories
  (`pin-project-lite` 0.2.17, `serde` 1.0.229, `serde_core` 1.0.229,
  `serde_derive` 1.0.229) per `AGENTS.md`.

## Findings

Each commit identifier is a commit on the `internal-october-2026` branch.

| Finding | Commit | Remediation |
|---|---|---|
| F-01 | none on this branch | Remediated in the CertiK October 2026 track. CertiK QPA-05 (!30, `audit/certik/05-hybrid-sig-splicing`) binds `C = SHA-256("pqhybridsign/composite-public-key/v2\0" \|\| len(Label) \|\| Label \|\| len(PK) \|\| PK)` into `M'` (`0x02 \|\| Label \|\| C \|\| len(ctx) \|\| ctx \|\| M`) for every signature, rotation, and VRF input. CertiK QPA-06 (!31, `audit/certik/06-hybrid-vrf-key-rebinding`) publishes and verifies H1 to H6 key-bound VRF vectors across every binding. Not duplicated on this branch. |
| F-02 | `eba71f8` | Fixed. `Ed25519::verify` verifies directly on `curve25519-dalek` and `sha2` per strict RFC 8032. It requires canonical `s < L`, canonical RFC 8032 section 5.1.3 encodings for `A` and `R`, non-small-order `A` and `R`, and the cofactorless equation `[s]B = R + [k]A`. `tests/ed25519_strict.rs` asserts rejection of pinned ZIP-215 vectors, all 8 torsion keys, non-canonical encodings, and cofactored mixed-order signatures. (CertiK QPA-01 / !26 also covers small-order key rejection.) |
| F-03 | none on this branch | Remediated in the CertiK October 2026 track. CertiK QPA-05 (!30, `audit/certik/05-hybrid-sig-splicing`) validates the cached `pq_verify_key` trailer against the imported PQ secret key via `SecretKey::validated_public_key` inside `SecretKey::import`, and re-checks before spending a leaf or stateless budget unit. Not duplicated on this branch. |
| F-04 | `486e46b` | Fixed. `Falcon512::sign` mixes 32 bytes from the caller RNG with `sk` and `msg` under a distinct `HEDGED_SEED_DOMAIN` separator before seeding `SeededRng`, with `Zeroizing` guards on both seed buffers. Unit tests verify hedging against a stuck RNG and domain separation from `sign_deterministic`. |
| F-05 | `3d28a51` | Fixed for the unzeroized stack buffers. `MlDsa44::derive` wraps `sk.into_bytes()` in `Zeroizing`, and `derive_hard_junction` wraps `info` in `Zeroizing`. Upstream `fips204::ml_dsa_44::PrivateKey`, `fn_dsa::SigningKey512`, and `fn_dsa::KeyPairGenerator512` already derive `ZeroizeOnDrop` unconditionally. The `Hkdf::<Sha256>` (`HmacCore`) residual in `hmac` 0.12 remains documented under CertiK QPA-03 (!28). |
| F-06 | `165572e` | Fixed. Hedged `vrf::sign` and `vrf::sign_delta` call `PqScheme::sign` with the caller RNG for the post-quantum binding signature. `vrf::sign_deterministic` and `vrf::sign_delta_deterministic` keep `PqScheme::sign_deterministic` for reproducible proofs. Unit tests cover all four lattice VRF suites (`EdMl44`, `SrMl44`, `EdFn512`, `SrFn512`). |
| F-07 | none (by design) | Documented design choice in `DESIGN.md` and `pqhybridsign-abi/src/verify.rs`. Callers that check a stored commitment use `verify_with_stored_public_key_*`. |
| F-08 | none (by design) | Documented design choice in `DESIGN.md`, `ed25519.rs`, and `mldsa44.rs`. RFC 8032 and FIPS 204 deterministic signing fix the nonce internally. |
| F-09 | `9ec4f8d` | Fixed. Corrected the rustdoc composite sizes on `EdFn512` and `SrFn512` in `crates/pqhybridsign/src/suites.rs` to `929 / 1409 / up to 731`. |
