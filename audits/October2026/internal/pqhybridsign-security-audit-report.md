# Security Audit Report: `pqhybridsign`

- **Target**: `/Users/cadillion/quip-stack/pqhybridsign` (workspace v0.1.0, Rust 2021, MSRV 1.95)
- **Audit Scope**: Strictly defensive, read-only security audit of the core hybrid signature library (`pqhybridsign`), type-erased ABI (`pqhybridsign-abi`), and FFI/WASM/Python bindings (`pqhybridsign-cffi`, `pqhybridsign-wasm`, `pqhybridsign-py`).
- **Audit Date**: 2026-12-15
- **Methodology**: Static code review of cryptographic combiners, key derivation, domain separation, component wrappers, wire encodings, stateful leaf/budget enforcement, VRF construction, secret-material lifecycle, FFI boundaries, and lattice parameter compliance.

---

## Executive Summary

`pqhybridsign` is a well-engineered, `no_std`-capable Rust workspace implementing six classical + post-quantum hybrid signature suites (`EdMl44`, `SrMl44`, `EdFn512`, `SrFn512`, `EdSh`, `SrSh`), a hybrid VRF (`vrf` feature), and stateful key rotation (`rotation`). The codebase exhibits strong Rust safety discipline (`#![forbid(unsafe_code)]` in pure-Rust crates, workspace-wide denial of `unwrap_used`/`panic`/`expect_used`, constant-time `subtle::Choice` conjunction in composite verification, fail-closed length checks before allocation, and durable leaf-journal / stateless-budget abstractions).

However, the audit identified **7 remaining findings** (1 High, 3 Medium, 2 Low, 1 Informational) across classical verification semantics, RNG hedging, secret zeroization, VRF signing, and ABI ergonomics. Two earlier findings from this review — **F-01** (missing cross-component public-key binding, fixed in CertiK QPA-05 / !30 and QPA-06 / !31) and **F-03** (unauthenticated `pq_verify_key` trailer in `SecretKey::import`, fixed in CertiK QPA-05 / !30) — were already fixed in the October 2026 CertiK remediation stack and have been removed from this report.

| ID | Severity | Title | Location |
|---|---|---|---|
| **F-02** | **High** | Ed25519 ZIP-215 verification accepts small-order public keys & non-canonical encodings (Consensus Split & Classical-Half Neutralization) | `src/classical/ed25519.rs:138-149` |
| **F-04** | **Medium** | Unhedged caller-RNG dependency in `Falcon512::sign` (no `sk`/`msg` mixing into `SeededRng`) | `src/pq/falcon.rs:63-74, 94-101` |
| **F-05** | **Medium** | Unzeroized secret key material on stack in `MlDsa44::derive`, `derive_hard_junction`, and `HKDF` (`HmacCore`) | `src/pq/mldsa44.rs:40-41`, `src/derive.rs:50-54, 211-218` |
| **F-06** | **Medium** | Hedged `vrf::sign` / `vrf::sign_delta` always uses deterministic PQ signing, exposing embedded targets to DFA | `src/vrf.rs:447, 596` |
| **F-07** | **Low** | `pqhybridsign-abi::verify` / `pqhs_verify` accepts `EdSh`/`SrSh` via `PublicKey::from_bytes` without stored-commitment verification | `pqhybridsign-abi/src/verify.rs:34-43`, `pqhybridsign-abi/src/stateful_suites.rs:600-618`, `pqhybridsign-cffi/src/sign.rs:188-239` |
| **F-08** | **Low** | `sign_deterministic` silently ignores `nonce` for `Ed25519` and `MlDsa44` without type-level or runtime signaling | `src/composite.rs:145-163`, `src/classical/ed25519.rs:128-136`, `src/pq/mldsa44.rs:65-67` |
| **F-09** | **Info** | Incorrect composite key-size documentation in `suites.rs` for `EdFn512` / `SrFn512` | `src/suites.rs:37-39, 49-51` |

---

## 1. Architecture Map

### 1.1 Workspace Layout
- **`crates/pqhybridsign`**: Core `no_std` library (`alloc` optional; `stateful`, `vrf`, `mnemonic` feature-gated).
- **`crates/pqhybridsign-abi`**: Type-erased runtime `Suite` enum wrapper over `pqhybridsign`.
- **`crates/pqhybridsign-cffi`**: C ABI (`extern "C"`) with panic guards (`catch_unwind`), pointer/overlap checks, and checked-in C header.
- **`crates/pqhybridsign-wasm`**: WebAssembly / TypeScript bindings.
- **`crates/pqhybridsign-py`**: PyO3 (`abi3-py39`) Python bindings.

### 1.2 Cryptographic Primitives & Pinned Dependencies (`Cargo.lock`)
| Role | Crate & Version | Algorithm / Standard | Key / Sig Sizes (Bytes) |
|---|---|---|---|
| Classical | `ed25519-zebra 4.2.0` | Ed25519 (RFC 8032 sign, ZIP-215 verify) | PK 32 / SK 64 / Sig 64 |
| Classical | `schnorrkel 0.11.5` | sr25519 (Schnorr / VRF over Ristretto255) | PK 32 / SK 64 / Sig 64 |
| Classical VRF | `curve25519-dalek 4.1.3` | RFC 9381 `ECVRF-EDWARDS25519-SHA512-TAI` | PreOut 32 / Proof 48 |
| PQ Lattice | `fips204 0.4.6` (`ml-dsa-44`) | NIST FIPS 204 ML-DSA-44 (Cat 2) | PK 1312 / SK 2560 / Sig 2420 |
| PQ Lattice | `fn-dsa 0.4.0` | Draft FIPS 206 FN-DSA-512 / Falcon-512 (Cat 1) | PK 897 / SK 1345 / Sig 666 |
| PQ Stateful Hash | `hashsigs-rs 0.2.1` | SHRINCS (UXMSS stateful + SPHINCS+-C / FORS-C stateless) | Stored PK 32 / Bundle 164 / SK 264 |
| KDF / Hash | `hkdf 0.12.4`, `sha2 0.10.9`, `sha3 0.10.9` | HKDF-SHA256, SHA-512, Keccak-256 | — |

### 1.3 Hybrid Combiner & Wire Formats
- **Key Derivation (`src/derive.rs`)**: `HKDF-SHA256(salt="hybrid-sig", ikm=master_seed)` expanded with `info="classical/" || Label` (32 B) and `info="pq/" || Label` (`Pq::SEED_LEN` B). Hard junctions use `info="junction/hard/" || chain_code(32)`; dedicated stateless VRF seeds use `info="vrf-stateless/" || Label`. All domain prefixes are byte-0 distinct.
- **Message Framing (`src/message.rs`)**: `M' = 0x01 || Label || len(ctx)(1) || ctx || M` (with `ctx.len() <= 255`).
- **Signing & Verification**:
  - `EdMl44`, `SrMl44` (`src/composite.rs`): `ClassicalSig(64) || PqSig(2420)`.
  - `EdFn512`, `SrFn512` (`src/composite_delta.rs`, `src/encoding_delta.rs`): `ClassicalSig(64) || DeltaLen(1) || PqSig(411 + DeltaLen)`.
  - `EdSh`, `SrSh` (`src/stateful_composite.rs`, `src/encoding_path.rs`): `ClassicalSig(64) || PathSelector(1) || (LeafCount(4) || StatefulSig | StatelessSig)`.
  - Verification in all three modules evaluates both components unconditionally and combines verdicts via `subtle::Choice` bitwise `&`.

---

## 2. Detailed Findings

### F-02 [HIGH]: Ed25519 ZIP-215 Verification Accepts Small-Order Public Keys & Non-Canonical Encodings

**Affected Locations**:
- `crates/pqhybridsign/src/classical/ed25519.rs:138-149`

**Description**:
`Ed25519::verify` delegates to `ed25519-zebra 4.2.0`, which implements ZIP-215 verification: it checks the cofactored equation `[8][s]B = [8]R + [8][k]A` and accepts non-canonical encodings of `A` and `R` as well as small-order (torsion-only, order 1/2/4/8) public keys `A`. Although this behavior is documented in `DESIGN.md:153-196` and `ed25519.rs:12-83`, it introduces two concrete security hazards:

1. **Consensus Split**: Strict RFC 8032 verifiers (`ed25519-dalek::verify_strict`, Go `crypto/ed25519`, Solidity Ed25519 verifiers) reject low-order keys and non-canonical `A`/`R` encodings that `pqhybridsign` accepts. In a blockchain or multi-implementation consensus network, an attacker can craft a valid-under-`pqhybridsign` / invalid-under-strict `EdMl44`, `EdFn512`, or `EdSh` signature to trigger a chain split.
2. **Classical-Component Neutralization**: For a torsion-only `A`, `[8]A = O`, so any constant `(R, s)` with `[8][s]B = [8]R` verifies for every message without any secret key.
3. **Internal Inconsistency**: The crate's own Ed25519 VRF implementation (`src/classical/ed25519.rs:294-298, 506-511`) explicitly enforces strict canonical decoding and rejects small-order keys (`y_point.mul_by_cofactor().is_identity()`) to prevent consensus splits, whereas `Ed25519::verify` does not.

**Remediation**:
Enforce strict RFC 8032 verification in `Ed25519::verify` (rejecting non-canonical `A` and `R`, rejecting small-order `A` and `R`, and checking `[s]B == R + [k]A` with canonical `s < L`):

```rust
// Check canonicality, non-small-order A/R, and cofactorless equation [s]B == R + [k]A:
// 1. Decompress A and verify A.compress().to_bytes() == pk_bytes
// 2. Reject if A.is_small_order() or R.is_small_order()
// 3. Decompress R = sig[..32] and verify R.compress().to_bytes() == sig[..32]
// 4. Verify cofactorless equation [s]B == R + [k]A with canonical s < L
```

---

### F-04 [MEDIUM]: Unhedged Caller-RNG Dependency in `Falcon512::sign`

**Affected Locations**:
- `crates/pqhybridsign/src/pq/falcon.rs:63-74, 94-101`

**Description**:
`Falcon512::sign` is documented as *"Hedged signing"*, but it seeds `SeededRng` directly from raw caller randomness without mixing in the secret key or message:
```rust
fn sign(sk: &[u8], msg: &[u8], rng: &mut impl rand_core::CryptoRngCore, sig_out: &mut [u8]) -> Result<()> {
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    let result = sign_with_seed(sk, msg, &seed, sig_out);
    seed.zeroize();
    result
}
```
Unlike `MlDsa44::sign` (where FIPS 204 mixes `K || rnd || mu` internally) and `Sr25519::sign` (where `schnorrkel` mixes `sk.nonce` + transcript + witness), `Falcon512::sign` provides **no hedging** against a faulty, low-entropy, or rolled-back caller RNG (e.g., VM snapshot restore or `no_std` embedded boot). If `seed` repeats across calls with faulted or diverging Gaussian samples, Falcon's NTRU trapdoor basis `(f, g)` can be recovered via Nguyen–Regev / Fouque–Kirchner–Tibouchi–Wallet–Yu lattice attacks.

**Remediation**:
Derive the `SeededRng` seed in `Falcon512::sign` by hashing `sk`, `rng_bytes`, and `msg` using the existing length-prefixed `nonce_seed` helper with a distinct hedged domain separator:

```rust
const HEDGED_SEED_DOMAIN: &[u8] = b"pqhybridsign/hedged-seed/fn-dsa-512/v1\0";

fn sign(
    sk: &[u8],
    msg: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
    sig_out: &mut [u8],
) -> Result<()> {
    let mut rnd = [0u8; 32];
    rng.fill_bytes(&mut rnd);
    let mut seed = nonce_seed_in(HEDGED_SEED_DOMAIN, sk, &rnd, msg);
    rnd.zeroize();
    let result = sign_with_seed(sk, msg, &seed, sig_out);
    seed.zeroize();
    result
}
```

---

### F-05 [MEDIUM]: Unzeroized Secret Key Material on Stack

**Affected Locations**:
- `crates/pqhybridsign/src/pq/mldsa44.rs:40-41`
- `crates/pqhybridsign/src/derive.rs:50-54, 152-153, 208-218`

**Description**:
Two secret-bearing stack buffers are dropped without zeroization, and one upstream `hmac 0.12` residual remains:
1. **`pq/mldsa44.rs:41`**: `sk_out.copy_from_slice(&sk.into_bytes());` creates an unnamed `[u8; 2560]` temporary containing the full ML-DSA-44 private key on the stack and drops it without zeroizing.
2. **`derive.rs:211-218`**: `info` in `derive_hard_junction` (containing `chain_code`) is not zeroized before return.
3. **`derive.rs:50-54, 152-153, 208-209`**: `Hkdf::<Sha256>` retains an `HmacCore` whose ipad/opad state is equivalent to the unlabelled PRK (`hmac 0.12` lacks `ZeroizeOnDrop`, as documented in `derive.rs:44-49` and CertiK QPA-03).

*(Note: `fips204::ml_dsa_44::PrivateKey`, `fn_dsa::SigningKey512`, and `fn_dsa::KeyPairGenerator512` were verified to already derive `ZeroizeOnDrop` unconditionally upstream in `fips204 0.4.6` and `fn-dsa 0.4.0`.)*

**Remediation**:
- In `pq/mldsa44.rs:41`: wrap `sk.into_bytes()` in `Zeroizing::new(...)` before copying into `sk_out`.
- In `derive.rs:211-218`: wrap `info` in `Zeroizing::new([0u8; JUNCTION_INFO_LEN])`.
- Track migrating `hkdf`/`hmac` to versions supporting `ZeroizeOnDrop` (covered as a documented residual in CertiK QPA-03).

---

### F-06 [MEDIUM]: Hedged `vrf::sign` and `vrf::sign_delta` Always Invoke Deterministic PQ Signing

**Affected Locations**:
- `crates/pqhybridsign/src/vrf.rs:447` (`vrf::sign`)
- `crates/pqhybridsign/src/vrf.rs:596` (`vrf::sign_delta`)

**Description**:
Even when a caller explicitly invokes the hedged `vrf::sign` or `vrf::sign_delta` API with a `CryptoRngCore`, the post-quantum binding signature is unconditionally computed via `<S::Pq as PqScheme>::sign_deterministic(sk_pq, &message, &[], binding)`.

**Security Impact**:
While VRF uniqueness does not depend on PQ determinism (as `make_bytes` derives output solely from `pre_output`), deterministic ML-DSA-44 (`rnd = 0^32`) and deterministic FN-DSA-512 are vulnerable to differential fault analysis (DFA) on embedded / hardware targets (`thumbv7em-none-eabi`, which this crate explicitly targets). A caller using `vrf::sign` with an RNG reasonably expects hedged signing for both components.

**Remediation**:
Use `<S::Pq as PqScheme>::sign(sk_pq, &message, rng, binding)` inside `vrf::sign` and `vrf::sign_delta`, keeping `sign_deterministic` solely inside `vrf::sign_deterministic` and `vrf::sign_delta_deterministic`.

---

### F-07 [LOW]: `pqhybridsign-abi::verify` / `pqhs_verify` Accepts Stateful Suites Without Commitment Verification

**Affected Locations**:
- `crates/pqhybridsign-abi/src/verify.rs:34-43`
- `crates/pqhybridsign-abi/src/stateful_suites.rs:600-618`
- `crates/pqhybridsign-cffi/src/sign.rs:188-239`

**Description**:
While `verify_with_stored_public_key_stateful` and `verify_with_stored_public_key_stateless` exist across all bindings, the generic `verify` / `pqhs_verify` entry point also accepts `Suite::EdSh` and `Suite::SrSh` and constructs `PublicKey::<S>::from_bytes(pk)`. That constructor checks only length and bundle internal self-consistency, **not** whether the bundle matches a verifier-stored commitment.

**Security Impact**:
A C, Python, or JS caller using the unified `pqhs_verify` function on `EdSh`/`SrSh` with a wire-supplied verify key will silently accept an attacker-generated SHRINCS bundle, reducing the hybrid to classical-only security.

**Remediation**:
Return `AbiError::WrongEntryPointForSuite` / `PQHS_ERR_WRONG_ENTRY_POINT_FOR_SUITE` from `verify` / `pqhs_verify` for `EdSh` and `SrSh` (consistent with `pqhs_sign` and `pqhs_keygen_from_seed`), forcing callers to explicitly choose either `verify_with_stored_public_key_*` or a clearly named `verify_trusted_verify_key_*` entry point.

---

### F-08 [LOW]: `sign_deterministic` Silently Ignores `nonce` for `Ed25519` and `MlDsa44`

**Affected Locations**:
- `crates/pqhybridsign/src/composite.rs:145-163`
- `crates/pqhybridsign/src/classical/ed25519.rs:128-136`
- `crates/pqhybridsign/src/pq/mldsa44.rs:65-67`

**Description**:
`composite::sign_deterministic` accepts a `nonce: &[u8]` parameter that is honoured by `Sr25519` and `Falcon512`, but silently ignored by `Ed25519` and `MlDsa44`. While documented, callers migrating across suites who rely on `nonce` for domain separation or replay diversification under `EdMl44` will receive byte-identical signatures.

**Remediation**:
Reject non-empty `nonce` with an explicit error on suites where neither component honours it (or document/lint at the ABI level), and direct callers to use `ctx` for message/domain diversification.

---

### F-09 [INFO]: Documentation Typo for `EdFn512` / `SrFn512` Composite Key Sizes

**Affected Locations**:
- `crates/pqhybridsign/src/suites.rs:37-39, 49-51`

**Description**:
The rustdoc comments on `EdFn512` and `SrFn512` state `Composite sizes 1409 / 3969 / up to 731`, whereas the actual compile-time sizes are `PK = 32 + 897 = 929`, `SK = 64 + 1345 = 1409`, `MAX_SIG = 64 + 1 + 666 = 731`. (The trait constants computed by `hybrid_delta_suite!` are accurate; only the doc comments are wrong.)

---

## 3. Lattice Implementation, Parameter Margins & CVP/SVP Recoverability Assessment

| Component | Standard / Crate | Parameters | Rejection / Canonical Checks | Nonce Bias / CVP-SVP Recoverability |
|---|---|---|---|---|
| **ML-DSA-44** | FIPS 204 (`fips204 0.4.6`) | $n=256, q=8380417, (k,\ell)=(4,4), \eta=2, \tau=39, \gamma_1=2^{17}, \gamma_2=95232, \beta=78, \omega=80$ | Delegated to `fips204`: exact $\|z\|_\infty < \gamma_1 - \beta$, $\|r_0\|_\infty < \gamma_2 - \beta$, canonical `HintBitUnpack` ($\le 80$ hints, strictly increasing, zero-padded), exact 2420-byte length. | **Zero nonce bias** in normal operation. Core-SVP $\beta_{\text{BKZ}} \ge 425$ ($\sim 128$-bit classical, NIST Cat 2, dim 2048/2304). **Not vulnerable** to `quip-metal-potts4` or practical CVP/SVP solvers. *Caveat*: deterministic mode (`vrf::sign`, `sign_deterministic`) is exposed to DFA on embedded targets (**F-06**). |
| **FN-DSA-512** | Draft FIPS 206 (`fn-dsa 0.4.0`) | $n=512, q=12289$, NTRU dim $2n=1024$ | Delegated to `fn-dsa 0.4.0`: fixed 666-byte padded encoding, canonical Golomb-Rice decoding, exact $\ell_2$ norm bound; `encoding_delta` rejects trailing bytes and out-of-range `DeltaLen`. | **Zero bias under healthy RNG.** Core-SVP $\beta_{\text{BKZ}} \approx 411$ (NIST Cat 1). **Not vulnerable** to `quip-metal-potts4` at full parameters. *Caveat*: `Falcon512::sign` is unhedged (**F-04**); RNG repetition/faulting collapses security to classical basis recovery. Note also that FIPS 206 is still draft. |
| **SHRINCS** | `hashsigs-rs 0.2.1` | UXMSS ($\le 4096$ leaves) + SPHINCS+-C / FORS-C ($2^{20}$ or $2^{18}$ stateless budget) | `encoding_path` validates `PathSelector` (`0x01`/`0x02`), `1 <= LeafCount <= maxSignatures`, and rejects trailing bytes before allocation. | Hash-based (no lattice structure). Security depends strictly on one-time leaf durability and few-time budget enforcement. |

---

## 4. Positive Security Properties Verified

1. **Constant-Time Composite Verification**: `composite::verify`, `composite_delta::verify`, `stateful_composite::verify_components`, `rotation::verify_rotation`, and `vrf::verify` all evaluate both components unconditionally and combine results with `subtle::Choice` bitwise `&`.
2. **Decode-Order & DoS Resistance**: `encoding_delta::decode_delta` and `encoding_path::decode_path_selected` validate headers, bounds, and trailing bytes before slicing/allocating (preventing `LeafCount = u32::MAX` 137 GB allocation DoS).
3. **FFI Memory Safety (`pqhybridsign-cffi`)**: Every `extern "C"` entry point is wrapped in `catch_unwind` (`guard`), validates null pointers and `len <= isize::MAX`, uses `write_unaligned` for C out-pointers, initializes `*valid_out = false` fail-closed before any check, and rejects overlapping ranges via `ranges_overlap`.
4. **Domain-Separated KDF & Nonce Seeds**: All HKDF info strings (`classical/`, `pq/`, `junction/hard/`, `vrf-stateless/`) are prefix-disjoint, and `sr25519` / `falcon512` deterministic nonce seeds use fixed-width `u64` big-endian length prefixes to prevent split-ambiguity collisions.
5. **VRF Grindability Closed**: `vrf::make_bytes` derives consensus output strictly from the unique classical `pre_output`, never from the non-unique PQ binding signature.
