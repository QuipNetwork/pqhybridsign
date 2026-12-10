# Grego audit, October 2026: Findings that apply to `pqhybridsign`

Source: GregoAI scan exports for wp-2 (pqhybridsign integration), scanned 2026-11-11. The scan reports in this folder are `repo-wp-2-scan-nov-11-report.pdf`. The scope is the *External Audit Scope for Grego: Quip Chain*, with the frozen commits on `audit-october-2026` in each repository.

This file reproduces the exported findings text for the 2 of 26 findings that apply to `pqhybridsign`. The text keeps the wording of the export. Only the headings are shifted down two levels to fit this file. The scan reports are the authoritative copy.

Finding identifiers: W1, W2, and W3 name the scan (wp-1, wp-2, wp-3), and the number is the position of the finding in that scan. Commit messages name the wp-2 findings G-001 to G-003. W2-001 is G-001, W2-002 is G-002, and W2-003 is G-003.

## Applicable findings

| ID | Title | Severity | Why it applies to this repository |
|---|---|---|---|
| [W2-002](#w2-002) | Hybrid keys accept an empty sr25519 half, so a signature passes with only its FN-DSA half real | Low | Target is the classical key check and `Sr25519::verify` in `crates/pqhybridsign`, which accept the sr25519 identity point as the classical half. |
| [W2-003](#w2-003) | H4 keys created with a `//` derivation path lose their post-quantum protection | Low | The recommended fix uses the HKDF hard junction of `pqhybridsign`. The derivation that the fork and the signers share lives in this crate. |

## Findings that do not apply

- W1-001: store_program Preverifies Unbounded Stack Depth Before Deposit.
- W1-002: pallet xqvm execute Exhausts Shared Wasm Allocator.
- W1-003: xqvmverifierverify Nonterminates Due To Faulty Register Meet.
- W1-004: Duplicate Rows Satisfy `min_solutions`.
- W1-005: A miner can keep PoW difficulty artifically low by hiding its best answers.
- W1-006: A proposer can keep the solver's solution and lock the reward away forever.
- W1-007: QuantumPow submit_proof Weight Expression Eagerly Decodes Topology.
- W1-008: Running a chain program does unpriced CPU work and writes permanent data that its fee never covers.
- W1-009: Miner registry query reads every permanent row before paging, letting anyone stall RPC nodes.
- W1-010: Compute mempool submission weight is benchmarked only on a cache-friendly graph layout.
- W1-011: Instruction Next Lexical Pairing Closes Wrong Frame.
- W1-012: Zero-Work Answers Take Rewards On Orders Without An Energy Cap.
- W1-013: Vm exec_energy clones sample before allocation charge.
- W1-014: XQVM verifier counts writes in dead code as real.
- W2-001: insert-hybrid-key Leaks the Validator Mnemonic.
- W3-001: Anyone can copy another solver's answer and take its compute mempool reward.
- W3-002: A genesis validator can backdate block 1 to 1970 and make a new chain mint 57 years of QUIP at launch.
- W3-003: A small self-nested permissionless call makes a node compute indefinitely, freezing all transaction services.
- W3-004: Unauthenticated Contract Dry-Run Freezes a Node Until Restart.
- W3-005: Block space costs 1 planck per byte, so anyone can fill every block for almost free.
- W3-006: Unpriced 640 KB job orders are stored forever, bloating chain state and freezing mempool settlement.
- W3-007: Restarting the chain from a fresh genesis lets anyone replay every user's old Ethereum transactions.
- W3-008: Underpriced XQVM opcode `GETLINE` makes blocks overrun the slot deadline and drop slots.
- W3-009: A miner can submit one proof 8 times to block a better proof and take its qblock reward.

## Detailed findings

<a id="w2-002"></a>

### W2-002: Hybrid keys accept an empty sr25519 half, so a signature passes with only its FN-DSA half real

| Field | Value |
|---|---|
| Severity | Low |
| Scan | wp-2 (pqhybridsign integration), 2026-11-11 |
| Export file | `002-hybrid-keys-accept-an-empty-sr25519-half-so-a-signature-pass.md` |

Hybrid keys accept an empty sr25519 half, so a signature passes with only its FN-DSA half real

#### Summary

Quip's hybrid keys are meant to stay safe as long as either of their two halves is unbroken. The chain accepts an all-zero sr25519 half, which has no secret key and for which one fixed public signature verifies on every message. Anyone can therefore create an account or session key whose signatures pass with only the FN-DSA half genuine, although the only key this weakens is the creator's own.

#### Description

An H4 public key is a 32-byte sr25519 key followed by an FN-DSA-512 key. A signature is accepted when both halves verify over the same message ([composite\_delta.rs:161-193](https://gitlab.com/quip.network/pqhybridsign/-/blob/f56054cd713a21bd2fbe095a94701b765e7a0be4/crates/pqhybridsign/src/composite_delta.rs#L161-193)).

The only check on the sr25519 half is that its 32 bytes decode to a curve point ([sr25519\_fndsa512.rs:37-39](https://github.com/QuipNetwork/polkadot-sdk/blob/d511a17da276c0958047c84b6d30ae599542edef/quip/primitives/crypto-core/src/suite/sr25519_fndsa512.rs#L37-L39)). The library's sr25519 verifier applies the same check ([sr25519.rs:74-83](https://gitlab.com/quip.network/pqhybridsign/-/blob/f56054cd713a21bd2fbe095a94701b765e7a0be4/crates/pqhybridsign/src/classical/sr25519.rs#L74-83)).

```rust
fn classical_public_is_valid(bytes: &[u8]) -> bool {
    schnorrkel::PublicKey::from_bytes(bytes).is_ok()
}
```

Thirty-two zero bytes decode to the identity point, which has no secret key. Schnorr verification recomputes `R' = s·B - k·A`. With `A` as the identity and `s = 0`, `R'` is the identity for every challenge `k`. So the fixed 64-byte half `00×63 ‖ 0x80`, where `0x80` is schnorrkel's marker bit, verifies on every message.

An attacker pairs this half with its own FN-DSA key and signs each message with FN-DSA as usual. The combined signature passes [Pair::verify](https://github.com/QuipNetwork/polkadot-sdk/blob/d511a17da276c0958047c84b6d30ae599542edef/quip/primitives/crypto/src/substrate/signature.rs#L587-L596). The runtime then dispatches transactions from the derived account, and `Session::set_keys` accepts such a key along with its proof of possession.

The H2 GRANDPA suite has the same gap: it accepts small-order ed25519 keys ([ed25519\_fndsa512.rs:38-43](https://github.com/QuipNetwork/polkadot-sdk/blob/d511a17da276c0958047c84b6d30ae599542edef/quip/primitives/crypto-core/src/suite/ed25519_fndsa512.rs#L38-L43)). The library's design document describes that ed25519 forgery, but only as a difference from strict verifiers ([DESIGN.md:171-177](https://gitlab.com/quip.network/pqhybridsign/-/blob/f56054cd713a21bd2fbe095a94701b765e7a0be4/DESIGN.md#L171-177)). Nothing documents the sr25519 case.

The bytes-level envelope used by the browser signer calls the library verifier directly and never reaches the key check above ([lib.rs:127-137](https://gitlab.com/quip.network/quip-validator/-/blob/28e2436e57f07057e56f25d62fb664d2714581d4/crates/transaction-crypto-core/src/lib.rs#L127-137)). A fix placed only in that key check would leave this path accepting the empty key.

Only keys the attacker creates are affected. The account id hashes the full 929-byte key ([lib.rs:156-166](https://gitlab.com/quip.network/quip-validator/-/blob/28e2436e57f07057e56f25d62fb664d2714581d4/crates/transaction-crypto-core/src/lib.rs#L156-166)). A session key's proof of possession is bound to the account that registers it. So no honest key or account can be reached this way.

#### Impact (Low)

Anyone can create keys whose signatures pass with only one of the two halves genuine, which breaks the hybrid guarantee the scope requires. The only key weakened is the creator's own, so no funds, accounts or consensus belonging to anyone else are affected.

#### Mitigation

- Reject the identity point in pqhybridsign's `Sr25519::verify` ([sr25519.rs:74-83](https://gitlab.com/quip.network/pqhybridsign/-/blob/f56054cd713a21bd2fbe095a94701b765e7a0be4/crates/pqhybridsign/src/classical/sr25519.rs#L74-83)) as well as in the key check, so the runtime, session keys and the browser envelope all refuse it. Ristretto has only one encoding for the identity, so a byte comparison is enough:

```diff
 fn classical_public_is_valid(bytes: &[u8]) -> bool {
-    schnorrkel::PublicKey::from_bytes(bytes).is_ok()
+    bytes != [0u8; 32] && schnorrkel::PublicKey::from_bytes(bytes).is_ok()
 }
```

- Reject small-order points in `Ed25519::verify` and in the H2 key check, using the `mul_by_cofactor().is_identity()` test the library already applies in its ed25519 VRF ([ed25519.rs:509-511](https://gitlab.com/quip.network/pqhybridsign/-/blob/f56054cd713a21bd2fbe095a94701b765e7a0be4/crates/pqhybridsign/src/classical/ed25519.rs#L509-511)).
- Ship the change as a node release together with the runtime upgrade, because BABE and GRANDPA signatures are also verified natively in the node.

<a id="w2-003"></a>

### W2-003: H4 keys created with a `//` derivation path lose their post-quantum protection

| Field | Value |
|---|---|
| Severity | Low |
| Scan | wp-2 (pqhybridsign integration), 2026-11-11 |
| Export file | `003-h4-keys-created-with-a-derivation-path-lose-their-post-quant.md` |

H4 keys created with a `//` derivation path lose their post-quantum protection

#### Summary

Quip's H4 keys are meant to stay safe even if a quantum computer breaks sr25519, because the FN-DSA half does not depend on it. For keys created with a hard derivation path such as `<mnemonic>//babe`, the child seed is computed from the parent's sr25519 secret alone. A quantum attacker who breaks the parent's public sr25519 key can rebuild the whole hybrid key, FN-DSA half included, and take over that account or validator key.

#### Description

An H4 key is expanded from one 32-byte master seed into an sr25519 half and an FN-DSA-512 half. Breaking sr25519 alone should therefore never reveal the FN-DSA half.

For a SURI with a hard junction, `SubstrateH4::derive_seed` produces the child master seed ([sr25519\_fndsa512.rs:60-67](https://github.com/QuipNetwork/polkadot-sdk/blob/d511a17da276c0958047c84b6d30ae599542edef/quip/primitives/crypto/src/substrate/sr25519_fndsa512.rs#L60-L67)). It does this with plain sr25519 hard derivation:

```rust
let sr25519_pair = sr25519::Pair::from_seed(&seed);
let (_derived_pair, derived_seed) = sr25519_pair.derive(path, Some(seed))?;
derived_seed.ok_or(DeriveError::SoftKeyInPath)
```

sr25519 hard derivation feeds the chain code and the parent's secret scalar into its hash ([sr25519.rs:199-201](https://github.com/QuipNetwork/polkadot-sdk/blob/d511a17da276c0958047c84b6d30ae599542edef/substrate/primitives/core/src/sr25519.rs#L199-L201), [schnorrkel derive.rs:122-142](https://docs.rs/schnorrkel/0.11.5/src/schnorrkel/derive.rs.html#122-142)). That scalar is exactly the discrete log of the parent's sr25519 public key.

The child seed then becomes the entire hybrid key, both halves included ([signature.rs:556-565](https://github.com/QuipNetwork/polkadot-sdk/blob/d511a17da276c0958047c84b6d30ae599542edef/quip/primitives/crypto/src/substrate/signature.rs#L556-L565)). An attacker who can take sr25519 discrete logs can therefore rebuild the full key from the parent's public key and the junction label.

For a mnemonic, the parent master seed is the same 32 bytes as that mnemonic's plain sr25519 key ([crypto.rs:873-889](https://github.com/QuipNetwork/polkadot-sdk/blob/d511a17da276c0958047c84b6d30ae599542edef/substrate/primitives/core/src/crypto.rs#L873-L889)). So the parent public key is the mnemonic's ordinary sr25519 account, for example its Polkadot or Kusama address if the phrase is reused there.

Junction labels are short strings or numbers. Each guess can be checked offline against the on-chain H4 public key.

pqhybridsign already ships the right construction. `derive_hard_junction` derives the child from the full parent master seed with HKDF ([derive.rs:207-219](https://gitlab.com/quip.network/pqhybridsign/-/blob/f56054cd713a21bd2fbe095a94701b765e7a0be4/crates/pqhybridsign/src/derive.rs#L207-219)), but nothing in the chain calls it. The library's design document says a junction "derives a new master seed, and both components derive again from it" ([DESIGN.md:818-820](https://gitlab.com/quip.network/pqhybridsign/-/blob/f56054cd713a21bd2fbe095a94701b765e7a0be4/DESIGN.md#L818-820)).

H2 GRANDPA keys are not affected. ed25519 hard derivation hashes the parent seed, which a discrete log does not reveal ([ed25519.rs:66-69](https://github.com/QuipNetwork/polkadot-sdk/blob/d511a17da276c0958047c84b6d30ae599542edef/substrate/primitives/core/src/ed25519.rs#L66-L69)).

Path-derived H4 keys are supported, but no documented procedure creates them. `insert-hybrid-key` advertises a "derivation path like `//Alice`" ([insert\_hybrid\_key.rs:46](https://gitlab.com/quip.network/quip-validator/-/blob/28e2436e57f07057e56f25d62fb664d2714581d4/node/src/insert_hybrid_key.rs#L46)), and `key insert --scheme hybrid-babe-h444` accepts the same SURIs.

The operator scripts and docs use a bare mnemonic, and the onboarding runbook generates session keys with `author_rotateKeysWithOwner`. The browser and Python signers reject any `/` in the phrase ([lib.rs:205-207](https://gitlab.com/quip.network/quip-validator/-/blob/28e2436e57f07057e56f25d62fb664d2714581d4/crates/transaction-crypto-core/src/lib.rs#L205-207)). Only operators who add a path by hand are exposed.

A rebuilt key gives full control of whatever it is used for. On the testnet preset each operator's account id is the hash of its BABE key, so one key covers both the funds and the validator role. Before spec 120 an operator key also held sudo; spec 120 removed the sudo pallet, so a rebuilt key no longer leads to Root.

A rebuilt BABE key can also be used to equivocate on the victim's behalf. With equivocation reports enabled, the victim is slashed by `(3k/n)^2` of its exposure ([equivocation.rs:93-96](https://github.com/QuipNetwork/polkadot-sdk/blob/d511a17da276c0958047c84b6d30ae599542edef/substrate/frame/babe/src/equivocation.rs#L93-L96)). That is 36% with five validators, deferred 27 eras ([slashing.rs:23](https://gitlab.com/quip.network/quip-validator/-/blob/28e2436e57f07057e56f25d62fb664d2714581d4/runtime/src/configs/slashing.rs#L23)) and cancellable by the council.

#### Impact (Low)

For any H4 key created with a hard derivation path, the FN-DSA half gives no protection against a quantum attacker, who can take that key's funds or use its validator role. Likelihood is low because every documented key procedure and signer avoids derivation paths, and the attacker also needs the parent's sr25519 public key, which is only public if the victim reuses the same phrase on Polkadot or Kusama.

#### Mitigation

- Derive H4 junctions with pqhybridsign's own HKDF construction instead of sr25519 hard derivation, keeping soft junctions rejected:

```diff
     ) -> Result<[u8; MASTER_SEED_LEN], DeriveError> {
-        let sr25519_pair = sr25519::Pair::from_seed(&seed);
-        let (_derived_pair, derived_seed) = sr25519_pair.derive(path, Some(seed))?;
-        derived_seed.ok_or(DeriveError::SoftKeyInPath)
+        path.try_fold(seed, |parent, junction| match junction {
+            DeriveJunction::Hard(cc) => pqhybridsign::derive::derive_hard_junction(&parent, &cc)
+                .map_err(|_| DeriveError::SoftKeyInPath),
+            DeriveJunction::Soft(_) => Err(DeriveError::SoftKeyInPath),
+        })
     }
```

- This changes every path-derived H4 key, including the `//Alice` style dev presets and fixtures, so operators who used a path must rotate their keys after the upgrade.
- Until the fix ships, remove "derivation path like `//Alice`" from the `insert-hybrid-key` help text and document that H4 keys should be created from a bare mnemonic.
