# Changelog

This project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.2.0 (unreleased)

Reworks the `mnemonic` feature, which is now on by default. A recovery
phrase derives the classical and the post-quantum half of a key on separate
paths. The classical half can then be an existing Polkadot, Ledger or
Talisman account, and it does not expose the post-quantum half.
Every signature, VRF proof and rotation authorization now binds the full
composite public key, so none made by an earlier release verifies. Every key
from a raw root seed is unchanged. The version is 0.2.0 because public
functions are removed or changed, and every version field is 0.2.0.

### Consensus-relevant changes

Three changes matter to a chain that checks these signatures or proofs in
consensus. The first two change what verifies, so a node running 0.1.0 and
a node running 0.2.0 disagree on the same input. The third, on its own,
changes only the bytes a signer or prover produces for a given RNG output,
not what verifies; test vectors and anything that reproduces or compares
those bytes differ. Such a chain must not mix the two releases. Each entry
is described in full under Changed below.

- The message framing: `M'` starts with `0x02` and commits to the full
  composite public key. Deploy only via coordinated relaunch.
- Ed25519 verification is strict RFC 8032 (F-02), in place of ZIP-215.
  Deploy only via coordinated relaunch.
- Hedged sr25519 signatures and VRF proofs change bytes with the hedged
  nonce seed (IF-04); verification does not change. Deploy only via
  coordinated relaunch.

### Changed

- Breaking: every signature, VRF proof and rotation statement binds the full
  composite public key. `M'` is now `0x02 || Label || C || len(ctx) || ctx ||
  M`, where `C` commits to the complete public key. See DESIGN.md, "Message
  binding". A classical half from one key and a post-quantum half from
  another no longer verify together. Signatures and proofs from earlier
  releases do not verify, and there is no compatibility mode. Key derivation
  is unchanged. Deploy only via coordinated relaunch.
- Breaking: Ed25519 verification follows strict RFC 8032 (F-02), and with it
  the classical half of every EdMl44, EdFn512 and EdSh composite. Earlier
  releases verified with `ed25519-zebra` under ZIP-215 rules. `verify` now
  requires a canonical `s < L` and canonical encodings of `A` and `R` (RFC
  8032 section 5.1.3), refuses a small-order `A` or `R`, and checks the
  cofactorless equation `[s]B = R + [k]A`. A signature that ZIP-215 accepts
  and strict RFC 8032 refuses, such as one under a small-order key, verified
  before and does not now. This closes the small-order classical-key
  neutralization. It is stricter than `ed25519-dalek`'s `verify_strict`,
  which accepts a non-canonical encoding of `A`, and than Go's
  `crypto/ed25519`, which accepts small-order and non-canonical keys and a
  small-order `R`. Signing is unchanged. See `tests/ed25519_strict.rs`.
  Deploy only via coordinated relaunch.
- Lattice signing and VRF evaluation take a `composite::SigningKey`, built by
  `composite::signing_key` or `signing_key_from_secret`, or by the
  `composite_delta` functions of the same names. `signing_key` derives the
  public key from the secret and refuses a supplied public key that differs
  from it. `signing_key_from_secret` derives the public key and commits to
  it, with nothing to compare it with, so a secret assembled from the halves
  of two keys is a signing key for that composite identity. Neither
  function takes a secret that does not decode, an ML-DSA-44 secret whose
  stored public-key hash does not match its public key, or a secret whose
  classical public key verification refuses.
- `stateful_composite::SecretKey::import` refuses a blob whose cached verify
  key or classical half does not belong to the secret. EdSh and SrSh
  signing, `vrf::sign_stateless` and `rotation::sign_rotation` make the same
  check before they spend a leaf or budget.
  `stateful_composite::SecretKey::validated_public_key` returns the checked
  key.
- `rotation::sign_rotation` now requires `S::Pq: CommittedVerifyKey`. Before
  it charges the budget, it refuses a payload whose current commitment is
  not the key's, and a payload whose next classical public key verification
  refuses.
- `ClassicalScheme` and `PqScheme` require `public_key_from_secret`, and
  `PqStatefulScheme` requires `verify_key_from_secret`.
- `message::write_m_prime` and `m_prime` take the key commitment from
  `message::public_key_commitment`, and `message::PREFIX` is `0x02`.
  `rotation::write_m_prime_rotation` and `m_prime_rotation` take the current
  verify-form public key. `vrf::bound_input` and `vrf::VRF_DOMAIN` give the
  bound VRF input and domain.
- New golden vectors `tests/vectors/h1.json` to `h4.json` and new stateless
  fixtures replace the old ones. The H5 and H6 vectors move to
  `tests/vectors/shrincs-<profile>/`, one pair per SHRINCS profile.
- The 32-byte hybrid seed is now called the root seed, and the 64-byte
  BIP-39 output is the BIP-39 root seed. `MASTER_SEED_LEN` becomes
  `ROOT_SEED_LEN` (32) in the ABI, and C `PQHS_MASTER_SEED_LEN` becomes
  `PQHS_ROOT_SEED_LEN` (32). The 64-byte length is `BIP39_ROOT_SEED_LEN`,
  and `PQHS_BIP39_ROOT_SEED_LEN` in C. The hard-junction parameter
  `parent_master` is `parent_root` in Python, and `parentMaster` is
  `parentRoot` in JavaScript. The VRF key parameter `master` is `root` in
  every binding. The fixture and golden vector key `master_seed_hex` is
  `root_seed_hex`. No key or vector value changes.
- A stateless budget store now reports a failed read as an error, and the
  call fails with `BudgetStoreFailed` before the store records a spend.
  `StatelessBudgetStore::consumed` returns `Result<Option<u64>, Error>`. A C
  `consumed` callback writes zero and returns zero for material it has never
  tracked, and any nonzero return is a read failure. A JavaScript `consumed`
  callback returns `null` for that material, and `undefined` is now an error.
  A Python `consumed` callback must not return `True` or `False`.
- After any error from a signing or proving call, the caller's output buffer
  holds zeros. The call zeroes the whole passed buffer, including bytes past
  the signature or proof length. The rule covers the signing functions in
  `composite` and `composite_delta`, the proving functions in `vrf`,
  `rotation::sign_rotation`, and every signing and proving function in the
  ABI and in C, the stateful ones included. It covers an argument rejection
  and a panic. In C, an output pointer that is itself rejected cannot be
  cleared.
- `Falcon512::sign` and `Falcon512::sign_deterministic` return `BadLength`,
  not `ComponentFailure`, for a secret key of the wrong length.
- Breaking for a build without `alloc`: `composite::verify` and
  `composite_delta::verify` need the `alloc` feature. Without it they
  returned `false` for a valid signature when `M'` was longer than the
  512-byte stack buffer. Call `verify_with_scratch` in such a build. A build
  with `alloc` does not change.

- The C, Python and WebAssembly bindings erase the stack that a
  secret-handling call used before the call returns. Such a call needs more
  stack for that. On x86-64 the need is 229 KiB for the FN-DSA suites
  (177 KiB before), 177 KiB for the ML-DSA suites (136 KiB before) and
  17 KiB for seed derivation and for ED-SH and SR-SH (10 KiB before).
  Deriving VRF output bytes needs 125 KiB for the ML-DSA suites (96 KiB
  before) and 17 KiB for the others. Verification is not changed.
- SR-SH VRF proof bytes change with the hedged sr25519 nonce seed (IF-04):
  the same key, input and RNG now give a different 64-byte sr25519 proof.
  The pre-output and the VRF output are unchanged. The SR-SH (H6) vectors
  of all four SHRINCS profiles are regenerated. The same seed derivation
  hedges every sr25519 signature (SrMl44, SrFn512, SrSh), so for a fixed RNG
  their bytes change too. Verification is not changed. Deploy only via
  coordinated relaunch.

### Removed

- `mnemonic::master_seed_from_mnemonic`, with
  `pqhybridsign_abi::master_seed_from_mnemonic`, C
  `pqhs_master_seed_from_mnemonic`, Python `master_seed_from_mnemonic` and
  JavaScript `masterSeedFromMnemonic`. Its output was the Substrate secret
  seed, which is also the classical key of an ordinary Substrate account
  made from the same phrase. Used as a hybrid root seed, that classical
  key gave every hybrid key, post-quantum half included.
  `bip39_root_seed_from_mnemonic` replaces it and returns the 64-byte BIP-39
  root seed, which is never a key. The Substrate seed is now
  `mnemonic::substrate_sr25519_seed` and `substrate_ed25519_seed`, and it
  seeds only the classical half.

### Added

- `mnemonic::bip39_root_seed_from_mnemonic`: the 64-byte BIP-39 root seed.
- `mnemonic::pq_seed` and `HybridSuite`: the post-quantum seed of a stateless
  suite's key at an `account` and `index` of the BIP-39 root seed, by QUIP
  HD v1 as the QUIP EVM SDK's `hd.ts` derives it. The algorithm levels are
  provisional.
- `mnemonic::ed25519_bip44_seed`: the ed25519 seed at the BIP-44 path
  `m/44'/354'/account'/0'/index'` of the BIP-39 root seed, as Ledger,
  Talisman and polkadot.js `hdLedger` derive it.
- `mnemonic::substrate_sr25519_seed` and `substrate_ed25519_seed`: the
  classical seed of a Substrate secret URI with hard junctions, such as
  `phrase//0` or `phrase//polkadot//0`, as `subkey`, polkadot.js and
  Talisman derive it.
- `composite::keypair_from_component_seeds` and
  `composite_delta::keypair_from_component_seeds`: a keypair from separate
  classical and post-quantum seeds. See DESIGN.md, "Mnemonic derivation".
- `Error::HdIndexOutOfRange` and `Error::InvalidDerivationPath`, behind the
  feature.
- `Error::EntropyFailure`: hedged signing and hedged VRF generation return it
  when the random source reports an error. The failure is transient and
  spends nothing, so a retry is safe. The ABI has `AbiError::EntropyFailure`
  (25), C has `PQHS_ERR_ENTROPY_FAILURE` (25) and Python has
  `EntropyFailureError`. JavaScript throws an `Error` whose message names the
  entropy failure.
- `composite::verify_with_scratch`, `sign_with_scratch` and
  `sign_deterministic_with_scratch`, and the `composite_delta` functions of
  the same names. Each builds `M'` in storage that the caller passes as
  `Some(&mut buffer)`, sized with `message::m_prime_len`, and wipes the bytes
  that it used. `None` selects the built-in storage. Storage shorter than
  `M'` returns `OutputBufferTooSmall { needed, actual }`. The verifiers
  return `Result<bool>`, and that error is not a rejection.
- `Error::TranscriptTooLong` and `StatefulSignError::TranscriptTooLong`:
  signing returns it for a message that sr25519 cannot take, where it
  panicked before. The ABI reports `AbiError::BadLength` (1). A classical
  component states its limit in the new provided constant
  `ClassicalScheme::MAX_TRANSCRIPT_FIELD_LEN`.
- Bindings: the five seed functions and `keygen_from_component_seeds`, with
  `AbiError::HdIndexOutOfRange` (23) and `AbiError::InvalidDerivationPath`
  (24) in the ABI. C has the same names with a `pqhs_` prefix,
  `PQHS_BIP39_ROOT_SEED_LEN`, `PQHS_ERR_HD_INDEX_OUT_OF_RANGE` (23) and
  `PQHS_ERR_INVALID_DERIVATION_PATH` (24). Python has the same names,
  `HdIndexOutOfRangeError` and `InvalidDerivationPathError`. JavaScript has
  `bip39RootSeedFromMnemonic`, `pqSeed`, `ed25519Bip44Seed`,
  `substrateSr25519Seed`, `substrateEd25519Seed` and
  `keygenFromComponentSeeds`.

### Dependencies

- The default `mnemonic` feature adds `bip39`, `unicode-normalization`
  0.1.26, `tinyvec` 1.13.3 and `blake2` 0.10.6 to every default build, and
  makes `hmac` a direct dependency. A build that never handles a recovery phrase can turn
  default features off.
- `pbkdf2` is no longer a dependency, and `sha2` gains its `compress`
  feature. PBKDF2-HMAC-SHA512 runs in this crate so its state can be wiped.

## 0.1.0

### Changed

- `hashsigs-rs` moves from `0.2.1-rc6` to `0.2.1`. That changes the SHRINCS
  key and signature bytes relative to rc6, so EdSh and SrSh keys and
  signatures from 0.0.0 do not carry over. The four per-profile fixtures
  and the stateful golden vectors `h5` and `h6` are regenerated, as is the
  wasm stored-public-key fixture. Their suite, profile, label, master seed,
  message and context fields are unchanged. The stateless suites EdMl44
  through SrFn512 do not change.
- Every version field is 0.1.0.

### Added

- The ci-templates dependency gate, with a cooldown allowlist entry for
  `hashsigs-rs` 0.2.1.

## 0.0.0

This is the first stable release. It carries the two audit fixes below and
the wire formats of `0.0.0-rc9`.

### Changed

- The deterministic RNG that seeds FN-DSA key generation and signing, and
  the sr25519 nonce, now runs on `rand_core::block::BlockRng`. The library
  type owns the output buffer and the read index. The expander still uses
  SHA-512 over the seed and a counter. It produces the same byte stream, so
  every key and signature derived under an earlier version stays the same.
  Answers audit finding QUI-1765.

- `vrf::make_bytes`, `vrf::make_bytes_delta` and `vrf::make_bytes_stateless`
  verify the whole hybrid proof, classical proof and post-quantum binding,
  before they derive output. They return the new `Error::InvalidProof` for
  a proof that does not verify. They now require the full composite public
  key and the full proof. A classical-only key or a header-only proof is a
  `BadLength` error. Output bytes still come from the pre-output alone.
  Answers audit finding QUI-1766.

### Added

- `AbiError::InvalidProof`, code 22, for a hybrid VRF proof that did not
  verify. The C library adds `PQHS_ERR_INVALID_PROOF` (22), Python adds
  `InvalidProofError`, and the JavaScript `vrfMakeBytes` rejects with an
  `Error` whose message says the proof did not verify.

## 0.0.0-rc9

This release changes the stateless SHRINCS wire format and renames every
public suite identifier. A stateless signature produced by an earlier
version does not verify. The stateful (UXMSS) path and the stateful
commitment do not change, but Rust, Python, and JavaScript callers must
update the suite names their code passes. See the suite rename entries
below for the full list of affected identifiers.

### Changed

- The `hashsigs-rs` pin moves from `0.2.1-rc2` to `0.2.1-rc6`. Version rc6
  binds the profile identifier into the FORS message digest. The preimage is
  now `H("fors-digest" || PROFILE_ID || pkSeed || hypertreeRoot ||
  randomizer || counter || message)`. Without the profile identifier, two
  profiles that share a hash suite derive the same leaf indices for a
  message. Upstream made this change to answer external audit issue
  `oak-sol-02`.
- Stateless SHRINCS signatures written before rc6 do not verify under rc6,
  and rc6 offers no compatibility mode. This release regenerates the
  committed stateless fixtures and golden vectors under every profile:
  `fixture-256s.json`, `fixture-256s-sha2.json`, `fixture-128s-q18.json`,
  `fixture-128s-q20.json`, `h5.json` and `h6.json`.
- The stateful path produces the same bytes it did before. In all six
  regenerated files, the master seed, the secret key, the public key, the
  stateful signatures and the public-key commitment are identical to the
  values rc2 produced. Only the stateless signature fields moved.
- Suites are named for the algorithms they pair. `H1` through `H6` become
  `ED-ML-44`, `ED-FN-512`, `SR-ML-44`, `SR-FN-512`, `ED-SH` and `SR-SH`. This
  renames `Suite` variants in Rust, `Suite` members in Python and the suite
  strings in JavaScript. **This breaks those three APIs**, with no aliases: the
  old names are gone. The C API is unchanged, because it takes a numeric suite
  code and defines no constant for a suite name. The numeric codes (1 through 6) and the
  wire labels do not change, so signatures and stored artefacts are unaffected.
- The `pqhybridsign` library marker types rename to match. The four lattice
  types at the crate root, `pqhybridsign::H1` through `H4`, become
  `pqhybridsign::EdMl44` through `SrFn512`. The two SHRINCS types under
  `pqhybridsign::shrincs`, `H5` and `H6`, become `EdSh` and `SrSh`.
  **This breaks every caller that names a suite as a Rust type parameter**,
  such as `composite::keypair_from_seed::<EdMl44>(...)`, with no alias for
  the old names.
- `pqhybridsign_abi::Suite::as_str()` and `impl FromStr for Suite` are
  removed. `Suite::name()` and `Suite::from_name()` replace them and return
  and accept the new suite strings. **This breaks every caller of the removed
  methods**, including a caller who already updated a Rust type parameter
  from `H1` to `EdMl44` but still calls `.as_str()` or parses a suite string
  with `.parse::<Suite>()`.
- The two SHRINCS suites carry no profile suffix. One build selects one
  SHRINCS profile, so `ED-SH` means ed25519 plus SHRINCS at whatever profile
  the build chose.

### Added

- Each fixture and golden vector records `profile_id_hex`, the `keccak256`
  of the active profile's `hashsigs-rs` identity string, and every loader
  asserts it. `crates/pqhybridsign/tests/profile_id/mod.rs` holds the
  expected value as bytes, rather than reading it from `hashsigs-rs`. A
  constant that reads through the library it checks cannot detect its own
  drift. `hashsigs-rs` pins its own `version_tag` the same way and for the
  same reason.

## 0.0.0-rc8

rc8 changes nothing a caller of any published artifact can observe. Every
change to a Rust source file in this release falls inside a `#[cfg(test)]`
module, so the compiled library, the C library, the Python extension and the
WebAssembly package behave exactly as they do in rc7. The signature suites and
the wire format do not change. The work is in the test suite and in the
repository's own instructions.

### Changed

- One `MemoryBudget` test double now serves the workspace, in a new
  `pqhybridsign-test-support` crate. Twelve copies existed before, in three
  shapes: a tuple over a `HashMap` at nine sites, a version with a floor that
  reports unseen keys as spent at two, and one with a fail flag that drives the
  `StoreFailed` refusal. A change to `StatelessBudgetStore` had to reach twelve
  hand-written implementations, and a site that was missed would keep passing
  against the old behaviour. The shared double is fallible, because one type
  cannot be both `Infallible` and able to fail.
- `AGENTS.md` carries the project's build, test, layout, feature and release
  instructions. It previously held two sections of policy and nothing about how
  to build or test the project.

### Removed

- The beads issue tracker is gone, and with it the local database, the agent
  skill, the `SessionStart` hook that ran `bd prime`, the beads-managed git
  hooks, and the ignore rules and documentation lines naming any of them. The
  `prek`
  pre-commit hook that refuses crates.io dependencies younger than seven days
  lived under the beads hooks directory and now sits at `.git/hooks/pre-commit`,
  so that check still runs.
- `CLAUDE.md`. `AGENTS.md` is the cross-tool standard and the authoritative
  file, and what remained in `CLAUDE.md` was an unfilled template.

### Notes

- `pqhybridsign-test-support` sets `publish = false`, and every consumer names
  it as a path-only dev-dependency, which `cargo package` strips. It cannot
  reach crates.io.
- Ten of the twelve sites use the shared double. The two unit tests inside the
  `pqhybridsign` library keep a local copy: the support crate depends on
  `pqhybridsign`, so cargo compiles that library a second time for its `--test`
  target, and the two `StatelessBudgetStore` definitions are then distinct
  types. Integration tests link the crate the ordinary way and are unaffected.

## 0.0.0-rc7

rc7 adds a stateful key handle to the ABI and all three bindings, so that
importing a key costs once rather than once per signature. It also adds VRF
proving and BIP39 mnemonic and hard-junction derivation to the C, Python and
JavaScript bindings, which had none of the three before. The remaining changes
close gaps in how this project verifies itself. The signature suites and the
wire format do not change, and rc7 removes no public entry point and changes
no signature.

### Added

- `StatefulKeyHandle` in `pqhybridsign-abi`, with `pqhs_stateful_key_open` in
  C, `StatefulSecretKey` holding the handle in Python, and `openStatefulKey`
  in the npm package. Importing a stateful key re-derives the hypertree root,
  which costs about 47 seconds at the `128s` profiles. A handle pays that once
  instead of once per signature.
- VRF, BIP39 mnemonic and hard-junction derivation in all four bindings. A C,
  Python or JavaScript caller can now evaluate a VRF, turn a recovery phrase
  into a master seed, and derive a child key. The stateful suites prove
  through a dedicated stateless key that the bindings derive under a label
  disjoint from the identity key. The bindings expose derivation only:
  `adopt_unchecked`, which rests on a caller's unverifiable assertion, stays
  inside the Rust ABI.
- `PqHybridSignPanic` in the npm package. A WebAssembly trap now reaches a
  JavaScript caller as a distinct error class rather than trapping the
  instance silently. The cached instance is discarded, and the package's own
  test suite exercises the reload under Node. In a browser the reload depends
  on a cache-busting re-import that the suite does not run, so treat a retry
  there as best-effort.
- `stored_public_key` in the Python package, a module-level function that
  recomputes the stored form of a verify-form public key the same way
  `PublicKey::stored_form` does. The C crate and the npm package gain no
  matching function in this release.
- A wasm key handle poisons itself after a trap. Once any call on a handle
  throws `PqHybridSignPanic`, every later call on that handle throws the
  same error instead of reaching the dead instance, including `free`.

### Changed

- The C crate's test helper that built a stored public key by slicing the
  bundle at a fixed offset now recomputes it through `PublicKey::stored_form`.
  The new Python `stored_public_key` function does the same.
- The stateful durability rule gains its one exception. A caller still
  exports and persists the advanced key after every signing call, including
  a call that failed, because a stateful signer advances its leaf counter on
  failure as well as on success. A call that threw `PqHybridSignPanic` is the
  exception: the instance is gone, there is no advanced key to export, and
  the caller's leaf journal is the only durable record of what was spent.

### Fixed

- `DESIGN.md` stated the section 7 label registry holds 16 rows including
  four rotation rows. It holds 13 rows, and rotation is one templated row
  whose four byte counts are one per profile and cover all eight composed
  labels.
- `cargo test --workspace` now fails when `src/lib.rs` in the wasm crate has
  changed since the checked-in TypeScript definitions were last regenerated.
  The check ran only in the `wasm-npm` CI job before.
- CI runs the `wasm32-unknown-unknown` test target. Nothing ran it before.

## 0.0.0-rc6

rc6 adds one type-level guarantee and one accessor to the public surface, and
otherwise closes gaps in how this project verifies itself. The signature suites
and the wire format do not change. The only breaking change is the
`sign_stateless` signature, which is behind the non-default `vrf` feature.

### Added

- `CommittedVerifyKey::compute_committed_key`, the inverse of
  `verify_committed_key`, and `PublicKey::stored_form`, which builds the small
  on-storage form of a stateful public key from a verify-form key. Callers who
  held a verify-form key had to slice the classical prefix and the commitment
  at a hard-coded component offset, which put component layout into
  application code. `bundle::commitment` is factored out of `verify_bundle`,
  so the side that computes a commitment and the side that checks one share
  one implementation and cannot drift apart.
- `vrf::DedicatedVrfKey` and `DedicatedVrfKey::adopt_unchecked` (behind the
  `vrf` feature). The type does not prove disjointness, and no type could:
  disjointness is a property of where key material came from, not of its
  shape. It makes the claim explicit and greppable.

### Changed

- **Breaking, behind the `vrf` feature.** `vrf::sign_stateless` takes a
  `DedicatedVrfKey` rather than a `SecretKey`. Nothing previously stopped a
  caller passing one key to both `rotation::sign_rotation` and the VRF, which
  spends on ordinary VRF evaluation the stateless reserve that rotation and
  recovery depend on. Documentation and one isolation test were the only
  things standing between a caller and that. `derive_stateless_key` now
  returns a `DedicatedVrfKey`, so the derived path needs no change at the call
  site. Key material of any other provenance enters through
  `adopt_unchecked`, whose name puts the claim in front of a reviewer.
- `DESIGN.md` records why rotation is offered for the stateful suites only.
  This is an exception to the principle that every algorithm should support
  every mechanism, and it is recorded as one rather than left to look like an
  unfilled gap. `RotationKind::StatefulGraft` grafts a fresh stateful tree
  onto the unchanged stateless-verify half, and a suite with no tree has no
  target for it. `RotationKind::FullSwap` replaces the stateless material that
  `PqStatefulScheme::stateless_key_material` exposes, and a lattice suite's
  post-quantum type never implements that trait.
- The WebAssembly crate documents that a panic traps the instance.
  `wasm32-unknown-unknown` builds its standard library with `panic = "abort"`,
  so `catch_unwind` cannot contain a panic there and the C ABI's
  per-entry-point guard has no equivalent. The trap does reach JavaScript as a
  catchable `WebAssembly.RuntimeError`, and catching it does not make the
  instance sound. Every export was audited for a panic reachable from
  caller-controlled input, and none was found.

### Fixed

- `adopt_key` refuses adoption when the journal binding read faults. A bridge
  reports a throwing `boundKey` to the abi as `None`, which the abi reads as
  never-bound: it would call `bindKey` and only then let the deferred
  exception surface, silently replacing an existing binding on a journal whose
  `bindKey` is not write-once. The read now happens once, before anything can
  write, and the fault surfaces first.
- Both journal bridges clear their memoized binding read when `bindKey`
  succeeds, so a read after a write cannot return a cached `None`. No current
  caller reads the binding again after binding it, so this maintains an
  invariant rather than repairing a reachable fault.
- Every continuous integration job now runs in merge-request pipelines. A job
  that declares no rules is excluded from one by GitLab's own default,
  whatever the `workflow` block allows, so a merge-request pipeline contained
  one job, and that job is allowed to fail. The merge widget showed green over
  a pipeline that had compiled nothing.

## 0.0.0-rc5

rc5 completes the hybrid VRF across every suite and closes two ways the
stateful suites let a caller spend key material the specification reserves for
something else. It carries one silent breaking change: stateful verification
now requires the caller to name a path, and the entry point that changed
behaviour kept its name and signature. Read the first `Changed` entry before
upgrading. The signature suites and the wire format do not change, and a build
that enables no new feature is unchanged from rc4.

### Added

- `vrf::derive_stateless_key` (behind the `vrf` feature), which derives a
  SHRINCS key dedicated to a stateful suite's hybrid VRF stateless binding
  from a master seed, under a new HKDF info label, `derive_stateless_vrf_seed`
  in `derive`. Opt-in: nothing calls it automatically, so a deployment that
  never evaluates a VRF pays nothing extra, and the identity key's exported
  blob, `VERIFY_PUBLIC_KEY_LEN` and keygen path are all unchanged.
- An RFC 9381 `ECVRF-EDWARDS25519-SHA512-TAI` for the ed25519 component, which
  gives `hybrid-ed25519-mldsa44-v1`, `hybrid-ed25519-falcon512-v1` and
  `hybrid-ed25519-shrincs-*-v1` a hybrid VRF. Every suite now supports the
  mechanism. rc4 shipped it for the sr25519 suites only. The construction is
  unchanged: the classical pre-output carries uniqueness, and the
  post-quantum binding is verified but never enters the output derivation.
  The test suite runs the RFC's own Appendix B.3 vectors as known answers. A
  pre-output followed by its proof is exactly the RFC's 80-byte `pi_string`,
  so any other RFC 9381 code can read a proof. `alpha_string` is
  the suite label and the caller's input, each length-prefixed, which
  separates two suites derived from one classical key. Key validation (RFC
  9381 section 5.4.5) is always on, and point decoding follows RFC 8032
  section 5.1.3 rather than the ZIP-215 rule this component's signature
  verifier takes: a VRF that two honest verifiers read differently is a chain
  split.

### Changed

- **Breaking, and a silent one.** Verification of the stateful suites now
  requires the caller to name a path, the way signing already did. The
  composite `verify` is gone, replaced by `verify_stateful` and
  `verify_stateless`, each refusing a signature that carries the other path's
  selector before either component signature is checked. The old call decoded
  the wire `PathSelector` byte and dispatched on it, so the signature chose
  its own verification path. Specification section 20.2 requires the opposite:
  the stateless key is reserved for rotation and recovery and must not be
  accepted for ordinary application messages.

  The part to watch is the entry point whose name and signature did not
  change. `verify` in the abi, `pqhs_verify` in C, and their Python and
  WebAssembly mirrors stay total over all six suites, but for H5 and H6 they
  now accept the stateful path only. A stateless-signed message that used to
  verify through them returns `false` with no error to distinguish it from a
  bad signature. Call `verify_stateless` for that case.
  `verify_with_stored_public_key` is replaced outright by
  `verify_with_stored_public_key_stateful` and `_stateless`.

- **Breaking.** `vrf::HEADER_LEN` and `vrf::CLASSICAL_PROOF_LEN`, both public
  in rc4, are removed. The two classical components do not share a proof
  width: schnorrkel's DLEQ proof is 64 bytes and the ed25519 ECVRF's `c || s`
  is 48, so a single constant cannot describe both. The width now lives on
  `ClassicalVrf::PROOF_LEN`, and `vrf::header_len` computes the header per
  component. Size a buffer from `vrf::proof_len`,
  `vrf::max_proof_len_delta` or `vrf::proof_len_stateless` instead. Only a
  caller of the non-default `vrf` feature is affected.
- `vrf::sign_stateless` and `vrf::verify_stateless` (behind the `vrf`
  feature) now document, and their known-answer test now checks, that `sk`
  and `pk` MUST be a key dedicated to the VRF binding, never the suite's
  rotation/recovery identity key. Both entry points already took an arbitrary
  key; passing the identity key there charged the same few-time SHRINCS
  budget its own rotation and recovery authorizations draw on, which
  specification section 21 forbids. `vrf::derive_stateless_key` gives an
  opt-in way to obtain a disjoint key for callers who do not already manage
  one. The `2^20` (`2^18` under `profile-128s-q18`) bound is unchanged and
  applies per key, not per role.
- The compile-fail test asserting that an ed25519 suite cannot be used with
  the VRF is deleted, along with the claim in the `vrf` module documentation
  and the README. It pinned a missing primitive as though it were a design
  decision.

## 0.0.0-rc4

rc4 adds three optional capabilities and changes nothing in the signature
suites or the wire format. A build that enables no new feature is unchanged
from rc3.

### Added

- A hybrid VRF for the sr25519 suites, behind the new non-default `vrf`
  feature (specification section 15). The sr25519 VRF supplies the output and
  a post-quantum binding signature over the same input proves post-quantum key
  possession. Every consensus-decisive byte derives from the classical
  pre-output alone, which is unique per key and input, and the binding is
  verified but never enters that derivation. Post-quantum signatures are not
  unique for a fixed message, so an output that read the binding could be
  ground by the signer that produced it. `hybrid-sr25519-mldsa44-v1` and
  `hybrid-sr25519-falcon512-v1` bind with a deterministic signature.
  `hybrid-sr25519-shrincs-*-v1` binds through the SHRINCS stateless path,
  spending one unit of the few-time budget and no one-time leaf, which suits a
  low-frequency VRF rather than per-slot leader election. The entry points are
  bounded on a new `ClassicalVrf` trait that only sr25519 implements, so
  naming an ed25519 suite does not compile.
- BIP39 master-seed derivation, behind the new non-default `mnemonic` feature.
  `master_seed_from_mnemonic` reproduces Substrate's derivation, which runs
  PBKDF2-HMAC-SHA512 over the mnemonic's entropy bytes rather than over the
  phrase text, so one phrase yields one key both here and on chain. Golden
  vectors taken from the chain's own derivation hold that parity.
- Hard-junction derivation, `derive_hard_junction` and
  `derive_hard_junction_path` (specification section 10). A junction derives a
  new master seed from a parent seed and a 32-byte chain code, and both
  components are re-derived from it. Hard derivation only: a soft junction
  yields a child public key and no child secret, so no derived master seed
  exists for one. Parsing junction strings into chain codes stays with the
  Substrate integration. A hard-derived child of a stateful suite is a fresh
  SHRINCS tree at leaf 1, so derive such a child once, persist it, and restore
  it through the validating import path.
- Stateful signing (H5 and H6) in the WebAssembly binding. Secret keys cross
  the boundary only as exported byte blobs, so the binding holds no key object
  a `structuredClone` could fork. `signStateful` takes the blob and a
  caller-supplied synchronous `LeafJournal` and returns the signature with the
  advanced key. The journal records the spent leaf durably before a signature
  exists and binds to the key's identity, so a stale or forked blob is refused
  rather than reissuing a one-time leaf. `signStateless` covers the few-time
  path with a `StatelessBudgetStore` of the same shape. This is the safety
  model the C and Python bindings already shipped.

### Changed

- `verify` and the length accessors in the WebAssembly binding are now total
  over all six suites. The stateless entry points still refuse H5 and H6, and
  the refusal now names `signStateful`.

## 0.0.0-rc3

The workspace collapses to a single published crate, `pqhybridsign`. This is
a breaking change to the crate layout and import paths. The signature suites
and wire format do not change.

### Changed

- `pqhybridsign-core` and `pqhybridsign-shrincs` are merged into
  `pqhybridsign`. The composite foundation and the lattice suites are the
  crate's top-level modules. The stateful hash-based suites move to
  `pqhybridsign::shrincs`. Import paths change: `pqhybridsign_core::X`
  becomes `pqhybridsign::X`, and `pqhybridsign_shrincs::X` becomes
  `pqhybridsign::shrincs::X`.
- The stateful suites H5 and H6 are behind the `stateful` feature, on by
  default. Turning it off drops the SHRINCS code and the `hashsigs-rs`
  dependency, so a lattice-only build never compiles or downloads them. The
  `profile-*` features still select one SHRINCS parameter set per build.
- `pqhybridsign-abi` is no longer published to crates.io. The C, Python, and
  WebAssembly bindings reach it by path, and no published crate depends on
  it. crates.io now holds one crate, `pqhybridsign`.

## 0.0.0-rc2

rc2 keeps the signature suites, wire format, and public API from rc1. This
release candidate hardens the build and the supply chain.

### Added

- A dependency cooldown. `scripts/check-dependency-cooldown.py` fails the
  build when any locked crates.io dependency is newer than seven days. It
  reads the publish time from the local Cargo sparse-index cache and falls
  back to the crates.io API. The `cooldown` CI job runs it over the whole
  lockfile, `release:validate` waits for that job, and a pre-commit hook
  runs it against a staged `Cargo.lock`. `scripts/cooldown-allowlist.toml`
  holds the reviewed first-party exemptions.

### Changed

- Every dependency-resolving `cargo` command in CI now passes `--locked`, so
  a drifted `Cargo.lock` fails the pipeline instead of re-resolving.
- `arrayref` comes from crates.io again at the legitimate 0.3.9. An attacker
  replaced it during rc2 development. The crate was vendored while the attack
  was live, then returned to the registry source once crates.io removed the
  malicious version.

## 0.0.0-rc1

First release candidate. The wire format is not frozen.

### Suites

- **H1** (ed25519 + ML-DSA-44) and **H3** (sr25519 + ML-DSA-44). Fixed-length
  composite signatures.
- **H2** (ed25519 + FN-DSA-512) and **H4** (sr25519 + FN-DSA-512). Delta-length
  wire format, over `fn-dsa` 0.4.0.
- **H5** (ed25519 + SHRINCS) and **H6** (sr25519 + SHRINCS). Stateful
  hash-based, over `hashsigs-rs`. Four SHRINCS profiles, one per build.

The suite label is the domain separator. It carries a trailing null byte and
is checked against a registry literal when the crate compiles, so a signature
made for one suite cannot verify under another.

### Crates

- `pqhybridsign-core` — composition layer, `no_std`. Every primitive lives in a
  component crate.
- `pqhybridsign` — H1 through H4.
- `pqhybridsign-shrincs` — H5 and H6.
- `pqhybridsign-abi` — runtime suite enum and type-erased dispatch, with pinned
  discriminants and error codes.
- `pqhybridsign-cffi` — C ABI, `cdylib` and `staticlib`, with a generated
  header that is diff-tested against the source.
- `pqhybridsign-wasm` — WebAssembly and npm.
- `pqhybridsign-py` — Python wheels through PyO3 and maturin.

### Stateful signing

- One-time leaf budget, at most 4096 leaves per key.
- The secret key does not implement `Clone`. A `trybuild` test asserts it.
- `sign_stateful` takes a `LeafJournal` and commits the advanced leaf index
  before it returns a signature.
- **Every signing attempt spends its leaf**, including an attempt the
  component refuses. Validation runs after the signature exists, so a refused
  message becomes an explicit error rather than a signature that could never
  verify. A signing path able to return without advancing the counter is a
  leaf-reuse hazard, and reuse is total security failure for the key, while a
  spent leaf costs availability alone.
- Validating export and import for the composite secret key, cross-checking
  the leaf counter against the component key it restores.
- Key rotation, gated on both components. Neither the classical co-signature
  nor the stateless SHRINCS signature is sufficient alone.
- Verifier-side ports: `LeafJournal` for the signer, `LeafIndexStore` with
  `accept_monotonic_leaf` for the verifier, a total fail-closed leaf-tracking
  policy machine, and stateless budget accounting keyed to the stateless key
  material.

### Known limits

- **The golden vectors pin this implementation against itself.** They catch
  wire-format drift. They cannot catch an error present when they were
  generated, and no vectors are shared with another conforming implementation.
- **H2 and H4 predate a final FIPS 206.** A signature made under either today
  may not verify against a later conforming implementation.
- **The `FalconLen` field is wider than the current component needs.**
  `fn-dsa` 0.4.0 emits a fixed 666-byte signature, so the delta always carries
  the same value. The field stays because the format specifies it.
- **The WebAssembly binding exposes H1 through H4 only.** A JavaScript object
  holding a stateful secret key can be structured-cloned, which forks the leaf
  counter. Use the C ABI or the Python binding for H5 and H6.
- **The Python binding accepts `bytes` and `bytearray`, not arbitrary buffer
  objects.** The `abi3-py39` stable ABI cannot reach the buffer-protocol C API
  below CPython 3.11.
- **The `profile-128s-q20` stateless budget is not yet security-analysed.**
  The SHRINCS parameter-set overview records that its 2^20 budget wants
  profile security-analysis backing before production use. It is otherwise
  identical to `q18`.
- **Key generation under the 128s profiles takes about 47 seconds**, and a
  stateless signature about three minutes, because those profiles use a
  single-layer height-18 hypertree. See the performance table in the README.

### Packaging

- Four distribution channels. crates.io holds `pqhybridsign-core`,
  `pqhybridsign`, `pqhybridsign-shrincs`, and `pqhybridsign-abi`. npm holds
  `@quip.network/pqhybridsign`. PyPI holds `pqhybridsign`. GitLab holds the
  C library as a release asset.
- `hashsigs-rs` now comes from crates.io instead of a pinned git revision.
  Version 0.2.1-rc2 carries the same feature set as the revision it
  replaces.
- The minimum supported Rust version moved to 1.95, set by `hashsigs-rs`.
