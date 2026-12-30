-- SPDX-License-Identifier: AGPL-3.0-or-later
import PQHybridSign.Core.Types

/-!
# Secret-Buffer Lifecycle State Machine & Code-Audit Inventory (`Zeroize.lean`)

This module separates two distinct layers of assurance for secret zeroization:

1. **Formal Lifecycle State Machine (Machine-Checked)**:
   Models a scoped secret cell transitioning `uninitialized → live → zeroized`
   via a bracketed `withZeroizedSecret` combinator over `Except CoreError`.
   Proves that for EVERY body (whether it exits via `.ok` or `.error`), the
   returned cell state is `.zeroized` and its backing bytes are wiped to all
   zeros (`List.replicate n 0`), and that `zeroize` is idempotent.

2. **Static Code-Audit Inventory (Non-Formal Registry Paired with Runtime Verification)**:
   `mandatorySecretSites` is an explicit audit inventory of the 16 secret-handling
   sites across all five Rust crates (`pqhybridsign`, `pqhybridsign-abi`,
   `pqhybridsign-cffi`, `pqhybridsign-py`, `pqhybridsign-wasm`). Because Lean
   does not inspect Rust MIR or x86-64 machine code, **membership in this table
   does NOT prove Rust memory wiping** — actual runtime memory hygiene is
   empirically enforced by the compiled stack/heap residue scanner in
   `crates/pqhybridsign-cffi/tests/c/residue.c` (CI job `c-residue`).
-/

namespace PQHybridSign.Zeroize

open PQHybridSign

-- ===========================================================================
-- 1. Concrete Monadic / Bracket Secret Lifecycle State Machine
-- ===========================================================================

/-- Lifecycle state of a secret-bearing buffer or cryptographic hasher state. -/
inductive SecretLifecycle where
  | uninitialized
  | live
  | zeroized
  deriving DecidableEq, Repr

/-- A secret-bearing cell tracking both its lifecycle state and raw memory bytes. -/
structure SecretCell where
  state : SecretLifecycle
  bytes : Bytes
  deriving DecidableEq, Repr

/-- Initialize an uninitialized cell with secret bytes, transitioning to `.live`. -/
def SecretCell.load (secret : Bytes) : SecretCell :=
  { state := .live, bytes := secret }

/-- Overwrite every byte with `0x00` and transition the cell to `.zeroized`. -/
def SecretCell.wipe (c : SecretCell) : SecretCell :=
  { state := .zeroized, bytes := List.replicate c.bytes.length 0 }

/--
Scoped RAII / bracket combinator modeling `Zeroizing<T>` and `ZeroizeOnDrop`:
loads `secret` into a `.live` cell, executes `body` (which may succeed with
`.ok` or return early with `.error`), and unconditionally wipes the cell
before returning the result alongside the post-scope cell.
-/
def withZeroizedSecret {α : Type} (secret : Bytes) (body : SecretCell → Except CoreError α) :
    Except CoreError α × SecretCell :=
  let liveCell := SecretCell.load secret
  let result := body liveCell
  let droppedCell := liveCell.wipe
  (result, droppedCell)

/--
Scoped multi-buffer bracket modeling a function with two secret intermediates
(e.g., an extracted seed and an internal hasher state), wiping both on every exit.
-/
def withTwoZeroizedSecrets {α : Type} (s1 s2 : Bytes)
    (body : SecretCell → SecretCell → Except CoreError α) :
    Except CoreError α × SecretCell × SecretCell :=
  let c1 := SecretCell.load s1
  let c2 := SecretCell.load s2
  let result := body c1 c2
  (result, c1.wipe, c2.wipe)

theorem secretCell_load_is_live (secret : Bytes) :
    (SecretCell.load secret).state = .live ∧ (SecretCell.load secret).bytes = secret :=
  ⟨rfl, rfl⟩

theorem secretCell_wipe_idempotent (c : SecretCell) :
    c.wipe.wipe = c.wipe := by
  unfold SecretCell.wipe
  simp [List.length_replicate]

/--
**Theorem (Scoped Secret Always Zeroized on Normal AND Early-Error Exit)**:
For ANY secret input and ANY computation `body`, leaving `withZeroizedSecret`
always leaves the cell in state `.zeroized` with every byte equal to `0` and
unchanged buffer length.
-/
theorem withZeroizedSecret_always_zeroizes {α : Type}
    (secret : Bytes) (body : SecretCell → Except CoreError α) :
    let post := (withZeroizedSecret secret body).2
    post.state = .zeroized ∧
    post.bytes = List.replicate secret.length 0 ∧
    (∀ b ∈ post.bytes, b = 0) := by
  dsimp only [withZeroizedSecret, SecretCell.load, SecretCell.wipe]
  refine ⟨rfl, rfl, ?_⟩
  intro b hb
  exact List.eq_of_mem_replicate hb

theorem withZeroizedSecret_zeroizes_on_error {α : Type}
    (secret : Bytes) (body : SecretCell → Except CoreError α) (e : CoreError)
    (_herr : body (SecretCell.load secret) = .error e) :
    (withZeroizedSecret secret body).1 = .error e ∧
    (withZeroizedSecret secret body).2.state = .zeroized ∧
    (withZeroizedSecret secret body).2.bytes = List.replicate secret.length 0 := by
  unfold withZeroizedSecret SecretCell.load SecretCell.wipe
  exact ⟨_herr, rfl, rfl⟩

theorem withTwoZeroizedSecrets_always_zeroizes {α : Type}
    (s1 s2 : Bytes) (body : SecretCell → SecretCell → Except CoreError α) :
    let res := withTwoZeroizedSecrets s1 s2 body
    res.2.1.state = .zeroized ∧ res.2.1.bytes = List.replicate s1.length 0 ∧
    res.2.2.state = .zeroized ∧ res.2.2.bytes = List.replicate s2.length 0 := by
  dsimp only [withTwoZeroizedSecrets, SecretCell.load, SecretCell.wipe]
  exact ⟨rfl, rfl, rfl, rfl⟩

/--
Pre-allocated fixed-capacity secret vector model (`IF-08`, `pqhybridsign-py`
`Zeroizing<Vec<[u8; 32]>>` with `Vec::with_capacity(n)`): tracks `capacity`,
`items`, and `reallocCount`. Pushing while `items.length < capacity` never
increments `reallocCount`, so no stale unzeroized backing buffer is ever
abandoned during growth.
-/
structure PreAllocatedSecretVec where
  capacity : Nat
  items : List Bytes
  reallocCount : Nat
  wiped : Bool
  deriving DecidableEq, Repr

def PreAllocatedSecretVec.withCapacity (cap : Nat) : PreAllocatedSecretVec :=
  { capacity := cap, items := [], reallocCount := 0, wiped := false }

def PreAllocatedSecretVec.push (v : PreAllocatedSecretVec) (item : Bytes) : PreAllocatedSecretVec :=
  if v.items.length < v.capacity then
    { v with items := v.items ++ [item] }
  else
    { v with
      capacity := max 1 (v.capacity * 2)
      items := v.items ++ [item]
      reallocCount := v.reallocCount + 1 }

def PreAllocatedSecretVec.wipe (v : PreAllocatedSecretVec) : PreAllocatedSecretVec :=
  { v with items := v.items.map (fun b => List.replicate b.length 0), wiped := true }

private theorem push_list_no_realloc (items : List Bytes) (v : PreAllocatedSecretVec)
    (hcap : v.items.length + items.length ≤ v.capacity) :
    (items.foldl PreAllocatedSecretVec.push v).reallocCount = v.reallocCount ∧
    (items.foldl PreAllocatedSecretVec.push v).items.length = v.items.length + items.length := by
  induction items generalizing v with
  | nil => exact ⟨rfl, by simp⟩
  | cons x xs ih =>
    simp only [List.foldl_cons, List.length_cons] at hcap ⊢
    have hlt : v.items.length < v.capacity := by omega
    have hstep : PreAllocatedSecretVec.push v x = { v with items := v.items ++ [x] } := by
      unfold PreAllocatedSecretVec.push
      simp [hlt]
    rw [hstep]
    have hnext : ({ v with items := v.items ++ [x] }).items.length + xs.length ≤
        ({ v with items := v.items ++ [x] }).capacity := by
      simp only [List.length_append, List.length_singleton]
      omega
    have ⟨hr, hl⟩ := ih { v with items := v.items ++ [x] } hnext
    refine ⟨hr, ?_⟩
    rw [hl]
    simp only [List.length_append, List.length_singleton]
    omega

/--
**Theorem (IF-08 Zero-Reallocation Pre-Allocated Secret Vector)**:
Pushing `items` into `PreAllocatedSecretVec.withCapacity items.length` triggers
ZERO reallocations (`reallocCount = 0`), and wiping clears every stored element
to all zeros.
-/
theorem preAllocatedSecretVec_zero_realloc_and_wipes (items : List Bytes) :
    let filled := items.foldl PreAllocatedSecretVec.push
      (PreAllocatedSecretVec.withCapacity items.length)
    let post := filled.wipe
    filled.reallocCount = 0 ∧
    post.wiped = true ∧
    (∀ slot ∈ post.items, ∀ b ∈ slot, b = 0) := by
  have hcap : (PreAllocatedSecretVec.withCapacity items.length).items.length + items.length ≤
      (PreAllocatedSecretVec.withCapacity items.length).capacity := by
    simp [PreAllocatedSecretVec.withCapacity]
  have ⟨hrealloc, _⟩ := push_list_no_realloc items (PreAllocatedSecretVec.withCapacity items.length) hcap
  refine ⟨hrealloc, rfl, ?_⟩
  intro slot hslot b hb
  simp only [PreAllocatedSecretVec.wipe, List.mem_map] at hslot
  rcases hslot with ⟨orig, _, rfl⟩
  exact List.eq_of_mem_replicate hb

/--
Owned WASM linear-memory secret buffer bracket (`IF-09`, `pqhybridsign-wasm`):
models taking ownership of a `Vec<u8>` copied across the JS/WASM boundary,
loading it into an active `SecretCell` (`Zeroizing<Vec<u8>>`) before any
fallible step, running `body` against that live cell, and transitioning the
same cell through `SecretCell.wipe` on both `.ok` and `.error` exits.
-/
structure OwnedLinearSecret where
  cell : SecretCell
  deriving DecidableEq, Repr

def OwnedLinearSecret.linearMemoryBytes (s : OwnedLinearSecret) : Bytes :=
  s.cell.bytes

def OwnedLinearSecret.zeroized (s : OwnedLinearSecret) : Bool :=
  s.cell.state == .zeroized

def withOwnedWasmSecret {α : Type} (wasmCopy : Bytes)
    (body : SecretCell → Except CoreError α) : Except CoreError α × OwnedLinearSecret :=
  let (result, postCell) := withZeroizedSecret wasmCopy body
  (result, { cell := postCell })

/--
**Theorem (IF-09 Owned WASM Linear-Memory Zeroization)**:
Wrapping a `Vec<u8>` entry parameter in `withOwnedWasmSecret` routes it through
`withZeroizedSecret` (`SecretCell.load → body → SecretCell.wipe`), so the owned
linear-memory cell is unconditionally `.zeroized` with every byte equal to `0`
on both `.ok` and `.error` exits.
-/
theorem withOwnedWasmSecret_wipes_linear_memory {α : Type}
    (wasmCopy : Bytes) (body : SecretCell → Except CoreError α) :
    let res := withOwnedWasmSecret wasmCopy body
    res.2.cell.state = .zeroized ∧
    res.2.zeroized = true ∧
    res.2.linearMemoryBytes = List.replicate wasmCopy.length 0 ∧
    (∀ b ∈ res.2.linearMemoryBytes, b = 0) ∧
    (∀ e, body (SecretCell.load wasmCopy) = .error e →
      res.1 = .error e ∧ res.2.cell.state = .zeroized) := by
  have hw := withZeroizedSecret_always_zeroizes wasmCopy body
  refine ⟨hw.1, ?_, hw.2.1, hw.2.2, ?_⟩
  · unfold withOwnedWasmSecret OwnedLinearSecret.zeroized
    simp [hw.1]
  · intro e herr
    have he := withZeroizedSecret_zeroizes_on_error wasmCopy body e herr
    exact ⟨he.1, he.2.1⟩

-- ===========================================================================
-- 2. Static Code-Audit Inventory (Paired with `tests/c/residue.c`)
-- ===========================================================================

/-- Execution exit path of a function handling secret material. -/
inductive ExitPath where
  | normalReturn
  | earlyError
  | panicUnwind
  deriving DecidableEq, Repr

/-- Concrete zeroization mechanism used by an implementation site (including unguarded gaps). -/
inductive WipeMechanism where
  | unguarded             -- No wipe: rejected by `siteSafeOnNormalAndError`
  | zeroizingWrapper      -- `zeroize::Zeroizing<T>` (RAII on all paths)
  | zeroizeOnDropType     -- `#[derive(Zeroize, ZeroizeOnDrop)]`
  | explicitClearOnError  -- `clear_on_error` wiping output slice before error return
  | stackWipeGuard        -- `StackWipe` / volatile-zero stack buffer before return
  | borrowedNoCopy        -- borrows caller slice directly without copying secret bytes
  deriving DecidableEq, Repr

/-- Whether a mechanism covers a given exit path. -/
def WipeMechanism.wipesOn (m : WipeMechanism) (p : ExitPath) : Bool :=
  match m, p with
  | .unguarded, _ => false
  | .zeroizingWrapper, _ => true
  | .zeroizeOnDropType, _ => true
  | .stackWipeGuard, _ => true
  | .borrowedNoCopy, _ => true
  | .explicitClearOnError, .earlyError => true
  | .explicitClearOnError, .panicUnwind => false
  | .explicitClearOnError, .normalReturn => true -- output handed to caller on ok

/-- Record describing one audited secret-handling site in the code-audit inventory. -/
structure SecretSite where
  id : String
  crateName : String
  location : String
  secretKind : String
  mechanism : WipeMechanism
  auditRef : String
  deriving DecidableEq, Repr

/--
Code-audit inventory of the 16 secret-handling sites across the workspace.
Note: this table is a tracked audit registry paired with the runtime memory
residue tests (`crates/pqhybridsign-cffi/tests/c/residue.c`), not a proof of
compiled Rust machine code.
-/
def mandatorySecretSites : List SecretSite := [
  -- Core library (`pqhybridsign`)
  ⟨"Z-01", "pqhybridsign", "secret_sha512.rs::SecretSha512", "SHA-512 state over secret keys/nonces", .zeroizeOnDropType, "QPA-03/F-04"⟩,
  ⟨"Z-02", "pqhybridsign", "secret_sha512.rs::SecretHmacSha512", "HMAC-SHA512 ipad/opad over BIP-39 & QUIP HD seeds", .zeroizeOnDropType, "QPA-03"⟩,
  ⟨"Z-03", "pqhybridsign", "secret_sha512.rs::SecretSha256/SecretHmacSha256/SecretHkdfSha256", "HKDF-SHA256 PRK & HMAC-SHA256 BIP32-Ed25519 root", .zeroizeOnDropType, "QPA-03/IF-01"⟩,
  ⟨"Z-04", "pqhybridsign", "secret_sha512.rs::SecretBlake2b256", "BLAKE2b-256 over Substrate Ed25519 & hard junctions", .zeroizeOnDropType, "IF-02"⟩,
  ⟨"Z-05", "pqhybridsign", "mnemonic.rs::normalize_mnemonic", "Normalized BIP-39 mnemonic words (pre-sized)", .zeroizingWrapper, "IF-03"⟩,
  ⟨"Z-06", "pqhybridsign", "mnemonic.rs::chain_codes/substrate_sr25519_seed", "Derived hard-junction chain codes & schnorrkel ChainCode", .zeroizingWrapper, "IF-02"⟩,
  ⟨"Z-07", "pqhybridsign", "pq/mldsa44.rs::derive", "2,560-byte ML-DSA-44 secret key stack buffer", .zeroizingWrapper, "F-05"⟩,
  ⟨"Z-08", "pqhybridsign", "pq/falcon.rs::sign", "Hedged Falcon-512 ChaCha20 RNG seed", .zeroizingWrapper, "F-04"⟩,
  ⟨"Z-09", "pqhybridsign", "classical/sr25519.rs::sign/vrf_evaluate", "Hedged Sr25519 ChaCha20 RNG seed", .zeroizingWrapper, "IF-04"⟩,
  ⟨"Z-10", "pqhybridsign", "derive.rs::derive_hard_junction", "HKDF info & child seed buffer", .zeroizingWrapper, "F-05/IF-01"⟩,
  ⟨"Z-11", "pqhybridsign", "message.rs::with_frame_storage", "Stack & heap M' framing buffers", .stackWipeGuard, "QPA-03"⟩,
  ⟨"Z-12", "pqhybridsign", "stateful_composite.rs & rotation.rs", "Heap M' / M'_rotation signing buffers", .zeroizingWrapper, "IF-07"⟩,
  ⟨"Z-13", "pqhybridsign", "composite.rs & vrf.rs::clear_on_error", "Output signature/proof buffers on error", .explicitClearOnError, "QPA-07"⟩,
  -- Bindings (`pqhybridsign-py`, `pqhybridsign-wasm`, `pqhybridsign-cffi`)
  ⟨"Z-14", "pqhybridsign-py", "bytes_in.rs/seed.rs/vrf.rs", "Zeroizing<Vec<u8>> inputs, pre-sized chain codes, Zeroizing VRF output", .zeroizingWrapper, "IF-08"⟩,
  ⟨"Z-15", "pqhybridsign-wasm", "lib.rs::derive_hard_junction*/vrf_make_bytes/derive_vrf_stateless_key", "Owned Zeroizing Vec<u8> inputs, chain codes, and VRF output", .zeroizingWrapper, "IF-09"⟩,
  ⟨"Z-16", "pqhybridsign-cffi", "seed.rs::pqhs_derive_hard_junction_path", "Borrowed chain-code slice without unzeroized Vec copy", .borrowedNoCopy, "IF-10"⟩
]

def siteSafeOnNormalAndError (s : SecretSite) : Bool :=
  s.mechanism.wipesOn .normalReturn && s.mechanism.wipesOn .earlyError

theorem unguarded_site_rejected (id c loc kind ref : String) :
    siteSafeOnNormalAndError ⟨id, c, loc, kind, .unguarded, ref⟩ = false := rfl

theorem all_mandatory_secret_sites_safe :
    mandatorySecretSites.all siteSafeOnNormalAndError = true := by
  decide

theorem mandatory_secret_site_ids_unique :
    (mandatorySecretSites.map (·.id)).Nodup := by
  decide

end PQHybridSign.Zeroize
