// SPDX-License-Identifier: AGPL-3.0-or-later
#![deny(unsafe_op_in_unsafe_fn)]
// This crate is the FFI boundary: every entry point takes raw pointers
// from a caller the compiler cannot see. The unsafe is confined to the
// pointer-to-slice conversions at the boundary, each carrying a
// `// Safety:` comment naming its invariant.
#![allow(unsafe_code)]
// Test-only fixtures use `unwrap`/`expect`/`panic` freely; test failure is
// the desired outcome of a bad input, and `guard(|| panic!("boom"))` tests
// the panic guard itself.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
#![doc = "The C ABI binding over `pqhybridsign-abi`.

Every function here is `extern \"C\"`, `#[no_mangle]`, and prefixed `pqhs_`.

# The boundary contract lives in the generated header

`cbindgen.toml` in this crate's root drives `include/pqhybridsign.h`, and
its `header` block carries the whole contract this boundary keeps: what an
error code means, who owns each buffer, which pointers may not overlap,
whose job it is to wipe secret key material, why ED-SH and SR-SH have their own
entry points, what is and is not thread-safe, and why no panic crosses into
C. That text is in the header rather than here because the header is the
only artifact a C integrator reads -- they have no rustdoc build -- and
keeping one copy is what stops the two from drifting apart.

Regenerate the header with
`cargo run --example gen_header -p pqhybridsign-cffi` after changing any
public signature, doc comment, or the `header` block, and commit the
result: `cargo test -p pqhybridsign-cffi` fails the build if the checked-in
header has drifted from what this crate's source now generates.

# What this crate guarantees about itself

No function in this crate calls `unwrap` or `expect` outside
`#[cfg(test)]`, indexes with a caller-controlled index, or does arithmetic
that can panic on caller-controlled input. Every entry point is wrapped in
an internal panic guard as a backstop, and nothing outside this crate's
internal `ffi` module dereferences a caller-supplied pointer.
"]

mod error;
mod ffi;
mod keygen;
mod profile;
mod seed;
mod sign;
mod sizes;
mod stateful;
mod suite;
mod vrf;

pub use error::{
    pqhs_error_message, PQHS_ERR_ALIASED_BUFFERS, PQHS_ERR_BAD_LENGTH, PQHS_ERR_BAD_PATH_SELECTOR,
    PQHS_ERR_BAD_ROTATION_KIND, PQHS_ERR_BUDGET_STORE_FAILED, PQHS_ERR_COMPONENT_FAILURE,
    PQHS_ERR_CONTEXT_TOO_LONG, PQHS_ERR_COUNTERS_DIVERGED, PQHS_ERR_DELTA_LENGTH_OUT_OF_RANGE,
    PQHS_ERR_GRIND_ABORT, PQHS_ERR_HD_INDEX_OUT_OF_RANGE, PQHS_ERR_HD_SEED_TOO_SHORT,
    PQHS_ERR_INVALID_MNEMONIC, PQHS_ERR_INVALID_PROOF, PQHS_ERR_INVALID_SIGNATURE_VERSION,
    PQHS_ERR_INVALID_SUITE, PQHS_ERR_INVALID_VRF_VERSION, PQHS_ERR_JOURNAL_FAILED,
    PQHS_ERR_JOURNAL_KEY_MISMATCH, PQHS_ERR_LEAF_COUNT_OUT_OF_RANGE, PQHS_ERR_LEAVES_EXHAUSTED,
    PQHS_ERR_NULL_POINTER, PQHS_ERR_OUTPUT_BUFFER_TOO_SMALL, PQHS_ERR_PANIC,
    PQHS_ERR_SIGNING_FAILED, PQHS_ERR_STATELESS_BUDGET_EXHAUSTED, PQHS_ERR_TRAILING_BYTES,
    PQHS_ERR_WRONG_ENTRY_POINT_FOR_SUITE, PQHS_OK,
};
pub use keygen::{pqhs_keygen_from_seed, pqhs_keygen_stateful_from_seed};
pub use profile::pqhs_profile_name;
pub use seed::{
    pqhs_derive_hard_junction, pqhs_derive_hard_junction_path, pqhs_hybrid_leaf,
    pqhs_master_seed_from_mnemonic, PQHS_CHAIN_CODE_LEN, PQHS_MASTER_SEED_LEN,
};
pub use sign::{
    pqhs_sign, pqhs_sign_deterministic, pqhs_sign_deterministic_versioned, pqhs_sign_versioned,
    pqhs_verify, pqhs_verify_versioned, PQHS_SIGNATURE_V1, PQHS_SIGNATURE_V2,
};
pub use sizes::{
    pqhs_public_key_len, pqhs_secret_key_len, pqhs_signature_len, pqhs_stored_public_key_len,
};
pub use stateful::{
    pqhs_adopt_key, pqhs_key_identity, pqhs_key_identity_from_secret_key, pqhs_sign_stateful,
    pqhs_sign_stateful_versioned, pqhs_sign_stateless, pqhs_sign_stateless_versioned,
    pqhs_stateful_key_export, pqhs_stateful_key_free, pqhs_stateful_key_identity,
    pqhs_stateful_key_open, pqhs_stateful_key_sign, pqhs_stateful_key_sign_stateless,
    pqhs_stateful_key_sign_stateless_versioned, pqhs_stateful_key_sign_versioned,
    pqhs_verify_stateful, pqhs_verify_stateful_versioned, pqhs_verify_stateless,
    pqhs_verify_stateless_versioned, pqhs_verify_with_stored_public_key_stateful,
    pqhs_verify_with_stored_public_key_stateful_versioned,
    pqhs_verify_with_stored_public_key_stateless,
    pqhs_verify_with_stored_public_key_stateless_versioned, PqhsLeafJournal, PqhsStatefulKey,
    PqhsStatelessBudget, PQHS_BUDGET_KEY_LEN, PQHS_KEY_IDENTITY_LEN,
};
pub use vrf::{
    pqhs_vrf_key_derive, pqhs_vrf_key_free, pqhs_vrf_make_bytes, pqhs_vrf_make_bytes_versioned,
    pqhs_vrf_proof_len, pqhs_vrf_prove, pqhs_vrf_prove_deterministic,
    pqhs_vrf_prove_deterministic_versioned, pqhs_vrf_prove_stateless,
    pqhs_vrf_prove_stateless_versioned, pqhs_vrf_prove_versioned, pqhs_vrf_verify,
    pqhs_vrf_verify_versioned, PqhsVrfKey, PQHS_VRF_OUTPUT_LEN, PQHS_VRF_V1, PQHS_VRF_V2,
};
