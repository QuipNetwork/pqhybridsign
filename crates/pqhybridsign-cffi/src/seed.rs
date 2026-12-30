// SPDX-License-Identifier: AGPL-3.0-or-later
//! Seed derivation: BIP-39 mnemonics and hard junctions.

use std::ffi::CStr;
use std::os::raw::{c_char, c_int};

use pqhybridsign_abi::{AbiError, BIP39_ROOT_SEED_LEN, CHAIN_CODE_LEN, ROOT_SEED_LEN};

use crate::error::{code_of, PQHS_ERR_BAD_LENGTH, PQHS_OK};
use crate::ffi::{borrow_slice, borrow_slice_mut, check_no_aliasing, guard};
use crate::suite::suite_from_code;

/// Width in bytes of a hybrid root seed, the `parent` and `out` of
/// [`pqhs_derive_hard_junction`] and [`pqhs_derive_hard_junction_path`].
/// It is also the width of a component seed, the `out` of [`pqhs_pq_seed`],
/// [`pqhs_ed25519_bip44_seed`], [`pqhs_substrate_sr25519_seed`] and
/// [`pqhs_substrate_ed25519_seed`]. A component seed is one half of a key
/// for `pqhs_keygen_from_component_seeds`. Never use it as a root seed:
/// both halves would then derive from it.
///
/// Written as a literal for the same reason as
/// [`crate::PQHS_BUDGET_KEY_LEN`]: cbindgen copies the initialising
/// expression into the header verbatim, and a C compiler has no Rust
/// constant to expand. The assertion below keeps it in step with the
/// library.
pub const PQHS_ROOT_SEED_LEN: usize = 32;

const _: () = assert!(PQHS_ROOT_SEED_LEN == ROOT_SEED_LEN);

/// Width in bytes of a junction chain code:
/// [`pqhs_derive_hard_junction`]'s `chain_code`, and one element of the
/// flat array [`pqhs_derive_hard_junction_path`]'s `chain_codes` packs.
///
/// See [`PQHS_ROOT_SEED_LEN`] for why this is a literal rather than a
/// reference to the Rust constant it mirrors.
pub const PQHS_CHAIN_CODE_LEN: usize = 32;

const _: () = assert!(PQHS_CHAIN_CODE_LEN == CHAIN_CODE_LEN);

/// Width in bytes of a BIP-39 root seed: the `out` of
/// [`pqhs_bip39_root_seed_from_mnemonic`] and the `root` of
/// [`pqhs_pq_seed`] and [`pqhs_ed25519_bip44_seed`].
///
/// See [`PQHS_ROOT_SEED_LEN`] for why this is a literal.
pub const PQHS_BIP39_ROOT_SEED_LEN: usize = 64;

const _: () = assert!(PQHS_BIP39_ROOT_SEED_LEN == BIP39_ROOT_SEED_LEN);

/// Borrow a required NUL-terminated C string as `&str`.
///
/// # Errors
///
/// [`crate::error::PQHS_ERR_NULL_POINTER`] if `ptr` is null.
/// [`crate::error::PQHS_ERR_INVALID_MNEMONIC`] if the bytes up to the
/// terminator are not valid UTF-8: not a distinct status, because a mnemonic
/// mnemonic is English text and bytes that are not valid UTF-8 are exactly as
/// unusable as a wrong word.
///
/// # Safety
///
/// `ptr`, if non-null, must point at a byte sequence that is valid for
/// reads up to and including its first NUL byte, for the duration of this
/// call.
unsafe fn borrow_required_c_str<'a>(ptr: *const c_char) -> Result<&'a str, c_int> {
    if ptr.is_null() {
        return Err(crate::error::PQHS_ERR_NULL_POINTER);
    }
    // SAFETY: forwarded to the caller of `borrow_required_c_str`; `ptr` is
    // non-null, checked above.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    cstr.to_str()
        .map_err(|_| code_of(AbiError::InvalidMnemonic))
}

/// Borrow an optional NUL-terminated C string as `&str`. A null `ptr` reads
/// as absent (`None`), which the mnemonic functions treat as an empty
/// passphrase. This is the null-means-absent convention this crate
/// uses for `ctx` and `nonce` elsewhere.
///
/// # Safety
///
/// Same as [`borrow_required_c_str`].
unsafe fn borrow_optional_c_str<'a>(ptr: *const c_char) -> Result<Option<&'a str>, c_int> {
    if ptr.is_null() {
        return Ok(None);
    }
    // SAFETY: as `borrow_required_c_str`.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    cstr.to_str()
        .map(Some)
        .map_err(|_| code_of(AbiError::InvalidMnemonic))
}

/// Borrow `slice` as a reference to a `PQHS_ROOT_SEED_LEN`- or
/// `PQHS_CHAIN_CODE_LEN`-byte array, whichever `N` is, rejecting any other
/// length. Shared by every function below that takes a fixed-width seed or
/// chain code.
fn exact<const N: usize>(slice: &[u8]) -> Result<&[u8; N], c_int> {
    slice.try_into().map_err(|_| PQHS_ERR_BAD_LENGTH)
}

/// Borrow `slice` as a mutable reference to an `N`-byte array. See [`exact`].
fn exact_mut<const N: usize>(slice: &mut [u8]) -> Result<&mut [u8; N], c_int> {
    slice.try_into().map_err(|_| PQHS_ERR_BAD_LENGTH)
}

/// Borrow the mnemonic, the optional passphrase and the `N`-byte output that
/// every mnemonic function takes.
///
/// # Safety
///
/// As the mnemonic functions below.
unsafe fn mnemonic_args<'a, const N: usize>(
    mnemonic: *const c_char,
    passphrase: *const c_char,
    extra_input: Option<&str>,
    out: *mut u8,
    out_len: usize,
) -> Result<(&'a str, Option<&'a str>, &'a mut [u8; N]), c_int> {
    // SAFETY: forwarded to the caller.
    let mnemonic = unsafe { borrow_required_c_str(mnemonic) }?;
    // SAFETY: forwarded to the caller.
    let passphrase = unsafe { borrow_optional_c_str(passphrase) }?;
    let mut inputs: [(*const u8, usize); 3] = [(std::ptr::null(), 0); 3];
    let mut n_inputs = 0usize;
    inputs[n_inputs] = (mnemonic.as_ptr(), mnemonic.len().saturating_add(1));
    n_inputs += 1;
    if let Some(p) = passphrase {
        inputs[n_inputs] = (p.as_ptr(), p.len().saturating_add(1));
        n_inputs += 1;
    }
    if let Some(e) = extra_input {
        inputs[n_inputs] = (e.as_ptr(), e.len().saturating_add(1));
        n_inputs += 1;
    }
    check_no_aliasing(&inputs[..n_inputs], &[(out, out_len)])?;
    // SAFETY: forwarded to the caller.
    let out = unsafe { borrow_slice_mut(out, out_len) }?;
    Ok((mnemonic, passphrase, exact_mut::<N>(out)?))
}

/// Borrow the BIP-39 root seed and the 32-byte output of a leaf function.
///
/// # Safety
///
/// As [`pqhs_pq_seed`].
unsafe fn leaf_args<'a>(
    root: *const u8,
    root_len: usize,
    out: *mut u8,
    out_len: usize,
) -> Result<(&'a [u8; BIP39_ROOT_SEED_LEN], &'a mut [u8; ROOT_SEED_LEN]), c_int> {
    check_no_aliasing(&[(root, root_len)], &[(out, out_len)])?;
    // SAFETY: forwarded to the caller.
    let root = exact::<BIP39_ROOT_SEED_LEN>(unsafe { borrow_slice(root, root_len) }?)?;
    // SAFETY: forwarded to the caller.
    let out = exact_mut::<ROOT_SEED_LEN>(unsafe { borrow_slice_mut(out, out_len) }?)?;
    Ok((root, out))
}

fn status(result: Result<(), AbiError>) -> c_int {
    match result {
        Ok(()) => PQHS_OK,
        Err(e) => code_of(e),
    }
}

/// The `PQHS_BIP39_ROOT_SEED_LEN`-byte BIP-39 root seed of a recovery phrase. It
/// is not a key: pass it to `pqhs_pq_seed` and `pqhs_ed25519_bip44_seed`. A
/// null `passphrase` is the empty string. `out` holds secret material. Wipe
/// it when finished.
///
/// # Errors
///
/// `PQHS_ERR_INVALID_MNEMONIC` if `mnemonic` (or a non-null `passphrase`) is
/// not valid UTF-8, or `mnemonic` is not a valid English BIP39 mnemonic.
/// `PQHS_ERR_BAD_LENGTH` if `out_len` is not `PQHS_BIP39_ROOT_SEED_LEN`.
/// `PQHS_ERR_NULL_POINTER` if `mnemonic` is null, or if `out` is null while
/// `out_len` is nonzero. `PQHS_ERR_ALIASED_BUFFERS` if `out` overlaps
/// `mnemonic` or `passphrase`.
///
/// # Safety
///
/// `mnemonic` and `passphrase`, if non-null, must each point at a byte
/// sequence valid for reads up to and including its first NUL byte, for the
/// duration of this call. `out`, if non-null, must be valid for a write of
/// exactly `out_len` bytes for the duration of this call, and must not be
/// aliased by another live pointer.
#[no_mangle]
pub unsafe extern "C" fn pqhs_bip39_root_seed_from_mnemonic(
    mnemonic: *const c_char,
    passphrase: *const c_char,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    guard(move || {
        // SAFETY: forwarded to the caller.
        match unsafe {
            mnemonic_args::<BIP39_ROOT_SEED_LEN>(mnemonic, passphrase, None, out, out_len)
        } {
            Ok((mnemonic, passphrase, out)) => status(
                pqhybridsign_abi::bip39_root_seed_from_mnemonic(mnemonic, passphrase, out),
            ),
            Err(e) => e,
        }
    })
}

/// The post-quantum seed of `suite`'s key at QUIP HD v1 `account` and `index`
/// of the BIP-39 root seed `root` (DESIGN.md, "Mnemonic derivation"). Pass it
/// with a classical seed to `pqhs_keygen_from_component_seeds` with the same
/// `suite`. `out` holds secret material. Wipe it when finished.
///
/// # Errors
///
/// `PQHS_ERR_INVALID_SUITE` if `suite` is not `1..=6`.
/// `PQHS_ERR_WRONG_ENTRY_POINT_FOR_SUITE` for ED-SH and SR-SH, which have no
/// QUIP HD level. `PQHS_ERR_HD_INDEX_OUT_OF_RANGE` if `account` or `index`
/// is `2^31` or more. `PQHS_ERR_BAD_LENGTH` if `root_len` is not
/// `PQHS_BIP39_ROOT_SEED_LEN` or `out_len` is not `PQHS_ROOT_SEED_LEN`.
/// `PQHS_ERR_NULL_POINTER` if `root` or `out` is null while its length is
/// nonzero. `PQHS_ERR_ALIASED_BUFFERS` if `out` overlaps `root`.
///
/// # Safety
///
/// `root`, if non-null, must be valid for reads of exactly `root_len` bytes,
/// and `out`, if non-null, valid for a write of exactly `out_len` bytes, for
/// the duration of this call. `out` must not be aliased by another live
/// pointer.
#[no_mangle]
pub unsafe extern "C" fn pqhs_pq_seed(
    suite: u8,
    root: *const u8,
    root_len: usize,
    account: u32,
    index: u32,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    guard(move || {
        let suite = match suite_from_code(suite) {
            Ok(s) => s,
            Err(e) => return e,
        };
        if let Err(e) = check_no_aliasing(&[(root, root_len)], &[(out, out_len)]) {
            return e;
        }
        if suite.is_stateful() {
            return crate::error::PQHS_ERR_WRONG_ENTRY_POINT_FOR_SUITE;
        }
        // SAFETY: forwarded to the caller.
        match unsafe { leaf_args(root, root_len, out, out_len) } {
            Ok((root, out)) => status(pqhybridsign_abi::pq_seed(suite, root, account, index, out)),
            Err(e) => e,
        }
    })
}

/// The ed25519 seed at the BIP-44 path `m/44'/354'/account'/0'/index'` of the
/// BIP-39 root seed `root`: the same ed25519 account as Ledger and Talisman.
/// `out` holds secret material. Wipe it when finished.
///
/// # Errors
///
/// As [`pqhs_pq_seed`], without the suite errors.
///
/// # Safety
///
/// As [`pqhs_pq_seed`].
#[no_mangle]
pub unsafe extern "C" fn pqhs_ed25519_bip44_seed(
    root: *const u8,
    root_len: usize,
    account: u32,
    index: u32,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    guard(move || {
        // SAFETY: forwarded to the caller.
        match unsafe { leaf_args(root, root_len, out, out_len) } {
            Ok((root, out)) => status(pqhybridsign_abi::ed25519_bip44_seed(
                root, account, index, out,
            )),
            Err(e) => e,
        }
    })
}

/// An ABI Substrate seed function: mnemonic, password, path, output.
type SubstrateDerive =
    fn(&str, Option<&str>, &str, &mut [u8; ROOT_SEED_LEN]) -> Result<(), AbiError>;

/// Shared body of the two Substrate functions.
///
/// # Safety
///
/// As [`pqhs_substrate_sr25519_seed`].
unsafe fn substrate_seed(
    derive: SubstrateDerive,
    mnemonic: *const c_char,
    password: *const c_char,
    path: *const c_char,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    if mnemonic.is_null() || (out_len > 0 && out.is_null()) {
        return crate::error::PQHS_ERR_NULL_POINTER;
    }
    // SAFETY: forwarded to the caller.
    let path_opt = match unsafe { borrow_optional_c_str(path) } {
        Ok(p) => p,
        Err(_) => return code_of(AbiError::InvalidDerivationPath),
    };
    let path_str = path_opt.unwrap_or("");
    // SAFETY: forwarded to the caller.
    match unsafe { mnemonic_args::<ROOT_SEED_LEN>(mnemonic, password, path_opt, out, out_len) } {
        Ok((mnemonic, password, out)) => status(derive(mnemonic, password, path_str, out)),
        Err(e) => e,
    }
}

/// The sr25519 seed of the Substrate secret URI `mnemonic` + `path`, as
/// `subkey`, polkadot.js and Talisman derive it. A null or empty `path` is
/// the root account; otherwise `path` is hard junctions such as `//0` or
/// `//polkadot//0`. A null `password` is the empty string. `out` holds
/// secret material. Wipe it when finished.
///
/// # Errors
///
/// `PQHS_ERR_INVALID_DERIVATION_PATH` if `path` is not valid UTF-8 or not
/// hard junctions only. `PQHS_ERR_INVALID_MNEMONIC` if `mnemonic` (or a
/// non-null `password`) is not valid UTF-8, or `mnemonic` is not a valid
/// English BIP39 mnemonic. `PQHS_ERR_BAD_LENGTH` if `out_len` is not
/// `PQHS_ROOT_SEED_LEN`. `PQHS_ERR_NULL_POINTER` if `mnemonic` is null, or
/// if `out` is null while `out_len` is nonzero. `PQHS_ERR_ALIASED_BUFFERS`
/// if `out` overlaps `mnemonic`, `password`, or `path`.
///
/// # Safety
///
/// `mnemonic`, `password` and `path`, if non-null, must each point at a byte
/// sequence valid for reads up to and including its first NUL byte, for the
/// duration of this call. `out`, if non-null, must be valid for a write of
/// exactly `out_len` bytes for the duration of this call, and must not be
/// aliased by another live pointer.
#[no_mangle]
pub unsafe extern "C" fn pqhs_substrate_sr25519_seed(
    mnemonic: *const c_char,
    password: *const c_char,
    path: *const c_char,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    guard(move || {
        // SAFETY: forwarded to the caller.
        unsafe {
            substrate_seed(
                pqhybridsign_abi::substrate_sr25519_seed,
                mnemonic,
                password,
                path,
                out,
                out_len,
            )
        }
    })
}

/// The ed25519 seed of the Substrate secret URI `mnemonic` + `path`.
/// Otherwise as [`pqhs_substrate_sr25519_seed`].
///
/// # Errors
///
/// As [`pqhs_substrate_sr25519_seed`].
///
/// # Safety
///
/// As [`pqhs_substrate_sr25519_seed`].
#[no_mangle]
pub unsafe extern "C" fn pqhs_substrate_ed25519_seed(
    mnemonic: *const c_char,
    password: *const c_char,
    path: *const c_char,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    guard(move || {
        // SAFETY: forwarded to the caller.
        unsafe {
            substrate_seed(
                pqhybridsign_abi::substrate_ed25519_seed,
                mnemonic,
                password,
                path,
                out,
                out_len,
            )
        }
    })
}

/// Derive a hard-junction child root seed.
///
/// `[a, b]` applied through [`pqhs_derive_hard_junction_path`] means
/// `pqhs_derive_hard_junction(pqhs_derive_hard_junction(parent, a), b)`.
/// Order is part of the derivation.
///
/// # The re-keygen hazard
///
/// Derivation is deterministic, so the same parent and the same chain code
/// reach the same child seed on every host that computes it, and therefore
/// the same stateful tree starting at leaf 1. Deriving one child twice on
/// two hosts is the same failure as importing one key twice: both hosts
/// spend leaf 1, and the post-quantum security of that key is gone.
///
/// A derived child must be derived once, then persisted and restored
/// through the validating import path. A key pool spanning several nodes
/// must give each node its own distinct junction. Never re-derive one
/// junction on a second host.
///
/// `out` holds secret material. Wipe it when finished.
///
/// # Errors
///
/// `PQHS_ERR_BAD_LENGTH` if `parent_len` is not `PQHS_ROOT_SEED_LEN`, if
/// `chain_code_len` is not `PQHS_CHAIN_CODE_LEN`, or if `out_len` is not
/// `PQHS_ROOT_SEED_LEN`. `PQHS_ERR_COMPONENT_FAILURE` if the key
/// derivation function fails. `PQHS_ERR_NULL_POINTER` if a pointer paired
/// with a nonzero length is null. `PQHS_ERR_ALIASED_BUFFERS` if `out`
/// overlaps `parent` or `chain_code`.
///
/// # Safety
///
/// Every pointer parameter, if non-null, must be valid for the documented
/// access (reads for `parent`/`chain_code`, a write for `out`) for exactly
/// its paired length in bytes, and must not be aliased by another live
/// pointer for the duration of this call. A null pointer is only valid
/// when its paired length is `0`.
#[no_mangle]
pub unsafe extern "C" fn pqhs_derive_hard_junction(
    parent: *const u8,
    parent_len: usize,
    chain_code: *const u8,
    chain_code_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    guard(move || {
        if let Err(e) = check_no_aliasing(
            &[(parent, parent_len), (chain_code, chain_code_len)],
            &[(out, out_len)],
        ) {
            return e;
        }
        let parent = match unsafe { borrow_slice(parent, parent_len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        let parent = match exact::<ROOT_SEED_LEN>(parent) {
            Ok(a) => a,
            Err(e) => return e,
        };
        let chain_code = match unsafe { borrow_slice(chain_code, chain_code_len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        let chain_code = match exact::<CHAIN_CODE_LEN>(chain_code) {
            Ok(a) => a,
            Err(e) => return e,
        };
        let out = match unsafe { borrow_slice_mut(out, out_len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        let out = match exact_mut::<ROOT_SEED_LEN>(out) {
            Ok(a) => a,
            Err(e) => return e,
        };
        match pqhybridsign_abi::derive_hard_junction(parent, chain_code, out) {
            Ok(()) => PQHS_OK,
            Err(e) => code_of(e),
        }
    })
}

/// Apply a sequence of chain codes in order, each child becoming the next
/// parent. `chain_codes` is a flat array of `chain_codes_len /
/// PQHS_CHAIN_CODE_LEN` codes, each `PQHS_CHAIN_CODE_LEN` bytes,
/// concatenated -- a C caller has no way to pass a slice of arrays, so the
/// boundary is one buffer and its total length.
///
/// See [`pqhs_derive_hard_junction`] for the re-keygen hazard, which
/// applies to every seed this function returns.
///
/// # The empty-path trap
///
/// **A `chain_codes_len` of `0` returns `parent` unchanged, and this
/// succeeds -- it is not an error.** That is the identity a path of no
/// junctions should have, and it is a trap for a caller building the path
/// from parsed input: a parse that silently yielded no junctions hands back
/// the parent key rather than failing. A caller that requires at least one
/// junction must check for that itself, before calling this function.
///
/// `out` holds secret material. Wipe it when finished.
///
/// # Errors
///
/// `PQHS_ERR_BAD_LENGTH` if `parent_len` is not `PQHS_ROOT_SEED_LEN`, if
/// `chain_codes_len` is not a multiple of `PQHS_CHAIN_CODE_LEN`, or if
/// `out_len` is not `PQHS_ROOT_SEED_LEN`. `PQHS_ERR_COMPONENT_FAILURE` if
/// the key derivation function fails. `PQHS_ERR_NULL_POINTER` if a pointer
/// paired with a nonzero length is null. `PQHS_ERR_ALIASED_BUFFERS` if `out`
/// overlaps `parent` or `chain_codes`.
///
/// # Safety
///
/// Every pointer parameter, if non-null, must be valid for the documented
/// access (reads for `parent`/`chain_codes`, a write for `out`) for exactly
/// its paired length in bytes, and must not be aliased by another live
/// pointer for the duration of this call. A null pointer is only valid
/// when its paired length is `0`.
#[no_mangle]
pub unsafe extern "C" fn pqhs_derive_hard_junction_path(
    parent: *const u8,
    parent_len: usize,
    chain_codes: *const u8,
    chain_codes_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    guard(move || {
        if let Err(e) = check_no_aliasing(
            &[(parent, parent_len), (chain_codes, chain_codes_len)],
            &[(out, out_len)],
        ) {
            return e;
        }
        let parent = match unsafe { borrow_slice(parent, parent_len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        let parent = match exact::<ROOT_SEED_LEN>(parent) {
            Ok(a) => a,
            Err(e) => return e,
        };
        let chain_codes = match unsafe { borrow_slice(chain_codes, chain_codes_len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        if chain_codes.len() % CHAIN_CODE_LEN != 0 {
            return PQHS_ERR_BAD_LENGTH;
        }
        // Borrow directly as `&[[u8; CHAIN_CODE_LEN]]` without allocating an
        // unzeroized heap copy of potentially private hard-derivation codes.
        let (whole_chain_codes, _remainder) = chain_codes.as_chunks::<CHAIN_CODE_LEN>();
        let out = match unsafe { borrow_slice_mut(out, out_len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        let out = match exact_mut::<ROOT_SEED_LEN>(out) {
            Ok(a) => a,
            Err(e) => return e,
        };
        match pqhybridsign_abi::derive_hard_junction_path(parent, whole_chain_codes, out) {
            Ok(()) => PQHS_OK,
            Err(e) => code_of(e),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{PQHS_ERR_ALIASED_BUFFERS, PQHS_ERR_NULL_POINTER};
    use std::ffi::CString;

    // The standard all-zero-entropy BIP39 test vector.
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
         abandon abandon abandon about";

    fn cstr(s: &str) -> CString {
        CString::new(s).unwrap()
    }

    #[test]
    fn aliased_seed_buffers_are_rejected_without_ub() {
        let mut buf = [0x42u8; BIP39_ROOT_SEED_LEN];
        let code = [0x11u8; CHAIN_CODE_LEN];
        unsafe {
            assert_eq!(
                pqhs_derive_hard_junction(
                    buf.as_ptr(),
                    ROOT_SEED_LEN,
                    code.as_ptr(),
                    CHAIN_CODE_LEN,
                    buf.as_mut_ptr(),
                    ROOT_SEED_LEN,
                ),
                PQHS_ERR_ALIASED_BUFFERS
            );
            assert_eq!(
                pqhs_derive_hard_junction_path(
                    buf.as_ptr(),
                    ROOT_SEED_LEN,
                    code.as_ptr(),
                    CHAIN_CODE_LEN,
                    buf.as_mut_ptr(),
                    ROOT_SEED_LEN,
                ),
                PQHS_ERR_ALIASED_BUFFERS
            );
            assert_eq!(
                pqhs_pq_seed(
                    1,
                    buf.as_ptr(),
                    BIP39_ROOT_SEED_LEN,
                    0,
                    0,
                    buf.as_mut_ptr(),
                    ROOT_SEED_LEN,
                ),
                PQHS_ERR_ALIASED_BUFFERS
            );
            assert_eq!(
                pqhs_ed25519_bip44_seed(
                    buf.as_ptr(),
                    BIP39_ROOT_SEED_LEN,
                    0,
                    0,
                    buf.as_mut_ptr(),
                    ROOT_SEED_LEN,
                ),
                PQHS_ERR_ALIASED_BUFFERS
            );
        }
    }

    #[test]
    fn a_non_utf8_mnemonic_or_path_is_refused() {
        // Not `main.c`-style: built directly from bytes, since a valid BIP39
        // mnemonic is ASCII and cannot exercise this path.
        let bytes = [b'a', b'b', 0xff, 0x00];
        let mnemonic = cstr(PHRASE);
        let mut root = [0u8; BIP39_ROOT_SEED_LEN];
        let mut seed = [0u8; ROOT_SEED_LEN];
        // SAFETY: `bytes` and `mnemonic` are live, NUL-terminated byte buffers
        // for the duration of each call; `root` and `seed` are live local
        // buffers of exactly the lengths passed.
        unsafe {
            assert_eq!(
                pqhs_bip39_root_seed_from_mnemonic(
                    bytes.as_ptr().cast(),
                    std::ptr::null(),
                    root.as_mut_ptr(),
                    root.len(),
                ),
                crate::error::PQHS_ERR_INVALID_MNEMONIC
            );
            assert_eq!(
                pqhs_substrate_sr25519_seed(
                    mnemonic.as_ptr(),
                    std::ptr::null(),
                    bytes.as_ptr().cast(),
                    seed.as_mut_ptr(),
                    seed.len(),
                ),
                crate::error::PQHS_ERR_INVALID_DERIVATION_PATH
            );
        }
    }

    #[test]
    fn a_null_pointer_in_every_required_position_is_refused() {
        let mnemonic = cstr(PHRASE);
        let mut root = [0u8; BIP39_ROOT_SEED_LEN];
        let mut seed = [0u8; ROOT_SEED_LEN];
        // SAFETY: every pointer is either the null pointer under test, a
        // live NUL-terminated C string, or a live local buffer, for the
        // duration of each call.
        unsafe {
            assert_eq!(
                pqhs_bip39_root_seed_from_mnemonic(
                    std::ptr::null(),
                    std::ptr::null(),
                    root.as_mut_ptr(),
                    root.len(),
                ),
                PQHS_ERR_NULL_POINTER,
                "null mnemonic"
            );
            assert_eq!(
                pqhs_substrate_ed25519_seed(
                    mnemonic.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    seed.len(),
                ),
                PQHS_ERR_NULL_POINTER,
                "null out with a nonzero out_len"
            );
            assert_eq!(
                pqhs_pq_seed(
                    1,
                    std::ptr::null(),
                    BIP39_ROOT_SEED_LEN,
                    0,
                    0,
                    seed.as_mut_ptr(),
                    seed.len()
                ),
                PQHS_ERR_NULL_POINTER,
                "null root"
            );

            let parent = [1u8; ROOT_SEED_LEN];
            let chain_code = [2u8; CHAIN_CODE_LEN];
            let mut out = [0u8; ROOT_SEED_LEN];
            assert_eq!(
                pqhs_derive_hard_junction(
                    std::ptr::null(),
                    ROOT_SEED_LEN,
                    chain_code.as_ptr(),
                    chain_code.len(),
                    out.as_mut_ptr(),
                    out.len(),
                ),
                PQHS_ERR_NULL_POINTER,
                "null parent"
            );
            assert_eq!(
                pqhs_derive_hard_junction(
                    parent.as_ptr(),
                    parent.len(),
                    std::ptr::null(),
                    CHAIN_CODE_LEN,
                    out.as_mut_ptr(),
                    out.len(),
                ),
                PQHS_ERR_NULL_POINTER,
                "null chain_code"
            );
            assert_eq!(
                pqhs_derive_hard_junction(
                    parent.as_ptr(),
                    parent.len(),
                    chain_code.as_ptr(),
                    chain_code.len(),
                    std::ptr::null_mut(),
                    ROOT_SEED_LEN,
                ),
                PQHS_ERR_NULL_POINTER,
                "null out"
            );
            assert_eq!(
                pqhs_derive_hard_junction_path(
                    std::ptr::null(),
                    ROOT_SEED_LEN,
                    chain_code.as_ptr(),
                    chain_code.len(),
                    out.as_mut_ptr(),
                    out.len(),
                ),
                PQHS_ERR_NULL_POINTER,
                "null parent (path)"
            );
            assert_eq!(
                pqhs_derive_hard_junction_path(
                    parent.as_ptr(),
                    parent.len(),
                    std::ptr::null(),
                    CHAIN_CODE_LEN,
                    out.as_mut_ptr(),
                    out.len(),
                ),
                PQHS_ERR_NULL_POINTER,
                "null chain_codes"
            );
            assert_eq!(
                pqhs_derive_hard_junction_path(
                    parent.as_ptr(),
                    parent.len(),
                    chain_code.as_ptr(),
                    chain_code.len(),
                    std::ptr::null_mut(),
                    ROOT_SEED_LEN,
                ),
                PQHS_ERR_NULL_POINTER,
                "null out (path)"
            );
        }
    }

    #[test]
    fn a_junction_path_of_the_wrong_length_is_refused() {
        let parent = [3u8; ROOT_SEED_LEN];
        let mut out = [0u8; ROOT_SEED_LEN];
        let not_a_multiple = [7u8; CHAIN_CODE_LEN + 1];
        // SAFETY: every pointer is a live local buffer for the duration of
        // this call.
        let rc = unsafe {
            pqhs_derive_hard_junction_path(
                parent.as_ptr(),
                parent.len(),
                not_a_multiple.as_ptr(),
                not_a_multiple.len(),
                out.as_mut_ptr(),
                out.len(),
            )
        };
        assert_eq!(rc, PQHS_ERR_BAD_LENGTH);
    }

    #[test]
    fn an_empty_path_returns_the_parent_unchanged() {
        let parent = [3u8; ROOT_SEED_LEN];
        let mut out = [0u8; ROOT_SEED_LEN];
        // SAFETY: every pointer is either a live local buffer or null with
        // a zero paired length, for the duration of this call.
        let rc = unsafe {
            pqhs_derive_hard_junction_path(
                parent.as_ptr(),
                parent.len(),
                std::ptr::null(),
                0,
                out.as_mut_ptr(),
                out.len(),
            )
        };
        assert_eq!(rc, PQHS_OK);
        assert_eq!(out, parent);
    }

    #[test]
    fn a_path_applies_its_chain_codes_in_order() {
        let parent = [3u8; ROOT_SEED_LEN];
        let first = [1u8; CHAIN_CODE_LEN];
        let second = [2u8; CHAIN_CODE_LEN];
        let mut concatenated = Vec::new();
        concatenated.extend_from_slice(&first);
        concatenated.extend_from_slice(&second);

        let mut stepwise = [0u8; ROOT_SEED_LEN];
        let mut path = [0u8; ROOT_SEED_LEN];
        // SAFETY: every pointer is a live local buffer for the duration of
        // each call.
        unsafe {
            assert_eq!(
                pqhs_derive_hard_junction(
                    parent.as_ptr(),
                    parent.len(),
                    first.as_ptr(),
                    first.len(),
                    stepwise.as_mut_ptr(),
                    stepwise.len(),
                ),
                PQHS_OK
            );
            let intermediate = stepwise;
            assert_eq!(
                pqhs_derive_hard_junction(
                    intermediate.as_ptr(),
                    intermediate.len(),
                    second.as_ptr(),
                    second.len(),
                    stepwise.as_mut_ptr(),
                    stepwise.len(),
                ),
                PQHS_OK
            );
            assert_eq!(
                pqhs_derive_hard_junction_path(
                    parent.as_ptr(),
                    parent.len(),
                    concatenated.as_ptr(),
                    concatenated.len(),
                    path.as_mut_ptr(),
                    path.len(),
                ),
                PQHS_OK
            );
        }
        assert_eq!(stepwise, path);
    }

    #[test]
    fn pq_seed_checks_suite_family_before_root_length_and_substrate_checks_null_before_path_utf8() {
        let short_root = [0u8; 4];
        let mut out = [0u8; ROOT_SEED_LEN];
        let bad_utf8: [c_char; 2] = [-1, 0];
        let mnemonic = cstr(PHRASE);
        // SAFETY: all pointers are either null under test or live local arrays.
        unsafe {
            assert_eq!(
                pqhs_pq_seed(
                    5,
                    short_root.as_ptr(),
                    short_root.len(),
                    0,
                    0,
                    out.as_mut_ptr(),
                    out.len(),
                ),
                crate::error::PQHS_ERR_WRONG_ENTRY_POINT_FOR_SUITE
            );
            assert_eq!(
                pqhs_substrate_ed25519_seed(
                    std::ptr::null(),
                    std::ptr::null(),
                    bad_utf8.as_ptr(),
                    out.as_mut_ptr(),
                    out.len(),
                ),
                PQHS_ERR_NULL_POINTER
            );
            assert_eq!(
                pqhs_substrate_sr25519_seed(
                    mnemonic.as_ptr(),
                    std::ptr::null(),
                    bad_utf8.as_ptr(),
                    std::ptr::null_mut(),
                    out.len(),
                ),
                PQHS_ERR_NULL_POINTER
            );
        }
    }
}
