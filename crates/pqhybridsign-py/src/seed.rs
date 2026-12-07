// SPDX-License-Identifier: AGPL-3.0-or-later
//! Master seed derivation: recovery phrases and hard junctions.

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::{Zeroize, Zeroizing};

use pqhybridsign_abi::{AbiError, CHAIN_CODE_LEN, MASTER_SEED_LEN, ROOT_SEED_LEN};

use crate::bytes_in::extract_bytes;
use crate::errors::to_py_err;
use crate::suite::PySuite;

/// Wrap an `N`-byte seed in `bytes`, then wipe the Rust copy.
fn seed_bytes<const N: usize>(
    py: Python<'_>,
    derive: impl FnOnce(&mut [u8; N]) -> Result<(), AbiError>,
) -> PyResult<Py<PyBytes>> {
    let mut seed = [0u8; N];
    let out = derive(&mut seed).map(|()| PyBytes::new(py, &seed).unbind());
    seed.zeroize();
    out.map_err(to_py_err)
}

/// Borrow a 64-byte BIP-39 root seed. The Rust copy is wiped on drop.
fn root_seed(py: Python<'_>, root: &Bound<'_, PyAny>) -> PyResult<Zeroizing<[u8; ROOT_SEED_LEN]>> {
    let bytes = Zeroizing::new(extract_bytes(py, root)?);
    let mut out = Zeroizing::new([0u8; ROOT_SEED_LEN]);
    if bytes.len() != ROOT_SEED_LEN {
        return Err(to_py_err(AbiError::BadLength));
    }
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// The 64-byte BIP-39 root seed of a recovery phrase. It is not a key: pass
/// it to `pq_seed` and `ed25519_bip44_seed`.
///
/// The returned seed is a Python `bytes` object and holds secret material.
/// A `bytes` object cannot be zeroized, and this binding cannot reach into
/// the interpreter heap to wipe it; it zeroizes only its own Rust copy
/// before it drops. See `keygen_from_seed` for the same caveat on secret key
/// material.
///
/// # Errors
///
/// `InvalidMnemonicError` if `mnemonic` is not a valid English BIP39 mnemonic.
#[pyfunction]
#[pyo3(signature = (mnemonic, passphrase=None))]
fn bip39_root_seed_from_mnemonic(
    py: Python<'_>,
    mnemonic: &str,
    passphrase: Option<&str>,
) -> PyResult<Py<PyBytes>> {
    seed_bytes::<ROOT_SEED_LEN>(py, |out| {
        pqhybridsign_abi::bip39_root_seed_from_mnemonic(mnemonic, passphrase, out)
    })
}

/// The post-quantum seed of `suite`'s key at QUIP HD v1 `account` and
/// `index` of `root` (DESIGN.md, "Mnemonic derivation"). Pass it with a
/// classical seed to `keygen_from_component_seeds` with the same suite. The
/// returned seed holds secret material; see `bip39_root_seed_from_mnemonic`
/// for the zeroizing caveat.
///
/// # Errors
///
/// `WrongEntryPointForSuiteError` for ED_SH and SR_SH, which have no QUIP HD
/// level. `HdIndexOutOfRangeError` if `account` or `index` is `2**31` or
/// more. `BadLengthError` if `root` is not 64 bytes. `OverflowError` if
/// `account` or `index` is negative or 2**32 or more: it does not fit the
/// 32-bit level, so pyo3 refuses it before this function runs.
#[pyfunction]
#[pyo3(signature = (suite, root, account=0, index=0))]
fn pq_seed(
    py: Python<'_>,
    suite: PySuite,
    root: &Bound<'_, PyAny>,
    account: u32,
    index: u32,
) -> PyResult<Py<PyBytes>> {
    let root = root_seed(py, root)?;
    seed_bytes::<MASTER_SEED_LEN>(py, |out| {
        pqhybridsign_abi::pq_seed(suite.into(), &root, account, index, out)
    })
}

/// The ed25519 seed at the BIP-44 path `m/44'/354'/account'/0'/index'` of
/// `root`: the same ed25519 account as Ledger and Talisman. The returned
/// seed holds secret material; see `bip39_root_seed_from_mnemonic` for the
/// zeroizing caveat.
///
/// # Errors
///
/// As `pq_seed`, without the suite errors.
#[pyfunction]
#[pyo3(signature = (root, account=0, index=0))]
fn ed25519_bip44_seed(
    py: Python<'_>,
    root: &Bound<'_, PyAny>,
    account: u32,
    index: u32,
) -> PyResult<Py<PyBytes>> {
    let root = root_seed(py, root)?;
    seed_bytes::<MASTER_SEED_LEN>(py, |out| {
        pqhybridsign_abi::ed25519_bip44_seed(&root, account, index, out)
    })
}

/// The sr25519 seed of the Substrate secret URI `mnemonic` + `path`, as
/// `subkey`, polkadot.js and Talisman derive it. `path` is empty for the
/// root account, or hard junctions such as `//0` or `//polkadot//0`. The
/// returned seed holds secret material; see `bip39_root_seed_from_mnemonic`
/// for the zeroizing caveat.
///
/// # Errors
///
/// `InvalidMnemonicError` if `mnemonic` is not a valid English BIP39 mnemonic.
/// `InvalidDerivationPathError` if `path` is not hard junctions only.
#[pyfunction]
#[pyo3(signature = (mnemonic, password=None, path=""))]
fn substrate_sr25519_seed(
    py: Python<'_>,
    mnemonic: &str,
    password: Option<&str>,
    path: &str,
) -> PyResult<Py<PyBytes>> {
    seed_bytes::<MASTER_SEED_LEN>(py, |out| {
        pqhybridsign_abi::substrate_sr25519_seed(mnemonic, password, path, out)
    })
}

/// The ed25519 seed of the Substrate secret URI `mnemonic` + `path`.
/// Otherwise as `substrate_sr25519_seed`.
///
/// # Errors
///
/// As `substrate_sr25519_seed`.
#[pyfunction]
#[pyo3(signature = (mnemonic, password=None, path=""))]
fn substrate_ed25519_seed(
    py: Python<'_>,
    mnemonic: &str,
    password: Option<&str>,
    path: &str,
) -> PyResult<Py<PyBytes>> {
    seed_bytes::<MASTER_SEED_LEN>(py, |out| {
        pqhybridsign_abi::substrate_ed25519_seed(mnemonic, password, path, out)
    })
}

/// Derive a hard-junction child master seed.
///
/// `[a, b]` in `derive_hard_junction_path` means
/// `derive_hard_junction(derive_hard_junction(parent, a), b)`. Order is
/// part of the derivation.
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
/// The returned seed is a Python `bytes` object and holds secret material;
/// see `bip39_root_seed_from_mnemonic` for the same zeroizing caveat.
///
/// # Errors
///
/// `BadLengthError` if `parent_master` or `chain_code` is not 32 bytes.
/// `ComponentFailureError` if the key derivation function fails.
#[pyfunction]
fn derive_hard_junction(
    py: Python<'_>,
    parent_master: &Bound<'_, PyAny>,
    chain_code: &Bound<'_, PyAny>,
) -> PyResult<Py<PyBytes>> {
    let parent_master = extract_bytes(py, parent_master)?;
    let parent_master: Zeroizing<[u8; MASTER_SEED_LEN]> = Zeroizing::new(
        <[u8; MASTER_SEED_LEN]>::try_from(&parent_master[..])
            .map_err(|_| to_py_err(AbiError::BadLength))?,
    );
    let chain_code = extract_bytes(py, chain_code)?;
    let chain_code: Zeroizing<[u8; CHAIN_CODE_LEN]> = Zeroizing::new(
        <[u8; CHAIN_CODE_LEN]>::try_from(&chain_code[..])
            .map_err(|_| to_py_err(AbiError::BadLength))?,
    );

    let mut out = [0u8; MASTER_SEED_LEN];
    let result = pqhybridsign_abi::derive_hard_junction(&parent_master, &chain_code, &mut out);
    let bytes = result.map(|()| PyBytes::new(py, &out).unbind());
    out.zeroize();
    bytes.map_err(to_py_err)
}

/// Apply a sequence of chain codes in order, each child becoming the next
/// parent.
///
/// Every intermediate seed is wiped once the next is derived from it. Only
/// the final seed reaches the returned `bytes`.
///
/// **An empty `chain_codes` returns `parent_master` unchanged.** That is
/// the identity a path of no junctions should have, and it is a trap for a
/// caller building the path from parsed input: a parse that silently
/// yielded no junctions hands back the parent key rather than failing. A
/// caller that requires at least one junction must check for that itself.
///
/// See `derive_hard_junction` for the re-keygen hazard, which applies to
/// every seed this function returns.
///
/// # Errors
///
/// `BadLengthError` if `parent_master` is not 32 bytes. `ValueError`
/// naming the offending index if any element of `chain_codes` is not 32
/// bytes. `ComponentFailureError` if the key derivation function fails.
#[pyfunction]
fn derive_hard_junction_path(
    py: Python<'_>,
    parent_master: &Bound<'_, PyAny>,
    chain_codes: &Bound<'_, PyAny>,
) -> PyResult<Py<PyBytes>> {
    let parent_master = extract_bytes(py, parent_master)?;
    let parent_master: Zeroizing<[u8; MASTER_SEED_LEN]> = Zeroizing::new(
        <[u8; MASTER_SEED_LEN]>::try_from(&parent_master[..])
            .map_err(|_| to_py_err(AbiError::BadLength))?,
    );

    let mut codes = Vec::new();
    for (i, code) in chain_codes.try_iter()?.enumerate() {
        let code = extract_bytes(py, &code?)?;
        let code = <[u8; CHAIN_CODE_LEN]>::try_from(&code[..]).map_err(|_| {
            PyValueError::new_err(format!(
                "chain code at index {i} must be {CHAIN_CODE_LEN} bytes, got {}",
                code.len()
            ))
        })?;
        codes.push(code);
    }

    let mut out = [0u8; MASTER_SEED_LEN];
    let result = pqhybridsign_abi::derive_hard_junction_path(&parent_master, &codes, &mut out);
    let bytes = result.map(|()| PyBytes::new(py, &out).unbind());
    out.zeroize();
    bytes.map_err(to_py_err)
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(bip39_root_seed_from_mnemonic, m)?)?;
    m.add_function(wrap_pyfunction!(pq_seed, m)?)?;
    m.add_function(wrap_pyfunction!(ed25519_bip44_seed, m)?)?;
    m.add_function(wrap_pyfunction!(substrate_sr25519_seed, m)?)?;
    m.add_function(wrap_pyfunction!(substrate_ed25519_seed, m)?)?;
    m.add_function(wrap_pyfunction!(derive_hard_junction, m)?)?;
    m.add_function(wrap_pyfunction!(derive_hard_junction_path, m)?)?;
    Ok(())
}
