// SPDX-License-Identifier: AGPL-3.0-or-later
//! Module-level functions for the four stateless suites.
//!
//! ED_SH and SR_SH are rejected here with `WrongEntryPointForSuiteError`, exactly
//! as `pqhybridsign_abi::stateless_suites` rejects them: see
//! [`crate::stateful`] for their entry points.

use pyo3::prelude::*;
use pyo3::types::PyBytes;
use rand_core::OsRng;
use zeroize::Zeroizing;

use crate::bytes_in::extract_bytes;
use crate::errors::to_py_err;
use crate::suite::PySuite;

/// Derive a keypair for `suite` from a 32-byte root seed.
///
/// Returns `(secret_key, public_key)` as `bytes`.
///
/// The returned secret key is a Python `bytes` object. A `bytes` object
/// cannot be zeroized, and this binding cannot reach into the interpreter
/// heap to wipe it. The function zeroizes its own Rust copies of the
/// seed and the secret key before they drop. Callers that need a secret
/// key that is wiped on drop should use
/// [`StatefulSecretKey`](crate::stateful::StatefulSecretKey) or the C ABI.
///
/// # Errors
///
/// `WrongEntryPointForSuiteError` for ED_SH or SR_SH: use
/// `keygen_stateful_from_seed` instead. `BadLengthError` if `seed` is not
/// 32 bytes.
#[pyfunction]
pub(crate) fn keygen_from_seed(
    py: Python<'_>,
    suite: PySuite,
    seed: &Bound<'_, PyAny>,
) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
    let suite: pqhybridsign_abi::Suite = suite.into();
    let seed = extract_bytes(py, seed)?;

    let mut sk = Zeroizing::new(vec![0u8; pqhybridsign_abi::secret_key_len(suite)]);
    let mut pk = vec![0u8; pqhybridsign_abi::public_key_len(suite)];
    pqhybridsign_abi::keygen_from_seed(suite, &seed, &mut sk, &mut pk).map_err(to_py_err)?;
    Ok((
        PyBytes::new(py, &sk).unbind(),
        PyBytes::new(py, &pk).unbind(),
    ))
}

/// Derive a keypair for `suite` from separately derived component seeds:
/// a 32-byte classical seed (`substrate_sr25519_seed`, `substrate_ed25519_seed` or
/// `ed25519_bip44_seed`) and a
/// 32-byte post-quantum seed (`pq_seed`). Returns `(secret_key,
/// public_key)`, with the caveat of `keygen_from_seed`.
///
/// # Errors
///
/// `WrongEntryPointForSuiteError` for ED_SH or SR_SH. `BadLengthError` if a
/// seed is not 32 bytes.
#[pyfunction]
pub(crate) fn keygen_from_component_seeds(
    py: Python<'_>,
    suite: PySuite,
    classical_seed: &Bound<'_, PyAny>,
    pq_seed: &Bound<'_, PyAny>,
) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
    let suite: pqhybridsign_abi::Suite = suite.into();
    let classical = extract_bytes(py, classical_seed)?;
    let pq = extract_bytes(py, pq_seed)?;

    let mut sk = Zeroizing::new(vec![0u8; pqhybridsign_abi::secret_key_len(suite)]);
    let mut pk = vec![0u8; pqhybridsign_abi::public_key_len(suite)];
    pqhybridsign_abi::keygen_from_component_seeds(suite, &classical, &pq, &mut sk, &mut pk)
        .map_err(to_py_err)?;
    Ok((
        PyBytes::new(py, &sk).unbind(),
        PyBytes::new(py, &pk).unbind(),
    ))
}

/// Hedged (randomized) signing for `suite`. Returns the signature as
/// `bytes`.
///
/// # Errors
///
/// `WrongEntryPointForSuiteError` for ED_SH or SR_SH: use the
/// [`StatefulSecretKey`](crate::stateful::StatefulSecretKey) methods
/// instead. `BadLengthError` if `sk` is not exactly `secret_key_len(suite)`
/// bytes.
#[pyfunction(signature = (suite, sk, msg, ctx, *, version="v1"))]
pub(crate) fn sign(
    py: Python<'_>,
    suite: PySuite,
    sk: &Bound<'_, PyAny>,
    msg: &Bound<'_, PyAny>,
    ctx: &Bound<'_, PyAny>,
    version: &str,
) -> PyResult<Py<PyBytes>> {
    let version = crate::signature_version(version)?;
    let suite: pqhybridsign_abi::Suite = suite.into();
    let sk = extract_bytes(py, sk)?;
    let msg = extract_bytes(py, msg)?;
    let ctx = extract_bytes(py, ctx)?;

    let mut sig = vec![0u8; pqhybridsign_abi::signature_len(suite)];
    let n = version
        .sign(suite, &sk, &msg, &ctx, &mut OsRng, &mut sig)
        .map_err(to_py_err)?;
    Ok(PyBytes::new(py, &sig[..n]).unbind())
}

/// Deterministic signing for `suite`. Returns the signature as `bytes`.
///
/// Not every suite's classical or post-quantum component honours `nonce`;
/// see `pqhybridsign::composite::sign_deterministic`.
///
/// # Errors
///
/// The same as [`sign`].
#[pyfunction(signature = (suite, sk, msg, ctx, nonce, *, version="v1"))]
pub(crate) fn sign_deterministic(
    py: Python<'_>,
    suite: PySuite,
    sk: &Bound<'_, PyAny>,
    msg: &Bound<'_, PyAny>,
    ctx: &Bound<'_, PyAny>,
    nonce: &Bound<'_, PyAny>,
    version: &str,
) -> PyResult<Py<PyBytes>> {
    let version = crate::signature_version(version)?;
    let suite: pqhybridsign_abi::Suite = suite.into();
    let sk = extract_bytes(py, sk)?;
    let msg = extract_bytes(py, msg)?;
    let ctx = extract_bytes(py, ctx)?;
    let nonce = extract_bytes(py, nonce)?;

    let mut sig = vec![0u8; pqhybridsign_abi::signature_len(suite)];
    let n = version
        .sign_deterministic(suite, &sk, &msg, &ctx, &nonce, &mut sig)
        .map_err(to_py_err)?;
    Ok(PyBytes::new(py, &sig[..n]).unbind())
}

/// Verify `sig` over `msg` under `ctx` for `suite`, against `pk`.
///
/// Covers all six suites. For ED_SH and SR_SH this accepts only a signature
/// produced by `sign_stateful`, the same behaviour `verify_stateful` gives
/// directly: specification section 20.2 reserves the primary stateless
/// path for rotation and recovery, and an ordinary application message must
/// not verify through it. Call `verify_stateless` for a message
/// deliberately signed on that path.
///
/// Returns `False`, never raises, for a malformed `pk` or `sig`: see
/// `pqhybridsign_abi::verify` for why a verify failure is never
/// distinguished by cause.
#[pyfunction(signature = (suite, pk, msg, ctx, sig, *, version="v1"))]
pub(crate) fn verify(
    py: Python<'_>,
    suite: PySuite,
    pk: &Bound<'_, PyAny>,
    msg: &Bound<'_, PyAny>,
    ctx: &Bound<'_, PyAny>,
    sig: &Bound<'_, PyAny>,
    version: &str,
) -> PyResult<bool> {
    let version = crate::signature_version(version)?;
    let suite: pqhybridsign_abi::Suite = suite.into();
    let pk = extract_bytes(py, pk)?;
    let msg = extract_bytes(py, msg)?;
    let ctx = extract_bytes(py, ctx)?;
    let sig = extract_bytes(py, sig)?;
    Ok(version.verify(suite, &pk, &msg, &ctx, &sig))
}

/// The SHRINCS profile this build links against, for example
/// `"shrincs-256s"`.
///
/// A key, signature or verify key produced by a build against one profile
/// is not interchangeable with one from a build against another. Compare
/// this string between the two sides of an integration before trusting
/// anything on the wire.
#[pyfunction]
pub(crate) fn profile_name() -> &'static str {
    pqhybridsign_abi::profile_name()
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(keygen_from_seed, m)?)?;
    m.add_function(wrap_pyfunction!(keygen_from_component_seeds, m)?)?;
    m.add_function(wrap_pyfunction!(sign, m)?)?;
    m.add_function(wrap_pyfunction!(sign_deterministic, m)?)?;
    m.add_function(wrap_pyfunction!(verify, m)?)?;
    m.add_function(wrap_pyfunction!(profile_name, m)?)?;
    Ok(())
}
