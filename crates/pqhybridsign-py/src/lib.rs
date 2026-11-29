// SPDX-License-Identifier: AGPL-3.0-or-later
// The only `unsafe` reachable from this crate is what pyo3's
// `#[pymodule]`/`#[pyclass]`/`#[pyfunction]` macros generate to satisfy the
// CPython C API. Nothing in this crate's own source writes `unsafe`.
#![allow(unsafe_code)]
//! Python bindings for `pqhybridsign`, over `pqhybridsign-abi`'s
//! type-erased dispatch layer.
//!
//! No function in this crate can panic across the Python/Rust boundary: an
//! `AbiError` becomes a Python exception (see the `errors` module) rather
//! than an `unwrap`, and every buffer this crate hands the ABI layer is
//! sized from
//! `pqhybridsign_abi::secret_key_len`/`public_key_len`/`signature_len`
//! rather than trusted from a caller. The only `unsafe` code reachable from
//! this crate is what pyo3's `#[pymodule]`/`#[pyclass]`/`#[pyfunction]`
//! macros generate to satisfy the CPython C API; nothing in this crate's
//! own source writes `unsafe`.
//!
//! The four stateless suites are ordinary `bytes` in, `bytes` out: see the
//! `stateless` module. ED_SH and SR_SH spend a one-time post-quantum leaf
//! per signature, so their secret key is `stateful::StatefulSecretKey`, a
//! type that refuses to be copied, deep-copied or pickled -- see that
//! module's documentation for why a `bytes` secret key is not safe for
//! those two suites.

fn signature_version(name: &str) -> PyResult<pqhybridsign_abi::SignatureVersion> {
    pqhybridsign_abi::SignatureVersion::from_name(name)
        .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("version must be 'v1' or 'v2'"))
}

mod bytes_in;
mod errors;
mod seed;
mod stateful;
mod stateless;
mod suite;
mod vrf;

use pyo3::prelude::*;

/// The `_pqhybridsign` native extension module. The `pqhybridsign` Python
/// package (see `python/pqhybridsign/__init__.py`) re-exports this
/// module's contents under a stable, documented name.
#[pymodule]
fn _pqhybridsign(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<suite::PySuite>()?;
    errors::register(py, m)?;
    stateless::register(m)?;
    stateful::register(m)?;
    seed::register(m)?;
    vrf::register(m)?;
    Ok(())
}
