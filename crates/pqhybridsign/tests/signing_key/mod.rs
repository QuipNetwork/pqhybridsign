// SPDX-License-Identifier: AGPL-3.0-or-later
//! Build a [`SigningKey`] from a bare composite secret key.
//!
//! Signing takes a key checked against its own public key. Tests that start
//! from a secret key derive that public key here.

// Each test binary uses one or both helpers.
#![cfg_attr(test, allow(dead_code))]

use pqhybridsign::{
    composite::{self, SigningKey},
    composite_delta,
    suite::{DeltaSuite, Suite},
};

/// `sk` as a signing key for a fixed-length suite.
pub(crate) fn fixed<S: Suite>(sk: &[u8]) -> SigningKey<'_, S> {
    let mut scratch = vec![0; S::PUBLIC_KEY_LEN];
    composite::signing_key_from_secret::<S>(sk, &mut scratch).expect("signing key")
}

/// `sk` as a signing key for a delta-length suite.
pub(crate) fn delta<S: DeltaSuite>(sk: &[u8]) -> SigningKey<'_, S> {
    let mut scratch = vec![0; S::PUBLIC_KEY_LEN];
    composite_delta::signing_key_from_secret::<S>(sk, &mut scratch).expect("signing key")
}
