// SPDX-License-Identifier: AGPL-3.0-or-later
//! `composite` and `composite_delta` with a boolean `verify` in every
//! feature set.
//!
//! The library's boolean verifiers need `alloc`. The tests that use them
//! frame short messages, and they also run without an allocator, where the
//! verifier is `verify_with_scratch`. Without `alloc` this module supplies
//! the boolean from that function and the built-in buffer, so one test body
//! covers both builds. A frame the buffer cannot hold panics here and is not
//! reported as a rejection.

// Each test binary uses one or both modules, and a part of their items.
#![cfg_attr(test, allow(dead_code, unused_imports, clippy::expect_used))]

pub(crate) mod composite {
    pub(crate) use pqhybridsign::composite::*;

    #[cfg(not(feature = "alloc"))]
    pub(crate) fn verify<S: pqhybridsign::suite::Suite>(
        pk: &[u8],
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8],
    ) -> bool {
        verify_with_scratch::<S>(pk, msg, ctx, sig, None).expect("M' fits the built-in buffer")
    }
}

pub(crate) mod composite_delta {
    pub(crate) use pqhybridsign::composite_delta::*;

    #[cfg(not(feature = "alloc"))]
    pub(crate) fn verify<S: pqhybridsign::suite::DeltaSuite>(
        pk: &[u8],
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8],
    ) -> bool {
        verify_with_scratch::<S>(pk, msg, ctx, sig, None).expect("M' fits the built-in buffer")
    }
}
