// SPDX-License-Identifier: AGPL-3.0-or-later
//! Erases the stack a secret-handling call used, before the call returns to
//! a binding.
//!
//! A value held in `Zeroizing` is wiped where it rests. The copies a move
//! leaves behind are not: a by-value return, a spilled register, or a
//! temporary inside a dependency all stay in dead stack frames, and no
//! source-level wipe in this workspace can reach them. [`StackWipe`]
//! overwrites the region those frames occupied.
//!
//! Each function of this crate that takes or produces a secret is a thin
//! wrapper: it passes its body to [`wiped`] and does nothing else. [`wiped`]
//! creates a guard, then runs the body through a function that is never
//! inlined, so every frame of the body, its own locals included, lies below
//! the frame that holds the guard. The guard is dropped on every path out,
//! an error return and an unwinding panic included. Its `Drop` calls
//! [`zeroize::zeroize_stack`], which is never inlined, owns a zeroed array
//! of the chosen size and forces the compiler to write it. That array lies
//! directly below the frame that holds the guard, which is where the frames
//! of the body were.
//!
//! The wrapper's own frame and the frames of its callers are not erased.
//! They hold the wrapper's arguments and its result, which are references,
//! lengths and error codes. No function of this crate takes or returns a
//! secret by value, and the two handle types keep their key behind a `Box`
//! for that reason.
//!
//! # Depths
//!
//! A wipe that reaches less deep than the call did leaves the deepest
//! frames as they were. A wipe that reaches much deeper needs stack the call
//! itself never needed. So the depth is set for each class of operation
//! from the deepest stack byte the operation wrote, measured in the release
//! C library on x86-64 by `crates/pqhybridsign-cffi/tests/c/residue.c`: the
//! measured figure plus one quarter, plus 4096 bytes, rounded up to a
//! multiple of 4096.
//!
//! The same byte counts are used on every target. Frames on a 32-bit target
//! and on `wasm32` are no larger than on x86-64, because pointers and
//! saved registers are smaller and `wasm32` keeps many locals outside
//! linear memory, so the counts err toward a deeper wipe there.
//!
//! `residue.c` fails when a call writes below the erased region, which is
//! what keeps these figures honest when the toolchain or a dependency
//! changes. Its failure message gives the depth the call reached.

use zeroize::zeroize_stack;

use crate::suite::Suite;

/// Seed derivation, every ED-SH and SR-SH operation, and VRF output
/// derivation outside the ML-DSA suites. Measured: 9296.
const SMALL: usize = 16 * 1024;
/// FN-DSA-512 key generation. Measured: 28136.
const FN_DSA_KEYGEN: usize = 40 * 1024;
/// ML-DSA-44 verification inside VRF output derivation. Measured: 97720.
const ML_DSA_VERIFY: usize = 124 * 1024;
/// ML-DSA-44 key generation, signing and VRF proving. Measured: 138944.
const ML_DSA: usize = 176 * 1024;
/// FN-DSA-512 signing and VRF proving. Measured: 180616.
const FN_DSA_SIGN: usize = 228 * 1024;

// The `wasm32` shadow stack is 1 MiB by default. The deepest wipe must leave
// most of it for the frames above the wipe.
const _: () = assert!(FN_DSA_SIGN <= 256 * 1024);
/// How much stack below its caller [`wiped`] erases.
#[derive(Clone, Copy)]
pub(crate) enum StackDepth {
    /// Seed derivation, and every ED-SH and SR-SH operation.
    Small,
    /// FN-DSA-512 key generation.
    FnDsaKeygen,
    /// ML-DSA-44 verification inside VRF output derivation.
    MlDsaVerify,
    /// ML-DSA-44 key generation, signing and VRF proving.
    MlDsa,
    /// FN-DSA-512 signing and VRF proving.
    FnDsaSign,
}

impl StackDepth {
    /// The depth for key generation under `suite`.
    pub(crate) fn keygen(suite: Suite) -> Self {
        match suite {
            Suite::EdMl44 | Suite::SrMl44 => Self::MlDsa,
            Suite::EdFn512 | Suite::SrFn512 => Self::FnDsaKeygen,
            Suite::EdSh | Suite::SrSh => Self::Small,
        }
    }

    /// The depth for signing and VRF proving under `suite`.
    pub(crate) fn signing(suite: Suite) -> Self {
        match suite {
            Suite::EdMl44 | Suite::SrMl44 => Self::MlDsa,
            Suite::EdFn512 | Suite::SrFn512 => Self::FnDsaSign,
            Suite::EdSh | Suite::SrSh => Self::Small,
        }
    }

    /// The depth for deriving VRF output bytes under `suite`, which verifies
    /// the proof first.
    pub(crate) fn vrf_output(suite: Suite) -> Self {
        match suite {
            Suite::EdMl44 | Suite::SrMl44 => Self::MlDsaVerify,
            Suite::EdFn512 | Suite::SrFn512 | Suite::EdSh | Suite::SrSh => Self::Small,
        }
    }
}

/// Run `body`, then erase `depth` bytes of the stack it ran on.
///
/// The erasure also runs when `body` returns an error or panics.
pub(crate) fn wiped<R>(depth: StackDepth, body: impl FnOnce() -> R) -> R {
    let _wipe = StackWipe(depth);
    below(body)
}

/// Calls `body` from a frame of its own. Without this the optimizer may
/// inline `body` into the frame that holds the guard, and the wipe starts
/// below that frame.
#[inline(never)]
fn below<R>(body: impl FnOnce() -> R) -> R {
    body()
}

/// Erases the dead stack below the frame that holds it, when dropped.
struct StackWipe(StackDepth);

impl Drop for StackWipe {
    fn drop(&mut self) {
        match self.0 {
            StackDepth::Small => zeroize_stack::<SMALL>(),
            StackDepth::FnDsaKeygen => zeroize_stack::<FN_DSA_KEYGEN>(),
            StackDepth::MlDsaVerify => zeroize_stack::<ML_DSA_VERIFY>(),
            StackDepth::MlDsa => zeroize_stack::<ML_DSA>(),
            StackDepth::FnDsaSign => zeroize_stack::<FN_DSA_SIGN>(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wiped_returns_what_the_body_returns() {
        assert_eq!(wiped(StackDepth::Small, || 7), 7);
        assert_eq!(
            wiped(StackDepth::FnDsaSign, || Err::<(), _>("refused")),
            Err("refused")
        );
    }

    /// The wipe runs in `Drop`, so a panic in the body unwinds through it.
    /// This cannot observe the erased bytes, which `residue.c` does. It
    /// shows the deepest wipe completes on that path and the panic still
    /// reaches the caller.
    #[test]
    fn a_panic_in_the_body_passes_through_the_wipe() {
        let caught = std::panic::catch_unwind(|| wiped(StackDepth::FnDsaSign, || panic!("boom")));
        assert!(caught.is_err());
    }
}
