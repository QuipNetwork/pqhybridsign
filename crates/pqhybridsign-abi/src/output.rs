// SPDX-License-Identifier: AGPL-3.0-or-later
//! The one rule every signing, proving and output-derivation function here
//! keeps about its output buffer.

use crate::AbiError;

/// Run `write` on `out`, and zero all of `out` unless `write` succeeds.
///
/// After any error from a signing, proving or VRF output-derivation call,
/// the caller's output buffer holds zeros. The core library keeps that rule
/// for the errors it raises itself. This crate raises more before the core
/// is reached -- a suite on the wrong entry point, a key that does not
/// import, a refused leaf or budget unit -- and each of those would leave
/// whatever an earlier call wrote. A binding that reuses one buffer would then hand an old
/// signature back behind an error.
///
/// The clear runs from a drop guard, so a panic that unwinds out of `write`
/// takes the same path as an error.
pub(crate) fn zeroed_on_error<T>(
    out: &mut [u8],
    write: impl FnOnce(&mut [u8]) -> Result<T, AbiError>,
) -> Result<T, AbiError> {
    struct Guard<'a> {
        out: &'a mut [u8],
        armed: bool,
    }
    impl Drop for Guard<'_> {
        fn drop(&mut self) {
            if self.armed {
                self.out.fill(0);
            }
        }
    }
    let mut guard = Guard { out, armed: true };
    let result = write(guard.out);
    guard.armed = result.is_err();
    result
}
