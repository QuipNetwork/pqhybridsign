// SPDX-License-Identifier: AGPL-3.0-or-later
//! `M'` in storage the caller provides, at lengths on both sides of the
//! 512-byte buffer the library keeps on the stack.
//!
//! Every assertion on storage from the caller holds with and without the
//! `alloc` feature, so a build without an allocator and a build with one agree
//! on each signature here.
//! The pinned digests make the signature bytes of the two builds comparable.
#![allow(clippy::unwrap_used)]

use pqhybridsign::{
    composite, composite_delta,
    error::{Error, Result},
    message::m_prime_len,
    suite::{DeltaSuite, Suite},
    EdFn512, EdMl44, SrFn512, SrMl44,
};
use rand_core::OsRng;
use sha2::{Digest, Sha256};

const CTX: &[u8] = b"application";
const NONCE: &[u8] = b"frame fixture";

/// The stack buffer the library uses when the caller provides no storage.
const BUILT_IN: usize = 512;

/// Complete lengths of `M'`: one byte under the built-in buffer, exactly it,
/// one byte over it, and far over it.
const FRAME_LENS: [usize; 4] = [511, 512, 513, 2048];

/// Run one suite through every length in [`FRAME_LENS`].
///
/// `sign`, `sign_hedged` and `verify` take the message, the signature and
/// the storage for `M'`. `header` is the length of `M'` for an empty message.
fn check_frames(
    header: usize,
    signature_len: usize,
    expected_digest: &str,
    sign: impl Fn(&[u8], &mut [u8], Option<&mut [u8]>) -> Result<usize>,
    sign_hedged: impl Fn(&[u8], &mut [u8], Option<&mut [u8]>) -> Result<usize>,
    verify: impl Fn(&[u8], &[u8], Option<&mut [u8]>) -> Result<bool>,
    verify_ctx: impl Fn(&[u8], &[u8], &[u8], Option<&mut [u8]>) -> Result<bool>,
) {
    let mut digest = Sha256::new();
    for needed in FRAME_LENS {
        let msg = vec![0x51; needed - header];
        let one_short = Error::OutputBufferTooSmall {
            needed,
            actual: needed - 1,
        };
        // One byte longer than `M'`, so a write or a wipe past it shows.
        let mut storage = vec![0xa5; needed + 1];
        let mut sig = vec![0xff; signature_len];

        // Storage one byte short is refused with the exact lengths, is left
        // alone, and leaves no signature bytes behind.
        let refused = sign(&msg, &mut sig, Some(&mut storage[..needed - 1]));
        assert_eq!(refused, Err(one_short));
        assert!(sig.iter().all(|&b| b == 0));
        sig.fill(0xff);
        let refused = sign_hedged(&msg, &mut sig, Some(&mut storage[..needed - 1]));
        assert_eq!(refused, Err(one_short));
        assert!(sig.iter().all(|&b| b == 0));
        assert!(storage.iter().all(|&b| b == 0xa5));

        // Exact storage signs, and the bytes that held `M'` are wiped.
        let n = sign(&msg, &mut sig, Some(&mut storage[..needed])).unwrap();
        assert!(storage[..needed].iter().all(|&b| b == 0));
        let wire = &mut sig[..n];
        digest.update(&*wire);

        // Short storage is an error and not a rejection. Enough storage
        // accepts the same signature.
        storage.fill(0xa5);
        let undecided = verify(&msg, wire, Some(&mut storage[..needed - 1]));
        assert_eq!(undecided, Err(one_short));
        assert!(storage.iter().all(|&b| b == 0xa5));
        assert_eq!(verify(&msg, wire, Some(&mut storage)), Ok(true));
        assert!(storage[..needed].iter().all(|&b| b == 0));
        assert_eq!(storage[needed], 0xa5);
        // A malformed signature is rejected before the storage is looked at.
        assert_eq!(verify(&msg, &[], Some(&mut [])), Ok(false));
        assert_eq!(verify_ctx(&msg, &[0; 256], wire, Some(&mut [])), Ok(false));

        // No storage from the caller: the built-in buffer, or the heap.
        let mut unaided = vec![0; signature_len];
        if cfg!(feature = "alloc") || needed <= BUILT_IN {
            let n = sign(&msg, &mut unaided, None).unwrap();
            assert_eq!(&unaided[..n], wire);
            assert_eq!(verify(&msg, wire, None), Ok(true));
        } else {
            let too_long = Error::OutputBufferTooSmall {
                needed,
                actual: BUILT_IN,
            };
            assert_eq!(sign(&msg, &mut unaided, None), Err(too_long));
            assert_eq!(verify(&msg, wire, None), Err(too_long));
        }

        // A modified signature is rejected with enough storage.
        wire[0] ^= 1;
        assert_eq!(verify(&msg, wire, Some(&mut storage)), Ok(false));

        let n = sign_hedged(&msg, &mut sig, Some(&mut storage)).unwrap();
        assert_eq!(verify(&msg, &sig[..n], Some(&mut storage)), Ok(true));
    }
    // One digest over the four deterministic signatures of the suite.
    assert_eq!(hex::encode(digest.finalize()), expected_digest);
}

fn fixed<S: Suite>(expected_digest: &str) {
    let mut sk = vec![0; S::SECRET_KEY_LEN];
    let mut pk = vec![0; S::PUBLIC_KEY_LEN];
    composite::keypair_from_seed::<S>(&[37; 32], &mut sk, &mut pk).unwrap();
    let key = composite::signing_key::<S>(&sk, &pk, &mut vec![0; pk.len()]).unwrap();
    check_frames(
        m_prime_len(S::LABEL, CTX, &[]).unwrap(),
        S::SIGNATURE_LEN,
        expected_digest,
        |msg, out, storage| {
            composite::sign_deterministic_with_scratch::<S>(&key, msg, CTX, NONCE, out, storage)
                .map(|()| S::SIGNATURE_LEN)
        },
        |msg, out, storage| {
            composite::sign_with_scratch::<S>(&key, msg, CTX, &mut OsRng, out, storage)
                .map(|()| S::SIGNATURE_LEN)
        },
        |msg, sig, storage| composite::verify_with_scratch::<S>(&pk, msg, CTX, sig, storage),
        |msg, ctx, sig, storage| composite::verify_with_scratch::<S>(&pk, msg, ctx, sig, storage),
    );
}

fn delta<S: DeltaSuite>(expected_digest: &str) {
    let mut sk = vec![0; S::SECRET_KEY_LEN];
    let mut pk = vec![0; S::PUBLIC_KEY_LEN];
    composite_delta::keypair_from_seed::<S>(&[37; 32], &mut sk, &mut pk).unwrap();
    let key = composite_delta::signing_key::<S>(&sk, &pk, &mut vec![0; pk.len()]).unwrap();
    check_frames(
        m_prime_len(S::LABEL, CTX, &[]).unwrap(),
        S::MAX_SIGNATURE_LEN,
        expected_digest,
        |msg, out, storage| {
            composite_delta::sign_deterministic_with_scratch::<S>(
                &key, msg, CTX, NONCE, out, storage,
            )
        },
        |msg, out, storage| {
            composite_delta::sign_with_scratch::<S>(&key, msg, CTX, &mut OsRng, out, storage)
        },
        |msg, sig, storage| composite_delta::verify_with_scratch::<S>(&pk, msg, CTX, sig, storage),
        |msg, ctx, sig, storage| {
            composite_delta::verify_with_scratch::<S>(&pk, msg, ctx, sig, storage)
        },
    );
}

/// Four suites by four lengths of `M'`.
#[test]
fn caller_storage_holds_every_frame_length() {
    fixed::<EdMl44>("3651c2be312f111678392b19c875eb4b4a8f9a4dff1be3d4226a1d5cae4a95e7");
    delta::<EdFn512>("cf40df587303dd921ffda050e562129101882728d3670e052e7004840a8330ab");
    fixed::<SrMl44>("cda6ac3222db4fbbc1c7ef84f9213e845d53631cf1f76a1b9d3f98082bb0e472");
    delta::<SrFn512>("24eba058bab45461538013897ea2f316e17bfe447477048aad8391a18a0840bc");
}
