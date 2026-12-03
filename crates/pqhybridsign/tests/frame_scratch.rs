// SPDX-License-Identifier: AGPL-3.0-or-later
//! Cross-build fixtures for the ordinary lattice signature frame buffer.
#![allow(clippy::unwrap_used)]
use pqhybridsign::{
    component::PublicKeyFromSecret,
    composite, composite_delta, composite_v2,
    error::{Error, Result},
    message::{m_prime_len_for, m_prime_v2_len_for},
    suite::{DeltaSuite, Suite},
    EdFn512, EdMl44, SrFn512, SrMl44,
};
use rand_core::OsRng;
use sha2::{Digest, Sha256};

const CTX: &[u8] = b"application";
const NONCE: &[u8] = b"frame fixture";

fn check_frames(
    overhead: usize,
    signature_len: usize,
    expected_digest: &str,
    sign: impl Fn(&[u8], &mut [u8], Option<&mut [u8]>) -> Result<usize>,
    sign_hedged: impl Fn(&[u8], &mut [u8], Option<&mut [u8]>) -> Result<usize>,
    verify: impl Fn(&[u8], &[u8], Option<&mut [u8]>) -> Result<bool>,
) {
    let mut digest = Sha256::new();
    for needed in [511, 512, 513, 2048] {
        let msg = vec![0x51; needed - overhead];
        let mut sig = vec![0; signature_len];
        let mut frame = vec![0xa5; needed + 1];
        let short = Err(Error::OutputBufferTooSmall {
            needed,
            actual: needed - 1,
        });
        assert_eq!(sign(&msg, &mut sig, Some(&mut frame[..needed - 1])), short);
        assert_eq!(
            sign_hedged(&msg, &mut sig, Some(&mut frame[..needed - 1])),
            short
        );
        assert!(frame.iter().all(|&b| b == 0xa5));

        let n = sign(&msg, &mut sig, Some(&mut frame[..needed])).unwrap();
        assert!(frame[..needed].iter().all(|&b| b == 0));
        let wire = &mut sig[..n];
        digest.update(&*wire);
        frame.fill(0xa5);
        assert_eq!(
            verify(&msg, wire, Some(&mut frame[..needed - 1])),
            Err(Error::OutputBufferTooSmall {
                needed,
                actual: needed - 1
            })
        );
        assert!(frame.iter().all(|&b| b == 0xa5));
        assert_eq!(verify(&msg, wire, Some(&mut frame)), Ok(true));
        assert!(frame[..needed].iter().all(|&b| b == 0));
        assert_eq!(frame[needed], 0xa5);
        assert_eq!(verify(&msg, &[], Some(&mut [])), Ok(false));

        if cfg!(feature = "alloc") || needed <= 512 {
            let mut automatic = vec![0; signature_len];
            let n = sign(&msg, &mut automatic, None).unwrap();
            assert_eq!(&automatic[..n], wire);
            assert_eq!(verify(&msg, wire, None), Ok(true));
        } else {
            assert_eq!(
                verify(&msg, wire, None),
                Err(Error::OutputBufferTooSmall {
                    needed,
                    actual: 512
                })
            );
        }
        wire[0] ^= 1;
        assert_eq!(verify(&msg, wire, Some(&mut frame)), Ok(false));

        let n = sign_hedged(&msg, &mut sig, Some(&mut frame)).unwrap();
        assert_eq!(verify(&msg, &sig[..n], Some(&mut frame)), Ok(true));
    }
    // Pin the same four deterministic wire signatures across feature builds.
    assert_eq!(hex::encode(digest.finalize()), expected_digest);
}

fn fixed<S: Suite>(v1: &str, v2: &str)
where
    S::Classical: PublicKeyFromSecret,
    S::Pq: PublicKeyFromSecret,
{
    let mut sk = vec![0; S::SECRET_KEY_LEN];
    let mut pk = vec![0; S::PUBLIC_KEY_LEN];
    composite::keypair_from_seed::<S>(&[37; 32], &mut sk, &mut pk).unwrap();
    let key = composite_v2::fixed_signing_key::<S>(&sk, &pk, &mut vec![0; pk.len()]).unwrap();
    check_frames(
        m_prime_len_for::<S::Classical>(S::LABEL, CTX, 0).unwrap(),
        S::SIGNATURE_LEN,
        v1,
        |msg, out, buf| {
            composite::sign_deterministic_with_scratch::<S>(&sk, msg, CTX, NONCE, out, buf)
                .map(|()| S::SIGNATURE_LEN)
        },
        |msg, out, buf| {
            composite::sign_with_scratch::<S>(&sk, msg, CTX, &mut OsRng, out, buf)
                .map(|()| S::SIGNATURE_LEN)
        },
        |msg, sig, buf| composite::verify_with_scratch::<S>(&pk, msg, CTX, sig, buf),
    );
    check_frames(
        m_prime_v2_len_for::<S::Classical>(S::LABEL, CTX, 0).unwrap(),
        S::SIGNATURE_LEN,
        v2,
        |msg, out, buf| {
            composite_v2::sign_fixed_with_scratch::<S>(&key, msg, CTX, NONCE, out, buf)
                .map(|()| S::SIGNATURE_LEN)
        },
        |msg, out, buf| {
            composite_v2::sign_fixed_hedged_with_scratch::<S>(&key, msg, CTX, &mut OsRng, out, buf)
                .map(|()| S::SIGNATURE_LEN)
        },
        |msg, sig, buf| composite_v2::verify_fixed_with_scratch::<S>(&pk, msg, CTX, sig, buf),
    );
}

fn delta<S: DeltaSuite>(v1: &str, v2: &str)
where
    S::Classical: PublicKeyFromSecret,
    S::Pq: PublicKeyFromSecret,
{
    let mut sk = vec![0; S::SECRET_KEY_LEN];
    let mut pk = vec![0; S::PUBLIC_KEY_LEN];
    composite_delta::keypair_from_seed::<S>(&[37; 32], &mut sk, &mut pk).unwrap();
    let key = composite_v2::delta_signing_key::<S>(&sk, &pk, &mut vec![0; pk.len()]).unwrap();
    check_frames(
        m_prime_len_for::<S::Classical>(S::LABEL, CTX, 0).unwrap(),
        S::MAX_SIGNATURE_LEN,
        v1,
        |msg, out, buf| {
            composite_delta::sign_deterministic_with_scratch::<S>(&sk, msg, CTX, NONCE, out, buf)
        },
        |msg, out, buf| {
            composite_delta::sign_with_scratch::<S>(&sk, msg, CTX, &mut OsRng, out, buf)
        },
        |msg, sig, buf| composite_delta::verify_with_scratch::<S>(&pk, msg, CTX, sig, buf),
    );
    check_frames(
        m_prime_v2_len_for::<S::Classical>(S::LABEL, CTX, 0).unwrap(),
        S::MAX_SIGNATURE_LEN,
        v2,
        |msg, out, buf| composite_v2::sign_delta_with_scratch::<S>(&key, msg, CTX, NONCE, out, buf),
        |msg, out, buf| {
            composite_v2::sign_delta_hedged_with_scratch::<S>(&key, msg, CTX, &mut OsRng, out, buf)
        },
        |msg, sig, buf| composite_v2::verify_delta_with_scratch::<S>(&pk, msg, CTX, sig, buf),
    );
}

#[test]
fn h1_frames() {
    fixed::<EdMl44>(
        "afb46f42a6d7ef643d6aae851ccfafe450c837d4b207e48fda97dd6bb0b69a01",
        "3651c2be312f111678392b19c875eb4b4a8f9a4dff1be3d4226a1d5cae4a95e7",
    );
}
#[test]
fn h2_frames() {
    delta::<EdFn512>(
        "967af8dbf03362d22601689dbaba06b316cbaf5bda2f604a8a8a593bf661b4bb",
        "cf40df587303dd921ffda050e562129101882728d3670e052e7004840a8330ab",
    );
}
#[test]
fn h3_frames() {
    fixed::<SrMl44>(
        "982caa9b82aa1e5691c2dccdd7538ded0184b26446455bb8856f57f14c007b42",
        "cda6ac3222db4fbbc1c7ef84f9213e845d53631cf1f76a1b9d3f98082bb0e472",
    );
}
#[test]
fn h4_frames() {
    delta::<SrFn512>(
        "779dd9dcd60230d6df0be158bb155f9acc66f0f5e53f435f9676e884f9bf0b43",
        "24eba058bab45461538013897ea2f316e17bfe447477048aad8391a18a0840bc",
    );
}
