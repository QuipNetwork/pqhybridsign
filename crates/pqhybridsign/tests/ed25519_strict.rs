// SPDX-License-Identifier: AGPL-3.0-or-later
//! ed25519 strict RFC 8032 checks. Need std (curve25519-dalek, getrandom, alloc).
#![cfg(feature = "std")]
// Integration test binary: `cfg(test)` is always true here. `unwrap`/
// `expect`/`panic` are the normal way a test fails; the `hybrid_suite!`
// family of macros generates undocumented, unconditionally `pub` fixture
// structs, which is fine for a binary with no public API of its own.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        missing_docs,
        unreachable_pub
    )
)]
//! Strict RFC 8032 ed25519 verification tests, checked independently of
//! `ed25519-zebra`.
//!
//! This crate's ed25519 component both signs and verifies per strict
//! RFC 8032:
//!
//! * `mod own_outputs`: this crate's own signing procedure produces canonical,
//!   non-small-order points and satisfies the cofactorless verification
//!   equation `[s]B = R + [k]A`.
//! * Negative verification tests: `Ed25519::verify` and `composite::verify`
//!   must reject small-order public keys and commitments, non-canonical
//!   `A`/`R` encodings (`y >= p` or `x = 0` with sign bit set), and
//!   mixed-order signatures that satisfy only the cofactored ZIP-215 equation.

#[path = "support/mod.rs"]
mod support;

use curve25519_dalek::constants::EIGHT_TORSION;
use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use pqhybridsign::classical::Ed25519;
use pqhybridsign::EdMl44;
use pqhybridsign::{component::ClassicalScheme, composite, suite::Suite};
use support::{strict, weak_classical_forgery};

const LABEL: &[u8] = b"hybrid-ed25519-mldsa44-v1\0";

fn keypair(seed: u8) -> ([u8; 64], [u8; 32]) {
    let (mut sk, mut pk) = ([0u8; 64], [0u8; 32]);
    Ed25519::derive(&[seed; 32], &mut sk, &mut pk).expect("derive");
    (sk, pk)
}

/// Hard-failing tests: this crate's own ed25519 output must stay valid under
/// both ZIP-215 and strict RFC 8032, for every seed and message tried.
mod own_outputs {
    use super::*;

    #[test]
    fn our_signatures_are_strict_rfc8032_valid() {
        for seed in 0u8..8 {
            let (sk, pk) = keypair(seed);
            let mut sig = [0u8; 64];
            Ed25519::sign_deterministic(&sk, b"strict rfc8032 check", b"nonce", LABEL, &mut sig)
                .expect("sign");

            assert!(
                bool::from(Ed25519::verify(&pk, b"strict rfc8032 check", LABEL, &sig)),
                "seed {seed}: ed25519-zebra (ZIP-215) must accept our own output",
            );

            let outcome = strict::check(&pk, b"strict rfc8032 check", &sig);
            assert!(
                outcome.strict_accepts(),
                "seed {seed}: our own signature must also be strict-RFC-8032-valid: {outcome:?}",
            );
        }
    }

    #[test]
    fn our_public_keys_are_canonical_and_not_small_order() {
        for seed in 0u8..8 {
            let (_, pk) = keypair(seed);
            assert!(
                strict::is_canonical_y(&pk),
                "seed {seed}: derived public key must be canonically encoded",
            );
            let point = CompressedEdwardsY(pk)
                .decompress()
                .expect("derived public key must decode");
            assert!(
                !point.is_small_order(),
                "seed {seed}: derived public key must not be small-order",
            );
        }
    }

    /// The checked-in golden vectors are this crate's own pinned output, so
    /// they belong to the hard-failing class: a golden ed25519 half that
    /// stops satisfying the strict equation means the signing path
    /// regressed, not that some third-party verifier changed its mind.
    ///
    /// Covers EdMl44 and EdFn512, the two ed25519-based suites. The ed25519
    /// component signs `M'`, which the composite layer builds, so the
    /// strict check runs against `M'` and not against the bare message.
    #[test]
    fn golden_vector_ed25519_halves_are_strict_valid() {
        use pqhybridsign::EdFn512;
        use pqhybridsign::{message, suite::DeltaSuite};

        #[derive(serde::Deserialize)]
        struct Vector {
            ctx_hex: String,
            msg_hex: String,
            public_key_hex: String,
            signature_hex: String,
        }

        fn check(label: &[u8], json: &str, case: &str) {
            let v: Vector = serde_json::from_str(json).expect("golden vector must parse");
            let pk = hex::decode(&v.public_key_hex).expect("pk hex");
            let sig = hex::decode(&v.signature_hex).expect("sig hex");
            let ctx = hex::decode(&v.ctx_hex).expect("ctx hex");
            let msg = hex::decode(&v.msg_hex).expect("msg hex");
            let m_prime = message::m_prime(label, &ctx, &msg).expect("M'");

            // Classical-first serialization: the ed25519 half is the leading
            // 32 bytes of the composite public key and the leading 64 of the
            // composite signature.
            let a: [u8; 32] = pk[..32].try_into().expect("32-byte classical public key");
            let s: [u8; 64] = sig[..64].try_into().expect("64-byte classical signature");

            let outcome = strict::check(&a, &m_prime, &s);
            assert!(
                outcome.strict_accepts(),
                "{case}: pinned golden ed25519 half must be strict-RFC-8032-valid: {outcome:?}",
            );
        }

        check(
            EdMl44::LABEL,
            include_str!("vectors/h1.json"),
            "EdMl44 golden",
        );
        check(
            EdFn512::LABEL,
            include_str!("vectors/h2.json"),
            "EdFn512 golden",
        );
    }
}

#[derive(serde::Deserialize)]
struct NegativeVector {
    description: String,
    public_key_hex: String,
    msg_hex: String,
    signature_hex: String,
}

fn parse_vector(v: &NegativeVector) -> ([u8; 32], Vec<u8>, [u8; 64]) {
    let pk: [u8; 32] = hex::decode(&v.public_key_hex)
        .expect("pk hex")
        .try_into()
        .expect("32 bytes");
    let msg = hex::decode(&v.msg_hex).expect("msg hex");
    let sig: [u8; 64] = hex::decode(&v.signature_hex)
        .expect("sig hex")
        .try_into()
        .expect("64 bytes");
    (pk, msg, sig)
}

/// `Ed25519::verify` must reject every pinned ZIP-215-only vector (small-order
/// public key / commitment that satisfies only the cofactored equation).
#[test]
fn zip215_negative_vectors_are_rejected_by_strict_verifier() {
    let vectors: Vec<NegativeVector> =
        serde_json::from_str(include_str!("vectors/ed25519_zip215_negative.json"))
            .expect("vectors must parse as JSON");
    assert_eq!(
        vectors.len(),
        3,
        "expected exactly 3 pinned ZIP-215/strict-RFC-8032 divergence vectors"
    );

    for v in &vectors {
        let (pk, msg, sig) = parse_vector(v);
        let outcome = strict::check(&pk, &msg, &sig);
        assert!(
            !outcome.strict_accepts(),
            "{}: expected strict oracle to reject",
            v.description
        );
        assert!(
            !bool::from(Ed25519::verify(&pk, &msg, LABEL, &sig)),
            "{}: Ed25519::verify must reject ZIP-215-only vector",
            v.description
        );
    }
}

/// `Ed25519::verify` must reject every small-order public key (all 8 torsion
/// elements) and non-canonical `A` and `R` encodings (RFC 8032 section 5.1.3).
#[test]
fn non_canonical_public_key_and_commitment_encodings_are_rejected() {
    // Every 8-torsion public key paired with R = identity and s = 0 must fail.
    for torsion in EIGHT_TORSION {
        let pk = torsion.compress().to_bytes();
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(CompressedEdwardsY::identity().as_bytes());
        assert!(
            !bool::from(Ed25519::verify(&pk, b"torsion", LABEL, &sig)),
            "small-order public key must be rejected"
        );
    }

    // Non-canonical y = p + 1 = 2^255 - 18 (all 0xff except byte 0 = 0xee and
    // top bit of byte 31 cleared), which reduces to y = 1 (the identity point)
    // in ZIP-215 decoders.
    let mut non_canonical_identity = [0xffu8; 32];
    non_canonical_identity[0] = 0xee;
    non_canonical_identity[31] = 0x7f;

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&non_canonical_identity);
    assert!(
        !bool::from(Ed25519::verify(
            &non_canonical_identity,
            b"non-canonical",
            LABEL,
            &sig
        )),
        "non-canonical y >= p encoding must be rejected"
    );

    // Non-canonical sign bit for x = 0, y = -1 (order-2 point): y = p - 1 =
    // 2^255 - 20 (0xec, 0xff..0xff, 0x7f) with sign bit set (0xff).
    let mut x_zero_neg_sign = [0xffu8; 32];
    x_zero_neg_sign[0] = 0xec;
    assert!(
        !bool::from(Ed25519::verify(&x_zero_neg_sign, b"msg", LABEL, &sig)),
        "non-canonical x=0 with sign bit set must be rejected"
    );

    // Non-canonical R (y >= p) with a valid prime-order public key and s = 0.
    let (_, valid_pk) = keypair(9);
    assert!(
        !bool::from(Ed25519::verify(&valid_pk, b"msg", LABEL, &sig)),
        "non-canonical R encoding must be rejected"
    );
}

/// `Ed25519::verify` must reject a signature that satisfies the cofactored
/// equation `[8][s]B == [8]R + [8][k]A` with a non-small-order mixed-order `A`
/// and non-small-order `R`, where the cofactorless equation `[s]B == R + [k]A`
/// fails.
#[test]
fn cofactored_only_mixed_order_signature_is_rejected() {
    use sha2::{Digest, Sha512};

    let (sk, pk) = keypair(42);
    let a_prime = CompressedEdwardsY(pk).decompress().expect("valid pk");
    // Add an order-8 torsion element to A so A_mixed is NOT small-order, yet
    // [8]A_mixed == [8]A_prime.
    let torsion = EIGHT_TORSION[1];
    assert!(torsion.is_small_order());
    let a_mixed = a_prime + torsion;
    assert!(!a_mixed.is_small_order());
    let a_mixed_bytes = a_mixed.compress().to_bytes();

    // Derive the secret scalar `a` from sk[..32] per RFC 8032 section 5.1.5.
    let h_sk = Sha512::digest(&sk[..32]);
    let mut scalar_bytes = [0u8; 32];
    scalar_bytes.copy_from_slice(&h_sk[..32]);
    let a_scalar =
        Scalar::from_bytes_mod_order(curve25519_dalek::scalar::clamp_integer(scalar_bytes));

    // Choose a prime-order nonce R = [r]B (not small-order) and compute k =
    // H(R || A_mixed || msg), then s = r + k * a mod L.
    // Then [s]B - [k]A_mixed = R - [k]torsion.
    // For the cofactored equation: [8]([s]B - [k]A_mixed) = [8]R (PASSES!).
    // Whenever k % 8 != 0, [k]torsion != O so [s]B != R + [k]A_mixed (FAILS!).
    let r = Scalar::from(12345u64);
    let r_point = curve25519_dalek::constants::ED25519_BASEPOINT_POINT * r;
    assert!(!r_point.is_small_order());
    let r_bytes = r_point.compress().to_bytes();

    // Find a message where k * torsion != identity.
    let mut tested = false;
    for counter in 0u8..=255 {
        let msg = [b'm', counter];
        let mut h = Sha512::new();
        h.update(r_bytes);
        h.update(a_mixed_bytes);
        h.update(msg);
        let k = Scalar::from_hash(h);
        if (torsion * k) != curve25519_dalek::edwards::EdwardsPoint::identity() {
            let s = r + k * a_scalar;
            let mut sig = [0u8; 64];
            sig[..32].copy_from_slice(&r_bytes);
            sig[32..].copy_from_slice(s.as_bytes());

            let outcome = strict::check(&a_mixed_bytes, &msg, &sig);
            assert!(outcome.canonical, "A_mixed and R must be canonical");
            assert!(!outcome.small_order, "neither A_mixed nor R is small-order");
            assert!(
                outcome.cofactored_holds,
                "cofactored ZIP-215 equation must hold for this test vector"
            );
            assert!(
                !outcome.cofactorless_holds,
                "cofactorless RFC 8032 equation must fail for this test vector"
            );
            assert!(
                !bool::from(Ed25519::verify(&a_mixed_bytes, &msg, LABEL, &sig)),
                "Ed25519::verify must reject cofactored-only mixed-order signature"
            );
            tested = true;
            break;
        }
    }
    assert!(tested, "must find a message with k * torsion != identity");
}

/// Composite EdMl44 verification must reject a weak classical forgery spliced
/// with an honest ML-DSA-44 half.
#[test]
fn a_low_order_ed25519_half_is_rejected_in_ed_ml44_verification() {
    let master = [0x7bu8; 32];
    let mut sk = vec![0u8; EdMl44::SECRET_KEY_LEN];
    let mut pk = vec![0u8; EdMl44::PUBLIC_KEY_LEN];
    composite::keypair_from_seed::<EdMl44>(&master, &mut sk, &mut pk).expect("keygen");

    let msg = b"EdMl44 composite strict RFC 8032 check";
    let ctx = b"";
    let mut sig = vec![0u8; EdMl44::SIGNATURE_LEN];
    composite::sign_deterministic::<EdMl44>(&sk, msg, ctx, b"nonce", &mut sig).expect("sign");

    let (weak_pk, weak_sig) = weak_classical_forgery();
    let c_pk_len = <<EdMl44 as Suite>::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
    let split = EdMl44::SPLIT;
    pk[..c_pk_len].copy_from_slice(&weak_pk);
    sig[..split].copy_from_slice(&weak_sig);

    assert!(
        !composite::verify::<EdMl44>(&pk, msg, ctx, &sig),
        "EdMl44 composite verification must reject a small-order Ed25519 half"
    );
}
