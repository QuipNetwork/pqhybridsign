// SPDX-License-Identifier: AGPL-3.0-or-later
//! Ed25519 weak-key rejection, and strict RFC 8032 checks on this crate's
//! own output. Need std (curve25519-dalek, getrandom, alloc).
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
//! * Negative verification tests: `Ed25519::verify`, `Ed25519::public_key_is_valid`,
//!   and `composite::verify` must reject small-order public keys and commitments,
//!   non-canonical `A`/`R` encodings (`y >= p` or `x = 0` with sign bit set), and
//!   mixed-order signatures that satisfy only the cofactored ZIP-215 equation.

#[path = "support/mod.rs"]
mod support;

use curve25519_dalek::constants::EIGHT_TORSION;
use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use pqhybridsign::classical::Ed25519;
use pqhybridsign::EdMl44;
use pqhybridsign::{
    component::{ClassicalScheme, PqScheme},
    composite,
    suite::Suite,
};
use support::{strict, weak_public_keys};

const LABEL: &[u8] = b"hybrid-ed25519-mldsa44-v1\0";

fn keypair(seed: u8) -> ([u8; 64], [u8; 32]) {
    let (mut sk, mut pk) = ([0u8; 64], [0u8; 32]);
    Ed25519::derive(&[seed; 32], &mut sk, &mut pk).expect("derive");
    (sk, pk)
}

/// This crate's own ed25519 output must stay valid under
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
    /// a golden ed25519 half that stops satisfying the strict equation means
    /// the signing path regressed.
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
            let commitment = message::public_key_commitment(label, &pk);
            let m_prime = message::m_prime(label, &commitment, &ctx, &msg).expect("M'");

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
fn pinned_weak_key_vectors_are_rejected() {
    let vectors: Vec<NegativeVector> =
        serde_json::from_str(include_str!("vectors/ed25519_zip215_negative.json")).unwrap();
    assert_eq!(vectors.len(), 3);
    for vector in vectors {
        let (pk, msg, sig) = parse_vector(&vector);
        // Control: ed25519-zebra alone accepts this forgery, so only the key
        // policy rejects it.
        assert!(ed25519_zebra::VerificationKey::try_from(pk)
            .unwrap()
            .verify(&sig.into(), &msg)
            .is_ok());
        assert!(!Ed25519::public_key_is_valid(&pk), "{}", vector.description);
        assert!(!bool::from(Ed25519::verify(&pk, &msg, LABEL, &sig)));
    }
}

#[test]
fn all_small_order_keys_and_aliases_are_rejected() {
    let mut sig = [0u8; 64];
    sig[0] = 1; // R = identity, s = 0.
                // The forgery holds for any message, so the keys share three messages
                // between them rather than each key repeating all three.
    let messages = [b"first".as_slice(), b"second".as_slice(), b""];
    for (i, pk) in weak_public_keys().into_iter().enumerate() {
        assert!(CompressedEdwardsY(pk)
            .decompress()
            .unwrap()
            .is_small_order());
        assert!(!Ed25519::public_key_is_valid(&pk));
        let msg = messages[i % messages.len()];
        assert!(ed25519_zebra::VerificationKey::try_from(pk)
            .unwrap()
            .verify(&sig.into(), msg)
            .is_ok());
        assert!(!bool::from(Ed25519::verify(&pk, msg, LABEL, &sig)));
    }
}

#[test]
fn malformed_keys_and_signatures_are_rejected() {
    let (_, pk) = keypair(42);
    let mut invalid = [0u8; 32];
    invalid[0] = 2;
    assert!(CompressedEdwardsY(invalid).decompress().is_none());
    for key in [&invalid[..], &pk[..31], &[0u8; 33][..], &[]] {
        assert!(!Ed25519::public_key_is_valid(key));
        assert!(!bool::from(Ed25519::verify(key, b"", LABEL, &[0; 64])));
    }
    assert!(Ed25519::public_key_is_valid(&pk));
    for sig in [&[0u8; 63][..], &[0u8; 65][..], &[]] {
        assert!(!bool::from(Ed25519::verify(&pk, b"", LABEL, sig)));
    }
}

/// `Ed25519::verify` and `Ed25519::public_key_is_valid` must reject every
/// small-order public key (all 8 torsion elements) and non-canonical `A` and
/// `R` encodings (RFC 8032 section 5.1.3).
#[test]
fn non_canonical_public_key_and_commitment_encodings_are_rejected() {
    for torsion in EIGHT_TORSION {
        let pk = torsion.compress().to_bytes();
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(CompressedEdwardsY::identity().as_bytes());
        assert!(!Ed25519::public_key_is_valid(&pk));
        assert!(
            !bool::from(Ed25519::verify(&pk, b"torsion", LABEL, &sig)),
            "small-order public key must be rejected"
        );
    }

    // Non-canonical y = p + 1 = 2^255 - 18 reduces to y = 1 (identity) in ZIP-215.
    let mut non_canonical_identity = [0xffu8; 32];
    non_canonical_identity[0] = 0xee;
    non_canonical_identity[31] = 0x7f;

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&non_canonical_identity);
    assert!(!Ed25519::public_key_is_valid(&non_canonical_identity));
    assert!(
        !bool::from(Ed25519::verify(
            &non_canonical_identity,
            b"non-canonical",
            LABEL,
            &sig
        )),
        "non-canonical y >= p encoding must be rejected"
    );

    // Non-canonical aliases of non-small-order keys (y >= p) must also fail strict admission.
    let mut checked_non_canonical_alias = 0;
    for y in 2..19 {
        let mut canonical = [0u8; 32];
        canonical[0] = y;
        let Some(point) = CompressedEdwardsY(canonical).decompress() else {
            continue;
        };
        if point.is_small_order() {
            continue;
        }
        for sign in [0, 0x80] {
            let mut alias = [0xff; 32];
            alias[0] = 0xed + y;
            alias[31] = 0x7f | sign;
            assert!(!Ed25519::public_key_is_valid(&alias));
            checked_non_canonical_alias += 1;
        }
    }
    assert!(checked_non_canonical_alias > 0);

    // Non-canonical sign bit for x = 0, y = -1 (order-2 point).
    let mut x_zero_neg_sign = [0xffu8; 32];
    x_zero_neg_sign[0] = 0xec;
    assert!(!Ed25519::public_key_is_valid(&x_zero_neg_sign));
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
    let torsion = EIGHT_TORSION[1];
    assert!(torsion.is_small_order());
    let a_mixed = a_prime + torsion;
    assert!(!a_mixed.is_small_order());
    let a_mixed_bytes = a_mixed.compress().to_bytes();

    let h_sk = Sha512::digest(&sk[..32]);
    let mut scalar_bytes = [0u8; 32];
    scalar_bytes.copy_from_slice(&h_sk[..32]);
    let a_scalar =
        Scalar::from_bytes_mod_order(curve25519_dalek::scalar::clamp_integer(scalar_bytes));

    let r = Scalar::from(12345u64);
    let r_point = curve25519_dalek::constants::ED25519_BASEPOINT_POINT * r;
    assert!(!r_point.is_small_order());
    let r_bytes = r_point.compress().to_bytes();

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

/// The composite verifiers reach the classical key check. The primitive
/// tests above own the inventory of weak encodings, so each verifier here
/// takes one: an order-8 point for the fixed form, and a non-canonical alias
/// for the delta form.
#[test]
fn composite_verifiers_reject_a_weak_classical_key_even_with_valid_pq_signatures() {
    use pqhybridsign::{composite_delta, suite::DeltaSuite, EdFn512};
    let weak = weak_public_keys();

    let mut sk = vec![0; EdMl44::SECRET_KEY_LEN];
    let mut pk = vec![0; EdMl44::PUBLIC_KEY_LEN];
    composite::keypair_from_seed::<EdMl44>(&[0x7b; 32], &mut sk, &mut pk).unwrap();
    let mut sig = vec![0; EdMl44::SIGNATURE_LEN];
    let mut scratch = vec![0; EdMl44::PUBLIC_KEY_LEN];
    let key = composite::signing_key::<EdMl44>(&sk, &pk, &mut scratch).unwrap();
    composite::sign_deterministic::<EdMl44>(&key, b"message", b"ctx", b"", &mut sig).unwrap();
    assert!(composite::verify::<EdMl44>(&pk, b"message", b"ctx", &sig));
    assert!(!composite::verify::<EdMl44>(&pk, b"changed", b"ctx", &sig));
    sig[..64].fill(0);
    sig[0] = 1;
    pk[..32].copy_from_slice(&weak[1]);
    let commitment = pqhybridsign::message::public_key_commitment(EdMl44::LABEL, &pk);
    let m = pqhybridsign::message::m_prime(EdMl44::LABEL, &commitment, b"ctx", b"message").unwrap();
    <<EdMl44 as Suite>::Pq as PqScheme>::sign_deterministic(&sk[64..], &m, b"", &mut sig[64..])
        .unwrap();
    assert!(bool::from(<<EdMl44 as Suite>::Pq as PqScheme>::verify(
        &pk[32..],
        &m,
        &sig[64..]
    )));
    assert!(!composite::verify::<EdMl44>(&pk, b"message", b"ctx", &sig));

    let mut sk = vec![0; EdFn512::SECRET_KEY_LEN];
    let mut pk = vec![0; EdFn512::PUBLIC_KEY_LEN];
    composite_delta::keypair_from_seed::<EdFn512>(&[0x5a; 32], &mut sk, &mut pk).unwrap();
    let mut sig = vec![0; EdFn512::MAX_SIGNATURE_LEN];
    let mut scratch = vec![0; EdFn512::PUBLIC_KEY_LEN];
    let key = composite_delta::signing_key::<EdFn512>(&sk, &pk, &mut scratch).unwrap();
    let len =
        composite_delta::sign_deterministic::<EdFn512>(&key, b"message", b"ctx", b"", &mut sig)
            .unwrap();
    sig.truncate(len);
    assert!(composite_delta::verify::<EdFn512>(
        &pk, b"message", b"ctx", &sig
    ));
    assert!(!composite_delta::verify::<EdFn512>(
        &pk, b"changed", b"ctx", &sig
    ));
    pk[..32].copy_from_slice(&weak[weak.len() - 1]);
    let commitment = pqhybridsign::message::public_key_commitment(EdFn512::LABEL, &pk);
    let m =
        pqhybridsign::message::m_prime(EdFn512::LABEL, &commitment, b"ctx", b"message").unwrap();
    let mut pq = vec![0; <<EdFn512 as DeltaSuite>::Pq as PqScheme>::SIGNATURE_LEN];
    <<EdFn512 as DeltaSuite>::Pq as PqScheme>::sign_deterministic(&sk[64..], &m, b"", &mut pq)
        .unwrap();
    assert!(bool::from(
        <<EdFn512 as DeltaSuite>::Pq as PqScheme>::verify(&pk[32..], &m, &pq)
    ));
    let mut classical = [0; 64];
    classical[0] = 1;
    let sig = pqhybridsign::encoding_delta::encode_delta(
        &pqhybridsign::encoding_delta::DeltaSig {
            classical: &classical,
            pq: &pq,
        },
        EdFn512::MIN_PQ_SIG_LEN,
    )
    .unwrap();
    assert!(!composite_delta::verify::<EdFn512>(
        &pk, b"message", b"ctx", &sig
    ));
}

/// Two strict RFC 8032 refusals that the vectors above do not reach: a
/// non-canonical `s` that reduces to a valid one, and an identity `R`. Each
/// test first shows that the forged signature would pass every other check
/// (`s + L` reduces to the original valid `s`; the identity `R` satisfies the
/// cofactorless equation), so the named check is the only thing that refuses
/// it.
mod canonical_s_and_small_order_r {
    use super::*;
    use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
    use curve25519_dalek::edwards::EdwardsPoint;
    use curve25519_dalek::scalar::clamp_integer;
    use sha2::{Digest, Sha512};

    /// The group order L = 2^252 + 27742317777372353535851937790883648493,
    /// little-endian.
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];

    /// F-02: strict RFC 8032 requires a canonical `s < L`. Anyone holding a
    /// valid signature `(R, s)` can form `(R, s + L)`, which reduces to the
    /// same scalar, so only the canonical-`s` check refuses it.
    #[test]
    fn an_s_plus_l_malleation_of_a_valid_signature_is_rejected() {
        let (sk, pk) = keypair(5);
        let msg = b"canonical s";
        let mut sig = [0u8; 64];
        Ed25519::sign_deterministic(&sk, msg, &[], LABEL, &mut sig).expect("sign");
        assert!(bool::from(Ed25519::verify(&pk, msg, LABEL, &sig)));
        let original_s: [u8; 32] = sig[32..].try_into().unwrap();

        let mut carry = 0u16;
        for (i, l) in L.iter().enumerate() {
            let v = u16::from(sig[32 + i]) + u16::from(*l) + carry;
            sig[32 + i] = v.to_le_bytes()[0];
            carry = v >> 8;
        }
        assert_eq!(carry, 0);
        let malleated_s: [u8; 32] = sig[32..].try_into().unwrap();
        // s + L reduces to s, so only the canonical-s check can refuse it.
        assert_eq!(
            Scalar::from_bytes_mod_order(malleated_s).to_bytes(),
            original_s
        );
        assert!(bool::from(
            Scalar::from_canonical_bytes(malleated_s).is_none()
        ));
        assert!(
            !bool::from(Ed25519::verify(&pk, msg, LABEL, &sig)),
            "s + L must be refused"
        );
    }

    /// F-02 and QPA-01: a small-order `R` must be refused. With a prime-order
    /// `A`, the only small-order `R` that satisfies the cofactorless equation
    /// is the identity, and only the key holder can produce one (`s = k * a`).
    /// The small-order check on `R` is what refuses it.
    #[test]
    fn an_identity_r_signed_by_the_key_holder_is_rejected() {
        let (sk, pk) = keypair(7);
        let h = Sha512::digest(&sk[..32]);
        let mut a_bytes = [0u8; 32];
        a_bytes.copy_from_slice(&h[..32]);
        let a = Scalar::from_bytes_mod_order(clamp_integer(a_bytes));
        let a_point = CompressedEdwardsY(pk).decompress().expect("valid pk");
        assert_eq!(ED25519_BASEPOINT_POINT * a, a_point);
        assert!(a_point.is_torsion_free());

        let r_bytes = EdwardsPoint::identity().compress().to_bytes();
        let msg = b"identity R";
        let mut hh = Sha512::new();
        hh.update(r_bytes);
        hh.update(pk);
        hh.update(msg);
        let k = Scalar::from_hash(hh);
        let s = k * a;
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r_bytes);
        sig[32..].copy_from_slice(s.as_bytes());

        // The cofactorless equation holds: [s]B - [k]A = O = R.
        let r_prime = EdwardsPoint::vartime_double_scalar_mul_basepoint(&k, &(-a_point), &s);
        assert_eq!(r_prime, EdwardsPoint::identity());
        assert!(
            !bool::from(Ed25519::verify(&pk, msg, LABEL, &sig)),
            "a small-order R must be refused"
        );
    }
}
