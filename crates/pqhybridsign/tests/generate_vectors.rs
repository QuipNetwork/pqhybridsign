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
// Generator for the checked-in golden vectors. These tests are ignored by
// default: run them explicitly and capture the output into
// tests/vectors/*.json only when a format change is intended. The v2
// generator writes its four JSON files directly into tests/vectors/v2/.
#[path = "support/mod.rs"]
mod support;

use pqhybridsign::classical::Ed25519;
use pqhybridsign::composite::{keypair_from_seed, sign_deterministic};
use pqhybridsign::{
    component::{ClassicalScheme, PublicKeyFromSecret},
    composite_delta, composite_v2, message,
    suite::{DeltaSuite, Suite},
};
use pqhybridsign::{EdFn512, EdMl44, SrFn512, SrMl44};
use support::{strict, weak_classical_forgery};

const MASTER_SEED: [u8; 32] = [0x2a; 32];
const CTX: &[u8] = b"quip-testnet";
const MSG: &[u8] = b"golden vector";
const NONCE: &[u8] = b"nonce-0";

fn emit<S: Suite>(name: &str) {
    let mut sk = vec![0u8; S::SECRET_KEY_LEN];
    let mut pk = vec![0u8; S::PUBLIC_KEY_LEN];
    keypair_from_seed::<S>(&MASTER_SEED, &mut sk, &mut pk).expect("keygen");
    let mut sig = vec![0u8; S::SIGNATURE_LEN];
    sign_deterministic::<S>(&sk, MSG, CTX, NONCE, &mut sig).expect("sign");
    println!("{}", vector_json(name, S::LABEL, &pk, &sig, None));
}

/// Same shape as [`emit`], for a [`DeltaSuite`] (EdFn512, SrFn512), whose signature
/// length is not known ahead of signing.
fn emit_delta<S: DeltaSuite>(name: &str) {
    let mut sk = vec![0u8; S::SECRET_KEY_LEN];
    let mut pk = vec![0u8; S::PUBLIC_KEY_LEN];
    composite_delta::keypair_from_seed::<S>(&MASTER_SEED, &mut sk, &mut pk).expect("keygen");
    let mut sig = vec![0u8; S::MAX_SIGNATURE_LEN];
    let written =
        composite_delta::sign_deterministic::<S>(&sk, MSG, CTX, NONCE, &mut sig).expect("sign");
    println!(
        "{}",
        vector_json(name, S::LABEL, &pk, &sig[..written], None)
    );
}

#[derive(serde::Serialize)]
struct V2Transcript {
    signature_version: &'static str,
    key_commitment_hex: String,
    transcript_hex: String,
}

#[derive(serde::Serialize)]
struct LatticeVector<'a> {
    #[serde(flatten)]
    v2: Option<V2Transcript>,
    suite: &'a str,
    label_hex: String,
    hkdf_info_includes_label_null_byte: bool,
    master_seed_hex: String,
    ctx_hex: String,
    msg_hex: String,
    nonce_hex: String,
    public_key_hex: String,
    signature_hex: String,
}

fn vector_json(
    name: &str,
    label: &[u8],
    pk: &[u8],
    sig: &[u8],
    v2: Option<V2Transcript>,
) -> String {
    serde_json::to_string_pretty(&LatticeVector {
        v2,
        suite: name,
        label_hex: hex::encode(label),
        hkdf_info_includes_label_null_byte: true,
        master_seed_hex: hex::encode(MASTER_SEED),
        ctx_hex: hex::encode(CTX),
        msg_hex: hex::encode(MSG),
        nonce_hex: hex::encode(NONCE),
        public_key_hex: hex::encode(pk),
        signature_hex: hex::encode(sig),
    })
    .expect("serialize lattice vector")
}

fn v2_vector_json(name: &str, label: &[u8], pk: &[u8], sig: &[u8]) -> String {
    let commitment = message::public_key_commitment_v2(label, pk);
    let len = message::m_prime_v2_len(label, CTX, MSG).expect("v2 transcript length");
    let mut transcript = vec![0; len];
    let written = message::write_m_prime_v2(&mut transcript, label, &commitment, CTX, MSG)
        .expect("encode v2 transcript");
    assert_eq!(written, len);
    let v2 = V2Transcript {
        signature_version: "v2",
        key_commitment_hex: hex::encode(commitment),
        transcript_hex: hex::encode(transcript),
    };
    vector_json(name, label, pk, sig, Some(v2))
}

fn fixed_v2<S: Suite>(name: &str) -> String
where
    S::Classical: PublicKeyFromSecret,
    S::Pq: PublicKeyFromSecret,
{
    let mut sk = vec![0; S::SECRET_KEY_LEN];
    let mut pk = vec![0; S::PUBLIC_KEY_LEN];
    keypair_from_seed::<S>(&MASTER_SEED, &mut sk, &mut pk).expect("keygen");
    let mut scratch = vec![0; S::PUBLIC_KEY_LEN];
    let key = composite_v2::fixed_signing_key::<S>(&sk, &pk, &mut scratch).expect("validate key");
    let mut sig = vec![0; S::SIGNATURE_LEN];
    composite_v2::sign_fixed(&key, MSG, CTX, NONCE, &mut sig).expect("v2 signing");
    assert!(composite_v2::verify_fixed_with_scratch::<S>(&pk, MSG, CTX, &sig, None).unwrap());
    v2_vector_json(name, S::LABEL, &pk, &sig)
}

fn delta_v2<S: DeltaSuite>(name: &str) -> String
where
    S::Classical: PublicKeyFromSecret,
    S::Pq: PublicKeyFromSecret,
{
    let mut sk = vec![0; S::SECRET_KEY_LEN];
    let mut pk = vec![0; S::PUBLIC_KEY_LEN];
    composite_delta::keypair_from_seed::<S>(&MASTER_SEED, &mut sk, &mut pk).expect("keygen");
    let mut scratch = vec![0; S::PUBLIC_KEY_LEN];
    let key = composite_v2::delta_signing_key::<S>(&sk, &pk, &mut scratch).expect("validate key");
    let mut sig = vec![0; S::MAX_SIGNATURE_LEN];
    let written = composite_v2::sign_delta(&key, MSG, CTX, NONCE, &mut sig).expect("v2 signing");
    let signature = &sig[..written];
    assert!(composite_v2::verify_delta_with_scratch::<S>(&pk, MSG, CTX, signature, None).unwrap());
    v2_vector_json(name, S::LABEL, &pk, signature)
}

/// Regenerate from the repository root with
/// `cargo test --locked -p pqhybridsign --test generate_vectors -- --ignored --exact generate_v2_lattice_vectors`.
#[test]
#[ignore = "generator, writes the four H1–H4 v2 fixtures"]
fn generate_v2_lattice_vectors() -> std::io::Result<()> {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/v2");
    let vectors = [
        ("h1.json", fixed_v2::<EdMl44>("ED-ML-44")),
        ("h2.json", delta_v2::<EdFn512>("ED-FN-512")),
        ("h3.json", fixed_v2::<SrMl44>("SR-ML-44")),
        ("h4.json", delta_v2::<SrFn512>("SR-FN-512")),
    ];
    std::fs::create_dir_all(&directory)?;
    for (file, json) in vectors {
        let path = directory.join(file);
        std::fs::write(&path, format!("{json}\n"))?;
        eprintln!("wrote {}", path.display());
    }
    Ok(())
}

#[test]
#[ignore = "generator, run explicitly with --ignored"]
fn generate_h1() {
    emit::<EdMl44>("ED-ML-44");
}

#[test]
#[ignore = "generator, run explicitly with --ignored"]
fn generate_h3() {
    emit::<SrMl44>("SR-ML-44");
}

#[test]
#[ignore = "generator, run explicitly with --ignored"]
fn generate_h2() {
    emit_delta::<EdFn512>("ED-FN-512");
}

#[test]
#[ignore = "generator, run explicitly with --ignored"]
fn generate_h4() {
    emit_delta::<SrFn512>("SR-FN-512");
}

const ED25519_LABEL: &[u8] = b"hybrid-ed25519-mldsa44-v1\0";

/// Emit one ZIP-215/strict-RFC-8032 divergence vector for `msg`, and verify
/// as it is generated that: `ed25519-zebra` accepts it, this crate rejects it, the cofactorless equation fails on this
/// concrete message (not merely on average), and it is rejected for a
/// small-order reason too. A vector that fails any of these checks would
/// not demonstrate the divergence `tests/ed25519_strict.rs` pins, so this
/// panics rather than emit a vector that does not hold up.
fn emit_zip215_negative(description: &str, msg: &[u8]) {
    let (pk, sig) = weak_classical_forgery();

    let zebra_accepts = ed25519_zebra::VerificationKey::try_from(pk)
        .unwrap()
        .verify(&sig.into(), msg)
        .is_ok();
    assert!(!bool::from(Ed25519::verify(&pk, msg, ED25519_LABEL, &sig)));
    assert!(
        zebra_accepts,
        "{description}: expected ed25519-zebra (ZIP-215) to accept this vector"
    );

    let outcome = strict::check(&pk, msg, &sig);
    assert!(
        outcome.decodes && outcome.canonical,
        "{description}: the forged key and R must themselves decode and be canonically encoded, \
         so the divergence below is not an artifact of a malformed vector: {outcome:?}"
    );
    assert!(
        outcome.cofactored_holds,
        "{description}: expected the cofactored equation (what ed25519-zebra checks) to hold: {outcome:?}"
    );
    assert!(
        !outcome.cofactorless_holds,
        "{description}: expected the cofactorless equation to fail for this concrete message; \
         pick a different message (this one landed in the ~1/8 case where it accidentally holds)"
    );
    assert!(
        outcome.small_order,
        "{description}: expected the forged key/R to be small-order"
    );
    assert!(
        !outcome.strict_accepts(),
        "{description}: expected the full strict verdict to reject this vector: {outcome:?}"
    );

    println!("  {{");
    println!("    \"description\": {description:?},");
    println!("    \"public_key_hex\": \"{}\",", hex::encode(pk));
    println!("    \"msg_hex\": \"{}\",", hex::encode(msg));
    println!("    \"signature_hex\": \"{}\"", hex::encode(sig));
    println!("  }}");
}

/// Generator for `tests/vectors/ed25519_zip215_negative.json`. Ignored by
/// default: run explicitly and capture the output when the vectors need
/// regenerating. The library must reject every generated weak-key vector.
///
/// Each vector uses the same order-8 forged public key (see
/// `weak_classical_forgery`) with a different message, since the forgery is
/// valid under ed25519-zebra for every message by construction; the
/// messages only need to differ enough that the cofactorless equation does
/// not accidentally hold (checked above, at generation time).
#[test]
#[ignore = "generator, run explicitly with --ignored"]
fn generate_ed25519_zip215_negative() {
    println!("[");
    emit_zip215_negative(
        "order-8 ed25519 public key, R=identity, s=0: accepted by ed25519-zebra for any \
         message; fails the strict cofactorless equation and the small-order screen",
        b"ZIP-215 negative vector 1",
    );
    println!(",");
    emit_zip215_negative(
        "same order-8 forgery, a different message, to show the divergence is not tied to \
         one specific message",
        b"ZIP-215 negative vector 2",
    );
    println!(",");
    emit_zip215_negative(
        "same order-8 forgery, a third message",
        b"ZIP-215 negative vector 3",
    );
    println!("]");
}
