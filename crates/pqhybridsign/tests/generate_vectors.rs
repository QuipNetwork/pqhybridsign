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
// Generator for the checked-in golden vectors. Ignored by default: run it
// explicitly only when a format change is intended.
//
// `generate_lattice_vectors` writes tests/vectors/h1.json through h4.json
// directly, after checking that each signature verifies.
// tests/golden.rs compares the committed files against this implementation.
#[path = "lattice/mod.rs"]
mod lattice;
#[path = "support/mod.rs"]
mod support;

use lattice::{composite, composite_delta};
use pqhybridsign::classical::Ed25519;
use pqhybridsign::{
    component::ClassicalScheme,
    message,
    suite::{DeltaSuite, Suite},
};
use pqhybridsign::{EdFn512, EdMl44, SrFn512, SrMl44};
use support::{strict, weak_classical_forgery};

const ROOT_SEED: [u8; 32] = [0x2a; 32];
const CTX: &[u8] = b"quip-testnet";
const MSG: &[u8] = b"golden vector";
const NONCE: &[u8] = b"nonce-0";

/// Field order is the order of the committed files, so a regenerated file
/// is byte-identical to an unchanged one.
#[derive(serde::Serialize)]
struct LatticeVector<'a> {
    key_commitment_hex: String,
    transcript_hex: String,
    suite: &'a str,
    label_hex: String,
    hkdf_info_includes_label_null_byte: bool,
    root_seed_hex: String,
    ctx_hex: String,
    msg_hex: String,
    nonce_hex: String,
    public_key_hex: String,
    signature_hex: String,
}

fn vector_json(name: &str, label: &[u8], pk: &[u8], sig: &[u8]) -> String {
    let commitment = message::public_key_commitment(label, pk);
    let mut transcript = vec![0; message::m_prime_len(label, CTX, MSG).expect("length")];
    message::write_m_prime(&mut transcript, label, &commitment, CTX, MSG)
        .expect("encode transcript");
    serde_json::to_string_pretty(&LatticeVector {
        key_commitment_hex: hex::encode(commitment),
        transcript_hex: hex::encode(transcript),
        suite: name,
        label_hex: hex::encode(label),
        hkdf_info_includes_label_null_byte: true,
        root_seed_hex: hex::encode(ROOT_SEED),
        ctx_hex: hex::encode(CTX),
        msg_hex: hex::encode(MSG),
        nonce_hex: hex::encode(NONCE),
        public_key_hex: hex::encode(pk),
        signature_hex: hex::encode(sig),
    })
    .expect("serialize lattice vector")
}

fn fixed<S: Suite>(name: &str) -> String {
    let mut sk = vec![0; S::SECRET_KEY_LEN];
    let mut pk = vec![0; S::PUBLIC_KEY_LEN];
    composite::keypair_from_seed::<S>(&ROOT_SEED, &mut sk, &mut pk).expect("keygen");
    let mut scratch = vec![0; S::PUBLIC_KEY_LEN];
    let key = composite::signing_key::<S>(&sk, &pk, &mut scratch).expect("validate key");
    let mut sig = vec![0; S::SIGNATURE_LEN];
    composite::sign_deterministic(&key, MSG, CTX, NONCE, &mut sig).expect("signing");
    assert!(composite::verify::<S>(&pk, MSG, CTX, &sig));
    vector_json(name, S::LABEL, &pk, &sig)
}

fn delta<S: DeltaSuite>(name: &str) -> String {
    let mut sk = vec![0; S::SECRET_KEY_LEN];
    let mut pk = vec![0; S::PUBLIC_KEY_LEN];
    composite_delta::keypair_from_seed::<S>(&ROOT_SEED, &mut sk, &mut pk).expect("keygen");
    let mut scratch = vec![0; S::PUBLIC_KEY_LEN];
    let key = composite_delta::signing_key::<S>(&sk, &pk, &mut scratch).expect("validate key");
    let mut sig = vec![0; S::MAX_SIGNATURE_LEN];
    let written =
        composite_delta::sign_deterministic(&key, MSG, CTX, NONCE, &mut sig).expect("signing");
    let signature = &sig[..written];
    assert!(composite_delta::verify::<S>(&pk, MSG, CTX, signature));
    vector_json(name, S::LABEL, &pk, signature)
}

/// Regenerate from the repository root with
/// `cargo test --locked -p pqhybridsign --test generate_vectors -- --ignored --exact generate_lattice_vectors`.
#[test]
#[ignore = "generator, writes the four H1–H4 fixtures"]
fn generate_lattice_vectors() -> std::io::Result<()> {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors");
    let vectors = [
        ("h1.json", fixed::<EdMl44>("ED-ML-44")),
        ("h2.json", delta::<EdFn512>("ED-FN-512")),
        ("h3.json", fixed::<SrMl44>("SR-ML-44")),
        ("h4.json", delta::<SrFn512>("SR-FN-512")),
    ];
    for (file, json) in vectors {
        let path = directory.join(file);
        std::fs::write(&path, format!("{json}\n"))?;
        eprintln!("wrote {}", path.display());
    }
    Ok(())
}

const ED25519_LABEL: &[u8] = b"hybrid-ed25519-mldsa44-v1\0";

/// Emit one weak-key vector for `msg`, checking as it is generated that
/// `ed25519-zebra` (ZIP-215) accepts it, this crate's strict `Ed25519::verify`
/// rejects it, the cofactorless equation fails on this concrete message (not
/// merely on average), and it is rejected for a small-order reason too. This
/// panics rather than emit a vector that lacks one of these properties.
fn emit_zip215_negative(description: &str, msg: &[u8]) {
    let (pk, sig) = weak_classical_forgery();

    let zebra_accepts = ed25519_zebra::VerificationKey::try_from(pk)
        .unwrap()
        .verify(&sig.into(), msg)
        .is_ok();
    assert!(
        zebra_accepts,
        "{description}: expected ed25519-zebra (ZIP-215) to accept this vector"
    );
    assert!(
        !bool::from(Ed25519::verify(&pk, msg, ED25519_LABEL, &sig)),
        "{description}: expected strict Ed25519::verify to reject this vector"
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
/// default: run it with `--ignored --nocapture` to regenerate the file.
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
