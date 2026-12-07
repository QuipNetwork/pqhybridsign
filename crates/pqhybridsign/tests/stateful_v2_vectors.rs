// SPDX-License-Identifier: AGPL-3.0-or-later
//! H5/H6 v2 interoperability vectors for the active SHRINCS profile.
//! Ordinary tests verify public fixtures. Run the ignored generators in release mode.
#![cfg(any(
    feature = "profile-256s",
    feature = "profile-256s-sha2",
    feature = "profile-128s-q18",
    feature = "profile-128s-q20"
))]
#![allow(clippy::expect_used, clippy::panic)]

use pqhybridsign::{
    component::{ClassicalScheme, PqStatefulScheme, PublicKeyFromSecret},
    encoding_path::{decode_path_selected, PathBody, PathProfile, TrustedMaxSignatures},
    message::{m_prime_v2_len, public_key_commitment_v2, write_m_prime_v2, KEY_COMMITMENT_LEN},
    shrincs::{keygen, EdSh, PublicKey, ShrincsScheme, SrSh},
    stateful::{LeafJournal, StatefulHybridSignatureScheme},
    stateful_composite::{verify_stateful_v2, verify_stateless_v2},
    suite::StatefulSuite,
};
use pqhybridsign_test_support::MemoryBudget;
use serde::{Deserialize, Serialize};
use std::{fs, path::Path, path::PathBuf};

#[path = "fixture/journal.rs"]
mod journal;
#[path = "profile_id/mod.rs"]
mod profile_id;

const MAX_SIGNATURES: u32 = 4;
const STATEFUL_MSG: &[u8] = b"fixture leaf 1";
const STATEFUL_CTX: &[u8] = b"fixture-stateful";
const STATELESS_MSG: &[u8] = b"fixture stateless message";
const STATELESS_CTX: &[u8] = b"fixture-stateless";
// Dedicated public test seeds keep the v2 first leaf independent of the v1 fixtures.
const H5_SEED: [u8; 32] = [0x51; 32];
const H6_SEED: [u8; 32] = [0x61; 32];

#[derive(Serialize, Deserialize)]
struct PathVector {
    ctx_hex: String,
    msg_hex: String,
    transcript_hex: String,
    signature_hex: String,
}

#[derive(Serialize, Deserialize)]
struct Vector {
    signature_version: String,
    suite: String,
    profile_name: String,
    profile_id_hex: String,
    label_hex: String,
    root_seed_hex: String,
    max_signatures: u32,
    public_key_hex: String,
    stored_public_key_hex: String,
    key_commitment_hex: String,
    stateful_leaf_index: u32,
    stateful: PathVector,
    stateless: PathVector,
}

fn vector_path(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/v2")
        .join(ShrincsScheme::NAME)
        .join(file)
}

fn transcript_hex(
    label: &[u8],
    commitment: &[u8; KEY_COMMITMENT_LEN],
    ctx: &[u8],
    msg: &[u8],
) -> String {
    let len = m_prime_v2_len(label, ctx, msg).expect("transcript length");
    let mut transcript = vec![0; len];
    let n = write_m_prime_v2(&mut transcript, label, commitment, ctx, msg).expect("v2 transcript");
    assert_eq!(n, len);
    hex::encode(transcript)
}

fn generate<S: StatefulSuite<Pq = ShrincsScheme>>(file: &str, name: &str, seed: &[u8; 32])
where
    S::Classical: PublicKeyFromSecret,
{
    let (mut key, public) = keygen::<S>(seed, MAX_SIGNATURES).expect("keygen");
    let mut journal = journal::MemoryJournal::adopted(key.key_identity());
    let mut budget = MemoryBudget::default();
    let stateful = key
        .sign_stateful_v2(&mut journal, STATEFUL_MSG, STATEFUL_CTX)
        .expect("stateful signing");
    let leaf_index = journal.next_leaf(); // One-based LeafCount on the wire.
    assert_eq!(leaf_index, 1);
    let stateless = key
        .sign_stateless_v2(&mut budget, STATELESS_MSG, STATELESS_CTX)
        .expect("stateless signing");
    assert_eq!(key.next_leaf(), leaf_index);
    assert_eq!(budget.total(), 1);
    assert!(verify_stateful_v2(
        &public,
        STATEFUL_MSG,
        STATEFUL_CTX,
        &stateful
    ));
    assert!(verify_stateless_v2(
        &public,
        STATELESS_MSG,
        STATELESS_CTX,
        &stateless
    ));

    let commitment = public_key_commitment_v2(S::LABEL, public.as_ref());
    let path = |ctx: &[u8], msg: &[u8], sig: &[u8]| PathVector {
        ctx_hex: hex::encode(ctx),
        msg_hex: hex::encode(msg),
        transcript_hex: transcript_hex(S::LABEL, &commitment, ctx, msg),
        signature_hex: hex::encode(sig),
    };
    let vector = Vector {
        signature_version: "v2".into(),
        suite: name.into(),
        profile_name: ShrincsScheme::NAME.into(),
        profile_id_hex: hex::encode(profile_id::PROFILE_ID),
        label_hex: hex::encode(S::LABEL),
        root_seed_hex: hex::encode(seed),
        max_signatures: MAX_SIGNATURES,
        public_key_hex: hex::encode(public.as_ref()),
        stored_public_key_hex: hex::encode(public.stored_form().expect("stored key")),
        key_commitment_hex: hex::encode(commitment),
        stateful_leaf_index: leaf_index,
        stateful: path(STATEFUL_CTX, STATEFUL_MSG, &stateful),
        stateless: path(STATELESS_CTX, STATELESS_MSG, &stateless),
    };
    let output = std::env::var_os("PQHS_VECTOR_OUT_DIR")
        .map_or_else(|| vector_path(file), |dir| PathBuf::from(dir).join(file));
    fs::create_dir_all(output.parent().expect("vector directory")).expect("create directory");
    let json = serde_json::to_string_pretty(&vector).expect("serialize");
    fs::write(&output, format!("{json}\n")).expect("write vector");
    eprintln!("wrote {}", output.display());
}

#[test]
#[ignore = "generates the H5 vector for the active profile"]
fn generate_h5() {
    generate::<EdSh>("h5.json", "ED-SH", &H5_SEED);
}

#[test]
#[ignore = "generates the H6 vector for the active profile"]
fn generate_h6() {
    generate::<SrSh>("h6.json", "SR-SH", &H6_SEED);
}

fn check<S: StatefulSuite<Pq = ShrincsScheme>>(file: &str, name: &str, seed: &[u8; 32])
where
    S::Classical: PublicKeyFromSecret,
{
    let json = fs::read(vector_path(file)).expect("read checked-in vector");
    let v: Vector = serde_json::from_slice(&json).expect("parse vector");
    assert_eq!(v.signature_version, "v2");
    assert_eq!(v.suite, name);
    assert_eq!(v.profile_name, ShrincsScheme::NAME);
    assert_eq!(v.profile_id_hex, hex::encode(profile_id::PROFILE_ID));
    assert_eq!(v.label_hex, hex::encode(S::LABEL));
    assert_eq!(v.root_seed_hex, hex::encode(seed));

    let full = hex::decode(v.public_key_hex).expect("verify-form key");
    let wire = PublicKey::<S>::from_bytes(&full).expect("parse verify-form key");
    let stored = hex::decode(v.stored_public_key_hex).expect("stored key");
    let pk = PublicKey::<S>::from_stored_commitment_and_bundle(&stored, wire.pq_verify_key())
        .expect("authenticate verification bundle");
    assert_eq!(pk.as_ref(), full);
    let commitment = public_key_commitment_v2(S::LABEL, pk.as_ref());
    assert_eq!(v.key_commitment_hex, hex::encode(commitment));
    let max =
        ShrincsScheme::max_signatures_from_vk(pk.pq_verify_key()).expect("authenticated bound");
    assert_eq!(v.max_signatures, max);
    assert_eq!(max, MAX_SIGNATURES);

    let signature = |path: &PathVector, ctx: &[u8], msg: &[u8]| {
        assert_eq!(path.ctx_hex, hex::encode(ctx));
        assert_eq!(path.msg_hex, hex::encode(msg));
        assert_eq!(
            path.transcript_hex,
            transcript_hex(S::LABEL, &commitment, ctx, msg)
        );
        hex::decode(&path.signature_hex).expect("signature bytes")
    };
    let stateful = signature(&v.stateful, STATEFUL_CTX, STATEFUL_MSG);
    let stateless = signature(&v.stateless, STATELESS_CTX, STATELESS_MSG);
    let profile = PathProfile {
        fixed_stateful_len: ShrincsScheme::FIXED_STATEFUL_SIG_LEN,
        stateless_len: ShrincsScheme::STATELESS_SIG_LEN,
    };
    let decode = |sig| {
        decode_path_selected(
            sig,
            TrustedMaxSignatures::from_verified_bundle(max),
            &profile,
        )
        .expect("decode path-selected signature")
    };
    let decoded = decode(&stateful);
    assert_eq!(v.stateful_leaf_index, 1);
    let PathBody::Stateful {
        leaf_count,
        signature: stateful_pq,
    } = decoded.body
    else {
        panic!("H5/H6 stateful vector carries a stateless body");
    };
    assert_eq!(leaf_count, v.stateful_leaf_index);
    let decoded_stateless = decode(&stateless);
    let PathBody::Stateless {
        signature: stateless_pq,
    } = decoded_stateless.body
    else {
        panic!("H5/H6 stateless vector carries a stateful body");
    };

    // The composite verifiers build their own transcript, so each half is
    // also checked against the checked-in `transcript_hex` bytes. The
    // SHRINCS verifier derives its action context from the transcript it is
    // given, so passing the vector's bytes pins that derivation's input too.
    let stateful_transcript = hex::decode(&v.stateful.transcript_hex).expect("transcript");
    let stateless_transcript = hex::decode(&v.stateless.transcript_hex).expect("transcript");
    let classical_signs = |transcript: &[u8], sig: &[u8]| {
        bool::from(S::Classical::verify(
            pk.classical(),
            transcript,
            S::LABEL,
            sig,
        ))
    };
    assert!(classical_signs(&stateful_transcript, decoded.classical));
    assert!(classical_signs(
        &stateless_transcript,
        decoded_stateless.classical
    ));
    assert!(bool::from(ShrincsScheme::verify_stateful(
        pk.pq_verify_key(),
        &stateful_transcript,
        stateful_pq
    )));
    assert!(bool::from(ShrincsScheme::verify_stateless(
        pk.pq_verify_key(),
        &stateless_transcript,
        stateless_pq
    )));

    assert!(verify_stateful_v2(
        &pk,
        STATEFUL_MSG,
        STATEFUL_CTX,
        &stateful
    ));
    assert!(verify_stateless_v2(
        &pk,
        STATELESS_MSG,
        STATELESS_CTX,
        &stateless
    ));
    assert!(!verify_stateless_v2(
        &pk,
        STATEFUL_MSG,
        STATEFUL_CTX,
        &stateful
    ));
    assert!(!verify_stateful_v2(
        &pk,
        STATELESS_MSG,
        STATELESS_CTX,
        &stateless
    ));
    assert!(!S::verify_stateful(
        &pk,
        STATEFUL_MSG,
        STATEFUL_CTX,
        &stateful
    ));
    assert!(!S::verify_stateless(
        &pk,
        STATELESS_MSG,
        STATELESS_CTX,
        &stateless
    ));
}

#[test]
fn verify_h5_and_h6() {
    check::<EdSh>("h5.json", "ED-SH", &H5_SEED);
    check::<SrSh>("h6.json", "SR-SH", &H6_SEED);
}
