// SPDX-License-Identifier: AGPL-3.0-or-later
//! Interoperability vectors for the v2 hybrid VRF.
#![cfg(feature = "vrf")]
#![allow(clippy::expect_used)]

use std::{fs, io, path::PathBuf};

use pqhybridsign::{
    component::PublicKeyFromSecret,
    composite, composite_delta, composite_v2,
    message::public_key_commitment_v2,
    suite::{DeltaSuite, Suite},
    vrf::{self, ClassicalVrf},
    vrf_v2, EdFn512, EdMl44, SrFn512, SrMl44,
};
use serde::{Deserialize, Serialize};

#[cfg(any(
    feature = "profile-256s",
    feature = "profile-256s-sha2",
    feature = "profile-128s-q18",
    feature = "profile-128s-q20"
))]
#[path = "vrf_v2_vectors/shrincs.rs"]
mod shrincs;

// Reuse the public H1–H4 signature-vector seed so consumers can compare the keys.
const MASTER_SEED: [u8; 32] = [0x2a; 32];
const INPUT: &[u8] = b"epoch-7/slot-42/randomness";
const OUTPUT_CONTEXT: &[u8] = b"leadership-score";

#[derive(Serialize, Deserialize, PartialEq)]
struct Vector {
    vrf_version: String,
    suite: String,
    label_hex: String,
    vrf_domain_hex: String,
    master_seed_hex: String,
    public_key_hex: String,
    input_hex: String,
    key_commitment_hex: String,
    bound_input_hex: String,
    pre_output_hex: String,
    binding_message_hex: String,
    proof_hex: String,
    output_context_hex: String,
    output_hex: String,
}

impl Vector {
    fn new(
        suite: &'static str,
        label: &[u8],
        public: &[u8],
        proof: &[u8],
        output: &[u8; 32],
    ) -> Self {
        let commitment = public_key_commitment_v2(label, public);
        let bound_input = vrf_v2::bound_input(label, &commitment, INPUT);
        let pre_output = &proof[..vrf::PRE_OUTPUT_LEN];
        let binding = vrf::binding_message(vrf_v2::VRF_DOMAIN_V2, &bound_input, pre_output);
        Self {
            vrf_version: "v2".into(),
            suite: suite.into(),
            label_hex: hex::encode(label),
            vrf_domain_hex: hex::encode(vrf_v2::VRF_DOMAIN_V2),
            master_seed_hex: hex::encode(MASTER_SEED),
            public_key_hex: hex::encode(public),
            input_hex: hex::encode(INPUT),
            key_commitment_hex: hex::encode(commitment),
            bound_input_hex: hex::encode(bound_input),
            pre_output_hex: hex::encode(pre_output),
            binding_message_hex: hex::encode(binding),
            proof_hex: hex::encode(proof),
            output_context_hex: hex::encode(OUTPUT_CONTEXT),
            output_hex: hex::encode(output),
        }
    }
}

fn vector_json(vector: &impl Serialize) -> String {
    let json = serde_json::to_string_pretty(vector).expect("serialize VRF vector");
    format!("{json}\n")
}

fn fixed<S: Suite>(name: &'static str) -> Vector
where
    S::Classical: ClassicalVrf + PublicKeyFromSecret,
    S::Pq: PublicKeyFromSecret,
{
    let mut sk = vec![0; S::SECRET_KEY_LEN];
    let mut pk = vec![0; S::PUBLIC_KEY_LEN];
    composite::keypair_from_seed::<S>(&MASTER_SEED, &mut sk, &mut pk).expect("key generation");
    let mut scratch = vec![0; S::PUBLIC_KEY_LEN];
    let key = composite_v2::fixed_signing_key::<S>(&sk, &pk, &mut scratch).expect("validate key");
    let mut proof = vec![0; vrf::proof_len::<S>()];
    let written = vrf_v2::sign_fixed_deterministic(&key, INPUT, &mut proof).expect("v2 VRF proof");
    assert_eq!(written, proof.len());
    assert!(vrf_v2::verify_fixed::<S>(&pk, INPUT, &proof));
    assert!(!vrf::verify::<S>(&pk, INPUT, &proof));
    let output = vrf_v2::make_bytes_fixed::<S, _>(&pk, INPUT, &proof, OUTPUT_CONTEXT)
        .expect("verified VRF output");
    Vector::new(name, S::LABEL, &pk, &proof, &output)
}

fn delta<S: DeltaSuite>(name: &'static str) -> Vector
where
    S::Classical: ClassicalVrf + PublicKeyFromSecret,
    S::Pq: PublicKeyFromSecret,
{
    let mut sk = vec![0; S::SECRET_KEY_LEN];
    let mut pk = vec![0; S::PUBLIC_KEY_LEN];
    composite_delta::keypair_from_seed::<S>(&MASTER_SEED, &mut sk, &mut pk)
        .expect("key generation");
    let mut scratch = vec![0; S::PUBLIC_KEY_LEN];
    let key = composite_v2::delta_signing_key::<S>(&sk, &pk, &mut scratch).expect("validate key");
    let mut buffer = vec![0; vrf::max_proof_len_delta::<S>()];
    let written = vrf_v2::sign_delta_deterministic(&key, INPUT, &mut buffer).expect("v2 VRF proof");
    let proof = &buffer[..written];
    assert!(vrf_v2::verify_delta::<S>(&pk, INPUT, proof));
    assert!(!vrf::verify_delta::<S>(&pk, INPUT, proof));
    let output = vrf_v2::make_bytes_delta::<S, _>(&pk, INPUT, proof, OUTPUT_CONTEXT)
        .expect("verified VRF output");
    Vector::new(name, S::LABEL, &pk, proof, &output)
}

fn lattice_vectors() -> [(&'static str, Vector); 4] {
    [
        ("h1.json", fixed::<EdMl44>("ED-ML-44")),
        ("h2.json", delta::<EdFn512>("ED-FN-512")),
        ("h3.json", fixed::<SrMl44>("SR-ML-44")),
        ("h4.json", delta::<SrFn512>("SR-FN-512")),
    ]
}

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/vrf/v2")
}

#[test]
fn lattice_vrf_v2_matches_published_bytes() -> io::Result<()> {
    for (file, vector) in lattice_vectors() {
        let stored = fs::read_to_string(fixture_dir().join(file))?;
        assert!(
            stored == vector_json(&vector),
            "{} VRF vector differs from {file}",
            vector.suite
        );
    }
    Ok(())
}

#[test]
#[ignore = "writes the four H1–H4 v2 VRF fixtures"]
fn generate_lattice_vrf_v2_vectors() -> io::Result<()> {
    let directory = std::env::var_os("PQHS_VECTOR_OUT_DIR").map_or_else(fixture_dir, PathBuf::from);
    fs::create_dir_all(&directory)?;
    for (file, vector) in lattice_vectors() {
        fs::write(directory.join(file), vector_json(&vector))?;
    }
    Ok(())
}
