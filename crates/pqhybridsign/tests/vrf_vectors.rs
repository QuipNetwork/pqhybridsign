// SPDX-License-Identifier: AGPL-3.0-or-later
//! Golden vectors for the hybrid VRF.
//!
//! `tests/vectors/vrf/README.md` specifies the files. Each one records a
//! proof together with the key commitment, bound input and binding message
//! behind it, so a change to any step of the transcript fails here even when
//! proving and verifying still agree with each other.
#![cfg(feature = "vrf")]
#![allow(clippy::expect_used, clippy::indexing_slicing)]

use std::{fs, io, path::PathBuf};

use pqhybridsign::{
    composite, composite_delta,
    message::public_key_commitment,
    suite::{DeltaSuite, Suite},
    vrf::{self, ClassicalVrf},
    EdFn512, EdMl44, SrFn512, SrMl44,
};
use serde::{Deserialize, Serialize};

#[cfg(any(
    feature = "profile-256s",
    feature = "profile-256s-sha2",
    feature = "profile-128s-q18",
    feature = "profile-128s-q20"
))]
#[path = "vrf_vectors/shrincs.rs"]
mod shrincs;

// The seed of the H1–H4 signature vectors, so the two sets share their keys.
const ROOT_SEED: [u8; 32] = [0x2a; 32];
const INPUT: &[u8] = b"epoch-7/slot-42/randomness";
const OUTPUT_CONTEXT: &[u8] = b"leadership-score";

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct Vector {
    suite: String,
    label_hex: String,
    vrf_domain_hex: String,
    root_seed_hex: String,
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
    fn new(name: &str, label: &[u8], public: &[u8], proof: &[u8], output: &[u8; 32]) -> Self {
        let commitment = public_key_commitment(label, public);
        let bound_input = vrf::bound_input(label, &commitment, INPUT);
        let pre_output = &proof[..vrf::PRE_OUTPUT_LEN];
        let binding = vrf::binding_message(vrf::VRF_DOMAIN, &bound_input, pre_output);
        Self {
            suite: name.into(),
            label_hex: hex::encode(label),
            vrf_domain_hex: hex::encode(vrf::VRF_DOMAIN),
            root_seed_hex: hex::encode(ROOT_SEED),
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

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/vrf")
}

fn output_dir() -> PathBuf {
    std::env::var_os("PQHS_VECTOR_OUT_DIR").map_or_else(fixture_dir, PathBuf::from)
}

/// A public key and the deterministic proof its secret key makes for `INPUT`.
type Proven = (Vec<u8>, Vec<u8>);

fn prove_fixed<S: Suite>() -> Proven
where
    S::Classical: ClassicalVrf,
{
    let mut sk = vec![0; S::SECRET_KEY_LEN];
    let mut pk = vec![0; S::PUBLIC_KEY_LEN];
    composite::keypair_from_seed::<S>(&ROOT_SEED, &mut sk, &mut pk).expect("key generation");
    let mut scratch = vec![0; S::PUBLIC_KEY_LEN];
    let key = composite::signing_key::<S>(&sk, &pk, &mut scratch).expect("consistent key");
    let mut proof = vec![0; vrf::proof_len::<S>()];
    let written = vrf::sign_deterministic(&key, INPUT, &mut proof).expect("VRF proof");
    assert_eq!(written, proof.len());
    (pk, proof)
}

fn prove_delta<S: DeltaSuite>() -> Proven
where
    S::Classical: ClassicalVrf,
{
    let mut sk = vec![0; S::SECRET_KEY_LEN];
    let mut pk = vec![0; S::PUBLIC_KEY_LEN];
    composite_delta::keypair_from_seed::<S>(&ROOT_SEED, &mut sk, &mut pk).expect("key generation");
    let mut scratch = vec![0; S::PUBLIC_KEY_LEN];
    let key = composite_delta::signing_key::<S>(&sk, &pk, &mut scratch).expect("consistent key");
    let mut proof = vec![0; vrf::max_proof_len_delta::<S>()];
    let written = vrf::sign_delta_deterministic(&key, INPUT, &mut proof).expect("VRF proof");
    proof.truncate(written);
    (pk, proof)
}

/// Verify `proof` under `pk` and describe it as a vector.
fn describe_fixed<S: Suite>(name: &str, pk: &[u8], proof: &[u8]) -> Vector
where
    S::Classical: ClassicalVrf,
{
    assert!(vrf::verify::<S>(pk, INPUT, proof), "{name} proof");
    let output = vrf::make_bytes::<S, [u8; 32]>(pk, INPUT, proof, OUTPUT_CONTEXT)
        .expect("output of a verified proof");
    Vector::new(name, S::LABEL, pk, proof, &output)
}

fn describe_delta<S: DeltaSuite>(name: &str, pk: &[u8], proof: &[u8]) -> Vector
where
    S::Classical: ClassicalVrf,
{
    assert!(vrf::verify_delta::<S>(pk, INPUT, proof), "{name} proof");
    let output = vrf::make_bytes_delta::<S, [u8; 32]>(pk, INPUT, proof, OUTPUT_CONTEXT)
        .expect("output of a verified proof");
    Vector::new(name, S::LABEL, pk, proof, &output)
}

struct Lattice {
    file: &'static str,
    name: &'static str,
    prove: fn() -> Proven,
    describe: fn(&str, &[u8], &[u8]) -> Vector,
}

const LATTICE: [Lattice; 4] = [
    Lattice {
        file: "h1.json",
        name: "ED-ML-44",
        prove: prove_fixed::<EdMl44>,
        describe: describe_fixed::<EdMl44>,
    },
    Lattice {
        file: "h2.json",
        name: "ED-FN-512",
        prove: prove_delta::<EdFn512>,
        describe: describe_delta::<EdFn512>,
    },
    Lattice {
        file: "h3.json",
        name: "SR-ML-44",
        prove: prove_fixed::<SrMl44>,
        describe: describe_fixed::<SrMl44>,
    },
    Lattice {
        file: "h4.json",
        name: "SR-FN-512",
        prove: prove_delta::<SrFn512>,
        describe: describe_delta::<SrFn512>,
    },
];

#[test]
fn lattice_vectors_match_the_checked_in_files() -> io::Result<()> {
    for case in &LATTICE {
        let stored: Vector = serde_json::from_slice(&fs::read(fixture_dir().join(case.file))?)?;
        let pk = hex::decode(&stored.public_key_hex).expect("public key hex");
        let proof = hex::decode(&stored.proof_hex).expect("proof hex");
        // The checked-in proof verifies, and every recorded value follows
        // from the checked-in key and proof.
        assert_eq!(stored, (case.describe)(case.name, &pk, &proof));
        // The seed still gives that key, and proving still gives that proof.
        assert_eq!(
            (pk, proof),
            (case.prove)(),
            "{} is not reproduced",
            case.name
        );
    }
    Ok(())
}

/// Regenerate from the repository root with
/// `cargo test --locked -p pqhybridsign --features vrf --test vrf_vectors -- --ignored --exact generate_lattice_vectors`.
#[test]
#[ignore = "generator, writes the four H1–H4 VRF vectors"]
fn generate_lattice_vectors() -> io::Result<()> {
    let directory = output_dir();
    fs::create_dir_all(&directory)?;
    for case in &LATTICE {
        let (pk, proof) = (case.prove)();
        let path = directory.join(case.file);
        fs::write(&path, vector_json(&(case.describe)(case.name, &pk, &proof)))?;
        eprintln!("wrote {}", path.display());
    }
    Ok(())
}
