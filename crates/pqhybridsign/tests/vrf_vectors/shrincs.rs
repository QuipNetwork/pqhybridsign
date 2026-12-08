// SPDX-License-Identifier: AGPL-3.0-or-later
//! H5 (EdSh) and H6 (SrSh) VRF vectors for the active SHRINCS profile.
//!
//! The ordinary test needs only the public data of the checked-in pair. The
//! ignored generators derive the dedicated key and spend one unit of its
//! stateless budget, so run them in release mode.

use super::{
    assert_classical_proof, fixture_dir, output_dir, vector_json, Transcript, Vector, INPUT,
    OUTPUT_CONTEXT, ROOT_SEED,
};
use pqhybridsign::{
    component::{ClassicalScheme, PqStatefulScheme},
    shrincs::{EdSh, PublicKey, ShrincsScheme, SrSh},
    suite::StatefulSuite,
    vrf::{self, ClassicalVrf},
};
use pqhybridsign_test_support::MemoryBudget;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde::{Deserialize, Serialize};
use std::{fs, io};

#[path = "../profile_id/mod.rs"]
mod profile_id;

// Public randomness, so that the generator reproduces the proof bytes.
const PROOF_RNG_SEED: [u8; 32] = [0x06; 32];

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct ShrincsVector {
    #[serde(flatten)]
    vrf: Vector,
    profile_name: String,
    profile_id_hex: String,
    stored_public_key_hex: String,
    proof_rng_seed_hex: String,
}

/// Verify `proof` under `public` and describe it as a vector.
fn describe<S: StatefulSuite<Pq = ShrincsScheme>>(
    name: &str,
    public: &PublicKey<S>,
    proof: &[u8],
) -> ShrincsVector
where
    S::Classical: ClassicalVrf,
{
    let pk = public.as_ref();
    assert_eq!(proof.len(), vrf::proof_len_stateless::<S>());
    assert!(vrf::verify_stateless::<S>(pk, INPUT, proof), "{name} proof");
    let transcript = Transcript::new(S::LABEL, pk, proof);
    assert_classical_proof::<S::Classical>(name, pk, &transcript, proof);
    assert!(
        bool::from(<ShrincsScheme as PqStatefulScheme>::verify_stateless(
            &pk[<S::Classical as ClassicalScheme>::PUBLIC_KEY_LEN..],
            &transcript.binding_message,
            &proof[vrf::header_len::<S::Classical>()..],
        )),
        "{name} binding"
    );
    let output = vrf::make_bytes_stateless::<S, [u8; 32]>(pk, INPUT, proof, OUTPUT_CONTEXT)
        .expect("output of a verified proof");
    ShrincsVector {
        vrf: Vector::new(name, S::LABEL, pk, proof, &transcript, &output),
        profile_name: ShrincsScheme::NAME.into(),
        profile_id_hex: hex::encode(profile_id::PROFILE_ID),
        stored_public_key_hex: hex::encode(public.stored_form().expect("stored VRF public key")),
        proof_rng_seed_hex: hex::encode(PROOF_RNG_SEED),
    }
}

fn generate<S: StatefulSuite<Pq = ShrincsScheme>>(name: &str, file: &str) -> io::Result<()>
where
    S::Classical: ClassicalVrf,
{
    let (key, public) = vrf::derive_stateless_key::<S>(&ROOT_SEED).expect("dedicated VRF key");
    let mut rng = ChaCha20Rng::from_seed(PROOF_RNG_SEED);
    let mut budget = MemoryBudget::default();
    let mut proof = vec![0; vrf::proof_len_stateless::<S>()];
    let written = vrf::sign_stateless(&key, &mut budget, INPUT, &mut rng, &mut proof)
        .expect("stateless VRF proof");
    assert_eq!(written, proof.len());
    assert_eq!(budget.total(), 1);
    let directory = output_dir().join(ShrincsScheme::NAME);
    fs::create_dir_all(&directory)?;
    let path = directory.join(file);
    fs::write(&path, vector_json(&describe(name, &public, &proof)))?;
    eprintln!("wrote {}", path.display());
    Ok(())
}

fn check<S: StatefulSuite<Pq = ShrincsScheme>>(name: &str, file: &str) -> io::Result<()>
where
    S::Classical: ClassicalVrf,
{
    let text = fs::read_to_string(fixture_dir().join(ShrincsScheme::NAME).join(file))?;
    let stored: ShrincsVector = serde_json::from_str(&text)?;
    let full = hex::decode(&stored.vrf.public_key_hex).expect("public key hex");
    let wire = PublicKey::<S>::from_bytes(&full).expect("verify-form VRF public key");
    let commitment = hex::decode(&stored.stored_public_key_hex).expect("stored public key hex");
    // A verifier holds the stored form, and authenticates the bundle the
    // prover sends against it before it verifies the proof.
    let public =
        PublicKey::<S>::from_stored_commitment_and_bundle(&commitment, wire.pq_verify_key())
            .expect("authenticate the SHRINCS verify bundle");
    assert_eq!(public.as_ref(), full);
    let proof = hex::decode(&stored.vrf.proof_hex).expect("proof hex");
    let described = describe(name, &public, &proof);
    assert_eq!(stored, described);
    // The generator writes this same description of its own key and proof,
    // so the file is byte for byte the generator output for the checked-in
    // proof. Only the proof bytes themselves need the key to reproduce.
    assert_eq!(
        text,
        vector_json(&described),
        "{file} differs from the generator output"
    );
    Ok(())
}

#[test]
#[ignore = "generates the H5 VRF vector for the active profile"]
fn generate_h5() -> io::Result<()> {
    generate::<EdSh>("ED-SH", "h5.json")
}

#[test]
#[ignore = "generates the H6 VRF vector for the active profile"]
fn generate_h6() -> io::Result<()> {
    generate::<SrSh>("SR-SH", "h6.json")
}

#[test]
fn verify_h5_and_h6() -> io::Result<()> {
    check::<EdSh>("ED-SH", "h5.json")?;
    check::<SrSh>("SR-SH", "h6.json")
}
