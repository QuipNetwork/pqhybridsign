// SPDX-License-Identifier: AGPL-3.0-or-later
//! H5/H6 generation uses the dedicated key and spends one stateless budget unit.
//! Ordinary tests only need the public data for the active profile.

use super::{fixture_dir, vector_json, Vector, INPUT, MASTER_SEED, OUTPUT_CONTEXT};
use pqhybridsign::{
    component::{PqStatefulScheme, PublicKeyFromSecret},
    shrincs::{EdSh, PublicKey, ShrincsScheme, SrSh},
    suite::StatefulSuite,
    vrf::{self, ClassicalVrf},
    vrf_v2,
};
use pqhybridsign_test_support::MemoryBudget;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde::{Deserialize, Serialize};
use std::{fs, io, path::PathBuf};

#[path = "../profile_id/mod.rs"]
mod profile_id;

// Public randomness for the fixture prover only.
const PROOF_RNG_SEED: [u8; 32] = [0x06; 32];

#[derive(Serialize, Deserialize, PartialEq)]
struct ShrincsVector {
    #[serde(flatten)]
    vrf: Vector,
    profile_name: String,
    profile_id_hex: String,
    stored_public_key_hex: String,
    proof_rng_seed_hex: String,
}

fn verified_vector<S: StatefulSuite<Pq = ShrincsScheme>>(
    name: &'static str,
    public: &PublicKey<S>,
    proof: &[u8],
) -> ShrincsVector
where
    S::Classical: ClassicalVrf,
{
    let pk = public.as_ref();
    assert_eq!(proof.len(), vrf::proof_len_stateless::<S>());
    assert!(vrf_v2::verify_stateless::<S>(pk, INPUT, proof));
    assert!(!vrf::verify_stateless::<S>(pk, INPUT, proof));
    let output = vrf_v2::make_bytes_stateless::<S, _>(pk, INPUT, proof, OUTPUT_CONTEXT)
        .expect("verified v2 VRF output");
    ShrincsVector {
        vrf: Vector::new(name, S::LABEL, pk, proof, &output),
        profile_name: ShrincsScheme::NAME.into(),
        profile_id_hex: hex::encode(profile_id::PROFILE_ID),
        stored_public_key_hex: hex::encode(public.stored_form().expect("stored VRF public key")),
        proof_rng_seed_hex: hex::encode(PROOF_RNG_SEED),
    }
}

fn generate<S: StatefulSuite<Pq = ShrincsScheme>>(name: &'static str, file: &str) -> io::Result<()>
where
    S::Classical: ClassicalVrf + PublicKeyFromSecret,
{
    let (key, public) = vrf::derive_stateless_key::<S>(&MASTER_SEED).expect("dedicated VRF key");
    let mut rng = ChaCha20Rng::from_seed(PROOF_RNG_SEED);
    let mut budget = MemoryBudget::default();
    let mut proof = vec![0; vrf::proof_len_stateless::<S>()];
    let written = vrf_v2::sign_stateless(&key, &mut budget, INPUT, &mut rng, &mut proof)
        .expect("stateless v2 VRF proof");
    assert_eq!(written, proof.len());
    assert_eq!(budget.total(), 1);
    let vector = verified_vector(name, &public, &proof);
    let root = std::env::var_os("PQHS_VECTOR_OUT_DIR").map_or_else(fixture_dir, PathBuf::from);
    let directory = root.join(ShrincsScheme::NAME);
    fs::create_dir_all(&directory)?;
    fs::write(directory.join(file), vector_json(&vector))
}

fn check<S: StatefulSuite<Pq = ShrincsScheme>>(name: &'static str, file: &str) -> io::Result<()>
where
    S::Classical: ClassicalVrf,
{
    let path = fixture_dir().join(ShrincsScheme::NAME).join(file);
    let vector: ShrincsVector = serde_json::from_slice(&fs::read(path)?)?;
    let full = hex::decode(&vector.vrf.public_key_hex).expect("full VRF public key");
    let wire = PublicKey::<S>::from_bytes(&full).expect("verify-form VRF public key");
    let stored = hex::decode(&vector.stored_public_key_hex).expect("stored VRF public key");
    let public = PublicKey::<S>::from_stored_commitment_and_bundle(&stored, wire.pq_verify_key())
        .expect("authenticate SHRINCS verify bundle");
    assert_eq!(public.as_ref(), full);
    let proof = hex::decode(&vector.vrf.proof_hex).expect("fixture proof");
    assert!(
        vector == verified_vector(name, &public, &proof),
        "{name} fixture mismatch for {}",
        ShrincsScheme::NAME
    );
    Ok(())
}

#[test]
#[ignore = "derives the dedicated ED-SH key and writes this profile's H5 VRF vector"]
fn generate_h5() -> io::Result<()> {
    generate::<EdSh>("ED-SH", "h5.json")
}

#[test]
#[ignore = "derives the dedicated SR-SH key and writes this profile's H6 VRF vector"]
fn generate_h6() -> io::Result<()> {
    generate::<SrSh>("SR-SH", "h6.json")
}

#[test]
fn verify_h5() -> io::Result<()> {
    check::<EdSh>("ED-SH", "h5.json")
}

#[test]
fn verify_h6() -> io::Result<()> {
    check::<SrSh>("SR-SH", "h6.json")
}
