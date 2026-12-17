// SPDX-License-Identifier: AGPL-3.0-or-later
//! Differential conformance test: cross-checks the compiled Rust workspace
//! byte-for-byte against the executable Lean 4 formal specification oracle
//! (`formal/.lake/build/bin/pqhs-spec-check`).

#![cfg(all(
    feature = "alloc",
    any(
        feature = "profile-256s",
        feature = "profile-256s-sha2",
        feature = "profile-128s-q18",
        feature = "profile-128s-q20"
    )
))]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use pqhybridsign::{
    __conformance,
    budget::{spend_stateless_budget, BudgetKey, StatelessBudgetRejected, StatelessBudgetStore},
    classical::{Ed25519, Sr25519},
    component::{ClassicalScheme, PqScheme, PqStatefulScheme},
    derive::{derive_component_seeds, derive_hard_junction, derive_stateless_vrf_seed},
    encoding_delta::{decode_delta, encode_delta, DeltaSig},
    encoding_path::{
        decode_path_selected, encode_path_selected, PathBody, PathProfile, PathSelectedSig,
        TrustedMaxSignatures,
    },
    error::Error,
    message::{m_prime, public_key_commitment},
    policy::{ConsumingPolicy, LeafPolicyMachine, OwnerAuthorization, Policy},
    pq::Falcon512,
    rotation::{rotation_signature_len, verify_rotation, RotationKind, RotationPayload},
    shrincs::{
        action::{rotation_domain_separator, HYBRID_ACTION_TYPE, HYBRID_DOMAIN_SEPARATOR},
        EdSh, SrSh,
    },
    stateful::{KeyIdentity, LeafIndexStore},
    stateful_composite::PublicKey as StatefulPublicKey,
    suite::{DeltaSuite, StatefulSuite, Suite},
    EdFn512, EdMl44, SrFn512, SrMl44,
};
use sha3::Digest as _;

struct FixedRng([u8; 32]);

impl rand_core::CryptoRng for FixedRng {}

impl rand_core::RngCore for FixedRng {
    fn next_u32(&mut self) -> u32 {
        unreachable!("hedged signing reads a 32-byte seed via try_fill_bytes")
    }
    fn next_u64(&mut self) -> u64 {
        unreachable!("hedged signing reads a 32-byte seed via try_fill_bytes")
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.copy_from_slice(&self.0[..dest.len()]);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn find_oracle_binary() -> Option<PathBuf> {
    let bin = workspace_root().join("formal/.lake/build/bin/pqhs-spec-check");
    if bin.is_file() {
        return Some(bin);
    }
    None
}

fn run_oracle_batch(bin: &Path, commands: &[String]) -> Vec<String> {
    let mut child = Command::new(bin)
        .arg("--stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn pqhs-spec-check");

    let mut stdin = child.stdin.take().expect("stdin");
    let output = std::thread::scope(|s| {
        let writer = s.spawn(move || {
            for cmd in commands {
                writeln!(stdin, "{cmd}").expect("write cmd");
            }
            drop(stdin);
        });
        let out = child.wait_with_output().expect("wait pqhs-spec-check");
        writer.join().expect("stdin writer thread");
        out
    });
    assert!(
        output.status.success(),
        "pqhs-spec-check exited with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("utf8 stdout")
        .lines()
        .map(str::to_string)
        .collect()
}

fn active_profile_name() -> &'static str {
    if cfg!(feature = "profile-256s-sha2") {
        "shrincs-256s-sha2"
    } else if cfg!(feature = "profile-128s-q18") {
        "shrincs-128s-q18"
    } else if cfg!(feature = "profile-128s-q20") {
        "shrincs-128s-q20"
    } else {
        "shrincs-256s"
    }
}

struct MemLeafStore {
    highest: Option<u32>,
}

impl LeafIndexStore for MemLeafStore {
    type Error = ();

    fn highest_accepted(&self) -> Option<u32> {
        self.highest
    }

    fn record(&mut self, leaf: u32) -> Result<(), Self::Error> {
        self.highest = Some(leaf);
        Ok(())
    }
}

struct FaultyBudgetStore {
    consumed: u64,
    read_ok: bool,
    write_ok: bool,
}

impl StatelessBudgetStore for FaultyBudgetStore {
    type Error = ();

    fn consumed(&self, _key: &BudgetKey) -> Result<Option<u64>, Self::Error> {
        if !self.read_ok {
            return Err(());
        }
        Ok(if self.consumed == 0 {
            None
        } else {
            Some(self.consumed)
        })
    }

    fn record(&mut self, _key: &BudgetKey, count: u64) -> Result<(), Self::Error> {
        if !self.write_ok {
            return Err(());
        }
        self.consumed = count;
        Ok(())
    }
}

fn run_rust_policy_trace(init_kind: &str, ops: &[&str]) -> String {
    let mut machine = match init_kind {
        "mono" => LeafPolicyMachine::new_epoch_monotonic(),
        "bmp" => LeafPolicyMachine::new_epoch_bitmap(),
        other => panic!("unknown init_kind: {other}"),
    };
    let mut store = MemLeafStore { highest: None };
    let mut results: Vec<&'static str> = Vec::with_capacity(ops.len());
    for op in ops {
        let mut parts = op.split(':');
        let kind = parts.next().expect("op kind");
        let ok = match kind {
            "A" => {
                let leaf: u32 = parts.next().expect("leaf").parse().expect("u32");
                match machine.active_policy() {
                    Policy::MonotonicIndex => {
                        machine.accept_monotonic_leaf(&mut store, leaf).is_ok()
                    }
                    Policy::LeafBitmap => machine.accept_bitmap_leaf(leaf).is_ok(),
                    Policy::RecoveryRotation => machine.accept_bitmap_leaf(leaf).is_ok(),
                }
            }
            "S" => match parts.next().expect("target") {
                "mono" => machine
                    .switch_consuming_policy(ConsumingPolicy::MonotonicIndex)
                    .is_ok(),
                "bmp" => machine
                    .switch_consuming_policy(ConsumingPolicy::LeafBitmap)
                    .is_ok(),
                "rec" => machine
                    .authorize_recovery(OwnerAuthorization::Granted)
                    .is_ok(),
                other => panic!("unknown switch target: {other}"),
            },
            "R" => machine.arm_recovery(OwnerAuthorization::Granted).is_ok(),
            other => panic!("unknown op: {other}"),
        };
        results.push(if ok { "OK" } else { "ERR" });
    }
    format!("OK {}", results.join(","))
}

fn run_rust_budget_trace(cap: u64, ops: &[(bool, bool)]) -> String {
    let mut store = FaultyBudgetStore {
        consumed: 0,
        read_ok: true,
        write_ok: true,
    };
    let material = [0x42u8; 64];
    let mut results: Vec<String> = Vec::with_capacity(ops.len());
    for &(read_ok, write_ok) in ops {
        store.read_ok = read_ok;
        store.write_ok = write_ok;
        match spend_stateless_budget(&mut store, &material, cap) {
            Ok(_) => results.push(format!("OK:{}", store.consumed)),
            Err(StatelessBudgetRejected::BudgetExhausted { .. }) => {
                results.push("ERR:exhausted".to_string());
            }
            Err(StatelessBudgetRejected::StoreFailed) => {
                results.push("ERR:store".to_string());
            }
            Err(other) => panic!("unexpected rejection: {other:?}"),
        }
    }
    format!("OK {}", results.join(","))
}

#[test]
fn rust_implementation_matches_lean_4_formal_specification_byte_for_byte() {
    let Some(bin) = find_oracle_binary() else {
        if std::env::var_os("PQHS_REQUIRE_LEAN_CONFORMANCE").is_some() {
            panic!(
                "PQHS_REQUIRE_LEAN_CONFORMANCE is set, but formal/.lake/build/bin/pqhs-spec-check was not built"
            );
        }
        return;
    };

    // 1. Run built-in Lean crypto KATs & self-tests.
    let self_test = Command::new(&bin)
        .arg("--self-test")
        .output()
        .expect("run --self-test");
    assert!(
        self_test.status.success(),
        "pqhs-spec-check --self-test failed: {}",
        String::from_utf8_lossy(&self_test.stderr)
    );
    let self_out = String::from_utf8_lossy(&self_test.stdout);
    assert!(
        self_out.contains("pqhs-spec-check: PASS"),
        "unexpected --self-test output: {self_out}"
    );

    // 2. Build a comprehensive batch of differential queries comparing live Rust
    //    outputs against the pure-Lean 4 executable specification.
    let mut cmds: Vec<String> = Vec::new();
    let mut expected: Vec<(&'static str, String)> = Vec::new();

    let all_labels: [&[u8]; 6] = [
        EdMl44::LABEL,
        EdFn512::LABEL,
        SrMl44::LABEL,
        SrFn512::LABEL,
        EdSh::LABEL,
        SrSh::LABEL,
    ];

    // 2a. Public-key commitments (`message::public_key_commitment`) & `M'` framing.
    for (idx, label) in all_labels.iter().enumerate() {
        let pk: Vec<u8> = (0usize..(96 + idx * 17))
            .map(|i| (i.wrapping_mul(31) ^ (idx + 7)) as u8)
            .collect();
        let comm = public_key_commitment(label, &pk);
        cmds.push(format!(
            "PK_COMMIT\t{}\t{}",
            hex::encode(label),
            hex::encode(&pk)
        ));
        expected.push(("PK_COMMIT", format!("OK {}", hex::encode(comm))));

        for (ctx, msg) in [
            (&b""[..], &b""[..]),
            (&b"ctx"[..], &b"hello hybrid world"[..]),
            (&[0xABu8; 255][..], &[0xCDu8; 300][..]),
        ] {
            let framed = m_prime(label, &comm, ctx, msg).expect("m_prime");
            cmds.push(format!(
                "M_PRIME\t{}\t{}\t{}\t{}",
                hex::encode(label),
                hex::encode(&pk),
                hex::encode(ctx),
                hex::encode(msg)
            ));
            expected.push(("M_PRIME", format!("OK {}", hex::encode(framed))));
        }

        // Context > 255 bytes must fail in both Rust and Lean.
        let too_long_ctx = [0x11u8; 256];
        assert!(m_prime(label, &comm, &too_long_ctx, b"x").is_err());
        cmds.push(format!(
            "M_PRIME\t{}\t{}\t{}\t{}",
            hex::encode(label),
            hex::encode(&pk),
            hex::encode(too_long_ctx),
            hex::encode(b"x")
        ));
        expected.push(("M_PRIME_ERR", "ERR".to_string()));
    }

    // 2b. HKDF-SHA256 component seed derivation, hard junctions, and stateless-VRF seeds.
    let root = [0x2Au8; 32];
    for label in all_labels {
        let mut c_seed = [0u8; 32];
        let mut p_seed = [0u8; 32];
        derive_component_seeds(&root, label, &mut c_seed, &mut p_seed).expect("derive_comp");
        cmds.push(format!(
            "DERIVE_COMP\t{}\t{}\t32",
            hex::encode(root),
            hex::encode(label)
        ));
        expected.push((
            "DERIVE_COMP",
            format!("OK {} {}", hex::encode(c_seed), hex::encode(p_seed)),
        ));
    }

    let cc1 = [0x01u8; 32];
    let cc2 = [0xFEu8; 32];
    let child1 = derive_hard_junction(&root, &cc1).expect("junc1");
    let child2 = derive_hard_junction(&child1, &cc2).expect("junc2");
    cmds.push(format!(
        "DERIVE_JUNC\t{}\t{}",
        hex::encode(root),
        hex::encode(cc1)
    ));
    expected.push(("DERIVE_JUNC_1", format!("OK {}", hex::encode(*child1))));
    cmds.push(format!(
        "DERIVE_JUNC\t{}\t{}",
        hex::encode(*child1),
        hex::encode(cc2)
    ));
    expected.push(("DERIVE_JUNC_2", format!("OK {}", hex::encode(*child2))));

    for label in [EdSh::LABEL, SrSh::LABEL] {
        let vrf_seed = derive_stateless_vrf_seed(&root, label).expect("vrf_seed");
        cmds.push(format!(
            "DERIVE_VRF_SEED\t{}\t{}",
            hex::encode(root),
            hex::encode(label)
        ));
        expected.push(("DERIVE_VRF_SEED", format!("OK {}", hex::encode(*vrf_seed))));
    }

    // 2c. KeyIdentity & BudgetKey.
    for label in [EdSh::LABEL, SrSh::LABEL] {
        let fake_vk = [0x5Au8; 164];
        let id = KeyIdentity::derive(label, &fake_vk);
        cmds.push(format!(
            "KEY_IDENTITY\t{}\t{}",
            hex::encode(label),
            hex::encode(fake_vk)
        ));
        expected.push(("KEY_IDENTITY", format!("OK {}", hex::encode(id.as_bytes()))));
    }
    let material = [0x3Cu8; 64];
    let bkey = BudgetKey::from_material(&material);
    cmds.push(format!("BUDGET_KEY\t{}", hex::encode(material)));
    expected.push(("BUDGET_KEY", format!("OK {}", hex::encode(bkey.as_bytes()))));

    // 2d. Delta wire encoding round-trip parity (600, 633, 666, and out-of-range 599).
    let classical_sig = [0xAAu8; 64];
    for pq_len in [600usize, 633, 666] {
        let pq_sig = vec![0x55u8; pq_len];
        let wire = encode_delta(
            &DeltaSig {
                classical: &classical_sig,
                pq: &pq_sig,
            },
            600,
        )
        .expect("encode_delta");
        assert_eq!(wire.len(), 64 + 1 + pq_len);
        let decoded = decode_delta(&wire, 600).expect("decode_delta");
        assert_eq!(decoded.classical, &classical_sig);
        assert_eq!(decoded.pq, pq_sig.as_slice());

        cmds.push(format!(
            "DELTA_ENCODE\t{}\t{}\t600",
            hex::encode(classical_sig),
            hex::encode(&pq_sig)
        ));
        expected.push(("DELTA_ENCODE", format!("OK {}", hex::encode(&wire))));

        cmds.push(format!("DELTA_DECODE\t{}\t600", hex::encode(&wire)));
        expected.push((
            "DELTA_DECODE",
            format!("OK {} {}", hex::encode(classical_sig), hex::encode(&pq_sig)),
        ));
    }
    cmds.push(format!(
        "DELTA_ENCODE\t{}\t{}\t600",
        hex::encode(classical_sig),
        hex::encode(vec![0x55u8; 599])
    ));
    expected.push(("DELTA_ENCODE_OOR", "ERR".to_string()));

    // 2e. Path-selected wire encoding & QPA-11 LeafCount range rejection parity.
    let prof = active_profile_name();
    let path_profile = PathProfile {
        fixed_stateful_len: <EdSh as StatefulSuite>::Pq::FIXED_STATEFUL_SIG_LEN,
        stateless_len: <EdSh as StatefulSuite>::Pq::STATELESS_SIG_LEN,
    };
    let trusted_max = TrustedMaxSignatures::from_verified_bundle(16);
    for leaf_count in [1u32, 7] {
        let body_len = path_profile.stateful_len(leaf_count).expect("stateful_len");
        let pq_body = vec![0x73u8; body_len];
        let wire = encode_path_selected(
            &PathSelectedSig {
                classical: &classical_sig,
                body: PathBody::Stateful {
                    leaf_count,
                    signature: &pq_body,
                },
            },
            &path_profile,
        )
        .expect("encode_path_selected stateful");
        let dec = decode_path_selected(&wire, trusted_max, &path_profile)
            .expect("decode_path_selected stateful");
        assert_eq!(dec.classical, &classical_sig);

        cmds.push(format!(
            "PATH_ENCODE\t{prof}\t1\t{leaf_count}\t{}\t{}",
            hex::encode(classical_sig),
            hex::encode(&pq_body)
        ));
        expected.push(("PATH_ENCODE_STATEFUL", format!("OK {}", hex::encode(&wire))));

        cmds.push(format!("PATH_DECODE\t{prof}\t16\t{}", hex::encode(&wire)));
        expected.push((
            "PATH_DECODE_STATEFUL",
            format!(
                "OK 1 {leaf_count} {} {}",
                hex::encode(classical_sig),
                hex::encode(&pq_body)
            ),
        ));

        // QPA-11: LeafCount > trusted maxSignatures rejected identically in Rust & Lean.
        if leaf_count > 1 {
            let small_max = TrustedMaxSignatures::from_verified_bundle(leaf_count - 1);
            assert!(matches!(
                decode_path_selected(&wire, small_max, &path_profile),
                Err(Error::LeafCountOutOfRange { .. })
            ));
            cmds.push(format!(
                "PATH_DECODE\t{prof}\t{}\t{}",
                leaf_count - 1,
                hex::encode(&wire)
            ));
            expected.push(("PATH_DECODE_QPA11_OOR", "ERR".to_string()));
        }
    }
    // Zero LeafCount (QPA-11) & unknown selector 0x03 rejected in both Rust & Lean.
    let mut bad_zero_leaf = Vec::from(classical_sig);
    bad_zero_leaf.push(0x01);
    bad_zero_leaf.extend_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        decode_path_selected(&bad_zero_leaf, trusted_max, &path_profile),
        Err(Error::LeafCountOutOfRange { .. })
    ));
    cmds.push(format!(
        "PATH_DECODE\t{prof}\t16\t{}",
        hex::encode(&bad_zero_leaf)
    ));
    expected.push(("PATH_DECODE_ZERO_LEAF", "ERR".to_string()));

    let mut bad_selector = Vec::from(classical_sig);
    bad_selector.push(0x03);
    assert!(matches!(
        decode_path_selected(&bad_selector, trusted_max, &path_profile),
        Err(Error::BadPathSelector { .. })
    ));
    cmds.push(format!(
        "PATH_DECODE\t{prof}\t16\t{}",
        hex::encode(&bad_selector)
    ));
    expected.push(("PATH_DECODE_BAD_SELECTOR", "ERR".to_string()));

    // Stateless path-selected roundtrip.
    let stateless_body = vec![0x61u8; path_profile.stateless_len];
    let stateless_wire = encode_path_selected(
        &PathSelectedSig {
            classical: &classical_sig,
            body: PathBody::Stateless {
                signature: &stateless_body,
            },
        },
        &path_profile,
    )
    .expect("encode_path_selected stateless");
    let dec_sl = decode_path_selected(&stateless_wire, trusted_max, &path_profile)
        .expect("decode_path_selected stateless");
    assert_eq!(dec_sl.classical, &classical_sig);
    cmds.push(format!(
        "PATH_ENCODE\t{prof}\t2\t0\t{}\t{}",
        hex::encode(classical_sig),
        hex::encode(&stateless_body)
    ));
    expected.push((
        "PATH_ENCODE_STATELESS",
        format!("OK {}", hex::encode(&stateless_wire)),
    ));
    cmds.push(format!(
        "PATH_DECODE\t{prof}\t16\t{}",
        hex::encode(&stateless_wire)
    ));
    expected.push((
        "PATH_DECODE_STATELESS",
        format!(
            "OK 2 {} {}",
            hex::encode(classical_sig),
            hex::encode(&stateless_body)
        ),
    ));

    // 2f. RotationPayload wire encoding parity (including zero next_commitment on raw wire)
    //     + separate IF-06 installability rejection parity.
    for (kind, kind_byte) in [
        (RotationKind::StatefulGraft, 1u8),
        (RotationKind::FullSwap, 2u8),
    ] {
        let payload = RotationPayload {
            kind,
            current_commitment: [0x11; 32],
            next_commitment: [0x22; 32],
            next_classical_pk: [0x33; 32],
        };
        let mut wire = [0u8; 97];
        payload.encode(&mut wire).expect("encode rotation");
        let decoded = RotationPayload::decode(&wire).expect("decode rotation");
        assert_eq!(decoded, payload);

        cmds.push(format!(
            "ROTATION_ENCODE\t{}\t{}\t{}\t{}",
            kind_byte,
            hex::encode(payload.current_commitment),
            hex::encode(payload.next_commitment),
            hex::encode(payload.next_classical_pk)
        ));
        expected.push(("ROTATION_ENCODE", format!("OK {}", hex::encode(wire))));

        cmds.push(format!("ROTATION_DECODE\t{}", hex::encode(wire)));
        expected.push((
            "ROTATION_DECODE",
            format!(
                "OK {} {} {} {}",
                kind_byte,
                hex::encode(payload.current_commitment),
                hex::encode(payload.next_commitment),
                hex::encode(payload.next_classical_pk)
            ),
        ));

        cmds.push(format!("ROTATION_INSTALLABLE\t{}", hex::encode(wire)));
        expected.push(("ROTATION_INSTALLABLE_OK", "OK true".to_string()));
    }

    // All-zero next_commitment: raw wire encode/decode SUCCEED in both Rust and Lean,
    // while IF-06 installability / verify_rotation REJECTS in both Rust and Lean.
    let zero_next_payload = RotationPayload {
        kind: RotationKind::FullSwap,
        current_commitment: [0x11; 32],
        next_commitment: [0x00; 32],
        next_classical_pk: [0x33; 32],
    };
    let mut zero_wire = [0u8; 97];
    zero_next_payload
        .encode(&mut zero_wire)
        .expect("raw encode allows zero next_commitment");
    assert_eq!(
        RotationPayload::decode(&zero_wire).expect("raw decode allows zero next_commitment"),
        zero_next_payload
    );
    // Rust verify_rotation refuses zero next_commitment (IF-06).
    let mut ed_pk = [0u8; 32];
    let mut ed_sk = [0u8; 64];
    Ed25519::derive(&[0x07u8; 32], &mut ed_sk, &mut ed_pk).expect("ed25519 derive");
    let mut fake_vk = vec![0x5Au8; EdSh::VERIFY_PUBLIC_KEY_LEN];
    fake_vk[..32].copy_from_slice(&ed_pk);
    let current_pk = StatefulPublicKey::<EdSh>::from_bytes(&fake_vk).expect("valid EdSh pk shape");
    let fake_sig = vec![0u8; rotation_signature_len::<EdSh>()];
    assert!(
        verify_rotation::<EdSh>(&current_pk, b"", &zero_next_payload, &fake_sig).is_none(),
        "verify_rotation must reject all-zero next_commitment (IF-06)"
    );
    cmds.push(format!(
        "ROTATION_ENCODE\t2\t{}\t{}\t{}",
        hex::encode(zero_next_payload.current_commitment),
        hex::encode(zero_next_payload.next_commitment),
        hex::encode(zero_next_payload.next_classical_pk)
    ));
    expected.push((
        "ROTATION_ENCODE_ZERO_NEXT",
        format!("OK {}", hex::encode(zero_wire)),
    ));
    cmds.push(format!("ROTATION_DECODE\t{}", hex::encode(zero_wire)));
    expected.push((
        "ROTATION_DECODE_ZERO_NEXT",
        format!(
            "OK 2 {} {} {}",
            hex::encode(zero_next_payload.current_commitment),
            hex::encode(zero_next_payload.next_commitment),
            hex::encode(zero_next_payload.next_classical_pk)
        ),
    ));
    cmds.push(format!("ROTATION_INSTALLABLE\t{}", hex::encode(zero_wire)));
    expected.push(("ROTATION_INSTALLABLE_ZERO_NEXT", "ERR".to_string()));

    // Kind > 255 must be rejected before UInt8.ofNat truncation (257 != 1).
    cmds.push(format!(
        "ROTATION_ENCODE\t257\t{}\t{}\t{}",
        hex::encode([0x11u8; 32]),
        hex::encode([0x22u8; 32]),
        hex::encode([0x33u8; 32])
    ));
    expected.push(("ROTATION_KIND_OVERFLOW_U8", "ERR".to_string()));

    // 2g. QUIP HD v1, BIP-39 root seed, Substrate Ed25519 HDKD, and hard-junction chain codes.
    #[cfg(feature = "mnemonic")]
    {
        use pqhybridsign::mnemonic::{
            bip39_root_seed_from_mnemonic, pq_seed, substrate_ed25519_seed, HybridSuite,
        };
        let bip39_root = [0x42u8; 64];
        for (suite, alg) in [
            (HybridSuite::EdMl44, 0x102u32),
            (HybridSuite::EdFn512, 0x202u32),
            (HybridSuite::SrMl44, 0x302u32),
            (HybridSuite::SrFn512, 0x402u32),
        ] {
            for (account, index) in [(0u32, 0u32), (1, 7), (42, 999)] {
                let seed = pq_seed(&bip39_root, suite, account, index).expect("pq_seed");
                cmds.push(format!(
                    "QUIP_LEAF\t{}\t{}\t{}\t{}",
                    hex::encode(bip39_root),
                    alg,
                    account,
                    index
                ));
                expected.push(("QUIP_LEAF", format!("OK {}", hex::encode(*seed))));
            }
        }
        // Grego W2-002: account >= 2^31 or index >= 2^31 rejected in both Rust & Lean.
        for (account, index) in [(1u32 << 31, 0u32), (0u32, 1u32 << 31), (u32::MAX, 1)] {
            assert!(matches!(
                pq_seed(&bip39_root, HybridSuite::EdMl44, account, index),
                Err(Error::HdIndexOutOfRange { .. })
            ));
            cmds.push(format!(
                "QUIP_LEAF\t{}\t{}\t{}\t{}",
                hex::encode(bip39_root),
                0x102u32,
                account,
                index
            ));
            expected.push(("QUIP_LEAF_HIGH_BIT_ERR", "ERR".to_string()));
        }

        // BIP-39 root seed parity (PBKDF2-HMAC-SHA512 2048 rounds), including
        // ASCII and Unicode JS whitespace collapsing (`IF-03`, `R3-07`: \x0b,
        // \x0c, \u{00a0}, \u{2003}, \u{3000}, and leading/trailing \u{feff}).
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let messy_mnemonic = "  abandon\t\nabandon   abandon abandon abandon abandon abandon abandon abandon abandon abandon about  ";
        let js_ws_mnemonic = "\u{feff}abandon\x0babandon\x0cabandon\u{00a0}abandon\u{2003}abandon\u{3000}abandon abandon abandon abandon abandon abandon about\u{feff}";
        let entropy = [0u8; 16]; // exact entropy for the canonical 12-word abandon..about mnemonic
        for phrase in [mnemonic, messy_mnemonic, js_ws_mnemonic] {
            for passphrase in ["", "TREZOR"] {
                let root_seed =
                    bip39_root_seed_from_mnemonic(phrase, passphrase).expect("bip39_root_seed");
                cmds.push(format!(
                    "BIP39_SEED\t{}\t{}",
                    hex::encode(phrase.as_bytes()),
                    hex::encode(passphrase.as_bytes())
                ));
                expected.push(("BIP39_SEED", format!("OK {}", hex::encode(*root_seed))));
            }
        }
        // Non-ASCII mnemonic word characters (requiring full NFKD tables) fail
        // explicitly out-of-domain instead of returning a silent wrong seed.
        cmds.push(format!(
            "BIP39_SEED\t{}\t{}",
            hex::encode("café abandon".as_bytes()),
            hex::encode(b"")
        ));
        expected.push((
            "BIP39_SEED_NON_ASCII_WORD",
            "ERR non-ascii-mnemonic".to_string(),
        ));

        // Substrate Ed25519 hard derivation & positive CHAIN_CODES parity across
        // ALL 3 branches of `scaleCompactLen`:
        // - 1-byte mode (`len < 64`): short strings & 63-byte junction
        // - 2-byte mode (`64 <= len < 16384`): 64-byte & 300-byte junctions
        // - 4-byte mode (`16384 <= len`): 16,384-byte junction
        let j63 = format!("//{}", "a".repeat(63));
        let j64 = format!("//{}", "a".repeat(64));
        let j300 = format!("//{}", "b".repeat(300));
        let j16384 = format!("//{}", "c".repeat(16384));
        let multi = format!(
            "//0//Alice//{j300_seg}//18446744073709551615",
            j300_seg = "b".repeat(300)
        );
        let positive_paths: Vec<&str> = vec![
            "",
            "//0",
            "//18446744073709551615",
            "//Alice//stash",
            "//this-junction-string-is-definitely-longer-than-thirty-two-bytes",
            &j63,
            &j64,
            &j300,
            &j16384,
            &multi,
        ];
        for path in positive_paths {
            let codes = __conformance::chain_codes(path).expect("rust chain_codes");
            let exp_codes = if codes.is_empty() {
                "OK".to_string()
            } else {
                format!(
                    "OK {}",
                    codes.iter().map(hex::encode).collect::<Vec<_>>().join(" ")
                )
            };
            cmds.push(format!("CHAIN_CODES\t{}", hex::encode(path.as_bytes())));
            expected.push(("CHAIN_CODES_OK", exp_codes));

            let derived = substrate_ed25519_seed(mnemonic, "", path).expect("substrate_ed25519");
            cmds.push(format!(
                "SUBSTRATE_ED25519\t{}\t{}\t{}",
                hex::encode(entropy),
                hex::encode(b""),
                hex::encode(path.as_bytes())
            ));
            expected.push(("SUBSTRATE_ED25519", format!("OK {}", hex::encode(*derived))));
        }

        // Grego W2-003 invalid ASCII paths rejected identically in Rust & Lean.
        for bad_path in [
            "/soft",
            "//18446744073709551616",
            "//0x1234",
            "//+1",
            "//",
            "//Alice/soft",
            "///password",
        ] {
            assert!(
                matches!(
                    substrate_ed25519_seed(mnemonic, "", bad_path),
                    Err(Error::InvalidDerivationPath)
                ),
                "Rust must reject bad path `{bad_path}`"
            );
            cmds.push(format!("CHAIN_CODES\t{}", hex::encode(bad_path.as_bytes())));
            expected.push((
                "CHAIN_CODES_ERR",
                "ERR invalid-derivation-path".to_string(),
            ));
        }

        // R3-07: Legal NFC non-ASCII paths (e.g. "//é") are ACCEPTED by Rust,
        // reported as explicit out-of-domain by ASCII-only `CHAIN_CODES`, and
        // matched byte-for-byte by `CHAIN_CODES_NFC 1`. Decomposed non-NFC
        // `"//e\u{0301}"` is rejected by Rust and `CHAIN_CODES_NFC 0`.
        let nfc_path = "//\u{00e9}";
        let nfc_long = format!("//{}", "\u{00e9}".repeat(33));
        for valid_nfc in [nfc_path, nfc_long.as_str()] {
            let codes = __conformance::chain_codes(valid_nfc).expect("Rust accepts NFC non-ASCII");
            assert!(
                substrate_ed25519_seed(mnemonic, "", valid_nfc).is_ok(),
                "Rust substrate_ed25519_seed must accept NFC `{valid_nfc}`"
            );
            cmds.push(format!("CHAIN_CODES\t{}", hex::encode(valid_nfc.as_bytes())));
            expected.push((
                "CHAIN_CODES_NON_ASCII_OOD",
                "ERR unsupported-non-ascii".to_string(),
            ));
            cmds.push(format!(
                "CHAIN_CODES_NFC\t1\t{}",
                hex::encode(valid_nfc.as_bytes())
            ));
            expected.push((
                "CHAIN_CODES_NFC_OK",
                format!(
                    "OK {}",
                    codes.iter().map(hex::encode).collect::<Vec<_>>().join(" ")
                ),
            ));
        }
        let non_nfc_path = "//e\u{0301}";
        assert!(matches!(
            substrate_ed25519_seed(mnemonic, "", non_nfc_path),
            Err(Error::InvalidDerivationPath)
        ));
        cmds.push(format!(
            "CHAIN_CODES\t{}",
            hex::encode(non_nfc_path.as_bytes())
        ));
        expected.push((
            "CHAIN_CODES_NON_NFC_OOD",
            "ERR unsupported-non-ascii".to_string(),
        ));
        cmds.push(format!(
            "CHAIN_CODES_NFC\t0\t{}",
            hex::encode(non_nfc_path.as_bytes())
        ));
        expected.push(("CHAIN_CODES_NFC_REJECT", "ERR".to_string()));
    }

    // 2h. Hybrid VRF `bound_input` & `binding_message` (`vrf` feature).
    #[cfg(feature = "vrf")]
    {
        use pqhybridsign::vrf::{binding_message, bound_input, VRF_DOMAIN};
        let fake_pk = [0x77u8; 196];
        let comm = public_key_commitment(EdMl44::LABEL, &fake_pk);
        let b_in = bound_input(EdMl44::LABEL, &comm, b"vrf-test-input");
        cmds.push(format!(
            "BOUND_INPUT\t{}\t{}\t{}",
            hex::encode(EdMl44::LABEL),
            hex::encode(fake_pk),
            hex::encode(b"vrf-test-input")
        ));
        expected.push(("BOUND_INPUT", format!("OK {}", hex::encode(b_in))));

        let pre_out = [0x88u8; 32];
        let b_msg = binding_message(VRF_DOMAIN, &b_in, &pre_out);
        cmds.push(format!(
            "BINDING_MSG\t{}\t{}\t{}",
            hex::encode(VRF_DOMAIN),
            hex::encode(b_in),
            hex::encode(pre_out)
        ));
        expected.push(("BINDING_MSG", format!("OK {}", hex::encode(b_msg))));

        cmds.push("DOMAIN_CONSTANT\tvrfDomain".to_string());
        expected.push(("DOMAIN_VRF", format!("OK {}", hex::encode(VRF_DOMAIN))));
    }

    // 2i. IF-04 / F-04 Nonce & Hedged Seed Derivation end-to-end differential parity
    //     against the real compiled `Sr25519` and `Falcon512` implementations
    //     (zero inline SHA-512 closures).
    {
        let mut sr_sk = [0u8; Sr25519::SECRET_KEY_LEN];
        let mut sr_pk = [0u8; Sr25519::PUBLIC_KEY_LEN];
        Sr25519::derive(&[0x13u8; 32], &mut sr_sk, &mut sr_pk).expect("sr25519 derive");

        let mut fn_sk = [0u8; Falcon512::SECRET_KEY_LEN];
        let mut fn_pk = [0u8; Falcon512::PUBLIC_KEY_LEN];
        Falcon512::derive(&[0x19u8; 32], &mut fn_sk, &mut fn_pk).expect("falcon derive");

        let extra = [0x27u8; 32];
        let label = SrMl44::LABEL;
        let msg = b"nonce-seed-conformance-message";

        let seed_cmds = vec![
            format!(
                "NONCE_SEED\tsr25519-det\t{}\t{}\t{}\t{}",
                hex::encode(sr_sk),
                hex::encode(extra),
                hex::encode(label),
                hex::encode(msg)
            ),
            format!(
                "NONCE_SEED\tsr25519-hedged\t{}\t{}\t{}\t{}",
                hex::encode(sr_sk),
                hex::encode(extra),
                hex::encode(label),
                hex::encode(msg)
            ),
            format!(
                "NONCE_SEED\tsr25519-vrf-det\t{}\t{}\t{}\t{}",
                hex::encode(sr_sk),
                hex::encode(extra),
                hex::encode(label),
                hex::encode(msg)
            ),
            format!(
                "NONCE_SEED\tsr25519-vrf-hedged\t{}\t{}\t{}\t{}",
                hex::encode(sr_sk),
                hex::encode(extra),
                hex::encode(label),
                hex::encode(msg)
            ),
            format!(
                "NONCE_SEED\tfalcon-det\t{}\t{}\t{}\t{}",
                hex::encode(fn_sk),
                hex::encode(extra),
                hex::encode(label),
                hex::encode(msg)
            ),
            format!(
                "NONCE_SEED\tfalcon-hedged\t{}\t{}\t{}\t{}",
                hex::encode(fn_sk),
                hex::encode(extra),
                hex::encode(label),
                hex::encode(msg)
            ),
        ];
        let seed_resps = run_oracle_batch(&bin, &seed_cmds);
        let parse_seed = |resp: &str| -> [u8; 32] {
            let hex_str = resp.strip_prefix("OK ").expect("OK seed response");
            let bytes = hex::decode(hex_str).expect("hex seed");
            bytes.try_into().expect("32-byte seed")
        };
        let lean_sr_det = parse_seed(&seed_resps[0]);
        let lean_sr_hedged = parse_seed(&seed_resps[1]);
        let lean_sr_vrf_det = parse_seed(&seed_resps[2]);
        let lean_sr_vrf_hedged = parse_seed(&seed_resps[3]);
        let lean_fn_det = parse_seed(&seed_resps[4]);
        let lean_fn_hedged = parse_seed(&seed_resps[5]);

        // 1. Sr25519::sign_deterministic vs Lean sr25519-det seed
        let mut sig_actual = [0u8; Sr25519::SIGNATURE_LEN];
        let mut sig_from_lean = [0u8; Sr25519::SIGNATURE_LEN];
        Sr25519::sign_deterministic(&sr_sk, msg, &extra, label, &mut sig_actual)
            .expect("sr25519 sign_deterministic");
        __conformance::sr25519_sign_with_seed(&sr_sk, msg, label, &lean_sr_det, &mut sig_from_lean)
            .expect("sr25519 sign_with_seed det");
        assert_eq!(sig_actual, sig_from_lean, "sr25519-det signature mismatch");

        // 2. Sr25519::sign (hedged) vs Lean sr25519-hedged seed
        Sr25519::sign(&sr_sk, msg, label, &mut FixedRng(extra), &mut sig_actual)
            .expect("sr25519 sign hedged");
        __conformance::sr25519_sign_with_seed(
            &sr_sk,
            msg,
            label,
            &lean_sr_hedged,
            &mut sig_from_lean,
        )
        .expect("sr25519 sign_with_seed hedged");
        assert_eq!(
            sig_actual, sig_from_lean,
            "sr25519-hedged signature mismatch"
        );

        // 3 & 4. Sr25519 VRF deterministic & hedged vs Lean VRF seeds
        #[cfg(feature = "vrf")]
        {
            use pqhybridsign::vrf::{ClassicalVrf, PRE_OUTPUT_LEN};
            let mut pre_actual = [0u8; PRE_OUTPUT_LEN];
            let mut pf_actual = [0u8; Sr25519::PROOF_LEN];
            let mut pre_lean = [0u8; PRE_OUTPUT_LEN];
            let mut pf_lean = [0u8; Sr25519::PROOF_LEN];

            Sr25519::vrf_evaluate_deterministic(
                &sr_sk,
                label,
                msg,
                &mut pre_actual,
                &mut pf_actual,
            )
            .expect("sr25519 vrf_evaluate_deterministic");
            __conformance::sr25519_vrf_eval_with_seed(
                &sr_sk,
                label,
                msg,
                &lean_sr_vrf_det,
                &mut pre_lean,
                &mut pf_lean,
            )
            .expect("sr25519 vrf det from lean");
            assert_eq!(pre_actual, pre_lean, "sr25519-vrf-det pre_output mismatch");
            assert_eq!(pf_actual, pf_lean, "sr25519-vrf-det proof mismatch");

            Sr25519::vrf_evaluate(
                &sr_sk,
                label,
                msg,
                &mut FixedRng(extra),
                &mut pre_actual,
                &mut pf_actual,
            )
            .expect("sr25519 vrf_evaluate hedged");
            __conformance::sr25519_vrf_eval_with_seed(
                &sr_sk,
                label,
                msg,
                &lean_sr_vrf_hedged,
                &mut pre_lean,
                &mut pf_lean,
            )
            .expect("sr25519 vrf hedged from lean");
            assert_eq!(
                pre_actual, pre_lean,
                "sr25519-vrf-hedged pre_output mismatch"
            );
            assert_eq!(pf_actual, pf_lean, "sr25519-vrf-hedged proof mismatch");
        }
        #[cfg(not(feature = "vrf"))]
        let _ = (lean_sr_vrf_det, lean_sr_vrf_hedged);

        // 5. Falcon512::sign_deterministic vs Lean falcon-det seed
        let mut fn_actual = [0u8; Falcon512::SIGNATURE_LEN];
        let mut fn_from_lean = [0u8; Falcon512::SIGNATURE_LEN];
        Falcon512::sign_deterministic(&fn_sk, msg, &extra, &mut fn_actual)
            .expect("falcon sign_deterministic");
        __conformance::falcon512_sign_with_seed(&fn_sk, msg, &lean_fn_det, &mut fn_from_lean)
            .expect("falcon sign_with_seed det");
        assert_eq!(fn_actual, fn_from_lean, "falcon-det signature mismatch");

        // 6. Falcon512::sign (hedged) vs Lean falcon-hedged seed
        Falcon512::sign(&fn_sk, msg, &mut FixedRng(extra), &mut fn_actual)
            .expect("falcon sign hedged");
        __conformance::falcon512_sign_with_seed(&fn_sk, msg, &lean_fn_hedged, &mut fn_from_lean)
            .expect("falcon sign_with_seed hedged");
        assert_eq!(fn_actual, fn_from_lean, "falcon-hedged signature mismatch");
    }

    // 2j. LeafPolicyMachine trace parity (Rust vs Lean).
    {
        let mono_ops = [
            "A:0", "S:bmp", "S:mono", "A:1", "A:1", "S:bmp", "A:5", "A:3", "S:rec", "A:6", "R",
        ];
        let rust_mono = run_rust_policy_trace("mono", &mono_ops);
        cmds.push(format!("POLICY_TRACE\tmono\t{}", mono_ops.join(",")));
        expected.push(("POLICY_TRACE_MONO", rust_mono));

        let bmp_ops = [
            "A:0", "A:4097", "A:10", "A:2", "A:10", "S:mono", "A:4096", "S:rec", "A:3", "R",
        ];
        let rust_bmp = run_rust_policy_trace("bmp", &bmp_ops);
        cmds.push(format!("POLICY_TRACE\tbmp\t{}", bmp_ops.join(",")));
        expected.push(("POLICY_TRACE_BMP", rust_bmp));
    }

    // 2k. StatelessBudgetStore trace parity (Rust vs Lean).
    {
        let ops = [
            (true, true),
            (false, true),
            (true, false),
            (true, true),
            (true, true),
        ];
        let rust_budget = run_rust_budget_trace(2, &ops);
        let ops_str = ops
            .iter()
            .map(|&(r, w)| format!("S:{}:{}", u8::from(r), u8::from(w)))
            .collect::<Vec<_>>()
            .join(",");
        cmds.push(format!("BUDGET_TRACE\t2\t{ops_str}"));
        expected.push(("BUDGET_TRACE", rust_budget));
    }

    // 2l. Complete Domain Constant & Suite/Rotation Label Parity against
    //     compiled `pqhybridsign` library constants (all 25 `namedDomainConstants`
    //     + all 6 active suite labels + both active rotation labels).
    {
        let direct_domain_names: Vec<&str> = vec![
            "keyCommitmentDomain",
            "hkdfSalt",
            "hkdfClassicalPrefix",
            "hkdfPqPrefix",
            "hkdfJunctionPrefix",
            "hkdfVrfStatelessPrefix",
            "sr25519NonceSeedDomain",
            "sr25519HedgedSeedDomain",
            "falconNonceSeedDomain",
            "falconHedgedSeedDomain",
            "keyIdentityDomain",
            #[cfg(feature = "vrf")]
            "sr25519VrfNonceSeedDomain",
            #[cfg(feature = "vrf")]
            "sr25519VrfHedgedSeedDomain",
            #[cfg(feature = "vrf")]
            "vrfBindingDomain",
            #[cfg(feature = "vrf")]
            "vrfDomain",
            #[cfg(feature = "vrf")]
            "vrfInputDomain",
            #[cfg(feature = "vrf")]
            "ed25519VrfHkdfSalt",
            #[cfg(feature = "mnemonic")]
            "quipHdMasterKey",
            #[cfg(feature = "mnemonic")]
            "bip32Ed25519MasterKey",
            #[cfg(feature = "mnemonic")]
            "substrateEd25519Hdkd",
            #[cfg(feature = "mnemonic")]
            "bip39MnemonicSaltPrefix",
        ];
        for name in direct_domain_names {
            let rust_bytes = __conformance::domain_constant(name)
                .unwrap_or_else(|| panic!("missing library domain constant `{name}`"));
            cmds.push(format!("DOMAIN_CONSTANT\t{name}"));
            expected.push(("DOMAIN_CONSTANT", format!("OK {}", hex::encode(rust_bytes))));
        }

        // Cross-check SHRINCS Keccak-256 preimages and rotation domain separator
        // prefix directly against `HYBRID_DOMAIN_SEPARATOR`, `HYBRID_ACTION_TYPE`,
        // and `rotation_domain_separator`.
        let preimage_cmds = vec![
            "DOMAIN_CONSTANT\tshrincsDomainSeparatorPreimage".to_string(),
            "DOMAIN_CONSTANT\tshrincsActionTypePreimage".to_string(),
            "DOMAIN_CONSTANT\tshrincsRotateDsPrefix".to_string(),
            "DOMAIN_CONSTANT\tcryptoKeyVrfDomain".to_string(),
        ];
        let preimage_resps = run_oracle_batch(&bin, &preimage_cmds);
        let decode_ok = |resp: &str| -> Vec<u8> {
            hex::decode(resp.strip_prefix("OK ").expect("OK domain response")).expect("hex")
        };
        let ds_pre = decode_ok(&preimage_resps[0]);
        let at_pre = decode_ok(&preimage_resps[1]);
        let rot_pre = decode_ok(&preimage_resps[2]);
        let crypto_vrf = decode_ok(&preimage_resps[3]);
        let ds_digest: [u8; 32] = sha3::Keccak256::digest(&ds_pre).into();
        let at_digest: [u8; 32] = sha3::Keccak256::digest(&at_pre).into();
        assert_eq!(ds_digest, HYBRID_DOMAIN_SEPARATOR);
        assert_eq!(at_digest, HYBRID_ACTION_TYPE);
        let next_pk = [0x5Au8; 32];
        for kind in [RotationKind::StatefulGraft, RotationKind::FullSwap] {
            let mut h = sha3::Keccak256::new();
            h.update(&rot_pre);
            h.update(next_pk);
            h.update([kind.to_u8()]);
            let rot_digest: [u8; 32] = h.finalize().into();
            assert_eq!(rot_digest, rotation_domain_separator(&next_pk, kind));
        }
        assert!(
            !crypto_vrf.is_empty(),
            "reserved external domain must be non-empty"
        );

        // All 6 active suite labels and both active rotation labels directly from
        // `Suite::LABEL`, `DeltaSuite::LABEL`, `StatefulSuite::LABEL`, and
        // `StatefulSuite::ROTATE_LABEL`.
        let suite_labels: [(u8, &[u8]); 6] = [
            (1, EdMl44::LABEL),
            (2, EdFn512::LABEL),
            (3, SrMl44::LABEL),
            (4, SrFn512::LABEL),
            (5, EdSh::LABEL),
            (6, SrSh::LABEL),
        ];
        for (code, lbl) in suite_labels {
            cmds.push(format!("SUITE_LABEL\t{prof}\t{code}"));
            expected.push(("SUITE_LABEL", format!("OK {}", hex::encode(lbl))));
        }
        for (code, rlbl) in [(5u8, EdSh::ROTATE_LABEL), (6u8, SrSh::ROTATE_LABEL)] {
            cmds.push(format!("ROTATE_LABEL\t{prof}\t{code}"));
            expected.push(("ROTATE_LABEL", format!("OK {}", hex::encode(rlbl))));
        }
    }

    // 2m. Compiled suite wire-size table parity across all 6 suites & active profile
    //     (EXACT 5-field match including VRF proof max length — never prefix matching!).
    #[cfg(feature = "vrf")]
    let vrf_lens: [usize; 6] = [
        pqhybridsign::vrf::proof_len::<EdMl44>(),
        pqhybridsign::vrf::max_proof_len_delta::<EdFn512>(),
        pqhybridsign::vrf::proof_len::<SrMl44>(),
        pqhybridsign::vrf::max_proof_len_delta::<SrFn512>(),
        pqhybridsign::vrf::proof_len_stateless::<EdSh>(),
        pqhybridsign::vrf::proof_len_stateless::<SrSh>(),
    ];
    #[cfg(not(feature = "vrf"))]
    let vrf_lens: [usize; 6] = [
        32 + 48 + (EdMl44::SIGNATURE_LEN - 64),
        32 + 48 + (EdFn512::MAX_SIGNATURE_LEN - 64),
        32 + 64 + (SrMl44::SIGNATURE_LEN - 64),
        32 + 64 + (SrFn512::MAX_SIGNATURE_LEN - 64),
        32 + 48 + <EdSh as StatefulSuite>::Pq::STATELESS_SIG_LEN,
        32 + 64 + <SrSh as StatefulSuite>::Pq::STATELESS_SIG_LEN,
    ];

    let check_sizes: [(u8, usize, usize, usize, usize, usize); 6] = [
        (
            1,
            EdMl44::PUBLIC_KEY_LEN,
            EdMl44::SECRET_KEY_LEN,
            EdMl44::SIGNATURE_LEN,
            EdMl44::SIGNATURE_LEN,
            vrf_lens[0],
        ),
        (
            2,
            EdFn512::PUBLIC_KEY_LEN,
            EdFn512::SECRET_KEY_LEN,
            64 + 1 + 600,
            EdFn512::MAX_SIGNATURE_LEN,
            vrf_lens[1],
        ),
        (
            3,
            SrMl44::PUBLIC_KEY_LEN,
            SrMl44::SECRET_KEY_LEN,
            SrMl44::SIGNATURE_LEN,
            SrMl44::SIGNATURE_LEN,
            vrf_lens[2],
        ),
        (
            4,
            SrFn512::PUBLIC_KEY_LEN,
            SrFn512::SECRET_KEY_LEN,
            64 + 1 + 600,
            SrFn512::MAX_SIGNATURE_LEN,
            vrf_lens[3],
        ),
        (
            5,
            EdSh::VERIFY_PUBLIC_KEY_LEN,
            pqhybridsign::stateful_composite::SecretKey::<EdSh>::exported_len(),
            64 + 1 + 4 + <EdSh as StatefulSuite>::Pq::FIXED_STATEFUL_SIG_LEN + 32,
            usize::max(
                64 + 1
                    + 4
                    + <EdSh as StatefulSuite>::Pq::FIXED_STATEFUL_SIG_LEN
                    + 32 * (<EdSh as StatefulSuite>::Pq::LEAF_CAPACITY_LIMIT as usize),
                64 + 1 + <EdSh as StatefulSuite>::Pq::STATELESS_SIG_LEN,
            ),
            vrf_lens[4],
        ),
        (
            6,
            SrSh::VERIFY_PUBLIC_KEY_LEN,
            pqhybridsign::stateful_composite::SecretKey::<SrSh>::exported_len(),
            64 + 1 + 4 + <SrSh as StatefulSuite>::Pq::FIXED_STATEFUL_SIG_LEN + 32,
            usize::max(
                64 + 1
                    + 4
                    + <SrSh as StatefulSuite>::Pq::FIXED_STATEFUL_SIG_LEN
                    + 32 * (<SrSh as StatefulSuite>::Pq::LEAF_CAPACITY_LIMIT as usize),
                64 + 1 + <SrSh as StatefulSuite>::Pq::STATELESS_SIG_LEN,
            ),
            vrf_lens[5],
        ),
    ];
    for (code, pk_len, sk_len, min_sig, max_sig, vrf_max) in check_sizes {
        cmds.push(format!("SUITE_SIZES\t{prof}\t{code}"));
        expected.push((
            "SUITE_SIZES",
            format!("OK {pk_len} {sk_len} {min_sig} {max_sig} {vrf_max}"),
        ));
    }
    // Code > 255 must fail before UInt8.ofNat truncation (257 != 1).
    cmds.push(format!("SUITE_SIZES\t{prof}\t257"));
    expected.push(("SUITE_SIZES_OVERFLOW_U8", "ERR".to_string()));

    let actual = run_oracle_batch(&bin, &cmds);
    assert_eq!(actual.len(), expected.len(), "response count mismatch");

    for (i, ((tag, exp), act)) in expected.iter().zip(actual.iter()).enumerate() {
        if exp == "ERR" {
            assert!(
                act.starts_with("ERR "),
                "case #{i} ({tag}): expected ERR from Lean oracle, got `{act}`"
            );
        } else {
            assert_eq!(
                act, exp,
                "case #{i} ({tag}): Lean formal spec diverged from Rust implementation"
            );
        }
    }
}
