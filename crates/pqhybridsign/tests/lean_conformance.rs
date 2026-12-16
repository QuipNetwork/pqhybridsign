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
    budget::BudgetKey,
    component::PqStatefulScheme,
    derive::{derive_component_seeds, derive_hard_junction, derive_stateless_vrf_seed},
    encoding_delta::{decode_delta, encode_delta, DeltaSig},
    message::{m_prime, public_key_commitment},
    rotation::{RotationKind, RotationPayload},
    shrincs::{EdSh, SrSh},
    stateful::KeyIdentity,
    suite::{DeltaSuite, StatefulSuite, Suite},
    EdFn512, EdMl44, SrFn512, SrMl44,
};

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

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        for cmd in commands {
            writeln!(stdin, "{cmd}").expect("write cmd");
        }
    }

    let output = child.wait_with_output().expect("wait pqhs-spec-check");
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

    // 2e. RotationPayload wire encoding + IF-06 zero next_commitment rejection parity.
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
    }
    cmds.push(format!(
        "ROTATION_ENCODE\t2\t{}\t{}\t{}",
        hex::encode([0x11u8; 32]),
        hex::encode([0x00u8; 32]),
        hex::encode([0x33u8; 32])
    ));
    expected.push(("ROTATION_ZERO_NEXT", "ERR".to_string()));

    // 2f. QUIP HD v1 leaf derivation (`mnemonic::pq_seed`).
    #[cfg(feature = "mnemonic")]
    {
        use pqhybridsign::mnemonic::{pq_seed, HybridSuite};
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
    }

    // 2g. Hybrid VRF `bound_input` & `binding_message` (`vrf` feature).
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
    }

    // 2h. Compiled suite wire-size table parity across all 6 suites & active profile.
    let prof = active_profile_name();
    let check_sizes: [(u8, usize, usize, usize, usize); 6] = [
        (
            1,
            EdMl44::PUBLIC_KEY_LEN,
            EdMl44::SECRET_KEY_LEN,
            EdMl44::SIGNATURE_LEN,
            EdMl44::SIGNATURE_LEN,
        ),
        (
            2,
            EdFn512::PUBLIC_KEY_LEN,
            EdFn512::SECRET_KEY_LEN,
            64 + 1 + 600,
            EdFn512::MAX_SIGNATURE_LEN,
        ),
        (
            3,
            SrMl44::PUBLIC_KEY_LEN,
            SrMl44::SECRET_KEY_LEN,
            SrMl44::SIGNATURE_LEN,
            SrMl44::SIGNATURE_LEN,
        ),
        (
            4,
            SrFn512::PUBLIC_KEY_LEN,
            SrFn512::SECRET_KEY_LEN,
            64 + 1 + 600,
            SrFn512::MAX_SIGNATURE_LEN,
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
        ),
    ];
    for (code, pk_len, sk_len, min_sig, max_sig) in check_sizes {
        cmds.push(format!("SUITE_SIZES\t{prof}\t{code}"));
        expected.push((
            "SUITE_SIZES",
            format!("OK {pk_len} {sk_len} {min_sig} {max_sig}"),
        ));
    }

    let actual = run_oracle_batch(&bin, &cmds);
    assert_eq!(actual.len(), expected.len(), "response count mismatch");

    for (i, ((tag, exp), act)) in expected.iter().zip(actual.iter()).enumerate() {
        if exp == "ERR" {
            assert!(
                act.starts_with("ERR "),
                "case #{i} ({tag}): expected ERR from Lean oracle, got `{act}`"
            );
        } else if *tag == "SUITE_SIZES" {
            assert!(
                act.starts_with(exp),
                "case #{i} ({tag}): Lean sizes `{act}` did not match Rust prefix `{exp}`"
            );
        } else {
            assert_eq!(
                act, exp,
                "case #{i} ({tag}): Lean formal spec diverged from Rust implementation"
            );
        }
    }
}
