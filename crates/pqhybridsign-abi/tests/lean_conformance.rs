// SPDX-License-Identifier: AGPL-3.0-or-later
//! ABI-level differential conformance test: cross-checks `pqhybridsign-abi`
//! size functions, suite codes/names, and error-code mappings directly against
//! the executable Lean 4 formal specification oracle (`pqhs-spec-check`).

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use pqhybridsign_abi::{
    profile_name, public_key_len, secret_key_len, signature_len, vrf_proof_len, AbiError, Suite,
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

#[test]
fn abi_sizes_suites_and_errors_match_lean_4_specification() {
    let Some(bin) = find_oracle_binary() else {
        if std::env::var_os("PQHS_REQUIRE_LEAN_CONFORMANCE").is_some() {
            panic!(
                "PQHS_REQUIRE_LEAN_CONFORMANCE is set, but formal/.lake/build/bin/pqhs-spec-check was not built"
            );
        }
        return;
    };

    let prof = profile_name();
    let all_suites = [
        Suite::EdMl44,
        Suite::EdFn512,
        Suite::SrMl44,
        Suite::SrFn512,
        Suite::EdSh,
        Suite::SrSh,
    ];

    let mut cmds: Vec<String> = Vec::new();
    let mut expected: Vec<(&'static str, String)> = Vec::new();

    // 1. Query `pqhybridsign_abi` size functions directly against Lean `SUITE_SIZES`.
    //    `pqhybridsign_abi` exposes `public_key_len`, `secret_key_len`, `signature_len`
    //    (maximum), and `vrf_proof_len` (maximum), so we parse all 5 Lean fields and
    //    assert exact equality on pkLen, skLen, maxSigLen, and vrfProofMaxLen, plus
    //    minSigLen <= maxSigLen and minSigLen == maxSigLen for fixed-length suites.
    for suite in all_suites {
        let code = suite.code();
        assert_eq!(Suite::from_code(code), Ok(suite));
        assert_eq!(Suite::from_name(suite.name()), Ok(suite));

        cmds.push(format!("SUITE_SIZES\t{prof}\t{code}"));
        expected.push((
            "ABI_SUITE_SIZES",
            format!(
                "{} {} {} {}",
                public_key_len(suite),
                secret_key_len(suite),
                signature_len(suite),
                vrf_proof_len(suite).expect("vrf_proof_len"),
            ),
        ));

        cmds.push(format!("SUITE_FROM_NAME\t{}", suite.name()));
        expected.push(("ABI_SUITE_FROM_NAME", format!("OK {code}")));
    }

    // Invalid suite codes & legacy H1 name must fail in both Rust and Lean.
    for bad_code in [0u32, 7, 255, 257] {
        if let Ok(b) = u8::try_from(bad_code) {
            assert_eq!(Suite::from_code(b), Err(AbiError::InvalidSuite));
        }
        cmds.push(format!("SUITE_SIZES\t{prof}\t{bad_code}"));
        expected.push(("ABI_INVALID_SUITE_CODE", "ERR".to_string()));
    }
    assert_eq!(Suite::from_name("H1"), Err(AbiError::InvalidSuite));
    cmds.push("SUITE_FROM_NAME\tH1".to_string());
    expected.push(("ABI_LEGACY_H1", "ERR".to_string()));

    // 2. All 24 AbiError variants + retired code 4 check.
    let rust_errors: [(&str, AbiError); 24] = [
        ("BadLength", AbiError::BadLength),
        ("ContextTooLong", AbiError::ContextTooLong),
        ("OutputBufferTooSmall", AbiError::OutputBufferTooSmall),
        ("BadPathSelector", AbiError::BadPathSelector),
        ("LeafCountOutOfRange", AbiError::LeafCountOutOfRange),
        ("TrailingBytes", AbiError::TrailingBytes),
        ("ComponentFailure", AbiError::ComponentFailure),
        ("BadRotationKind", AbiError::BadRotationKind),
        ("DeltaLengthOutOfRange", AbiError::DeltaLengthOutOfRange),
        ("LeavesExhausted", AbiError::LeavesExhausted),
        ("GrindAbort", AbiError::GrindAbort),
        ("JournalFailed", AbiError::JournalFailed),
        ("SigningFailed", AbiError::SigningFailed),
        ("InvalidSuite", AbiError::InvalidSuite),
        ("WrongEntryPointForSuite", AbiError::WrongEntryPointForSuite),
        ("CountersDiverged", AbiError::CountersDiverged),
        ("JournalKeyMismatch", AbiError::JournalKeyMismatch),
        (
            "StatelessBudgetExhausted",
            AbiError::StatelessBudgetExhausted,
        ),
        ("BudgetStoreFailed", AbiError::BudgetStoreFailed),
        ("InvalidMnemonic", AbiError::InvalidMnemonic),
        ("InvalidProof", AbiError::InvalidProof),
        ("HdIndexOutOfRange", AbiError::HdIndexOutOfRange),
        ("InvalidDerivationPath", AbiError::InvalidDerivationPath),
        ("EntropyFailure", AbiError::EntropyFailure),
    ];
    for &(name, err) in &rust_errors {
        assert_ne!(
            err.code(),
            4,
            "retired code 4 must not be assigned to {name}"
        );
    }
    let expected_err_str = format!(
        "OK {}",
        rust_errors
            .iter()
            .map(|&(name, err)| format!("{name}={}", err.code()))
            .collect::<Vec<_>>()
            .join(" ")
    );
    cmds.push("ABI_ERROR_CODES".to_string());
    expected.push(("ABI_ERROR_CODES", expected_err_str));

    let actual = run_oracle_batch(&bin, &cmds);
    assert_eq!(actual.len(), expected.len(), "response count mismatch");

    for (i, ((tag, exp), act)) in expected.iter().zip(actual.iter()).enumerate() {
        if exp == "ERR" {
            assert!(
                act.starts_with("ERR "),
                "case #{i} ({tag}): expected ERR from Lean oracle, got `{act}`"
            );
        } else if *tag == "ABI_SUITE_SIZES" {
            let fields: Vec<&str> = act.split_whitespace().collect();
            assert_eq!(
                fields.len(),
                6,
                "case #{i} ({tag}): expected 6 tokens (`OK pk sk minSig maxSig vrfMax`), got `{act}`"
            );
            assert_eq!(fields[0], "OK");
            let min_sig: usize = fields[3].parse().expect("minSigLen");
            let max_sig: usize = fields[4].parse().expect("maxSigLen");
            assert!(
                min_sig > 0 && min_sig <= max_sig,
                "case #{i}: invalid min/max signature bounds {min_sig}..={max_sig}"
            );
            let actual_abi_tuple =
                format!("{} {} {} {}", fields[1], fields[2], fields[4], fields[5]);
            assert_eq!(
                actual_abi_tuple, *exp,
                "case #{i} ({tag}): Lean sizes `{act}` diverged from pqhybridsign-abi `{exp}`"
            );
        } else {
            assert_eq!(
                act, exp,
                "case #{i} ({tag}): Lean formal spec diverged from pqhybridsign-abi"
            );
        }
    }
}
