// SPDX-License-Identifier: AGPL-3.0-or-later
//! Crate-internal differential conformance tests against the Lean 4 oracle
//! (`formal/.lake/build/bin/pqhs-spec-check`).
//!
//! Lives under `#[cfg(all(test, feature = "alloc"))]` so `pub(crate)` signing
//! helpers, `mnemonic::chain_codes`, and internal domain constants are verified
//! directly without exporting any unhedged signing hook in the published crate.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::string::{String, ToString};
use std::vec;
use std::vec::Vec;

use crate::classical::Sr25519;
use crate::component::{ClassicalScheme, PqScheme};
use crate::pq::Falcon512;
use crate::seeded_rng::SeededRng;
use crate::suite::Suite;
use crate::SrMl44;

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

fn find_oracle_binary() -> Option<PathBuf> {
    let bin = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .join("formal/.lake/build/bin/pqhs-spec-check");
    bin.is_file().then_some(bin)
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
        .map(ToString::to_string)
        .collect()
}

fn domain_constant(name: &str) -> Option<&'static [u8]> {
    match name {
        "keyCommitmentDomain" => Some(crate::message::KEY_COMMITMENT_DOMAIN),
        "hkdfSalt" => Some(crate::derive::SALT),
        "hkdfClassicalPrefix" => Some(crate::derive::CLASSICAL_INFO_PREFIX),
        "hkdfPqPrefix" => Some(crate::derive::PQ_INFO_PREFIX),
        "hkdfJunctionPrefix" => Some(crate::derive::JUNCTION_INFO_PREFIX),
        "hkdfVrfStatelessPrefix" => Some(crate::derive::VRF_STATELESS_INFO_PREFIX),
        "sr25519NonceSeedDomain" => Some(crate::classical::sr25519::NONCE_SEED_DOMAIN),
        "sr25519HedgedSeedDomain" => Some(crate::classical::sr25519::HEDGED_SEED_DOMAIN),
        #[cfg(feature = "vrf")]
        "sr25519VrfNonceSeedDomain" => {
            Some(crate::classical::sr25519::vrf_impl::VRF_NONCE_SEED_DOMAIN)
        }
        #[cfg(feature = "vrf")]
        "sr25519VrfHedgedSeedDomain" => {
            Some(crate::classical::sr25519::vrf_impl::VRF_HEDGED_SEED_DOMAIN)
        }
        "falconNonceSeedDomain" => Some(crate::pq::falcon::NONCE_SEED_DOMAIN),
        "falconHedgedSeedDomain" => Some(crate::pq::falcon::HEDGED_SEED_DOMAIN),
        #[cfg(feature = "vrf")]
        "vrfBindingDomain" => Some(crate::vrf::BINDING_DOMAIN),
        #[cfg(feature = "vrf")]
        "vrfDomain" => Some(crate::vrf::VRF_DOMAIN),
        #[cfg(feature = "vrf")]
        "vrfInputDomain" => Some(crate::vrf::INPUT_DOMAIN),
        #[cfg(feature = "vrf")]
        "ed25519VrfHkdfSalt" => Some(crate::classical::ed25519::vrf_impl::MAKE_BYTES_SALT),
        "keyIdentityDomain" => Some(crate::stateful::KEY_IDENTITY_DOMAIN),
        #[cfg(feature = "mnemonic")]
        "quipHdMasterKey" => Some(crate::mnemonic::QUIP_SEED_KEY),
        #[cfg(feature = "mnemonic")]
        "bip32Ed25519MasterKey" => Some(crate::mnemonic::BIP32_ED25519_KEY),
        #[cfg(feature = "mnemonic")]
        "substrateEd25519Hdkd" => Some(crate::mnemonic::ED25519_HDKD),
        #[cfg(feature = "mnemonic")]
        "bip39MnemonicSaltPrefix" => Some(crate::mnemonic::BIP39_SALT_PREFIX),
        _ => None,
    }
}

#[test]
fn internal_hooks_match_lean_4_formal_specification_byte_for_byte() {
    let required = std::env::var("PQHS_REQUIRE_LEAN_CONFORMANCE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let Some(bin) = find_oracle_binary() else {
        assert!(
            !required,
            "PQHS_REQUIRE_LEAN_CONFORMANCE=1 set, but formal/.lake/build/bin/pqhs-spec-check was not found"
        );
        return;
    };

    // 1. IF-04 / F-04 Nonce & Hedged Seed Derivation end-to-end differential parity
    //    against the real compiled `Sr25519` and `Falcon512` implementations.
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
            std::format!(
                "NONCE_SEED\tsr25519-det\t{}\t{}\t{}\t{}",
                hex::encode(sr_sk),
                hex::encode(extra),
                hex::encode(label),
                hex::encode(msg)
            ),
            std::format!(
                "NONCE_SEED\tsr25519-hedged\t{}\t{}\t{}\t{}",
                hex::encode(sr_sk),
                hex::encode(extra),
                hex::encode(label),
                hex::encode(msg)
            ),
            std::format!(
                "NONCE_SEED\tsr25519-vrf-det\t{}\t{}\t{}\t{}",
                hex::encode(sr_sk),
                hex::encode(extra),
                hex::encode(label),
                hex::encode(msg)
            ),
            std::format!(
                "NONCE_SEED\tsr25519-vrf-hedged\t{}\t{}\t{}\t{}",
                hex::encode(sr_sk),
                hex::encode(extra),
                hex::encode(label),
                hex::encode(msg)
            ),
            std::format!(
                "NONCE_SEED\tfalcon-det\t{}\t{}\t{}\t{}",
                hex::encode(fn_sk),
                hex::encode(extra),
                hex::encode(label),
                hex::encode(msg)
            ),
            std::format!(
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

        let mut sig_actual = [0u8; Sr25519::SIGNATURE_LEN];
        let mut sig_from_lean = [0u8; Sr25519::SIGNATURE_LEN];
        Sr25519::sign_deterministic(&sr_sk, msg, &extra, label, &mut sig_actual)
            .expect("sr25519 sign_deterministic");
        crate::classical::sr25519::sign_with_rng(
            &sr_sk,
            msg,
            label,
            &mut SeededRng::new(lean_sr_det),
            &mut sig_from_lean,
        )
        .expect("sr25519 sign_with_rng det");
        assert_eq!(sig_actual, sig_from_lean, "sr25519-det signature mismatch");

        Sr25519::sign(&sr_sk, msg, label, &mut FixedRng(extra), &mut sig_actual)
            .expect("sr25519 sign hedged");
        crate::classical::sr25519::sign_with_rng(
            &sr_sk,
            msg,
            label,
            &mut SeededRng::new(lean_sr_hedged),
            &mut sig_from_lean,
        )
        .expect("sr25519 sign_with_rng hedged");
        assert_eq!(
            sig_actual, sig_from_lean,
            "sr25519-hedged signature mismatch"
        );

        #[cfg(feature = "vrf")]
        {
            use crate::vrf::{ClassicalVrf, PRE_OUTPUT_LEN};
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
            crate::classical::sr25519::vrf_impl::evaluate_with_rng(
                &sr_sk,
                label,
                msg,
                &mut SeededRng::new(lean_sr_vrf_det),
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
            crate::classical::sr25519::vrf_impl::evaluate_with_rng(
                &sr_sk,
                label,
                msg,
                &mut SeededRng::new(lean_sr_vrf_hedged),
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

        let mut fn_actual = [0u8; Falcon512::SIGNATURE_LEN];
        let mut fn_from_lean = [0u8; Falcon512::SIGNATURE_LEN];
        Falcon512::sign_deterministic(&fn_sk, msg, &extra, &mut fn_actual)
            .expect("falcon sign_deterministic");
        crate::pq::falcon::sign_with_seed(&fn_sk, msg, &lean_fn_det, &mut fn_from_lean)
            .expect("falcon sign_with_seed det");
        assert_eq!(fn_actual, fn_from_lean, "falcon-det signature mismatch");

        Falcon512::sign(&fn_sk, msg, &mut FixedRng(extra), &mut fn_actual)
            .expect("falcon sign hedged");
        crate::pq::falcon::sign_with_seed(&fn_sk, msg, &lean_fn_hedged, &mut fn_from_lean)
            .expect("falcon sign_with_seed hedged");
        assert_eq!(fn_actual, fn_from_lean, "falcon-hedged signature mismatch");
    }

    let mut cmds: Vec<String> = Vec::new();
    let mut expected: Vec<(&'static str, String)> = Vec::new();

    // 2. Direct `crate::mnemonic::chain_codes` parity across 1/2/4-byte SCALE
    //    lengths and valid NFC non-ASCII paths.
    #[cfg(feature = "mnemonic")]
    {
        let j63 = std::format!("//{}", "a".repeat(63));
        let j64 = std::format!("//{}", "a".repeat(64));
        let j300 = std::format!("//{}", "b".repeat(300));
        let j16384 = std::format!("//{}", "c".repeat(16384));
        let multi = std::format!(
            "//0//Alice//{j300_seg}//18446744073709551615",
            j300_seg = "b".repeat(300)
        );
        for path in [
            "",
            "//0",
            "//18446744073709551615",
            "//Alice//stash",
            "//this-junction-string-is-definitely-longer-than-thirty-two-bytes",
            j63.as_str(),
            j64.as_str(),
            j300.as_str(),
            j16384.as_str(),
            multi.as_str(),
        ] {
            let codes = crate::mnemonic::chain_codes(path).expect("rust chain_codes");
            let exp_codes = if codes.is_empty() {
                "OK".to_string()
            } else {
                std::format!(
                    "OK {}",
                    codes.iter().map(hex::encode).collect::<Vec<_>>().join(" ")
                )
            };
            cmds.push(std::format!(
                "CHAIN_CODES\t{}",
                hex::encode(path.as_bytes())
            ));
            expected.push(("CHAIN_CODES_OK", exp_codes));
        }

        let nfc_path = "//\u{00e9}";
        let nfc_long = std::format!("//{}", "\u{00e9}".repeat(33));
        for valid_nfc in [nfc_path, nfc_long.as_str()] {
            let codes = crate::mnemonic::chain_codes(valid_nfc).expect("Rust accepts NFC");
            cmds.push(std::format!(
                "CHAIN_CODES_NFC\t1\t{}",
                hex::encode(valid_nfc.as_bytes())
            ));
            expected.push((
                "CHAIN_CODES_NFC_OK",
                std::format!(
                    "OK {}",
                    codes.iter().map(hex::encode).collect::<Vec<_>>().join(" ")
                ),
            ));
        }
    }

    // 3. Complete internal `DOMAIN_CONSTANT` parity against compiled constants.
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
        let rust_bytes =
            domain_constant(name).unwrap_or_else(|| panic!("missing domain constant `{name}`"));
        cmds.push(std::format!("DOMAIN_CONSTANT\t{name}"));
        expected.push((
            "DOMAIN_CONSTANT",
            std::format!("OK {}", hex::encode(rust_bytes)),
        ));
    }

    let actual = run_oracle_batch(&bin, &cmds);
    assert_eq!(actual.len(), expected.len(), "response count mismatch");
    for (i, ((tag, exp), act)) in expected.iter().zip(actual.iter()).enumerate() {
        assert_eq!(
            act, exp,
            "internal case #{i} ({tag}): Lean formal spec diverged from Rust implementation"
        );
    }
}
