// SPDX-License-Identifier: AGPL-3.0-or-later
//! Seed derivation: BIP-39 mnemonics and hard junctions.

use pqhybridsign::mnemonic::{self, HybridSuite};

use crate::error::AbiError;
use crate::stack::{wiped, StackDepth};
use crate::suite::Suite;

/// Length of a hybrid root seed, in bytes.
pub const ROOT_SEED_LEN: usize = 32;

/// Length of a junction chain code, in bytes.
pub const CHAIN_CODE_LEN: usize = 32;

/// Derive a hard-junction child root seed.
///
/// `[a, b]` in [`derive_hard_junction_path`] means
/// `derive_hard_junction(derive_hard_junction(parent, a), b)`. Order is
/// part of the derivation.
///
/// # The re-keygen hazard
///
/// Derivation is deterministic, so the same parent and the same chain code
/// reach the same child seed on every host that computes it, and therefore
/// the same stateful tree starting at leaf 1. Deriving one child twice on
/// two hosts is the same failure as importing one key twice: both hosts
/// spend leaf 1, and the post-quantum security of that key is gone.
///
/// A derived child must be derived once, then persisted and restored
/// through the validating import path. A key pool spanning several nodes
/// must give each node its own distinct junction. Never re-derive one
/// junction on a second host.
///
/// `out` holds secret material. Wipe it when finished.
///
/// # Errors
///
/// [`AbiError::ComponentFailure`] if the key derivation function fails.
pub fn derive_hard_junction(
    parent_root: &[u8; ROOT_SEED_LEN],
    chain_code: &[u8; CHAIN_CODE_LEN],
    out: &mut [u8; ROOT_SEED_LEN],
) -> Result<(), AbiError> {
    wiped(StackDepth::Small, || {
        derive_hard_junction_unwiped(parent_root, chain_code, out)
    })
}

/// The body of [`derive_hard_junction`], which runs it under the stack wipe.
fn derive_hard_junction_unwiped(
    parent_root: &[u8; ROOT_SEED_LEN],
    chain_code: &[u8; CHAIN_CODE_LEN],
    out: &mut [u8; ROOT_SEED_LEN],
) -> Result<(), AbiError> {
    let child = pqhybridsign::derive::derive_hard_junction(parent_root, chain_code)?;
    out.copy_from_slice(&*child);
    Ok(())
}

/// Apply a sequence of chain codes in order, each child becoming the next
/// parent.
///
/// Every intermediate seed is wiped once the next is derived from it. Only
/// the final seed reaches `out`, and wiping that is the caller's job.
///
/// **An empty `chain_codes` returns `parent_root` unchanged.** That is
/// the identity a path of no junctions should have, and it is a trap for a
/// caller building the path from parsed input: a parse that silently
/// yielded no junctions hands back the parent key rather than failing. A
/// caller that requires at least one junction must check for that itself.
///
/// See [`derive_hard_junction`] for the re-keygen hazard, which applies to
/// every seed this function returns.
///
/// # Errors
///
/// [`AbiError::ComponentFailure`] if the key derivation function fails.
pub fn derive_hard_junction_path(
    parent_root: &[u8; ROOT_SEED_LEN],
    chain_codes: &[[u8; CHAIN_CODE_LEN]],
    out: &mut [u8; ROOT_SEED_LEN],
) -> Result<(), AbiError> {
    wiped(StackDepth::Small, || {
        derive_hard_junction_path_unwiped(parent_root, chain_codes, out)
    })
}

/// The body of [`derive_hard_junction_path`], which runs it under the stack wipe.
fn derive_hard_junction_path_unwiped(
    parent_root: &[u8; ROOT_SEED_LEN],
    chain_codes: &[[u8; CHAIN_CODE_LEN]],
    out: &mut [u8; ROOT_SEED_LEN],
) -> Result<(), AbiError> {
    let child = pqhybridsign::derive::derive_hard_junction_path(parent_root, chain_codes)?;
    out.copy_from_slice(&*child);
    Ok(())
}

/// Length of a BIP-39 root seed, in bytes.
pub const BIP39_ROOT_SEED_LEN: usize = mnemonic::BIP39_ROOT_SEED_LEN;

/// The 64-byte BIP-39 root seed of a recovery phrase
/// (`pqhybridsign::mnemonic::bip39_root_seed_from_mnemonic`; `None` is an
/// empty passphrase). It is not a key: pass it to [`pq_seed`] and
/// [`ed25519_bip44_seed`]. `out` holds secret material. Wipe it when
/// finished.
///
/// # Errors
///
/// [`AbiError::InvalidMnemonic`] if `mnemonic` is not a valid English BIP39
/// mnemonic.
pub fn bip39_root_seed_from_mnemonic(
    mnemonic: &str,
    passphrase: Option<&str>,
    out: &mut [u8; BIP39_ROOT_SEED_LEN],
) -> Result<(), AbiError> {
    wiped(StackDepth::Small, || {
        bip39_root_seed_from_mnemonic_unwiped(mnemonic, passphrase, out)
    })
}

/// The body of [`bip39_root_seed_from_mnemonic`], which runs it under the stack wipe.
fn bip39_root_seed_from_mnemonic_unwiped(
    mnemonic: &str,
    passphrase: Option<&str>,
    out: &mut [u8; BIP39_ROOT_SEED_LEN],
) -> Result<(), AbiError> {
    let seed = mnemonic::bip39_root_seed_from_mnemonic(mnemonic, passphrase.unwrap_or(""))?;
    out.copy_from_slice(&*seed);
    Ok(())
}

/// The post-quantum seed of `suite`'s key at QUIP HD v1 `account` and `index`
/// of the BIP-39 root seed `root` (`pqhybridsign::mnemonic::pq_seed`). Pass it
/// with a classical seed to [`crate::keygen_from_component_seeds`] with the
/// same `suite`. `out` holds secret material. Wipe it when finished.
///
/// # Errors
///
/// [`AbiError::WrongEntryPointForSuite`] for EdSh and SrSh, which have no
/// QUIP HD level. [`AbiError::HdIndexOutOfRange`] if `account` or `index`
/// is `2^31` or more.
pub fn pq_seed(
    suite: Suite,
    root: &[u8; BIP39_ROOT_SEED_LEN],
    account: u32,
    index: u32,
    out: &mut [u8; ROOT_SEED_LEN],
) -> Result<(), AbiError> {
    wiped(StackDepth::Small, || {
        pq_seed_unwiped(suite, root, account, index, out)
    })
}

/// The body of [`pq_seed`], which runs it under the stack wipe.
fn pq_seed_unwiped(
    suite: Suite,
    root: &[u8; BIP39_ROOT_SEED_LEN],
    account: u32,
    index: u32,
    out: &mut [u8; ROOT_SEED_LEN],
) -> Result<(), AbiError> {
    let hybrid = match suite {
        Suite::EdMl44 => HybridSuite::EdMl44,
        Suite::EdFn512 => HybridSuite::EdFn512,
        Suite::SrMl44 => HybridSuite::SrMl44,
        Suite::SrFn512 => HybridSuite::SrFn512,
        Suite::EdSh | Suite::SrSh => return Err(AbiError::WrongEntryPointForSuite),
    };
    let seed = mnemonic::pq_seed(root, hybrid, account, index)?;
    out.copy_from_slice(&*seed);
    Ok(())
}

/// The ed25519 seed at the BIP-44 path `m/44'/354'/account'/0'/index'` of the
/// BIP-39 root seed `root` (`pqhybridsign::mnemonic::ed25519_bip44_seed`): the
/// same ed25519 account as Ledger and Talisman. `out` holds secret material.
/// Wipe it when finished.
///
/// # Errors
///
/// [`AbiError::HdIndexOutOfRange`] if `account` or `index` is `2^31` or
/// more.
pub fn ed25519_bip44_seed(
    root: &[u8; BIP39_ROOT_SEED_LEN],
    account: u32,
    index: u32,
    out: &mut [u8; ROOT_SEED_LEN],
) -> Result<(), AbiError> {
    wiped(StackDepth::Small, || {
        ed25519_bip44_seed_unwiped(root, account, index, out)
    })
}

/// The body of [`ed25519_bip44_seed`], which runs it under the stack wipe.
fn ed25519_bip44_seed_unwiped(
    root: &[u8; BIP39_ROOT_SEED_LEN],
    account: u32,
    index: u32,
    out: &mut [u8; ROOT_SEED_LEN],
) -> Result<(), AbiError> {
    let seed = mnemonic::ed25519_bip44_seed(root, account, index)?;
    out.copy_from_slice(&*seed);
    Ok(())
}

/// The sr25519 seed of the Substrate secret URI `mnemonic` + `path`, as
/// `subkey`, polkadot.js and Talisman derive it
/// (`pqhybridsign::mnemonic::substrate_sr25519_seed`; `None` is an empty
/// password). `path` is empty for the root account, or hard junctions such
/// as `//0` or `//polkadot//0`. `out` holds secret material. Wipe it when
/// finished.
///
/// # Errors
///
/// [`AbiError::InvalidMnemonic`] if `mnemonic` is not a valid English BIP39
/// mnemonic. [`AbiError::InvalidDerivationPath`] if `path` is not hard
/// junctions only.
pub fn substrate_sr25519_seed(
    mnemonic: &str,
    password: Option<&str>,
    path: &str,
    out: &mut [u8; ROOT_SEED_LEN],
) -> Result<(), AbiError> {
    wiped(StackDepth::Small, || {
        substrate_sr25519_seed_unwiped(mnemonic, password, path, out)
    })
}

/// The body of [`substrate_sr25519_seed`], which runs it under the stack wipe.
fn substrate_sr25519_seed_unwiped(
    mnemonic: &str,
    password: Option<&str>,
    path: &str,
    out: &mut [u8; ROOT_SEED_LEN],
) -> Result<(), AbiError> {
    let seed = mnemonic::substrate_sr25519_seed(mnemonic, password.unwrap_or(""), path)?;
    out.copy_from_slice(&*seed);
    Ok(())
}

/// The ed25519 seed of the Substrate secret URI `mnemonic` + `path`
/// (`pqhybridsign::mnemonic::substrate_ed25519_seed`). Otherwise as
/// [`substrate_sr25519_seed`].
///
/// # Errors
///
/// As [`substrate_sr25519_seed`].
pub fn substrate_ed25519_seed(
    mnemonic: &str,
    password: Option<&str>,
    path: &str,
    out: &mut [u8; ROOT_SEED_LEN],
) -> Result<(), AbiError> {
    wiped(StackDepth::Small, || {
        substrate_ed25519_seed_unwiped(mnemonic, password, path, out)
    })
}

/// The body of [`substrate_ed25519_seed`], which runs it under the stack wipe.
fn substrate_ed25519_seed_unwiped(
    mnemonic: &str,
    password: Option<&str>,
    path: &str,
    out: &mut [u8; ROOT_SEED_LEN],
) -> Result<(), AbiError> {
    let seed = mnemonic::substrate_ed25519_seed(mnemonic, password.unwrap_or(""), path)?;
    out.copy_from_slice(&*seed);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_junction_child_differs_from_its_parent_and_its_sibling() {
        let parent = [3u8; ROOT_SEED_LEN];
        let mut a = [0u8; ROOT_SEED_LEN];
        let mut b = [0u8; ROOT_SEED_LEN];
        derive_hard_junction(&parent, &[1u8; CHAIN_CODE_LEN], &mut a).unwrap();
        derive_hard_junction(&parent, &[2u8; CHAIN_CODE_LEN], &mut b).unwrap();
        assert_ne!(a, parent);
        assert_ne!(a, b);
    }

    #[test]
    fn a_path_applies_its_chain_codes_in_order() {
        let parent = [3u8; ROOT_SEED_LEN];
        let first = [1u8; CHAIN_CODE_LEN];
        let second = [2u8; CHAIN_CODE_LEN];

        let mut stepwise = [0u8; ROOT_SEED_LEN];
        derive_hard_junction(&parent, &first, &mut stepwise).unwrap();
        let intermediate = stepwise;
        derive_hard_junction(&intermediate, &second, &mut stepwise).unwrap();

        let mut path = [0u8; ROOT_SEED_LEN];
        derive_hard_junction_path(&parent, &[first, second], &mut path).unwrap();
        assert_eq!(stepwise, path);

        // Order matters.
        let mut reversed = [0u8; ROOT_SEED_LEN];
        derive_hard_junction_path(&parent, &[second, first], &mut reversed).unwrap();
        assert_ne!(path, reversed);
    }

    #[test]
    fn an_empty_path_returns_the_parent() {
        // Documented, not accidental: a caller that parsed an empty path
        // gets the parent key back rather than an error, and must check for
        // that itself.
        let parent = [3u8; ROOT_SEED_LEN];
        let mut out = [0u8; ROOT_SEED_LEN];
        derive_hard_junction_path(&parent, &[], &mut out).unwrap();
        assert_eq!(out, parent);
    }

    const LEGAL: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn root() -> [u8; BIP39_ROOT_SEED_LEN] {
        let mut root = [0u8; BIP39_ROOT_SEED_LEN];
        bip39_root_seed_from_mnemonic(LEGAL, None, &mut root).unwrap();
        root
    }

    /// The core crate's KATs, through the suite mapping.
    #[test]
    fn mnemonic_seeds_match_the_core_kats() {
        let root = root();
        let mut empty = [0u8; BIP39_ROOT_SEED_LEN];
        bip39_root_seed_from_mnemonic(LEGAL, Some(""), &mut empty).unwrap();
        assert_eq!(empty, root, "None and an empty passphrase agree");
        let kats = [
            (
                Suite::EdMl44,
                "c5dffa1142f6fb5d46601c7e7e78217dbec0ee5670550736942554fbd0fd888e",
            ),
            (
                Suite::EdFn512,
                "911b83acf729b23369d0fde097a2a754c8fdb15f6db142f729285c9b26147fa5",
            ),
            (
                Suite::SrMl44,
                "8a3e0015038d15eb561ce716c181cff049880a53a37ad3625431f7193ee18bbb",
            ),
            (
                Suite::SrFn512,
                "742631f4c9c30deeaa966c0e1a449be8b9c2466bd87f3b55d8076d713e32d9e4",
            ),
        ];
        for (suite, want) in kats {
            let mut out = [0u8; ROOT_SEED_LEN];
            pq_seed(suite, &root, 0, 0, &mut out).unwrap();
            assert_eq!(hex(&out), want, "{suite:?}");
        }
        let mut out = [0u8; ROOT_SEED_LEN];
        ed25519_bip44_seed(&root, 1, 7, &mut out).unwrap();
        assert_eq!(
            hex(&out),
            "906963256a91397f8846e3437b39db0da5a5c7f5472144fffe094b3fb927aa5c"
        );
        substrate_ed25519_seed(LEGAL, None, "//polkadot//0", &mut out).unwrap();
        assert_eq!(
            hex(&out),
            "6bb6c89c43244b2f94e4b770f8ea1df6174053293cb699b1f8e6ef9aebf85a51"
        );
    }

    #[test]
    fn mnemonic_seeds_refuse_stateful_suites_bad_levels_paths_and_mnemonics() {
        let root = root();
        let mut out = [0u8; ROOT_SEED_LEN];
        for suite in [Suite::EdSh, Suite::SrSh] {
            assert_eq!(
                pq_seed(suite, &root, 0, 0, &mut out),
                Err(AbiError::WrongEntryPointForSuite)
            );
        }
        assert_eq!(
            pq_seed(Suite::SrFn512, &root, 1 << 31, 0, &mut out),
            Err(AbiError::HdIndexOutOfRange)
        );
        assert_eq!(
            ed25519_bip44_seed(&root, 0, u32::MAX, &mut out),
            Err(AbiError::HdIndexOutOfRange)
        );
        let mut root_out = [0u8; BIP39_ROOT_SEED_LEN];
        assert_eq!(
            bip39_root_seed_from_mnemonic("legal winner", None, &mut root_out),
            Err(AbiError::InvalidMnemonic)
        );
        assert_eq!(
            substrate_sr25519_seed("legal winner", None, "", &mut out),
            Err(AbiError::InvalidMnemonic)
        );
        assert_eq!(
            substrate_ed25519_seed(LEGAL, None, "/0", &mut out),
            Err(AbiError::InvalidDerivationPath)
        );
    }

    /// The classical half of the public key is the polkadot.js sr25519
    /// account `LEGAL//0`.
    #[test]
    fn component_keygen_gives_the_polkadot_js_account() {
        let mut classical = [0u8; ROOT_SEED_LEN];
        substrate_sr25519_seed(LEGAL, None, "//0", &mut classical).unwrap();
        let mut pq = [0u8; ROOT_SEED_LEN];
        pq_seed(Suite::SrFn512, &root(), 0, 0, &mut pq).unwrap();
        let mut sk = vec![0u8; crate::secret_key_len(Suite::SrFn512)];
        let mut pk = vec![0u8; crate::public_key_len(Suite::SrFn512)];
        crate::keygen_from_component_seeds(Suite::SrFn512, &classical, &pq, &mut sk, &mut pk)
            .unwrap();
        assert_eq!(
            hex(&pk[..32]),
            "2621d61eb7dc578366e21f197a343b49dfeb4c0aade440c014f67ead72ce642c"
        );
        assert_eq!(
            crate::keygen_from_component_seeds(
                Suite::SrFn512,
                &classical[..31],
                &pq,
                &mut sk,
                &mut pk
            ),
            Err(AbiError::BadLength)
        );
        assert_eq!(
            crate::keygen_from_component_seeds(Suite::SrSh, &classical, &pq, &mut sk, &mut pk),
            Err(AbiError::WrongEntryPointForSuite)
        );
    }
}
