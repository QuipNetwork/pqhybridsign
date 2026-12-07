// SPDX-License-Identifier: AGPL-3.0-or-later
//! Component seeds from a BIP-39 recovery phrase.
//!
//! A phrase derives each half of a hybrid key on its own path. Neither
//! half's seed reveals the root or the other half, so a classical key can
//! be shared with an existing wallet without exposing the post-quantum key.
//!
//! - [`pq_seed`]: the post-quantum seed, by QUIP HD v1, byte for byte as the
//!   QUIP EVM SDK's `hd.ts` (ethereum-sdk `src/v1/shrincs/hd.ts` at
//!   `77204ed8`).
//! - [`substrate_seed`]: the classical seed that polkadot.js and `subkey`
//!   derive from the phrase, for sr25519 and ed25519 keys.
//! - [`ed25519_bip44_seed`]: the ed25519 seed at the BIP-44 path
//!   `m/44'/354'/account'/0'/index'` of the BIP-39 seed, as Ledger, Talisman
//!   and polkadot.js `hdLedger` derive it.
//!
//! Pass one classical seed and the post-quantum seed to the suite's
//! `keypair_from_component_seeds`. DESIGN.md, "Mnemonic derivation", has the
//! input rules and the provisional algorithm levels.

use crate::error::{Error, Result};
use crate::secret_sha512::{pbkdf2_hmac_sha512, SecretHmacSha512};
use alloc::string::String;
use alloc::vec::Vec;
use hmac::{digest::KeyInit, Hmac, Mac};
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

/// The BIP-32 hardened offset.
const HARDENED_OFFSET: u32 = 0x8000_0000;
/// QUIP HD purpose level: `0x514E`, ASCII "QN".
const QUIP_PURPOSE: u32 = 0x514E;
/// QUIP HD network level: the fixed QUIP wallet network, 20049.
const QUIP_NETWORK: u32 = 20_049;
/// SLIP-44 coin type of Polkadot. Ledger and Talisman use it for every network.
const POLKADOT_COIN: u32 = 354;
/// PBKDF2 rounds of BIP-39 and of the Substrate seed.
const PBKDF2_ROUNDS: u32 = 2048;

/// A stateless hybrid suite and the QUIP HD algorithm level of its
/// post-quantum half. The levels are provisional Quip assignments until the
/// working group's algorithm registry exists. The stateful SHRINCS suites
/// have no level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HybridSuite {
    /// H1: ed25519 + ML-DSA-44 ([`crate::EdMl44`]), level `0x102`.
    EdMl44,
    /// H2: ed25519 + FN-DSA-512 ([`crate::EdFn512`]), level `0x202`.
    EdFn512,
    /// H3: sr25519 + ML-DSA-44 ([`crate::SrMl44`]), level `0x302`.
    SrMl44,
    /// H4: sr25519 + FN-DSA-512 ([`crate::SrFn512`]), level `0x402`.
    SrFn512,
}

impl HybridSuite {
    /// The QUIP HD algorithm level of the suite's post-quantum half.
    pub const fn pq_algorithm(self) -> u32 {
        match self {
            Self::EdMl44 => 0x102,
            Self::EdFn512 => 0x202,
            Self::SrMl44 => 0x302,
            Self::SrFn512 => 0x402,
        }
    }
}

/// The 32-byte post-quantum seed of `suite`'s key at
/// `m / 0x514E' / suite.pq_algorithm()' / 20049' / account' / index'`.
///
/// # Errors
///
/// [`Error::HdIndexOutOfRange`] when `account` or `index` is `2^31` or more,
/// checked before the PBKDF2 work. [`Error::InvalidMnemonic`] when the phrase
/// is not a valid English BIP-39 mnemonic.
pub fn pq_seed(
    suite: HybridSuite,
    phrase: &str,
    passphrase: &str,
    account: u32,
    index: u32,
) -> Result<Zeroizing<[u8; 32]>> {
    check_levels(account, index)?;
    let seed = bip39_seed(phrase, passphrase)?;
    Ok(quip_leaf(&*seed, suite.pq_algorithm(), account, index))
}

/// The 32-byte classical seed that polkadot.js `mnemonicToMiniSecret` and
/// `subkey` derive from `phrase`: PBKDF2-HMAC-SHA512 over the phrase's
/// entropy, salted with `"mnemonic" || password`, first 32 bytes. Both
/// sr25519 and ed25519 keys use it. `password` is not normalized, as in
/// Substrate.
///
/// # Errors
///
/// [`Error::InvalidMnemonic`] when the phrase is not a valid English BIP-39
/// mnemonic.
pub fn substrate_seed(phrase: &str, password: &str) -> Result<Zeroizing<[u8; 32]>> {
    let (_, mnemonic) = parse(phrase)?;
    let (mut entropy, len) = mnemonic.to_entropy_array();
    let mut seed = Zeroizing::new([0u8; 64]);
    pbkdf2_hmac_sha512(
        &entropy[..len],
        &[b"mnemonic", password.as_bytes()],
        PBKDF2_ROUNDS,
        &mut seed,
    );
    entropy.zeroize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&seed[..32]);
    Ok(out)
}

/// The 32-byte ed25519 seed at the BIP-44 path
/// `m/44'/354'/account'/0'/index'` of the standard BIP-39 seed, with
/// BIP32-Ed25519 child keys, as Ledger, Talisman and polkadot.js `hdLedger`
/// derive it. Wallets that use SLIP-10 for ed25519 derive a different key at
/// the same path. It is an ed25519 seed: an sr25519 key from it matches no
/// wallet account.
///
/// # Errors
///
/// [`Error::HdIndexOutOfRange`] when `account` or `index` is `2^31` or more,
/// checked before the PBKDF2 work. [`Error::InvalidMnemonic`] when the phrase
/// is not a valid English BIP-39 mnemonic.
pub fn ed25519_bip44_seed(
    phrase: &str,
    passphrase: &str,
    account: u32,
    index: u32,
) -> Result<Zeroizing<[u8; 32]>> {
    check_levels(account, index)?;
    let seed = bip39_seed(phrase, passphrase)?;
    let mut node = bip32_ed25519_master(&*seed);
    for level in [44, POLKADOT_COIN, account, 0, index] {
        bip32_ed25519_child(&mut node, level + HARDENED_OFFSET);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&node[..32]);
    Ok(out)
}

fn check_levels(account: u32, index: u32) -> Result<()> {
    for level in [account, index] {
        if level >= HARDENED_OFFSET {
            return Err(Error::HdIndexOutOfRange { index: level });
        }
    }
    Ok(())
}

/// The QUIP HD leaf at `m / 0x514E' / algorithm' / 20049' / account' /
/// index'`. Every level must be below `2^31`.
fn quip_leaf(seed: &[u8], algorithm: u32, account: u32, index: u32) -> Zeroizing<[u8; 32]> {
    let mut i = Zeroizing::new([0u8; 64]);
    let mut mac = SecretHmacSha512::new(b"QUIP seed");
    mac.update(seed);
    mac.finalize_into(&mut i);
    for level in [QUIP_PURPOSE, algorithm, QUIP_NETWORK, account, index] {
        debug_assert!(level < HARDENED_OFFSET);
        let mut mac = SecretHmacSha512::new(&i[32..]);
        mac.update(&[0x00]);
        mac.update(&i[..32]);
        mac.update(&(level + HARDENED_OFFSET).to_be_bytes());
        mac.finalize_into(&mut i);
    }
    let mut leaf = Zeroizing::new([0u8; 32]);
    leaf.copy_from_slice(&i[..32]);
    leaf
}

/// polkadot.js `ledgerMaster`: the extended key `kL || kR || chain code`.
fn bip32_ed25519_master(seed: &[u8]) -> Zeroizing<[u8; 96]> {
    const KEY: &[u8] = b"ed25519 seed";
    let mut node = Zeroizing::new([0u8; 96]);
    // HMAC pads a short key with zeros to the block size, so the padded key
    // is the same key, and `new` with a full block cannot fail.
    let mut block = [0u8; 64];
    block[..KEY.len()].copy_from_slice(KEY);
    let mut chain = <Hmac<Sha256> as KeyInit>::new(&block.into());
    chain.update(&[1]);
    chain.update(seed);
    node[64..].copy_from_slice(&chain.finalize().into_bytes());

    let mut k = Zeroizing::new([0u8; 64]);
    let mut mac = SecretHmacSha512::new(KEY);
    mac.update(seed);
    mac.finalize_into(&mut k);
    // Repeat until the third-highest bit of kL is clear, as BIP32-Ed25519
    // requires of a root key.
    while k[31] & 0b0010_0000 != 0 {
        let mut mac = SecretHmacSha512::new(KEY);
        mac.update(&k[..]);
        mac.finalize_into(&mut k);
    }
    k[0] &= 0b1111_1000;
    k[31] &= 0b0111_1111;
    k[31] |= 0b0100_0000;
    node[..64].copy_from_slice(&k[..]);
    node
}

/// polkadot.js `ledgerDerivePrivate` for a hardened `index`: BIP32-Ed25519.
fn bip32_ed25519_child(node: &mut [u8; 96], index: u32) {
    let mut z = Zeroizing::new([0u8; 64]);
    let mut chain = Zeroizing::new([0u8; 64]);
    for (prefix, out) in [(0x00, &mut z), (0x01, &mut chain)] {
        let mut mac = SecretHmacSha512::new(&node[64..]);
        mac.update(&[prefix]);
        mac.update(&node[..64]);
        mac.update(&index.to_le_bytes());
        mac.finalize_into(out);
    }
    // kL += 8 * ZL[..28] and kR += ZR, little-endian, modulo 2^256.
    let mut carry = 0u16;
    for i in 0..32 {
        // Byte `i` of 8 * ZL[..28]: the low bits of byte `i` shifted up and
        // the top three bits of byte `i - 1`.
        let low = if i < 28 { z[i] << 3 } else { 0 };
        let high = if (1..=28).contains(&i) {
            z[i - 1] >> 5
        } else {
            0
        };
        let sum = u16::from(node[i]) + u16::from(low | high) + carry;
        node[i] = sum as u8;
        carry = sum >> 8;
    }
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(node[32 + i]) + u16::from(z[32 + i]) + carry;
        node[32 + i] = sum as u8;
        carry = sum >> 8;
    }
    node[64..].copy_from_slice(&chain[32..]);
}

/// Whitespace as JavaScript's `\s` defines it, which `hd.ts` splits on:
/// Unicode `White_Space` without U+0085, plus U+FEFF.
fn is_js_whitespace(c: char) -> bool {
    (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}'
}

/// `hd.ts`'s `normalizeMnemonic`: `trim().replace(/\s+/g, " ")`.
fn normalize_mnemonic(phrase: &str) -> String {
    let words: Vec<&str> = phrase
        .split(is_js_whitespace)
        .filter(|w| !w.is_empty())
        .collect();
    words.join(" ")
}

/// NFKD of `text`, in a `String` that is wiped on drop. The capacity is
/// reserved exactly first, so growth never leaves a partial copy in freed
/// memory.
fn nfkd_wiped(text: &str) -> Zeroizing<String> {
    let len = text.nfkd().map(char::len_utf8).sum();
    let mut out = Zeroizing::new(String::with_capacity(len));
    out.extend(text.nfkd());
    out
}

/// The phrase in NFKD with single spaces, and its parsed mnemonic.
fn parse(phrase: &str) -> Result<(Zeroizing<String>, bip39::Mnemonic)> {
    let normalized = Zeroizing::new(normalize_mnemonic(phrase));
    // scure splits on single spaces, so a word containing U+0085 is not in
    // its wordlist. `bip39` would split on it, so refuse it here.
    if normalized.chars().any(|c| c != ' ' && c.is_whitespace()) {
        return Err(Error::InvalidMnemonic);
    }
    // BIP-39 applies NFKD, so a ligature or a fullwidth word gives the ASCII
    // word. A valid phrase in NFKD is the wordlist words joined by single
    // spaces, which is the PBKDF2 password scure uses.
    let phrase = nfkd_wiped(&normalized);
    let mnemonic = bip39::Mnemonic::parse_in_normalized(bip39::Language::English, &phrase)
        .map_err(|_| Error::InvalidMnemonic)?;
    Ok((phrase, mnemonic))
}

/// The standard BIP-39 seed, as `@scure/bip39` computes it for `hd.ts`.
///
/// Every copy of the phrase and the passphrase made here, the PBKDF2 HMAC
/// states and the intermediate blocks are wiped. DESIGN.md lists the copies
/// that dependencies keep.
fn bip39_seed(phrase: &str, passphrase: &str) -> Result<Zeroizing<[u8; 64]>> {
    let (phrase, _) = parse(phrase)?;
    let passphrase = nfkd_wiped(passphrase);
    let mut seed = Zeroizing::new([0u8; 64]);
    pbkdf2_hmac_sha512(
        phrase.as_bytes(),
        &[b"mnemonic", passphrase.as_bytes()],
        PBKDF2_ROUNDS,
        &mut seed,
    );
    Ok(seed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{component::ClassicalScheme, composite, composite_delta, suite::Suite};
    use alloc::format;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    const LEGAL: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";
    const BOTTOM: &str = "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
    const VOID: &str = "void come effort suffer camp survey warrior heavy shoot primary clutch \
                        crush open amazing screen patrol group space point ten exist slush \
                        involve unfold";

    /// `hd.test.ts`, "QUIP HD v1 regression vectors", on the experimental
    /// algorithm level `0x7FFF_FFFF`.
    #[test]
    fn the_hd_ts_regression_vectors_reproduce() {
        let seed = b"QUIP HD v1 regression vector seed";
        let leaf = |index| hex(&*quip_leaf(seed, 0x7FFF_FFFF, 0, index));
        assert_eq!(
            leaf(0),
            "e384e03583d60da36e3fdbad396a0f3a9c98512007bd07999d9f8db870db8bb2"
        );
        assert_eq!(
            leaf(1),
            "afe51b913c23f2baf73026cdc8c6cdf2477a01116e525f30ba0f224a76198700"
        );
        assert_eq!(
            leaf(2_147_483_646),
            "d20cef6c7abf8265603938a64a5028948867107a63f4d9f086aa9cf6f8e475c9"
        );
    }

    /// `hd.test.ts`: "matches the reference BIP-39 vector (Trezor vector 1)".
    #[test]
    fn the_trezor_bip39_vector_reproduces() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon \
                      abandon abandon abandon about";
        assert_eq!(
            hex(&*bip39_seed(phrase, "TREZOR").expect("valid phrase")),
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
        );
    }

    /// Recomputed with Node's `crypto` HMAC and PBKDF2.
    #[test]
    fn pq_seeds_match_an_independent_implementation() {
        let kats = [
            (
                HybridSuite::EdMl44,
                LEGAL,
                "",
                0,
                0,
                "c5dffa1142f6fb5d46601c7e7e78217dbec0ee5670550736942554fbd0fd888e",
            ),
            (
                HybridSuite::EdFn512,
                LEGAL,
                "",
                0,
                0,
                "911b83acf729b23369d0fde097a2a754c8fdb15f6db142f729285c9b26147fa5",
            ),
            (
                HybridSuite::SrMl44,
                LEGAL,
                "",
                0,
                0,
                "8a3e0015038d15eb561ce716c181cff049880a53a37ad3625431f7193ee18bbb",
            ),
            (
                HybridSuite::SrFn512,
                LEGAL,
                "",
                0,
                0,
                "742631f4c9c30deeaa966c0e1a449be8b9c2466bd87f3b55d8076d713e32d9e4",
            ),
            (
                HybridSuite::SrFn512,
                LEGAL,
                "",
                1,
                7,
                "27a7ab5335821723722ff193c48476148858bee9d5f9a680e1df5460fbfaa830",
            ),
            (
                HybridSuite::SrFn512,
                LEGAL,
                "caf\u{e9}",
                0,
                0,
                "5d7c966a602b919635b7276ab272122ab688aff28b26e5ffe7823cd8d4f2bbf7",
            ),
            (
                HybridSuite::SrFn512,
                BOTTOM,
                "",
                0,
                0,
                "68e6464f01ee65f9f0d44d27ffcb2e60ccaf1785433ffe26269f36c007f1edc1",
            ),
        ];
        for (suite, phrase, passphrase, account, index, want) in kats {
            let seed = pq_seed(suite, phrase, passphrase, account, index).expect("valid");
            assert_eq!(hex(&*seed), want, "{suite:?} {account}/{index}");
        }
    }

    /// polkadot.js 14.0.3 `mnemonicToMiniSecret`, and the public keys of
    /// `sr25519PairFromSeed` and `ed25519PairFromSeed` on it. The seeds are
    /// also the chain's existing golden vectors.
    #[test]
    fn substrate_seeds_and_keys_match_polkadot_js() {
        let kats = [
            (
                BOTTOM,
                "",
                "fac7959dbfe72f052e5a0c3c8d6530f202b02fd8f9f5ca3580ec8deb7797479e",
                "46ebddef8cd9bb167dc30878d7113b7e168e6f0646beffd77d69d39bad76b47a",
                "345071da55e5dccefaaa440339415ef9f2663338a38f7da0df21be5ab4e055ef",
            ),
            (
                BOTTOM,
                "hunter2",
                "87c2da7b75b1caac6e5f78b4c979ac67e1aec40ce0210453fd54046b56aa6810",
                "3e42df60803eedb25adb98ba149416c587527ffacec753fea4be20563c62e631",
                "018ab16df99d9d2d3b202b7540a4a31a856041d8e26b28dc700f00dec2c7ef56",
            ),
            (
                LEGAL,
                "",
                "6fa2796b0071cac425d8a7851038318c2c37dcebfe4bae73197ce93e75909bd2",
                "625e25364c7b68e0a83065ccb40afed43f8fe933e669b24f3d69a57eddb3b715",
                "7b4344ead732d6beeeded95d39e330ef0c16ae806046b296737dababb8a0b80d",
            ),
            (
                VOID,
                "",
                "7316d66bc0ad15affde3eee7903fdbd893f5089961c9cd53144bc4b3f16e965b",
                "0c4c666bdae258d7e45b7fe632777ecc25ba906140282ceeb0c204dc1de94d5a",
                "840c22f5f93e1fec1520eea7c4ee8b387697b9e95d557549458767c77e73d5b6",
            ),
        ];
        for (phrase, password, seed, sr_pk, ed_pk) in kats {
            let classical = substrate_seed(phrase, password).expect("valid");
            assert_eq!(hex(&*classical), seed);
            let pq = [7u8; 32];
            let mut sk = [0u8; <crate::SrMl44 as Suite>::SECRET_KEY_LEN];
            let mut pk = [0u8; <crate::SrMl44 as Suite>::PUBLIC_KEY_LEN];
            composite::keypair_from_component_seeds::<crate::SrMl44>(
                &classical, &pq, &mut sk, &mut pk,
            )
            .expect("keygen");
            assert_eq!(hex(&pk[..32]), sr_pk);
            let mut sk = [0u8; <crate::EdMl44 as Suite>::SECRET_KEY_LEN];
            let mut pk = [0u8; <crate::EdMl44 as Suite>::PUBLIC_KEY_LEN];
            composite::keypair_from_component_seeds::<crate::EdMl44>(
                &classical, &pq, &mut sk, &mut pk,
            )
            .expect("keygen");
            assert_eq!(hex(&pk[..32]), ed_pk);
        }
    }

    /// polkadot.js 14.0.3 `hdLedger`: the seed and its ed25519 public key.
    /// The 25th word of the last phrase is `hdLedger`'s passphrase.
    #[test]
    fn ed25519_bip44_seeds_and_keys_match_polkadot_js() {
        let kats = [
            (
                LEGAL,
                "",
                0,
                0,
                "8089a29fff19857d3254c3bd22f07929fd4595bc2591d6534cee97abb527aa5c",
                "88e72339024478e07ab668a8810ba2e1296652a547ffb948a3e1e41d253604b8",
            ),
            (
                LEGAL,
                "",
                1,
                7,
                "906963256a91397f8846e3437b39db0da5a5c7f5472144fffe094b3fb927aa5c",
                "f262a54e23e7fa4e539edf0ab29cd1d3beb761f918dc2c30926d87a7f1c882cc",
            ),
            (
                BOTTOM,
                "",
                0,
                0,
                "b8ee5019cf9d34355cb10ca235ee142ceccd6d5182a499d4a7fb085e9f39705e",
                "7e94759318da12ef3678a2ccf851094eda08c738c164bf6d2729462db81100fe",
            ),
            (
                VOID,
                "",
                0,
                0,
                "e09c6c257088daa0f81a82721e5e0768f9acb40b4649fa6eafbc5b23330a9a48",
                "0e6c8009857837a22e86c6c9f7dac4cafc84bc65895a907af855e3605a520ac2",
            ),
            (
                VOID,
                "pw",
                0,
                0,
                "c8c3be6e5c7ce0bd6f776478a490ed3a91f014792144ab635634b8280b87f25d",
                "7173ee2ec4e29369f9ab329f1045a065793f2e9f5771afc0529b486c778f0cd4",
            ),
        ];
        for (phrase, passphrase, account, index, seed, ed_pk) in kats {
            let classical = ed25519_bip44_seed(phrase, passphrase, account, index).expect("valid");
            assert_eq!(hex(&*classical), seed, "{account}/{index}");
            let mut sk = [0u8; 64];
            let mut pk = [0u8; 32];
            crate::classical::Ed25519::derive(&classical, &mut sk, &mut pk).expect("ed25519");
            assert_eq!(hex(&pk), ed_pk);
        }
    }

    /// Each half's seed is independent of the other: a keypair from the
    /// component seeds carries the Substrate classical key and the QUIP HD
    /// post-quantum key unchanged, and differs from the raw-seed HKDF split.
    #[test]
    fn component_keygen_keeps_the_halves_separate() {
        let classical = substrate_seed(LEGAL, "").expect("valid");
        let pq = pq_seed(HybridSuite::SrFn512, LEGAL, "", 0, 0).expect("valid");
        let mut sk = [0u8; <crate::SrFn512 as crate::suite::DeltaSuite>::SECRET_KEY_LEN];
        let mut pk = [0u8; <crate::SrFn512 as crate::suite::DeltaSuite>::PUBLIC_KEY_LEN];
        composite_delta::keypair_from_component_seeds::<crate::SrFn512>(
            &classical, &*pq, &mut sk, &mut pk,
        )
        .expect("keygen");
        assert_eq!(
            hex(&pk[..32]),
            "625e25364c7b68e0a83065ccb40afed43f8fe933e669b24f3d69a57eddb3b715"
        );
        let mut split_sk = sk;
        let mut split_pk = pk;
        composite_delta::keypair_from_seed::<crate::SrFn512>(
            &classical,
            &mut split_sk,
            &mut split_pk,
        )
        .expect("keygen");
        assert_ne!(split_pk[..32], pk[..32]);
        assert_eq!(
            composite_delta::keypair_from_component_seeds::<crate::SrFn512>(
                &classical,
                &pq[..31],
                &mut sk,
                &mut pk
            ),
            Err(Error::BadLength {
                expected: 32,
                actual: 31
            })
        );
    }

    /// The phrase and the passphrase are NFKD-normalized, and whitespace is
    /// JavaScript's `\s`: a byte-order mark and a no-break space separate
    /// words, U+0085 does not.
    #[test]
    fn inputs_normalize_as_hd_ts_does() {
        let leaf = |phrase: &str, passphrase: &str| {
            pq_seed(HybridSuite::SrFn512, phrase, passphrase, 0, 0).map(|l| *l)
        };
        let want = leaf(BOTTOM, "").expect("valid");
        for phrase in [
            BOTTOM.replace("fit", "\u{fb01}t"),
            BOTTOM.replace("walk", "\u{ff57}\u{ff41}\u{ff4c}\u{ff4b}"),
            format!("\u{feff} {}\n", BOTTOM.replacen(' ', "\u{a0}\u{3000}", 1)),
        ] {
            assert_eq!(leaf(&phrase, ""), Ok(want));
        }
        assert_eq!(leaf(LEGAL, "caf\u{e9}"), leaf(LEGAL, "cafe\u{301}"));
        assert_eq!(
            leaf(&BOTTOM.replacen(' ', "\u{85}", 1), ""),
            Err(Error::InvalidMnemonic)
        );
    }

    #[test]
    fn bad_phrases_and_levels_are_refused() {
        for phrase in [
            "legal winner",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
            "legal winner thank year wave sausage worth useful legal winner thank yelow",
        ] {
            assert_eq!(
                pq_seed(HybridSuite::SrFn512, phrase, "", 0, 0).err(),
                Some(Error::InvalidMnemonic)
            );
            assert_eq!(substrate_seed(phrase, "").err(), Some(Error::InvalidMnemonic));
            assert_eq!(ed25519_bip44_seed(phrase, "", 0, 0).err(), Some(Error::InvalidMnemonic));
        }
        // The level is reported even for an invalid phrase, so the range
        // check runs before the PBKDF2 work.
        for (account, index) in [(HARDENED_OFFSET, 0), (0, HARDENED_OFFSET)] {
            let want = Some(Error::HdIndexOutOfRange {
                index: HARDENED_OFFSET,
            });
            assert_eq!(
                pq_seed(HybridSuite::EdMl44, "legal winner", "", account, index).err(),
                want
            );
            assert_eq!(
                ed25519_bip44_seed("legal winner", "", account, index).err(),
                want
            );
        }
    }
}
