// SPDX-License-Identifier: AGPL-3.0-or-later
//! Component seeds from a BIP-39 mnemonic.
//!
//! A mnemonic derives each half of a hybrid key on its own path. Neither half's
//! seed reveals the BIP-39 root seed or the other half, so a classical key can
//! be shared with an existing wallet without exposing the post-quantum key.
//!
//! - [`bip39_root_seed_from_mnemonic`]: the 64-byte BIP-39 root seed. It is
//!   never a key. [`pq_seed`] and [`ed25519_bip44_seed`] derive leaves from it.
//! - [`pq_seed`]: the post-quantum seed, by QUIP HD v1, byte for byte as the
//!   QUIP EVM SDK's `hd.ts` (ethereum-sdk `src/v1/shrincs/hd.ts` at
//!   `77204ed8`).
//! - [`ed25519_bip44_seed`]: the ed25519 seed at the BIP-44 path
//!   `m/44'/354'/account'/0'/index'`, as Ledger, Talisman and polkadot.js
//!   `hdLedger` derive it.
//! - [`substrate_sr25519_seed`] and [`substrate_ed25519_seed`]: the classical
//!   seed of a Substrate secret URI `mnemonic//junction//...`, as `subkey`,
//!   polkadot.js and Talisman derive it.
//!
//! Each `account` or `index` level, and each `//` junction, gives an
//! indexed subwallet. Pass one classical seed and the post-quantum seed to
//! the suite's `keypair_from_component_seeds`. DESIGN.md, "Mnemonic
//! derivation", has the input rules and the provisional algorithm levels.

use crate::error::{Error, Result};
use crate::secret_sha512::{
    pbkdf2_hmac_sha512, SecretBlake2b256, SecretHmacSha256, SecretHmacSha512,
};
use alloc::string::String;
use alloc::vec::Vec;
use schnorrkel::{derive::ChainCode, ExpansionMode, MiniSecretKey};
use unicode_normalization::{is_nfc, UnicodeNormalization};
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

/// Length of the BIP-39 root seed, in bytes.
pub const BIP39_ROOT_SEED_LEN: usize = 64;

/// The 64-byte BIP-39 root seed of `mnemonic` and `passphrase`:
/// PBKDF2-HMAC-SHA512 over the NFKD mnemonic text, salted with
/// `"mnemonic" || NFKD(passphrase)`, 2048 rounds, as `@scure/bip39`
/// computes it for `hd.ts`.
///
/// The BIP-39 root seed is not a key. Derive leaves from it with [`pq_seed`]
/// and [`ed25519_bip44_seed`]. Whoever holds it can derive every leaf.
///
/// # Errors
///
/// [`Error::InvalidMnemonic`] when the mnemonic is not a valid English BIP-39
/// mnemonic.
pub fn bip39_root_seed_from_mnemonic(
    mnemonic: &str,
    passphrase: &str,
) -> Result<Zeroizing<[u8; BIP39_ROOT_SEED_LEN]>> {
    let (mnemonic, _) = parse(mnemonic)?;
    let passphrase = nfkd_wiped(passphrase);
    let mut seed = Zeroizing::new([0u8; BIP39_ROOT_SEED_LEN]);
    pbkdf2_hmac_sha512(
        mnemonic.as_bytes(),
        &[BIP39_SALT_PREFIX, passphrase.as_bytes()],
        PBKDF2_ROUNDS,
        &mut seed,
    );
    Ok(seed)
}

/// The 32-byte post-quantum seed of `suite`'s key at `m / 0x514E' /
/// suite.pq_algorithm()' / 20049' / account' / index'` of the BIP-39 root seed
/// `root`.
///
/// # Errors
///
/// [`Error::HdIndexOutOfRange`] when `account` or `index` is `2^31` or more.
pub fn pq_seed(
    root: &[u8; BIP39_ROOT_SEED_LEN],
    suite: HybridSuite,
    account: u32,
    index: u32,
) -> Result<Zeroizing<[u8; 32]>> {
    check_levels(account, index)?;
    Ok(quip_leaf(root, suite.pq_algorithm(), account, index))
}

/// The 32-byte ed25519 seed at the BIP-44 path `m/44'/354'/account'/0'/index'`
/// of the BIP-39 root seed `root`, with BIP32-Ed25519 child keys, as Ledger,
/// Talisman and polkadot.js `hdLedger` derive it. Wallets that use SLIP-10 for
/// ed25519 derive a different key at the same path. It is an ed25519 seed: an
/// sr25519 key from it matches no wallet account.
///
/// # Errors
///
/// [`Error::HdIndexOutOfRange`] when `account` or `index` is `2^31` or more.
pub fn ed25519_bip44_seed(
    root: &[u8; BIP39_ROOT_SEED_LEN],
    account: u32,
    index: u32,
) -> Result<Zeroizing<[u8; 32]>> {
    check_levels(account, index)?;
    let mut node = bip32_ed25519_root(root);
    for level in [44, POLKADOT_COIN, account, 0, index] {
        bip32_ed25519_child(&mut node, level + HARDENED_OFFSET);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&node[..32]);
    Ok(out)
}

/// The 32-byte sr25519 seed of the Substrate secret URI
/// `mnemonic` + `path` + `///password`, as `subkey`, polkadot.js and Talisman
/// derive it: the mini-secret from the mnemonic's entropy, then schnorrkel
/// hard derivation for each `//` junction. `path` is empty for the root
/// account, or hard junctions such as `//0`, `//polkadot` or
/// `//polkadot//0`.
///
/// # Errors
///
/// [`Error::InvalidMnemonic`] when the mnemonic is not a valid English BIP-39
/// mnemonic or the password is not in Unicode NFC.
/// [`Error::InvalidDerivationPath`] for a soft (`/`) junction, a `///`
/// password, an empty, `0x` or `+` junction, a number above `u64::MAX`, a
/// junction of `2^30` bytes or more, or a path not in Unicode NFC.
pub fn substrate_sr25519_seed(
    mnemonic: &str,
    password: &str,
    path: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    let codes = chain_codes(path)?;
    let mut seed = mini_secret(mnemonic, password)?;
    for code in codes.iter() {
        // schnorrkel's `MiniSecretKey` and `SecretKey` have no destructor of
        // their own.
        let mini = Zeroizing::new(
            MiniSecretKey::from_bytes(&seed[..]).map_err(|_| Error::ComponentFailure)?,
        );
        let secret = Zeroizing::new(mini.expand(ExpansionMode::Ed25519));
        let mut cc = ChainCode(*code);
        let (child_key, mut child_cc) = secret.hard_derive_mini_secret_key(Some(cc), b"");
        cc.0.zeroize();
        child_cc.0.zeroize();
        let child = Zeroizing::new(child_key);
        seed.copy_from_slice(child.as_bytes());
    }
    Ok(seed)
}

/// The 32-byte ed25519 seed of the Substrate secret URI
/// `mnemonic` + `path` + `///password`, as `subkey`, polkadot.js and Talisman
/// derive it: the mini-secret from the mnemonic's entropy, then
/// `blake2_256(SCALE("Ed25519HDKD") || seed || chain code)` for each `//`
/// junction. `path` is as in [`substrate_sr25519_seed`].
///
/// # Errors
///
/// As [`substrate_sr25519_seed`].
pub fn substrate_ed25519_seed(
    mnemonic: &str,
    password: &str,
    path: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    let codes = chain_codes(path)?;
    let mut seed = mini_secret(mnemonic, password)?;
    for code in codes.iter() {
        let mut hash = SecretBlake2b256::new();
        // SCALE encoding of the string: a compact length, then the bytes.
        hash.update(&[(ED25519_HDKD.len() as u8) << 2]);
        hash.update(ED25519_HDKD);
        hash.update(&seed[..]);
        hash.update(code);
        // Written straight into the wiping buffer; `SecretBlake2b256` wipes
        // its internal state and block buffer before returning.
        hash.finalize_into(&mut seed);
    }
    Ok(seed)
}

/// The Substrate mini-secret: PBKDF2-HMAC-SHA512 over the mnemonic's entropy,
/// salted with `"mnemonic" || password`, first 32 bytes. `password` is not
/// normalized, as in Substrate. polkadot.js normalizes the whole secret URI
/// to NFC first, so a password not in NFC derives a different key there and
/// is refused.
fn mini_secret(mnemonic: &str, password: &str) -> Result<Zeroizing<[u8; 32]>> {
    if !is_nfc(password) {
        return Err(Error::InvalidMnemonic);
    }
    let (_, parsed) = parse(mnemonic)?;
    // Assigned straight into the wiping buffer, so no plain local holds the
    // entropy.
    let mut entropy = Zeroizing::new([0u8; 33]);
    let len;
    (*entropy, len) = parsed.to_entropy_array();
    let mut seed = Zeroizing::new([0u8; 64]);
    pbkdf2_hmac_sha512(
        &entropy[..len],
        &[BIP39_SALT_PREFIX, password.as_bytes()],
        PBKDF2_ROUNDS,
        &mut seed,
    );
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&seed[..32]);
    Ok(out)
}

pub(crate) const BIP39_SALT_PREFIX: &[u8] = b"mnemonic";

pub(crate) const QUIP_SEED_KEY: &[u8] = b"QUIP seed";

pub(crate) const BIP32_ED25519_KEY: &[u8] = b"ed25519 seed";

/// The domain string of Substrate's ed25519 hard derivation.
pub(crate) const ED25519_HDKD: &[u8] = b"Ed25519HDKD";

/// The 32-byte chain codes of a hard-only Substrate path, as `sp-core`'s
/// `DeriveJunction` encodes them: a decimal number as a little-endian `u64`,
/// any other name as its SCALE encoding, hashed with BLAKE2b-256 when longer
/// than 32 bytes. polkadot.js reads a `0x` name as hex where `sp-core` reads
/// it as text, so the two derive different keys and such a name is refused.
/// So is a number above `u64::MAX`, which polkadot.js reads as a number and
/// `sp-core` as text, a `+` name, which `sp-core` reads as a number and
/// polkadot.js as text, and a path not in NFC, which polkadot.js normalizes
/// and `sp-core` does not. A hard path can be private, so the codes are
/// wiped.
pub(crate) fn chain_codes(path: &str) -> Result<Zeroizing<Vec<[u8; 32]>>> {
    if path.is_empty() {
        return Ok(Zeroizing::new(Vec::new()));
    }
    if !is_nfc(path) {
        return Err(Error::InvalidDerivationPath);
    }
    let rest = path
        .strip_prefix("//")
        .ok_or(Error::InvalidDerivationPath)?;
    let count = rest.split("//").count();
    let mut codes = Zeroizing::new(Vec::with_capacity(count));
    for junction in rest.split("//") {
        if junction.is_empty()
            || junction.contains('/')
            || junction.starts_with("0x")
            || junction.starts_with('+')
            || junction.len() >= MAX_JUNCTION_LEN
        {
            return Err(Error::InvalidDerivationPath);
        }
        let mut code = Zeroizing::new([0u8; 32]);
        if junction.bytes().all(|b| b.is_ascii_digit()) {
            let n: u64 = junction.parse().map_err(|_| Error::InvalidDerivationPath)?;
            code[..8].copy_from_slice(&n.to_le_bytes());
            codes.push(*code);
            continue;
        }
        let mut encoded = Zeroizing::new(Vec::with_capacity(junction.len() + 4));
        scale_compact_len(junction.len(), &mut encoded);
        encoded.extend_from_slice(junction.as_bytes());
        if encoded.len() > code.len() {
            let mut hash = SecretBlake2b256::new();
            hash.update(&encoded);
            hash.finalize_into(&mut code);
        } else {
            code[..encoded.len()].copy_from_slice(&encoded);
        }
        codes.push(*code);
    }
    Ok(codes)
}

/// The first junction length that the four-byte SCALE compact mode cannot
/// encode.
const MAX_JUNCTION_LEN: usize = 1 << 30;

/// SCALE compact encoding of a length.
fn scale_compact_len(len: usize, out: &mut Vec<u8>) {
    // `chain_codes` refuses a name of `MAX_JUNCTION_LEN` bytes or more, so
    // the one-, two- and four-byte modes cover every length.
    let n = len as u32;
    if n < 1 << 6 {
        out.push((n << 2) as u8);
    } else if n < 1 << 14 {
        out.extend_from_slice(&((n << 2) as u16 | 0b01).to_le_bytes());
    } else {
        out.extend_from_slice(&((n << 2) | 0b10).to_le_bytes());
    }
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
    let mut mac = SecretHmacSha512::new(QUIP_SEED_KEY);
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
fn bip32_ed25519_root(seed: &[u8]) -> Zeroizing<[u8; 96]> {
    let mut node = Zeroizing::new([0u8; 96]);
    let mut chain = SecretHmacSha256::new(BIP32_ED25519_KEY);
    chain.update(&[1]);
    chain.update(seed);
    let mut chain_code = Zeroizing::new([0u8; 32]);
    chain.finalize_into(&mut chain_code);
    node[64..].copy_from_slice(&*chain_code);

    let mut k = Zeroizing::new([0u8; 64]);
    let mut mac = SecretHmacSha512::new(BIP32_ED25519_KEY);
    mac.update(seed);
    mac.finalize_into(&mut k);
    // Repeat until the third-highest bit of kL is clear, as BIP32-Ed25519
    // requires of a root key.
    while k[31] & 0b0010_0000 != 0 {
        let mut mac = SecretHmacSha512::new(BIP32_ED25519_KEY);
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
///
/// Pre-computes the exact byte length and writes straight into a
/// `Zeroizing<String>` so growth never reallocates and leaves partial mnemonic
/// bytes in freed heap memory.
fn normalize_mnemonic(mnemonic: &str) -> Zeroizing<String> {
    let mut byte_len = 0usize;
    let mut word_count = 0usize;
    for word in mnemonic.split(is_js_whitespace).filter(|w| !w.is_empty()) {
        byte_len += word.len();
        word_count += 1;
    }
    if word_count > 1 {
        byte_len += word_count - 1;
    }
    let mut out = Zeroizing::new(String::with_capacity(byte_len));
    for (idx, word) in mnemonic
        .split(is_js_whitespace)
        .filter(|w| !w.is_empty())
        .enumerate()
    {
        if idx > 0 {
            out.push(' ');
        }
        out.push_str(word);
    }
    debug_assert_eq!(out.len(), byte_len);
    out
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

/// The mnemonic in NFKD with single spaces, and its parsed form.
fn parse(mnemonic: &str) -> Result<(Zeroizing<String>, bip39::Mnemonic)> {
    let normalized = normalize_mnemonic(mnemonic);
    // scure splits on single spaces, so a word containing U+0085 is not in
    // its wordlist. `bip39` would split on it, so refuse it here.
    if normalized.chars().any(|c| c != ' ' && c.is_whitespace()) {
        return Err(Error::InvalidMnemonic);
    }
    // BIP-39 applies NFKD, so a ligature or a fullwidth word gives the ASCII
    // word. A valid mnemonic in NFKD is the wordlist words joined by single
    // spaces, which is the PBKDF2 password scure uses.
    let mnemonic = nfkd_wiped(&normalized);
    let parsed = bip39::Mnemonic::parse_in_normalized(bip39::Language::English, &mnemonic)
        .map_err(|_| Error::InvalidMnemonic)?;
    Ok((mnemonic, parsed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{component::ClassicalScheme, composite, composite_delta, suite::Suite};
    use alloc::format;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn root(mnemonic: &str, passphrase: &str) -> Zeroizing<[u8; BIP39_ROOT_SEED_LEN]> {
        bip39_root_seed_from_mnemonic(mnemonic, passphrase).expect("valid mnemonic")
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

    /// `hd.test.ts`: "matches the reference BIP-39 vector (Trezor vector 1)",
    /// and the root polkadot.js `mnemonicToLegacySeed(.., 64)` gives.
    #[test]
    fn root_seeds_match_the_reference_vectors() {
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon \
                      abandon abandon abandon about";
        assert_eq!(
            hex(&*root(mnemonic, "TREZOR")),
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
        );
        assert_eq!(
            hex(&*root(LEGAL, "")),
            "878386efb78845b3355bd15ea4d39ef97d179cb712b77d5c12b6be415fffeffe5f377ba02bf3f8544ab800b955e51fbff09828f682052a20faa6addbbddfb096"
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
        for (suite, mnemonic, passphrase, account, index, want) in kats {
            let seed = pq_seed(&root(mnemonic, passphrase), suite, account, index).expect("valid");
            assert_eq!(hex(&*seed), want, "{suite:?} {account}/{index}");
        }
    }

    fn sr25519_public(seed: &[u8; 32]) -> String {
        let pq = [7u8; 32];
        let mut sk = [0u8; <crate::SrMl44 as Suite>::SECRET_KEY_LEN];
        let mut pk = [0u8; <crate::SrMl44 as Suite>::PUBLIC_KEY_LEN];
        composite::keypair_from_component_seeds::<crate::SrMl44>(seed, &pq, &mut sk, &mut pk)
            .expect("keygen");
        hex(&pk[..32])
    }

    fn ed25519_public(seed: &[u8; 32]) -> String {
        let mut sk = [0u8; 64];
        let mut pk = [0u8; 32];
        crate::classical::Ed25519::derive(seed, &mut sk, &mut pk).expect("ed25519");
        hex(&pk)
    }

    /// polkadot.js 14.0.3: `mnemonicToMiniSecret`, then `keyFromPath` on
    /// `sr25519PairFromSeed` and `ed25519PairFromSeed`. The seeds with no
    /// junction path are also the chain's existing golden vectors.
    #[test]
    fn substrate_seeds_and_keys_match_polkadot_js() {
        // A name whose SCALE encoding fills the chain code, one that is
        // hashed, and one long enough for the two-byte length mode.
        let fits = format!("//{}", "a".repeat(31));
        let hashed = format!("//{}", "a".repeat(32));
        let two_byte_len = format!("//{}", "é".repeat(33));
        let kats = [
            (
                BOTTOM,
                "",
                "",
                "fac7959dbfe72f052e5a0c3c8d6530f202b02fd8f9f5ca3580ec8deb7797479e",
                "46ebddef8cd9bb167dc30878d7113b7e168e6f0646beffd77d69d39bad76b47a",
                "345071da55e5dccefaaa440339415ef9f2663338a38f7da0df21be5ab4e055ef",
            ),
            (
                BOTTOM,
                "hunter2",
                "",
                "87c2da7b75b1caac6e5f78b4c979ac67e1aec40ce0210453fd54046b56aa6810",
                "3e42df60803eedb25adb98ba149416c587527ffacec753fea4be20563c62e631",
                "018ab16df99d9d2d3b202b7540a4a31a856041d8e26b28dc700f00dec2c7ef56",
            ),
            (
                VOID,
                "",
                "",
                "7316d66bc0ad15affde3eee7903fdbd893f5089961c9cd53144bc4b3f16e965b",
                "0c4c666bdae258d7e45b7fe632777ecc25ba906140282ceeb0c204dc1de94d5a",
                "840c22f5f93e1fec1520eea7c4ee8b387697b9e95d557549458767c77e73d5b6",
            ),
            (
                LEGAL,
                "",
                "",
                "6fa2796b0071cac425d8a7851038318c2c37dcebfe4bae73197ce93e75909bd2",
                "625e25364c7b68e0a83065ccb40afed43f8fe933e669b24f3d69a57eddb3b715",
                "7b4344ead732d6beeeded95d39e330ef0c16ae806046b296737dababb8a0b80d",
            ),
            (
                LEGAL,
                "",
                "//0",
                "629537675735ea30c17cb1ad79e7acce24e0a48b28c86eb0ce0cbf5da09e0fd5",
                "2621d61eb7dc578366e21f197a343b49dfeb4c0aade440c014f67ead72ce642c",
                "5911985f04152e64641cd5e21600597bb3cd02794dbe98de5e57af7d6448b0ab",
            ),
            (
                LEGAL,
                "",
                fits.as_str(),
                "34037e3741d5163fc2b5c6727f0bcc9c044a67e09ae1352fd806daddca44b598",
                "ec1717bb9ac5f8aaa9a2c4e97836ea2dc6cf14fa7aad23156081f60ad8281501",
                "b43fcb152185a268f4306f4f2977c1749d9d0b90a308f09d980aaaf2057a0d12",
            ),
            (
                LEGAL,
                "",
                hashed.as_str(),
                "60af75321472ee4529ef68f4f7abdfa8771a16442d17fc468e89f5cb81e4fadc",
                "7e4387218db882032e9d9629e81d0e037323264df229bb798a36bfbe654aba6b",
                "f123de2766e1bbdb227711caacdff52eacb241e57ce78feaead29736b6976d22",
            ),
            (
                LEGAL,
                "",
                "//016",
                "abf918a3d92d4e840b6c4c00ab0d1da3fac03c1ed54c066cb5763d557b4abb1c",
                "1639a91bcc12f0f6a5715a86c38bd57f1ad3355ac38085e06afd77d664f0463a",
                "645d82ac7387d90423f7cbe3dba522b122411e03fa13e4739ddb6d869b860aea",
            ),
            (
                LEGAL,
                "",
                "//polkadot",
                "4bd06ff77dccd6aea0913fb4de93f5f2155930b650c32c5ec6ff9f3b9665f030",
                "269412acb6a9f2717946ed02414efc22459c69ff1a24979bcacb00448e6b3e57",
                "8d2dc3936bdef08f00b229b457c08d6161cd5789605d0d45ecfd0d04695d3938",
            ),
            (
                LEGAL,
                "",
                "//polkadot//0",
                "6bb6c89c43244b2f94e4b770f8ea1df6174053293cb699b1f8e6ef9aebf85a51",
                "3ac5824742b8859186cccd3016b63168aa2903e955257723bede565f9935db1a",
                "03d1d7d36f88830cd03c0a7c53651b46299b4aef0f8a40cfcd2b1bef424ac657",
            ),
            (
                LEGAL,
                "",
                two_byte_len.as_str(),
                "f2d11df3ddadebf839e5d13b798c15e63f59db1a58082bbc879d470abb972733",
                "bc49a08a689d158580cc780fe890ea5c51f00b1dceb2ed2e6624ece429be3d38",
                "ccb3aaabae9edd67dcf28c4fd970b46651ddc91a84ad6096c709cf1e9194c0be",
            ),
            (
                BOTTOM,
                "hunter2",
                "//0",
                "c5123c3d695f81cc74e27f473eb244cca4d43fce5c731bd05201ffe028c0a09e",
                "22ae8668099efcf054240e3652e674869a4b12fd7ae0ac6f4e61885ea16ea914",
                "50d0746c489eb47f6bc781b143c7cde93bdcfbe1b92dcccc576af2d6ab495104",
            ),
        ];
        for (mnemonic, password, path, ed_seed, sr_pk, ed_pk) in kats {
            let ed = substrate_ed25519_seed(mnemonic, password, path).expect("valid");
            assert_eq!(hex(&*ed), ed_seed, "{path}");
            assert_eq!(ed25519_public(&ed), ed_pk, "{path}");
            let sr = substrate_sr25519_seed(mnemonic, password, path).expect("valid");
            assert_eq!(sr25519_public(&sr), sr_pk, "{path}");
        }
    }

    /// polkadot.js 14.0.3 `hdLedger`: the seed and its ed25519 public key.
    /// The 25th word of the last mnemonic is `hdLedger`'s passphrase.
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
        for (mnemonic, passphrase, account, index, seed, ed_pk) in kats {
            let classical =
                ed25519_bip44_seed(&root(mnemonic, passphrase), account, index).expect("valid");
            assert_eq!(hex(&*classical), seed, "{account}/{index}");
            assert_eq!(ed25519_public(&classical), ed_pk);
        }
    }

    /// A keypair from the component seeds carries the Substrate classical key
    /// and the QUIP HD post-quantum key unchanged, and differs from the
    /// raw-seed HKDF split.
    #[test]
    fn component_keygen_keeps_the_halves_separate() {
        let classical = substrate_sr25519_seed(LEGAL, "", "").expect("valid");
        let pq = pq_seed(&root(LEGAL, ""), HybridSuite::SrFn512, 0, 0).expect("valid");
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

    /// The mnemonic and the passphrase are NFKD-normalized, and whitespace is
    /// JavaScript's `\s`: a byte-order mark and a no-break space separate
    /// words, U+0085 does not.
    #[test]
    fn inputs_normalize_as_hd_ts_does() {
        let want = *root(BOTTOM, "");
        for mnemonic in [
            BOTTOM.replace("fit", "\u{fb01}t"),
            BOTTOM.replace("walk", "\u{ff57}\u{ff41}\u{ff4c}\u{ff4b}"),
            format!("\u{feff} {}\n", BOTTOM.replacen(' ', "\u{a0}\u{3000}", 1)),
        ] {
            assert_eq!(*root(&mnemonic, ""), want);
        }
        assert_eq!(*root(LEGAL, "caf\u{e9}"), *root(LEGAL, "cafe\u{301}"));
        assert_eq!(
            bip39_root_seed_from_mnemonic(&BOTTOM.replacen(' ', "\u{85}", 1), "").err(),
            Some(Error::InvalidMnemonic)
        );
    }

    #[test]
    fn bad_mnemonics_levels_and_paths_are_refused() {
        for mnemonic in [
            "legal winner",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
            "legal winner thank year wave sausage worth useful legal winner thank yelow",
        ] {
            assert_eq!(bip39_root_seed_from_mnemonic(mnemonic, "").err(), Some(Error::InvalidMnemonic));
            assert_eq!(substrate_sr25519_seed(mnemonic, "", "").err(), Some(Error::InvalidMnemonic));
            assert_eq!(substrate_ed25519_seed(mnemonic, "", "").err(), Some(Error::InvalidMnemonic));
        }
        let root = root(LEGAL, "");
        for (account, index) in [(HARDENED_OFFSET, 0), (0, HARDENED_OFFSET)] {
            let want = Some(Error::HdIndexOutOfRange {
                index: HARDENED_OFFSET,
            });
            assert_eq!(
                pq_seed(&root, HybridSuite::EdMl44, account, index).err(),
                want
            );
            assert_eq!(ed25519_bip44_seed(&root, account, index).err(), want);
        }
        // Checked before the PBKDF2 work, so an invalid mnemonic reports the path.
        for path in [
            "/0",
            "//0/1",
            "///pw",
            "//0///pw",
            "//",
            "//0//",
            "0",
            "//0x10",
            "//18446744073709551616",
            "//+1",
            "//cafe\u{301}",
        ] {
            assert_eq!(
                substrate_sr25519_seed("legal winner", "", path).err(),
                Some(Error::InvalidDerivationPath),
                "{path}"
            );
            assert_eq!(
                substrate_ed25519_seed("legal winner", "", path).err(),
                Some(Error::InvalidDerivationPath),
                "{path}"
            );
        }
        assert!(substrate_sr25519_seed(LEGAL, "", "//18446744073709551615").is_ok());
        assert_eq!(
            substrate_ed25519_seed(LEGAL, "cafe\u{301}", "").err(),
            Some(Error::InvalidMnemonic)
        );
    }
}
