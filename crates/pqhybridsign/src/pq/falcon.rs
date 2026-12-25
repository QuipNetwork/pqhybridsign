// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::secret_sha512::SecretSha512;
use crate::{
    component::PqScheme,
    error::{Error, Result},
    seeded_rng::SeededRng,
};
use fn_dsa::{
    sign_key_size, signature_size, vrfy_key_size, DomainContext, KeyPairGenerator,
    KeyPairGenerator512, SigningKey, SigningKey512, VerifyingKey, VerifyingKey512, DOMAIN_NONE,
    FN_DSA_LOGN_512, HASH_ID_RAW,
};
use subtle::Choice;
use zeroize::Zeroizing;

/// FN-DSA-512 post-quantum component (Falcon), `fn-dsa` crate 0.4.0.
///
/// Both signing modes return [`Error::BadLength`] for an incorrectly sized
/// signature buffer or secret key, checking the buffer first. A correctly
/// sized secret key that fails to decode returns [`Error::ComponentFailure`].
///
/// Specification section 6 pins `MIN_FALCON512_SIG_LEN` for the
/// delta-length wire encoding this component's EdFn512 and SrFn512 suites use; that
/// constant lives with the suites (`pqhybridsign::suites`), not here, since
/// it is a wire-format property, not a component property.
#[derive(Clone, Copy, Debug)]
pub struct Falcon512;

/// FN-DSA's domain-separation context. Empty: `M'` already binds the suite
/// label, and using the FN-DSA context as well would add a second,
/// unspecified separation layer, mirroring `MlDsa44::EMPTY_CTX`.
const EMPTY_DOMAIN: DomainContext<'static> = DOMAIN_NONE;

/// Domain separator for the deterministic nonce seed. Distinct from the
/// sr25519 one so a seed derived for one component can never be mistaken
/// for the other's. Trailing NUL follows the suite-label convention
/// (`hybrid-<classical>-<pq>-v1\0`), matching `sr25519`'s domain constant.
pub(crate) const NONCE_SEED_DOMAIN: &[u8] = b"pqhybridsign/nonce-seed/fn-dsa-512/v1\0";

/// Domain separator for the hedged signing seed. Distinct from
/// [`NONCE_SEED_DOMAIN`] so hedged signing and deterministic signing never
/// share an expander seed even if a faulty caller RNG emits the same bytes
/// as a deterministic nonce.
pub(crate) const HEDGED_SEED_DOMAIN: &[u8] = b"pqhybridsign/hedged-seed/fn-dsa-512/v1\0";

impl PqScheme for Falcon512 {
    const NAME: &'static str = "falcon512";
    const PUBLIC_KEY_LEN: usize = vrfy_key_size(FN_DSA_LOGN_512);
    const SECRET_KEY_LEN: usize = sign_key_size(FN_DSA_LOGN_512);
    const SIGNATURE_LEN: usize = signature_size(FN_DSA_LOGN_512);
    const SEED_LEN: usize = 32;
    /// FN-DSA's Gaussian sampler consumes randomness for every signature by
    /// construction; unlike ML-DSA-44 there is no all-zero `rnd` fixed by
    /// specification, so this is `false` and `sign_deterministic` below
    /// derives its own seed instead.
    const IS_DETERMINISTIC: bool = false;

    fn public_key_from_secret(secret: &[u8], out: &mut [u8]) -> Result<()> {
        check_len(secret, Self::SECRET_KEY_LEN)?;
        check_len(out, Self::PUBLIC_KEY_LEN)?;
        let key = SigningKey512::decode(secret).ok_or(Error::ComponentFailure)?;
        key.to_verifying_key(out);
        Ok(())
    }

    fn derive(seed: &[u8], sk_out: &mut [u8], pk_out: &mut [u8]) -> Result<()> {
        let seed: &[u8; 32] = seed.try_into().map_err(|_| Error::BadLength {
            expected: 32,
            actual: seed.len(),
        })?;
        check_len(sk_out, Self::SECRET_KEY_LEN)?;
        check_len(pk_out, Self::PUBLIC_KEY_LEN)?;
        let mut rng = SeededRng::new(*seed);
        let mut kg = KeyPairGenerator512::default();
        kg.keygen(FN_DSA_LOGN_512, &mut rng, sk_out, pk_out);
        Ok(())
    }

    /// Hedged signing: mixes 32 bytes from `rng` with `sk` and `msg` under
    /// `HEDGED_SEED_DOMAIN` before seeding the internal deterministic
    /// expander that drives FN-DSA's Gaussian sampler. This hedges at the
    /// wrapper boundary even if the caller's RNG is faulty or rolled back,
    /// without relying solely on upstream `fn-dsa` internals.
    fn sign(
        sk: &[u8],
        msg: &[u8],
        rng: &mut impl rand_core::CryptoRngCore,
        sig_out: &mut [u8],
    ) -> Result<()> {
        // Before the entropy read, so a malformed call neither consumes
        // entropy nor reports an entropy failure.
        check_signing_lengths(sk, sig_out)?;
        let mut rnd = Zeroizing::new([0u8; 32]);
        rng.try_fill_bytes(&mut *rnd)
            .map_err(|_| Error::EntropyFailure)?;
        let seed = derive_seed(HEDGED_SEED_DOMAIN, sk, &*rnd, msg);
        sign_with_seed(sk, msg, &seed, sig_out)
    }

    /// See `nonce_seed` for the seed construction: the same length-prefixed
    /// layout `Sr25519` uses, with a domain constant distinct to this
    /// component.
    fn sign_deterministic(sk: &[u8], msg: &[u8], nonce: &[u8], sig_out: &mut [u8]) -> Result<()> {
        // Before the nonce seed, which hashes the whole key and message.
        check_signing_lengths(sk, sig_out)?;
        let seed = nonce_seed(sk, nonce, msg);
        sign_with_seed(sk, msg, &seed, sig_out)
    }

    fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Choice {
        // The decoder hashes the key before it checks the length.
        if pk.len() != Self::PUBLIC_KEY_LEN {
            return Choice::from(0u8);
        }
        #[cfg(test)]
        tests::PUBLIC_KEY_DECODES.set(tests::PUBLIC_KEY_DECODES.get() + 1);
        let Some(vk) = VerifyingKey512::decode(pk) else {
            return Choice::from(0u8);
        };
        Choice::from(u8::from(vk.verify(sig, &EMPTY_DOMAIN, &HASH_ID_RAW, msg)))
    }
}

pub(crate) fn sign_with_seed(
    sk: &[u8],
    msg: &[u8],
    seed: &[u8; 32],
    sig_out: &mut [u8],
) -> Result<()> {
    check_signing_lengths(sk, sig_out)?;
    let mut signing_key = SigningKey512::decode(sk).ok_or(Error::ComponentFailure)?;
    let mut rng = SeededRng::new(*seed);
    signing_key
        .sign(&mut rng, &EMPTY_DOMAIN, &HASH_ID_RAW, msg, sig_out)
        .ok_or(Error::ComponentFailure)
}

fn check_signing_lengths(sk: &[u8], sig_out: &[u8]) -> Result<()> {
    check_len(sig_out, Falcon512::SIGNATURE_LEN)?;
    check_len(sk, Falcon512::SECRET_KEY_LEN)
}

fn check_len(buf: &[u8], want: usize) -> Result<()> {
    if buf.len() == want {
        Ok(())
    } else {
        Err(Error::BadLength {
            expected: want,
            actual: buf.len(),
        })
    }
}

/// The deterministic nonce seed:
/// `SHA-512(NONCE_SEED_DOMAIN || u64_be(len(sk)) || sk || u64_be(len(nonce))
/// || nonce || u64_be(len(msg)) || msg)`, truncated to 32 bytes.
fn nonce_seed(sk: &[u8], nonce: &[u8], msg: &[u8]) -> Zeroizing<[u8; 32]> {
    #[cfg(test)]
    tests::NONCE_SEED_CALLS.set(tests::NONCE_SEED_CALLS.get() + 1);
    derive_seed(NONCE_SEED_DOMAIN, sk, nonce, msg)
}

/// Derive a 32-byte `SeededRng` seed from `(domain, sk, extra, msg)`.
///
/// Each variable-length field is length-prefixed so that no pair of
/// `(extra, msg)` values can be re-cut into another pair with the same
/// concatenation; the same discipline `KeyIdentity::derive` and `M'`
/// already use. Lengths are `u64` big-endian, not `usize`: `usize` is
/// 4 bytes on a 32-bit target and 8 on a 64-bit one, and a seed that
/// depended on the pointer width of the machine that computed it would
/// not survive being written down.
fn derive_seed(domain: &[u8], sk: &[u8], extra: &[u8], msg: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hasher = SecretSha512::new();
    hasher.update(domain);
    hasher.update(&(sk.len() as u64).to_be_bytes());
    hasher.update(sk);
    hasher.update(&(extra.len() as u64).to_be_bytes());
    hasher.update(extra);
    hasher.update(&(msg.len() as u64).to_be_bytes());
    hasher.update(msg);
    let mut digest = Zeroizing::new([0u8; 64]);
    hasher.finalize_into(&mut digest);
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&digest[..32]);
    seed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::component::PqScheme;

    // Per-thread counters of the work the length checks must come before.
    // Each test resets its counter first, so the counts do not interfere.
    std::thread_local! {
        pub(super) static PUBLIC_KEY_DECODES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
        pub(super) static NONCE_SEED_CALLS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    }

    fn keypair(
        seed: u8,
    ) -> (
        [u8; Falcon512::SECRET_KEY_LEN],
        [u8; Falcon512::PUBLIC_KEY_LEN],
    ) {
        let mut sk = [0u8; Falcon512::SECRET_KEY_LEN];
        let mut pk = [0u8; Falcon512::PUBLIC_KEY_LEN];
        Falcon512::derive(&[seed; 32], &mut sk, &mut pk).expect("derive");
        (sk, pk)
    }

    #[test]
    fn sizes_match_the_measured_fn_dsa_0_4_0_values() {
        assert_eq!(Falcon512::PUBLIC_KEY_LEN, 897);
        assert_eq!(Falcon512::SECRET_KEY_LEN, 1345);
        assert_eq!(Falcon512::SIGNATURE_LEN, 666);
    }

    #[test]
    fn derivation_is_deterministic() {
        use subtle::ConstantTimeEq;
        let (sk1, pk1) = keypair(1);
        let (sk2, pk2) = keypair(1);
        // Secret keys compare in constant time, even in a test, so no copy
        // of this comparison can be lifted into library code as written.
        assert!(bool::from(sk1[..].ct_eq(&sk2[..])));
        assert_eq!(pk1, pk2);
        let (sk3, _) = keypair(2);
        assert!(!bool::from(sk1[..].ct_eq(&sk3[..])));
    }

    #[test]
    fn round_trip_verifies() {
        let (sk, pk) = keypair(3);
        let mut sig = [0u8; Falcon512::SIGNATURE_LEN];
        Falcon512::sign_deterministic(&sk, b"msg", b"ignored", &mut sig).expect("sign");
        assert!(bool::from(Falcon512::verify(&pk, b"msg", &sig)));
        assert!(!bool::from(Falcon512::verify(&pk, b"other", &sig)));
    }

    #[test]
    fn verification_rejects_short_and_long_public_keys() {
        let (sk, pk) = keypair(3);
        let mut sig = [0; Falcon512::SIGNATURE_LEN];
        Falcon512::sign_deterministic(&sk, b"msg", b"", &mut sig).unwrap();
        let mut extended = [0; Falcon512::PUBLIC_KEY_LEN + 1];
        extended[..pk.len()].copy_from_slice(&pk);
        PUBLIC_KEY_DECODES.set(0);
        assert!(!bool::from(Falcon512::verify(
            &pk[..pk.len() - 1],
            b"msg",
            &sig
        )));
        assert!(!bool::from(Falcon512::verify(&extended, b"msg", &sig)));
        assert_eq!(PUBLIC_KEY_DECODES.get(), 0);
        assert!(bool::from(Falcon512::verify(&pk, b"msg", &sig)));
        assert_eq!(PUBLIC_KEY_DECODES.get(), 1);
    }

    #[test]
    fn signing_length_errors_precede_nonce_derivation() {
        const SK: usize = Falcon512::SECRET_KEY_LEN;
        const SIG: usize = Falcon512::SIGNATURE_LEN;
        let (sk, _) = keypair(4);
        let mut extended = [0; SK + 1];
        extended[..SK].copy_from_slice(&sk);
        let mut out = [0; SIG + 1];
        NONCE_SEED_CALLS.set(0);
        for (key_len, out_len, expected, actual) in [
            (SK - 1, SIG, SK, SK - 1),
            (SK + 1, SIG, SK, SK + 1),
            (SK, SIG - 1, SIG, SIG - 1),
            (SK, SIG + 1, SIG, SIG + 1),
            (SK - 1, SIG - 1, SIG, SIG - 1),
        ] {
            let key = &extended[..key_len];
            let out = &mut out[..out_len];
            let err = Err(Error::BadLength { expected, actual });
            assert_eq!(
                Falcon512::sign_deterministic(key, b"msg", b"nonce", out),
                err
            );
            assert_eq!(sign_with_seed(key, b"msg", &[0; 32], out), err);
        }
        assert_eq!(NONCE_SEED_CALLS.get(), 0);
        Falcon512::sign_deterministic(&sk, b"msg", b"nonce", &mut out[..SIG]).unwrap();
        assert_eq!(NONCE_SEED_CALLS.get(), 1);
    }

    #[test]
    fn correctly_sized_undecodable_secret_returns_component_failure() {
        let sk = [0; Falcon512::SECRET_KEY_LEN];
        let mut out = [0; Falcon512::SIGNATURE_LEN];
        let mut rng = SeededRng::new([7; 32]);
        assert_eq!(
            Falcon512::sign(&sk, b"m", &mut rng, &mut out),
            Err(Error::ComponentFailure)
        );
        assert_eq!(
            Falcon512::sign_deterministic(&sk, b"m", b"n", &mut out),
            Err(Error::ComponentFailure)
        );
    }

    #[test]
    fn hedged_signing_draws_from_the_caller_rng() {
        let (sk, pk) = keypair(7);
        let mut a = [0u8; Falcon512::SIGNATURE_LEN];
        let mut b = [0u8; Falcon512::SIGNATURE_LEN];
        let mut rng = rand_core::OsRng;
        Falcon512::sign(&sk, b"m", &mut rng, &mut a).expect("sign");
        Falcon512::sign(&sk, b"m", &mut rng, &mut b).expect("sign");
        assert_ne!(a, b, "hedged signing must not repeat a signature");
        assert!(bool::from(Falcon512::verify(&pk, b"m", &a)));
        assert!(bool::from(Falcon512::verify(&pk, b"m", &b)));
    }

    #[test]
    fn deterministic_signing_is_canonical_and_varies_with_the_nonce() {
        let (sk, _) = keypair(4);
        let mut a = [0u8; Falcon512::SIGNATURE_LEN];
        let mut b = [0u8; Falcon512::SIGNATURE_LEN];
        Falcon512::sign_deterministic(&sk, b"m", b"n1", &mut a).expect("sign");
        Falcon512::sign_deterministic(&sk, b"m", b"n1", &mut b).expect("sign");
        assert_eq!(a, b, "same nonce must reproduce the same signature");

        let mut c = [0u8; Falcon512::SIGNATURE_LEN];
        Falcon512::sign_deterministic(&sk, b"m", b"n2", &mut c).expect("sign");
        assert_ne!(a, c, "a different nonce must change the signature");
    }

    /// `(nonce, msg)` pairs that concatenate to the same bytes must not
    /// derive the same nonce seed. Without a length prefix
    /// ("ab", "c") and ("a", "bc") both hash sk || "abc".
    #[test]
    fn split_ambiguous_nonce_and_message_produce_different_signatures() {
        let (sk, _) = keypair(5);
        let mut left = [0u8; Falcon512::SIGNATURE_LEN];
        let mut right = [0u8; Falcon512::SIGNATURE_LEN];

        Falcon512::sign_deterministic(&sk, b"c", b"ab", &mut left).expect("sign left");
        Falcon512::sign_deterministic(&sk, b"bc", b"a", &mut right).expect("sign right");

        assert_ne!(
            left.as_slice(),
            right.as_slice(),
            "a re-cut of the same concatenation must not reach the same nonce seed"
        );
    }

    /// The defect this construction fixes is only observable in the seed:
    /// `fn-dsa` hedges the salt with the message representative, so a
    /// signature comparison cannot see it either. Without the length
    /// prefixes, ("ab", "c") and ("a", "bc") both hash sk || "abc" and reach
    /// one seed.
    #[test]
    fn a_re_cut_of_the_same_concatenation_gives_a_different_nonce_seed() {
        let sk = [7u8; Falcon512::SECRET_KEY_LEN];
        assert_ne!(
            nonce_seed(&sk, b"ab", b"c"),
            nonce_seed(&sk, b"a", b"bc"),
            "the length prefixes must separate the nonce from the message"
        );
    }

    /// Known answers computed independently of this code. They pin the
    /// domain string, the field order and the 8-byte big-endian widths, so
    /// a 32-bit target that silently used `usize` would fail here too.
    #[test]
    fn the_nonce_seed_layout_is_pinned() {
        let sk = [7u8; Falcon512::SECRET_KEY_LEN];
        assert_eq!(
            hex::encode(nonce_seed(&sk, b"ab", b"c")),
            "544ae45d91fdb54d9e3eba31c5430579a7e73604ed3326e77110ecf836cc5524"
        );
        assert_eq!(
            hex::encode(nonce_seed(&sk, b"a", b"bc")),
            "2cfa34a60d0ca4a1e7c22135e83dd1ec6532609c07b02c699766ab05da9a7aeb"
        );
    }

    /// A broken RNG that always emits the same byte, modelling a rolled-back VM
    /// snapshot or a stuck hardware entropy source.
    struct StuckRng(u8);

    impl rand_core::RngCore for StuckRng {
        fn next_u32(&mut self) -> u32 {
            u32::from_le_bytes([self.0; 4])
        }
        fn next_u64(&mut self) -> u64 {
            u64::from_le_bytes([self.0; 8])
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            dest.fill(self.0);
        }
        fn try_fill_bytes(
            &mut self,
            dest: &mut [u8],
        ) -> core::result::Result<(), rand_core::Error> {
            dest.fill(self.0);
            Ok(())
        }
    }

    impl rand_core::CryptoRng for StuckRng {}

    /// FN-DSA-512 places its 40-byte random nonce (salt) at `sig[1..41]`.
    /// Under a stuck RNG, hedged signing must mix both the secret key and the
    /// message into the expander seed so neither different messages nor
    /// different keys repeat the same Falcon salt.
    #[test]
    fn hedged_signing_mixes_secret_key_and_message_against_a_stuck_rng() {
        let (sk1, pk1) = keypair(11);
        let (sk2, pk2) = keypair(12);

        let mut sig_m1 = [0u8; Falcon512::SIGNATURE_LEN];
        let mut sig_m2 = [0u8; Falcon512::SIGNATURE_LEN];
        let mut sig_sk2 = [0u8; Falcon512::SIGNATURE_LEN];

        Falcon512::sign(&sk1, b"message one", &mut StuckRng(0x55), &mut sig_m1).expect("sign m1");
        Falcon512::sign(&sk1, b"message two", &mut StuckRng(0x55), &mut sig_m2).expect("sign m2");
        Falcon512::sign(&sk2, b"message one", &mut StuckRng(0x55), &mut sig_sk2).expect("sign sk2");

        assert!(bool::from(Falcon512::verify(&pk1, b"message one", &sig_m1)));
        assert!(bool::from(Falcon512::verify(&pk1, b"message two", &sig_m2)));
        assert!(bool::from(Falcon512::verify(
            &pk2,
            b"message one",
            &sig_sk2
        )));

        assert_ne!(
            &sig_m1[1..41],
            &sig_m2[1..41],
            "hedged signing must derive distinct salts for distinct messages even with a stuck RNG"
        );
        assert_ne!(
            &sig_m1[1..41],
            &sig_sk2[1..41],
            "hedged signing must derive distinct salts for distinct secret keys even with a stuck RNG"
        );
    }

    /// Hedged signing must be domain-separated from `sign_deterministic` even
    /// when the caller RNG happens to output the same 32 bytes as `nonce`.
    #[test]
    fn hedged_signing_is_domain_separated_from_deterministic_signing() {
        let (sk, _) = keypair(13);
        let nonce = [0x42u8; 32];
        let mut hedged = [0u8; Falcon512::SIGNATURE_LEN];
        let mut det = [0u8; Falcon512::SIGNATURE_LEN];

        Falcon512::sign(&sk, b"same msg", &mut StuckRng(0x42), &mut hedged).expect("hedged");
        Falcon512::sign_deterministic(&sk, b"same msg", &nonce, &mut det).expect("det");

        assert_ne!(
            hedged, det,
            "hedged and deterministic seed domains must not collide"
        );
    }

    /// `Falcon512::sign` must hedge the caller RNG output with `sk` and `msg`
    /// under a distinct domain separator before seeding `SeededRng`, rather
    /// than forwarding raw caller RNG bytes directly into `sign_with_seed`.
    #[test]
    fn hedged_signing_does_not_pass_raw_caller_rng_bytes_to_seeded_rng() {
        let (sk, pk) = keypair(14);
        let raw_rnd = [0x55u8; 32];
        let mut hedged = [0u8; Falcon512::SIGNATURE_LEN];
        let mut raw = [0u8; Falcon512::SIGNATURE_LEN];

        Falcon512::sign(&sk, b"hedged msg", &mut StuckRng(0x55), &mut hedged).expect("hedged");
        sign_with_seed(&sk, b"hedged msg", &raw_rnd, &mut raw).expect("raw");

        assert!(bool::from(Falcon512::verify(&pk, b"hedged msg", &hedged)));
        assert_ne!(
            hedged, raw,
            "Falcon512::sign must hedge caller RNG bytes with sk and msg instead of seeding SeededRng directly"
        );
    }
}
