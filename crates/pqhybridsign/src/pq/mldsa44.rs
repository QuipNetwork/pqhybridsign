// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::{
    component::PqScheme,
    error::{Error, Result},
};
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
use subtle::Choice;
use zeroize::Zeroizing;

/// ML-DSA-44 post-quantum component, FIPS 204.
#[derive(Clone, Copy, Debug)]
pub struct MlDsa44;

/// The `ctx` argument to `fips204`. Always empty: the hybrid layer already
/// binds every suite through its own message construction (`M'`), and using
/// the fips204 ctx as well would add a second, unspecified separation layer
/// and break interoperability with other conforming implementations.
const EMPTY_CTX: &[u8] = &[];

/// The FIPS 204 deterministic variant supplies an all-zero `rnd` value in
/// place of the random bit generator output (section 5.5, step 5).
const ZERO_SEED: [u8; 32] = [0u8; 32];

/// Where the FIPS 204 secret key encoding, `rho || K || tr || s1 || s2 ||
/// t0`, holds `tr`, the 64-byte SHAKE256 hash of the encoded public key.
const TR: core::ops::Range<usize> = 64..128;

impl PqScheme for MlDsa44 {
    const NAME: &'static str = "mldsa44";
    const PUBLIC_KEY_LEN: usize = ml_dsa_44::PK_LEN;
    const SECRET_KEY_LEN: usize = ml_dsa_44::SK_LEN;
    const SIGNATURE_LEN: usize = ml_dsa_44::SIG_LEN;
    const SEED_LEN: usize = 32;
    const IS_DETERMINISTIC: bool = true;

    /// The secret key encoding repeats two values that the rest of it
    /// determines. This checks one of them: `tr`, the hash of the public key
    /// that every signature absorbs, must be the hash of the derived public
    /// key, or the key is refused, because its signatures would not verify.
    /// The other, the low-order part `t0` of the public vector, is not
    /// checked, so a secret with an inconsistent `t0` is not detected here.
    fn public_key_from_secret(secret: &[u8], out: &mut [u8]) -> Result<()> {
        check_len(secret, Self::SECRET_KEY_LEN)?;
        check_len(out, Self::PUBLIC_KEY_LEN)?;
        let mut bytes = Zeroizing::new([0u8; ml_dsa_44::SK_LEN]);
        bytes.copy_from_slice(secret);
        let private =
            ml_dsa_44::PrivateKey::try_from_bytes(*bytes).map_err(|_| Error::ComponentFailure)?;
        let public = private.get_public_key().into_bytes();

        // Public data on both sides: `tr` is a hash of the public key.
        let mut tr = [0u8; 64];
        let mut hasher = Shake256::default();
        hasher.update(&public);
        hasher.finalize_xof().read(&mut tr);
        if tr[..] != secret[TR] {
            return Err(Error::ComponentFailure);
        }

        out.copy_from_slice(&public);
        Ok(())
    }

    fn derive(seed: &[u8], sk_out: &mut [u8], pk_out: &mut [u8]) -> Result<()> {
        let seed: &[u8; 32] = seed.try_into().map_err(|_| Error::BadLength {
            expected: 32,
            actual: seed.len(),
        })?;
        check_len(sk_out, Self::SECRET_KEY_LEN)?;
        check_len(pk_out, Self::PUBLIC_KEY_LEN)?;
        let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(seed);
        let sk_bytes = Zeroizing::new(sk.into_bytes());
        sk_out.copy_from_slice(&*sk_bytes);
        pk_out.copy_from_slice(&pk.into_bytes());
        Ok(())
    }

    /// Hedged signing: `rnd` comes from the caller's RNG, which is the
    /// FIPS 204 section 5.4 hedged variant. This is what defends against
    /// differential fault analysis, so the RNG is not optional here.
    fn sign(
        sk: &[u8],
        msg: &[u8],
        rng: &mut impl rand_core::CryptoRngCore,
        sig_out: &mut [u8],
    ) -> Result<()> {
        check_len(sig_out, Self::SIGNATURE_LEN)?;
        check_len(sk, Self::SECRET_KEY_LEN)?;
        let mut rnd = Zeroizing::new([0u8; 32]);
        rng.try_fill_bytes(&mut *rnd)
            .map_err(|_| Error::EntropyFailure)?;
        sign_with_rnd(sk, msg, &rnd, sig_out)
    }

    /// Ignores `_nonce`: the deterministic variant is fixed by FIPS 204 to
    /// an all-zero `rnd`, so its output depends only on the key and the
    /// message.
    fn sign_deterministic(sk: &[u8], msg: &[u8], _nonce: &[u8], sig_out: &mut [u8]) -> Result<()> {
        sign_with_rnd(sk, msg, &ZERO_SEED, sig_out)
    }

    fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Choice {
        let Ok(pk_bytes): core::result::Result<[u8; ml_dsa_44::PK_LEN], _> = pk.try_into() else {
            return Choice::from(0u8);
        };
        let Ok(sig_bytes): core::result::Result<[u8; ml_dsa_44::SIG_LEN], _> = sig.try_into()
        else {
            return Choice::from(0u8);
        };
        let Ok(public) = ml_dsa_44::PublicKey::try_from_bytes(pk_bytes) else {
            return Choice::from(0u8);
        };
        Choice::from(u8::from(public.verify(msg, &sig_bytes, EMPTY_CTX)))
    }
}

/// Sign with an explicit FIPS 204 `rnd` value.
fn sign_with_rnd(sk: &[u8], msg: &[u8], rnd: &[u8; 32], sig_out: &mut [u8]) -> Result<()> {
    check_len(sig_out, MlDsa44::SIGNATURE_LEN)?;
    check_len(sk, MlDsa44::SECRET_KEY_LEN)?;
    // `try_from_bytes` takes the array by value, so the private key is
    // copied out of `bytes`, and `bytes` wipes the local copy on drop.
    let mut bytes = Zeroizing::new([0u8; ml_dsa_44::SK_LEN]);
    bytes.copy_from_slice(sk);
    let sig = ml_dsa_44::PrivateKey::try_from_bytes(*bytes)
        .map_err(|_| Error::ComponentFailure)?
        .try_sign_with_seed(rnd, msg, EMPTY_CTX)
        .map_err(|_| Error::ComponentFailure)?;
    sig_out.copy_from_slice(&sig);
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::component::PqScheme;

    fn keypair(seed: u8) -> ([u8; MlDsa44::SECRET_KEY_LEN], [u8; MlDsa44::PUBLIC_KEY_LEN]) {
        let mut sk = [0u8; MlDsa44::SECRET_KEY_LEN];
        let mut pk = [0u8; MlDsa44::PUBLIC_KEY_LEN];
        MlDsa44::derive(&[seed; 32], &mut sk, &mut pk).expect("derive");
        (sk, pk)
    }

    #[test]
    fn sizes_match_the_specification() {
        assert_eq!(MlDsa44::PUBLIC_KEY_LEN, 1312);
        assert_eq!(MlDsa44::SECRET_KEY_LEN, 2560);
        assert_eq!(MlDsa44::SIGNATURE_LEN, 2420);
    }

    #[test]
    fn derivation_is_deterministic() {
        assert_eq!(keypair(1), keypair(1));
        assert_ne!(keypair(1), keypair(2));
    }

    #[test]
    fn round_trip_verifies() {
        let (sk, pk) = keypair(3);
        let mut sig = [0u8; MlDsa44::SIGNATURE_LEN];
        MlDsa44::sign_deterministic(&sk, b"msg", b"ignored", &mut sig).expect("sign");
        assert!(bool::from(MlDsa44::verify(&pk, b"msg", &sig)));
        assert!(!bool::from(MlDsa44::verify(&pk, b"other", &sig)));
    }

    #[test]
    fn hedged_signing_draws_rnd_from_the_caller_rng() {
        let (sk, pk) = keypair(7);
        let mut a = [0u8; MlDsa44::SIGNATURE_LEN];
        let mut b = [0u8; MlDsa44::SIGNATURE_LEN];
        let mut rng = rand_core::OsRng;
        MlDsa44::sign(&sk, b"m", &mut rng, &mut a).expect("sign");
        MlDsa44::sign(&sk, b"m", &mut rng, &mut b).expect("sign");
        assert_ne!(a, b, "hedged signing must not repeat a signature");
        assert!(bool::from(MlDsa44::verify(&pk, b"m", &a)));
        assert!(bool::from(MlDsa44::verify(&pk, b"m", &b)));
        let mut deterministic = [0u8; MlDsa44::SIGNATURE_LEN];
        MlDsa44::sign_deterministic(&sk, b"m", b"n", &mut deterministic).expect("sign");
        assert_ne!(a, deterministic, "hedged must not equal the zero-rnd form");
    }

    #[test]
    fn a_secret_whose_public_key_hash_is_altered_is_refused() {
        let (mut sk, pk) = keypair(5);
        let mut derived = [0u8; MlDsa44::PUBLIC_KEY_LEN];
        MlDsa44::public_key_from_secret(&sk, &mut derived).expect("consistent key");
        assert_eq!(derived, pk);

        sk[TR.start] ^= 1;
        // The altered key still decodes and still signs, and the signature
        // does not verify under the public key it encodes. That is why the
        // key must be refused before it signs.
        let mut sig = [0u8; MlDsa44::SIGNATURE_LEN];
        MlDsa44::sign_deterministic(&sk, b"msg", b"", &mut sig).expect("sign");
        assert!(!bool::from(MlDsa44::verify(&pk, b"msg", &sig)));

        assert_eq!(
            MlDsa44::public_key_from_secret(&sk, &mut derived),
            Err(Error::ComponentFailure)
        );
    }

    #[test]
    fn deterministic_signing_is_canonical() {
        let (sk, _) = keypair(4);
        let mut a = [0u8; MlDsa44::SIGNATURE_LEN];
        let mut b = [0u8; MlDsa44::SIGNATURE_LEN];
        MlDsa44::sign_deterministic(&sk, b"m", b"n1", &mut a).expect("sign");
        MlDsa44::sign_deterministic(&sk, b"m", b"n2", &mut b).expect("sign");
        assert_eq!(
            a, b,
            "the nonce is ignored: ML-DSA is deterministic by specification"
        );
    }
}
