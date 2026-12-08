// SPDX-License-Identifier: AGPL-3.0-or-later
//! Composite signing, verification and keygen for any [`DeltaSuite`] (EdFn512,
//! SrFn512).
//!
//! [`crate::composite::sign`], [`crate::composite::sign_deterministic`] and
//! [`crate::composite::verify_with_scratch`] assume a suite's wire signature is
//! [`Suite::SIGNATURE_LEN`](crate::suite::Suite::SIGNATURE_LEN) bytes split at the
//! fixed offset [`Suite::SPLIT`](crate::suite::Suite::SPLIT). Neither holds for
//! FN-DSA-512: its wire form carries a 1-byte length field between the
//! classical and post-quantum halves (`crate::encoding_delta`), so this
//! module -- parallel to `composite`, the way `stateful_composite` is
//! parallel to it for [`StatefulSuite`](crate::suite::StatefulSuite) -- supplies
//! the delta-length-aware sign/verify/keygen triple over any `S:
//! DeltaSuite`, without perturbing `composite` or the fixed-offset
//! functions EdMl44 and SrMl44 already use.
//!
//! `sign` and `sign_deterministic` write directly into the caller's
//! `sig_out`, slicing it into the classical, delta and post-quantum
//! regions, rather than building the post-quantum signature in a separate
//! buffer and copying it: [`PqScheme::SIGNATURE_LEN`] is a plain `usize` at
//! run time, but stable Rust cannot size a local array from a generic
//! type's associated const, so there is no smaller buffer to build it in
//! anyway. `sig_out` must be at least
//! [`DeltaSuite::MAX_SIGNATURE_LEN`] bytes; callers size it with that
//! constant.
//!
//! Signing takes the same [`SigningKey`] as [`crate::composite`], built here
//! by [`signing_key`] or [`signing_key_from_secret`].

use crate::composite::{
    at_least, clear_on_error, decision, derived_signing_key, exact, with_m_prime, SigningKey,
};
use crate::encoding_delta::{self, CLASSICAL_SIG_LEN, DELTA_LEN};
use crate::{
    component::{ClassicalScheme, PqScheme},
    derive::derive_component_seeds,
    error::{Error, Result},
    message::public_key_commitment,
    suite::DeltaSuite,
};
use subtle::Choice;
use zeroize::{Zeroize, Zeroizing};

/// Largest post-quantum seed this crate expands from the root seed.
///
/// Mirrors `composite::MAX_PQ_SEED`; kept as a separate constant because
/// `composite`'s is private to that module.
const MAX_PQ_SEED: usize = 64;

/// Derive a composite keypair from a 32-byte root seed.
///
/// The suite label is bound into the key derivation, so two suites from one
/// root seed produce independent keys, per specification section 9.
/// Mirrors [`crate::composite::keypair_from_seed`], duplicated rather than
/// shared because it is generic over [`DeltaSuite`] rather than [`Suite`].
///
/// [`Suite`]: crate::suite::Suite
pub fn keypair_from_seed<S: DeltaSuite>(
    root: &[u8; 32],
    sk_out: &mut [u8],
    pk_out: &mut [u8],
) -> Result<()> {
    exact(sk_out, S::SECRET_KEY_LEN)?;
    exact(pk_out, S::PUBLIC_KEY_LEN)?;

    let pq_len = <S::Pq as PqScheme>::SEED_LEN;
    if pq_len > MAX_PQ_SEED {
        return Err(Error::OutputBufferTooSmall {
            needed: pq_len,
            actual: MAX_PQ_SEED,
        });
    }

    let mut classical_seed = Zeroizing::new([0u8; 32]);
    let mut pq_seed = Zeroizing::new([0u8; MAX_PQ_SEED]);
    derive_component_seeds(root, S::LABEL, &mut classical_seed, &mut pq_seed[..pq_len])?;
    derive_components::<S>(&classical_seed, &pq_seed[..pq_len], sk_out, pk_out)
}

/// Derive a composite keypair from separately derived component seeds.
///
/// A recovery phrase derives each half on its own path from the BIP-39 root seed,
/// so neither half's secret reveals the other's. `pq_seed` must be the
/// post-quantum scheme's seed length (32 bytes for every stateless suite).
///
/// # Errors
///
/// [`Error::BadLength`] if `pq_seed`, `sk_out` or `pk_out` has the wrong
/// length.
pub fn keypair_from_component_seeds<S: DeltaSuite>(
    classical_seed: &[u8; 32],
    pq_seed: &[u8],
    sk_out: &mut [u8],
    pk_out: &mut [u8],
) -> Result<()> {
    exact(sk_out, S::SECRET_KEY_LEN)?;
    exact(pk_out, S::PUBLIC_KEY_LEN)?;
    exact(pq_seed, <S::Pq as PqScheme>::SEED_LEN)?;
    derive_components::<S>(classical_seed, pq_seed, sk_out, pk_out)
}

fn derive_components<S: DeltaSuite>(
    classical_seed: &[u8; 32],
    pq_seed: &[u8],
    sk_out: &mut [u8],
    pk_out: &mut [u8],
) -> Result<()> {
    let c_sk = <S::Classical as ClassicalScheme>::SECRET_KEY_LEN;
    let c_pk = <S::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
    let result = <S::Classical as ClassicalScheme>::derive(
        classical_seed,
        &mut sk_out[..c_sk],
        &mut pk_out[..c_pk],
    )
    .and_then(|()| <S::Pq as PqScheme>::derive(pq_seed, &mut sk_out[c_sk..], &mut pk_out[c_pk..]));
    // `sk_out` is the caller's buffer, so no wiping type can own it. A
    // failure after the classical half would otherwise leave that secret in
    // it.
    if result.is_err() {
        sk_out.zeroize();
    }
    result
}

/// Check a key pair and return it as a [`SigningKey`].
///
/// `scratch` must hold at least [`DeltaSuite::PUBLIC_KEY_LEN`] bytes. It
/// receives the derived public key, which is public data.
///
/// # Errors
///
/// [`Error::BadLength`] if `secret` or `public` has the wrong length,
/// [`Error::OutputBufferTooSmall`] if `scratch` is too small, and
/// [`Error::ComponentFailure`] if `secret` is refused as
/// [`signing_key_from_secret`] refuses it, or `public` is not the public key
/// derived from it.
pub fn signing_key<'a, S: DeltaSuite>(
    secret: &'a [u8],
    public: &[u8],
    scratch: &mut [u8],
) -> Result<SigningKey<'a, S>> {
    exact(public, S::PUBLIC_KEY_LEN)?;
    let key = signing_key_from_secret::<S>(secret, scratch)?;
    if scratch[..S::PUBLIC_KEY_LEN] != *public {
        return Err(Error::ComponentFailure);
    }
    Ok(key)
}

/// Derive the public key of `secret` and return it as a [`SigningKey`].
///
/// `scratch` must hold at least [`DeltaSuite::PUBLIC_KEY_LEN`] bytes. It
/// receives the derived public key, which is public data.
///
/// # Errors
///
/// [`Error::BadLength`] if `secret` has the wrong length,
/// [`Error::OutputBufferTooSmall`] if `scratch` is too small, and
/// [`Error::ComponentFailure`] if a half of `secret` does not decode, is
/// inconsistent with itself, or gives a classical public key that
/// verification refuses.
pub fn signing_key_from_secret<'a, S: DeltaSuite>(
    secret: &'a [u8],
    scratch: &mut [u8],
) -> Result<SigningKey<'a, S>> {
    exact(secret, S::SECRET_KEY_LEN)?;
    at_least(scratch, S::PUBLIC_KEY_LEN)?;
    derived_signing_key::<S, S::Classical, S::Pq>(
        secret,
        &mut scratch[..S::PUBLIC_KEY_LEN],
        S::LABEL,
    )
}

/// Hedged composite signing. Returns the number of bytes written into
/// `sig_out`, since the wire length varies with the post-quantum
/// component's actual signature length.
///
/// # Errors
///
/// [`Error::OutputBufferTooSmall`] when `sig_out` is smaller than the
/// encoding needs, or, without the `alloc` feature, when `M'` is longer
/// than the 512-byte stack buffer; [`sign_with_scratch`] takes storage for
/// a longer one. [`Error::DeltaLengthOutOfRange`] when the post-quantum
/// component's actual signature length does not fit
/// `S::MIN_PQ_SIG_LEN..=S::MIN_PQ_SIG_LEN + 255`.
/// [`Error::ComponentFailure`] when a component rejects its key.
/// [`Error::TranscriptTooLong`] when `M'` is longer than the classical
/// component accepts.
/// [`Error::EntropyFailure`] when `rng` reports an error. That failure is
/// transient and spends nothing, so the same call is safe to retry.
/// On any error, all of `sig_out` is zeroed, so it holds no usable data.
pub fn sign<S: DeltaSuite>(
    key: &SigningKey<'_, S>,
    msg: &[u8],
    ctx: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
    sig_out: &mut [u8],
) -> Result<usize> {
    sign_with_scratch::<S>(key, msg, ctx, rng, sig_out, None)
}

/// [`sign`], with `M'` built in storage the caller chooses.
///
/// `scratch` works as it does for [`crate::composite::sign_with_scratch`]:
/// `Some(scratch)` holds `M'` and is wiped, and `None` selects the storage
/// [`sign`] uses.
///
/// # Errors
///
/// [`Error::OutputBufferTooSmall`] if the storage is shorter than `M'`:
/// `needed` is the length of `M'`, and `scratch` is untouched. Otherwise the
/// same as [`sign`], and `sig_out` is zeroed on every error.
pub fn sign_with_scratch<S: DeltaSuite>(
    key: &SigningKey<'_, S>,
    msg: &[u8],
    ctx: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
    sig_out: &mut [u8],
    scratch: Option<&mut [u8]>,
) -> Result<usize> {
    clear_on_error(sig_out, |sig_out| {
        with_m_prime::<S::Classical, usize>(S::LABEL, key.commitment(), msg, ctx, scratch, |m| {
            let (sk_classical, sk_pq) = split_sk::<S>(key.secret())?;
            let (classical_slot, delta_slot, pq_slot) = split_sig_out::<S>(sig_out)?;

            <S::Classical as ClassicalScheme>::sign(
                sk_classical,
                m,
                S::LABEL,
                rng,
                classical_slot,
            )?;
            <S::Pq as PqScheme>::sign(sk_pq, m, rng, pq_slot)?;
            delta_slot[0] = encoding_delta::encode_delta_byte(pq_slot.len(), S::MIN_PQ_SIG_LEN)?;

            Ok(CLASSICAL_SIG_LEN + DELTA_LEN + pq_slot.len())
        })
    })
}

/// Deterministic composite signing. See [`crate::composite::sign_deterministic`]
/// for which components honour `nonce`; FN-DSA-512 does not sign
/// deterministically by specification, so EdFn512 and SrFn512 always vary their
/// post-quantum half with `nonce`, unlike ML-DSA-44 under EdMl44/SrMl44.
///
/// # Errors
///
/// The same as [`sign`].
pub fn sign_deterministic<S: DeltaSuite>(
    key: &SigningKey<'_, S>,
    msg: &[u8],
    ctx: &[u8],
    nonce: &[u8],
    sig_out: &mut [u8],
) -> Result<usize> {
    sign_deterministic_with_scratch::<S>(key, msg, ctx, nonce, sig_out, None)
}

/// [`sign_deterministic`], with `M'` built in storage the caller chooses.
///
/// `scratch` works as it does for [`sign_with_scratch`].
///
/// # Errors
///
/// The same as [`sign_with_scratch`].
pub fn sign_deterministic_with_scratch<S: DeltaSuite>(
    key: &SigningKey<'_, S>,
    msg: &[u8],
    ctx: &[u8],
    nonce: &[u8],
    sig_out: &mut [u8],
    scratch: Option<&mut [u8]>,
) -> Result<usize> {
    clear_on_error(sig_out, |sig_out| {
        with_m_prime::<S::Classical, usize>(S::LABEL, key.commitment(), msg, ctx, scratch, |m| {
            let (sk_classical, sk_pq) = split_sk::<S>(key.secret())?;
            let (classical_slot, delta_slot, pq_slot) = split_sig_out::<S>(sig_out)?;

            <S::Classical as ClassicalScheme>::sign_deterministic(
                sk_classical,
                m,
                nonce,
                S::LABEL,
                classical_slot,
            )?;
            <S::Pq as PqScheme>::sign_deterministic(sk_pq, m, nonce, pq_slot)?;
            delta_slot[0] = encoding_delta::encode_delta_byte(pq_slot.len(), S::MIN_PQ_SIG_LEN)?;

            Ok(CLASSICAL_SIG_LEN + DELTA_LEN + pq_slot.len())
        })
    })
}

/// Composite verification. Both components must accept, over an `M'` that
/// commits to the complete `pk`.
///
/// The wire encoding is decoded first. A signature that is not well formed
/// is refused from its own bytes, before the key commitment is hashed and
/// before `M'` is sized, allocated or copied, so refusing it costs the same
/// for any `msg`.
///
/// For a well-formed signature the two component results combine with a
/// bitwise `Choice` conjunction, never `&&`, mirroring
/// [`crate::composite::verify`]: no short circuit, so neither the result nor
/// the running time reveals which component failed.
///
/// Needs the `alloc` feature, for the reason [`crate::composite::verify`]
/// gives. A build without `alloc` calls [`verify_with_scratch`].
#[cfg(feature = "alloc")]
pub fn verify<S: DeltaSuite>(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    // The heap holds any `M'` that passes the length checks, so no storage
    // error reaches this point.
    verify_with_scratch::<S>(pk, msg, ctx, sig, None).unwrap_or(false)
}

/// Composite verification, with `M'` built in storage the caller chooses.
///
/// `scratch` and the result work as they do for
/// [`crate::composite::verify_with_scratch`]. The wire encoding is decoded
/// first, from the bytes of `sig` alone, so a signature that is not well
/// formed is `Ok(false)` for any storage.
///
/// # Errors
///
/// [`Error::OutputBufferTooSmall`] if the storage is shorter than `M'`:
/// `needed` is the length of `M'`, and `scratch` is untouched. The signature
/// is then not checked, so the error is not a rejection. No other error is
/// returned.
pub fn verify_with_scratch<S: DeltaSuite>(
    pk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
    scratch: Option<&mut [u8]>,
) -> Result<bool> {
    if pk.len() != S::PUBLIC_KEY_LEN {
        return Ok(false);
    }
    // Decoding rejects a bad length field, a truncated body and trailing
    // bytes (`crate::encoding_delta`'s own decode order). It reads only
    // `sig`, so it runs ahead of everything that reads `pk` or `msg`.
    let Ok(decoded) = encoding_delta::decode_delta(sig, S::MIN_PQ_SIG_LEN) else {
        return Ok(false);
    };
    let c_pk = <S::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
    let commitment = public_key_commitment(S::LABEL, pk);

    let outcome =
        with_m_prime::<S::Classical, Choice>(S::LABEL, &commitment, msg, ctx, scratch, |m| {
            let classical_ok = <S::Classical as ClassicalScheme>::verify(
                &pk[..c_pk],
                m,
                S::LABEL,
                &decoded.classical[..],
            );
            // A `decoded.pq` length the post-quantum component cannot verify
            // (any length other than its own `SIGNATURE_LEN`) fails inside
            // `verify` itself, the same way a malformed classical signature
            // does: there is no separate length check here to short-circuit
            // on.
            let pq_ok = <S::Pq as PqScheme>::verify(&pk[c_pk..], m, decoded.pq);
            // Bitwise AND, never `&&`: no short circuit, no timing signal.
            Ok(classical_ok & pq_ok)
        });
    decision(outcome)
}

/// Split a composite secret key into its classical and post-quantum halves.
fn split_sk<S: DeltaSuite>(sk: &[u8]) -> Result<(&[u8], &[u8])> {
    exact(sk, S::SECRET_KEY_LEN)?;
    let sk_split = <S::Classical as ClassicalScheme>::SECRET_KEY_LEN;
    Ok(sk.split_at(sk_split))
}

/// Split `sig_out` into the classical, delta and post-quantum slots the
/// wire encoding needs, sized from the post-quantum component's actual
/// (fixed, per specification section 6 caveat: fixed for `fn-dsa` 0.4.0)
/// [`PqScheme::SIGNATURE_LEN`].
///
/// # Errors
///
/// [`Error::OutputBufferTooSmall`] when `sig_out` is too small to hold the
/// encoding.
// The three slots are three disjoint mutable borrows of one buffer, which is
// exactly what `split_at_mut` produces and what the callers need: each slot
// is written by a different component. A named tuple struct would have to
// carry the same three lifetimes and would be constructed and destructured
// at the single call site, so it would rename the complexity rather than
// remove it. The alternative that does remove it -- returning the offsets
// and re-slicing in the caller -- gives up the compiler's proof that the
// three slots do not overlap, which is the one property worth having here.
fn split_sig_out<S: DeltaSuite>(sig_out: &mut [u8]) -> Result<(&mut [u8], &mut [u8], &mut [u8])> {
    let pq_len = <S::Pq as PqScheme>::SIGNATURE_LEN;
    let needed = CLASSICAL_SIG_LEN + DELTA_LEN + pq_len;
    at_least(sig_out, needed)?;
    let (classical_slot, rest) = sig_out[..needed].split_at_mut(CLASSICAL_SIG_LEN);
    let (delta_slot, pq_slot) = rest.split_at_mut(DELTA_LEN);
    Ok((classical_slot, delta_slot, pq_slot))
}
