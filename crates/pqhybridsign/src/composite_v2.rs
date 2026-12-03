// SPDX-License-Identifier: AGPL-3.0-or-later
//! Explicit v2 lattice signing with both public-key halves bound to the message.
//!
//! V2 signatures have the same component encoding as v1, so callers must
//! select the version through their protocol. V2 verification never falls
//! back to v1. Key derivation and suite labels remain unchanged.
//!
//! These entry points cover the fixed and delta lattice suites.
//! The scratch APIs accept caller-owned storage with or without an allocator.
//! V2 frames include an additional 32-byte public-key commitment.

use core::marker::PhantomData;

use subtle::Choice;

use crate::{
    component::{ClassicalScheme, PqScheme, PublicKeyFromSecret},
    composite::{at_least, exact},
    encoding_delta::{self, CLASSICAL_SIG_LEN, DELTA_LEN},
    error::{Error, Result},
    message::{m_prime_v2_len_for, public_key_commitment_v2, write_m_prime_v2},
    suite::{DeltaSuite, Suite},
};

/// Borrowed secret key validated against its complete composite public key.
///
/// Use [`fixed_signing_key`] or [`delta_signing_key`] to check a supplied public
/// key. Use [`fixed_signing_key_from_secret`] or [`delta_signing_key_from_secret`]
/// to derive it. Both forms borrow the secret and commit to the derived key.
pub struct SigningKey<'a, S> {
    secret: &'a [u8],
    commitment: [u8; 32],
    suite: PhantomData<S>,
}

#[cfg(feature = "vrf")]
impl<S> SigningKey<'_, S> {
    pub(crate) fn secret(&self) -> &[u8] {
        self.secret
    }

    pub(crate) fn commitment(&self) -> &[u8; 32] {
        &self.commitment
    }
}

fn derived_key<'a, S, C: PublicKeyFromSecret, P: PublicKeyFromSecret>(
    secret: &'a [u8],
    public: &mut [u8],
    label: &[u8],
    classical_secret_len: usize,
    classical_public_len: usize,
) -> Result<SigningKey<'a, S>> {
    let (classical, pq) = public.split_at_mut(classical_public_len);
    C::public_key_from_secret(&secret[..classical_secret_len], classical)?;
    P::public_key_from_secret(&secret[classical_secret_len..], pq)?;
    Ok(SigningKey {
        secret,
        commitment: public_key_commitment_v2(label, public),
        suite: PhantomData,
    })
}

/// Validate a fixed-length suite's key pair for v2 signing.
///
/// `scratch` must hold at least [`Suite::PUBLIC_KEY_LEN`] bytes. It is filled
/// with derived public data, not secret data. An inconsistent pair is refused.
///
/// # Errors
/// Returns an error for wrong lengths, invalid secrets or mismatched keys.
pub fn fixed_signing_key<'a, S: Suite>(
    secret: &'a [u8],
    public: &[u8],
    scratch: &mut [u8],
) -> Result<SigningKey<'a, S>>
where
    S::Classical: PublicKeyFromSecret,
    S::Pq: PublicKeyFromSecret,
{
    exact(public, S::PUBLIC_KEY_LEN)?;
    let key = fixed_signing_key_from_secret::<S>(secret, scratch)?;
    if scratch[..S::PUBLIC_KEY_LEN] != *public {
        return Err(Error::ComponentFailure);
    }
    Ok(key)
}

/// Derive both public components and bind their canonical encoding for v2 signing.
/// `scratch` must hold the suite's complete public key.
///
/// # Errors
/// Returns an error for an invalid secret or undersized scratch buffer.
pub fn fixed_signing_key_from_secret<'a, S: Suite>(
    secret: &'a [u8],
    scratch: &mut [u8],
) -> Result<SigningKey<'a, S>>
where
    S::Classical: PublicKeyFromSecret,
    S::Pq: PublicKeyFromSecret,
{
    exact(secret, S::SECRET_KEY_LEN)?;
    at_least(scratch, S::PUBLIC_KEY_LEN)?;
    derived_key::<S, S::Classical, S::Pq>(
        secret,
        &mut scratch[..S::PUBLIC_KEY_LEN],
        S::LABEL,
        <S::Classical as ClassicalScheme>::SECRET_KEY_LEN,
        <S::Classical as ClassicalScheme>::PUBLIC_KEY_LEN,
    )
}

/// Validate a delta-length suite's key pair for v2 signing.
///
/// `scratch` must hold at least [`DeltaSuite::PUBLIC_KEY_LEN`] bytes.
///
/// # Errors
/// Returns an error for wrong lengths, invalid secrets or mismatched keys.
pub fn delta_signing_key<'a, S: DeltaSuite>(
    secret: &'a [u8],
    public: &[u8],
    scratch: &mut [u8],
) -> Result<SigningKey<'a, S>>
where
    S::Classical: PublicKeyFromSecret,
    S::Pq: PublicKeyFromSecret,
{
    exact(public, S::PUBLIC_KEY_LEN)?;
    let key = delta_signing_key_from_secret::<S>(secret, scratch)?;
    if scratch[..S::PUBLIC_KEY_LEN] != *public {
        return Err(Error::ComponentFailure);
    }
    Ok(key)
}

/// Derive both public components and bind their canonical encoding for v2 signing.
/// `scratch` must hold the suite's complete public key.
///
/// # Errors
/// Returns an error for an invalid secret or undersized scratch buffer.
pub fn delta_signing_key_from_secret<'a, S: DeltaSuite>(
    secret: &'a [u8],
    scratch: &mut [u8],
) -> Result<SigningKey<'a, S>>
where
    S::Classical: PublicKeyFromSecret,
    S::Pq: PublicKeyFromSecret,
{
    exact(secret, S::SECRET_KEY_LEN)?;
    at_least(scratch, S::PUBLIC_KEY_LEN)?;
    derived_key::<S, S::Classical, S::Pq>(
        secret,
        &mut scratch[..S::PUBLIC_KEY_LEN],
        S::LABEL,
        <S::Classical as ClassicalScheme>::SECRET_KEY_LEN,
        <S::Classical as ClassicalScheme>::PUBLIC_KEY_LEN,
    )
}

fn with_message<C: ClassicalScheme, T>(
    label: &[u8],
    commitment: &[u8; 32],
    msg: &[u8],
    ctx: &[u8],
    scratch: Option<&mut [u8]>,
    f: impl FnOnce(&[u8]) -> Result<T>,
) -> Result<T> {
    let needed = m_prime_v2_len_for::<C>(label, ctx, msg.len())?;
    crate::message::with_frame_storage(needed, scratch, |frame| {
        write_m_prime_v2(frame, label, commitment, ctx, msg)?;
        f(frame)
    })
}

/// Sign deterministically using the v2 transcript for a fixed-length suite.
///
/// # Errors
/// Returns an error for a short signature buffer or a component failure.
pub fn sign_fixed<S: Suite>(
    key: &SigningKey<'_, S>,
    msg: &[u8],
    ctx: &[u8],
    nonce: &[u8],
    out: &mut [u8],
) -> Result<()> {
    sign_fixed_with_scratch::<S>(key, msg, ctx, nonce, out, None)
}

/// Sign deterministically using optional caller-owned frame storage.
///
/// Supply `Some(scratch)` to frame entirely in that buffer. With `None`,
/// use the 512-byte stack buffer or allocate for a larger frame when enabled.
///
/// # Errors
/// A short frame buffer returns [`Error::OutputBufferTooSmall`].
/// Framing and signing errors propagate.
pub fn sign_fixed_with_scratch<S: Suite>(
    key: &SigningKey<'_, S>,
    msg: &[u8],
    ctx: &[u8],
    nonce: &[u8],
    out: &mut [u8],
    scratch: Option<&mut [u8]>,
) -> Result<()> {
    at_least(out, S::SIGNATURE_LEN)?;
    let (classical_sk, pq_sk) = key
        .secret
        .split_at(<S::Classical as ClassicalScheme>::SECRET_KEY_LEN);
    let (classical_sig, pq_sig) = out[..S::SIGNATURE_LEN].split_at_mut(S::SPLIT);
    with_message::<S::Classical, _>(S::LABEL, &key.commitment, msg, ctx, scratch, |m| {
        <S::Classical as ClassicalScheme>::sign_deterministic(
            classical_sk,
            m,
            nonce,
            S::LABEL,
            classical_sig,
        )?;
        <S::Pq as PqScheme>::sign_deterministic(pq_sk, m, nonce, pq_sig)
    })
}

/// Sign using fresh randomness and the v2 transcript for a fixed-length suite.
///
/// # Errors
/// Returns an error for a short signature buffer or a component failure.
pub fn sign_fixed_hedged<S: Suite>(
    key: &SigningKey<'_, S>,
    msg: &[u8],
    ctx: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
    out: &mut [u8],
) -> Result<()> {
    sign_fixed_hedged_with_scratch::<S>(key, msg, ctx, rng, out, None)
}

/// Sign with fresh randomness using optional caller-owned frame storage.
///
/// Supply `Some(scratch)` to frame entirely in that buffer. With `None`,
/// use the 512-byte stack buffer or allocate for a larger frame when enabled.
///
/// # Errors
/// A short frame buffer returns [`Error::OutputBufferTooSmall`].
/// Framing and signing errors propagate.
pub fn sign_fixed_hedged_with_scratch<S: Suite>(
    key: &SigningKey<'_, S>,
    msg: &[u8],
    ctx: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
    out: &mut [u8],
    scratch: Option<&mut [u8]>,
) -> Result<()> {
    at_least(out, S::SIGNATURE_LEN)?;
    let (classical_sk, pq_sk) = key
        .secret
        .split_at(<S::Classical as ClassicalScheme>::SECRET_KEY_LEN);
    let (classical_sig, pq_sig) = out[..S::SIGNATURE_LEN].split_at_mut(S::SPLIT);
    with_message::<S::Classical, _>(S::LABEL, &key.commitment, msg, ctx, scratch, |m| {
        <S::Classical as ClassicalScheme>::sign(classical_sk, m, S::LABEL, rng, classical_sig)?;
        <S::Pq as PqScheme>::sign(pq_sk, m, rng, pq_sig)
    })
}

/// Verify a fixed-length v2 signature without accepting v1 signatures.
#[must_use]
#[cfg(feature = "alloc")]
pub fn verify_fixed<S: Suite>(public: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    verify_fixed_with_scratch::<S>(public, msg, ctx, sig, None).unwrap_or(false)
}

/// Verify using optional caller-owned frame storage.
///
/// Supply `Some(scratch)` to frame entirely in that buffer. With `None`,
/// use the 512-byte stack buffer or allocate for a larger frame when enabled.
/// A verification failure returns `Ok(false)`. Framing errors propagate.
///
/// # Errors
/// A short frame buffer returns [`Error::OutputBufferTooSmall`].
pub fn verify_fixed_with_scratch<S: Suite>(
    public: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
    scratch: Option<&mut [u8]>,
) -> Result<bool> {
    if public.len() != S::PUBLIC_KEY_LEN || sig.len() != S::SIGNATURE_LEN {
        return Ok(false);
    }
    let commitment = public_key_commitment_v2(S::LABEL, public);
    let classical_len = <S::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
    let result = with_message::<S::Classical, _>(S::LABEL, &commitment, msg, ctx, scratch, |m| {
        let classical = <S::Classical as ClassicalScheme>::verify(
            &public[..classical_len],
            m,
            S::LABEL,
            &sig[..S::SPLIT],
        );
        let pq = <S::Pq as PqScheme>::verify(&public[classical_len..], m, &sig[S::SPLIT..]);
        Ok(classical & pq)
    });
    result.map(bool::from)
}

/// Sign deterministically using the v2 transcript for a delta-length suite.
///
/// Returns the number of signature bytes written.
///
/// # Errors
/// Returns an error for a short signature buffer or a component failure.
pub fn sign_delta<S: DeltaSuite>(
    key: &SigningKey<'_, S>,
    msg: &[u8],
    ctx: &[u8],
    nonce: &[u8],
    out: &mut [u8],
) -> Result<usize> {
    sign_delta_with_scratch::<S>(key, msg, ctx, nonce, out, None)
}

/// Sign deterministically using optional caller-owned frame storage.
///
/// Supply `Some(scratch)` to frame entirely in that buffer. With `None`,
/// use the 512-byte stack buffer or allocate for a larger frame when enabled.
///
/// # Errors
/// A short frame buffer returns [`Error::OutputBufferTooSmall`].
/// Framing and signing errors propagate.
pub fn sign_delta_with_scratch<S: DeltaSuite>(
    key: &SigningKey<'_, S>,
    msg: &[u8],
    ctx: &[u8],
    nonce: &[u8],
    out: &mut [u8],
    scratch: Option<&mut [u8]>,
) -> Result<usize> {
    let needed = CLASSICAL_SIG_LEN + DELTA_LEN + <S::Pq as PqScheme>::SIGNATURE_LEN;
    at_least(out, needed)?;
    let (classical_sk, pq_sk) = key
        .secret
        .split_at(<S::Classical as ClassicalScheme>::SECRET_KEY_LEN);
    let (classical_sig, rest) = out[..needed].split_at_mut(CLASSICAL_SIG_LEN);
    let (delta, pq_sig) = rest.split_at_mut(DELTA_LEN);
    with_message::<S::Classical, _>(S::LABEL, &key.commitment, msg, ctx, scratch, |m| {
        <S::Classical as ClassicalScheme>::sign_deterministic(
            classical_sk,
            m,
            nonce,
            S::LABEL,
            classical_sig,
        )?;
        <S::Pq as PqScheme>::sign_deterministic(pq_sk, m, nonce, pq_sig)?;
        delta[0] = encoding_delta::encode_delta_byte(pq_sig.len(), S::MIN_PQ_SIG_LEN)?;
        Ok(needed)
    })
}

/// Sign using fresh randomness and the v2 transcript for a delta-length suite.
///
/// Returns the number of signature bytes written.
///
/// # Errors
/// Returns an error for a short signature buffer or a component failure.
pub fn sign_delta_hedged<S: DeltaSuite>(
    key: &SigningKey<'_, S>,
    msg: &[u8],
    ctx: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
    out: &mut [u8],
) -> Result<usize> {
    sign_delta_hedged_with_scratch::<S>(key, msg, ctx, rng, out, None)
}

/// Sign with fresh randomness using optional caller-owned frame storage.
///
/// Supply `Some(scratch)` to frame entirely in that buffer. With `None`,
/// use the 512-byte stack buffer or allocate for a larger frame when enabled.
///
/// # Errors
/// A short frame buffer returns [`Error::OutputBufferTooSmall`].
/// Framing and signing errors propagate.
pub fn sign_delta_hedged_with_scratch<S: DeltaSuite>(
    key: &SigningKey<'_, S>,
    msg: &[u8],
    ctx: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
    out: &mut [u8],
    scratch: Option<&mut [u8]>,
) -> Result<usize> {
    let needed = CLASSICAL_SIG_LEN + DELTA_LEN + <S::Pq as PqScheme>::SIGNATURE_LEN;
    at_least(out, needed)?;
    let (classical_sk, pq_sk) = key
        .secret
        .split_at(<S::Classical as ClassicalScheme>::SECRET_KEY_LEN);
    let (classical_sig, rest) = out[..needed].split_at_mut(CLASSICAL_SIG_LEN);
    let (delta, pq_sig) = rest.split_at_mut(DELTA_LEN);
    with_message::<S::Classical, _>(S::LABEL, &key.commitment, msg, ctx, scratch, |m| {
        <S::Classical as ClassicalScheme>::sign(classical_sk, m, S::LABEL, rng, classical_sig)?;
        <S::Pq as PqScheme>::sign(pq_sk, m, rng, pq_sig)?;
        delta[0] = encoding_delta::encode_delta_byte(pq_sig.len(), S::MIN_PQ_SIG_LEN)?;
        Ok(needed)
    })
}

/// Verify a delta-length v2 signature without accepting v1 signatures.
#[must_use]
#[cfg(feature = "alloc")]
pub fn verify_delta<S: DeltaSuite>(public: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    verify_delta_with_scratch::<S>(public, msg, ctx, sig, None).unwrap_or(false)
}

/// Verify using optional caller-owned frame storage.
///
/// Supply `Some(scratch)` to frame entirely in that buffer. With `None`,
/// use the 512-byte stack buffer or allocate for a larger frame when enabled.
/// A verification failure returns `Ok(false)`. Framing errors propagate.
///
/// # Errors
/// A short frame buffer returns [`Error::OutputBufferTooSmall`].
pub fn verify_delta_with_scratch<S: DeltaSuite>(
    public: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
    scratch: Option<&mut [u8]>,
) -> Result<bool> {
    if public.len() != S::PUBLIC_KEY_LEN {
        return Ok(false);
    }
    let Ok(decoded) = encoding_delta::decode_delta(sig, S::MIN_PQ_SIG_LEN) else {
        return Ok(false);
    };
    let commitment = public_key_commitment_v2(S::LABEL, public);
    let classical_len = <S::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
    let result: Result<Choice> =
        with_message::<S::Classical, _>(S::LABEL, &commitment, msg, ctx, scratch, |m| {
            let classical = <S::Classical as ClassicalScheme>::verify(
                &public[..classical_len],
                m,
                S::LABEL,
                decoded.classical,
            );
            let pq = <S::Pq as PqScheme>::verify(&public[classical_len..], m, decoded.pq);
            Ok(classical & pq)
        });
    result.map(bool::from)
}
