// SPDX-License-Identifier: AGPL-3.0-or-later
//! Composite signing, verification and encoding.
//!
//! A composite signature is the classical signature followed by the
//! post-quantum signature, split at the constant offset [`Suite::SPLIT`],
//! per specification section 6. Keys use the same order.
//!
//! Both halves sign one `M'` that commits to the complete composite public
//! key (see [`crate::message`]), so a signer needs that public key. A
//! [`SigningKey`] carries the secret together with a commitment to the public
//! key derived from it, and every signing function takes one.

use core::marker::PhantomData;

use crate::{
    component::{ClassicalScheme, PqScheme},
    derive::derive_component_seeds,
    error::{Error, Result},
    message::{
        m_prime_len_for, public_key_commitment, with_frame_storage, write_m_prime,
        KEY_COMMITMENT_LEN,
    },
    suite::Suite,
};
use subtle::Choice;
use zeroize::{Zeroize, Zeroizing};

/// Largest post-quantum seed this crate expands from the root seed.
const MAX_PQ_SEED: usize = 64;

/// Derive a composite keypair from a 32-byte root seed.
///
/// The suite label is bound into the key derivation, so two suites from one
/// root seed produce independent keys, per specification section 9.
pub fn keypair_from_seed<S: Suite>(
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
pub fn keypair_from_component_seeds<S: Suite>(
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

fn derive_components<S: Suite>(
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

/// A borrowed composite secret key together with a commitment to the
/// complete public key derived from it.
///
/// Every signing function in [`crate::composite`] and
/// [`crate::composite_delta`] takes one. Build it with [`signing_key`] or
/// [`signing_key_from_secret`] for a fixed-length suite, or with
/// [`crate::composite_delta::signing_key`] or
/// [`crate::composite_delta::signing_key_from_secret`] for a delta-length
/// suite. Each constructor derives both public halves from the secret and
/// commits to them.
///
/// `signing_key` also takes the public key, and refuses one that differs from
/// the derived key. `signing_key_from_secret` has nothing to compare the
/// derived key with: it accepts a secret assembled from the halves of two
/// keys, and commits to that composite identity.
pub struct SigningKey<'a, S> {
    secret: &'a [u8],
    commitment: [u8; KEY_COMMITMENT_LEN],
    suite: PhantomData<S>,
}

impl<S> SigningKey<'_, S> {
    pub(crate) fn secret(&self) -> &[u8] {
        self.secret
    }

    pub(crate) fn commitment(&self) -> &[u8; KEY_COMMITMENT_LEN] {
        &self.commitment
    }
}

/// Derive both public halves of `secret` into `public` and commit to them.
///
/// The derived classical key must pass the admission rule that verification
/// applies, so a secret whose signatures every verifier would refuse is
/// refused here.
///
/// Shared with [`crate::composite_delta`], whose suites differ only in their
/// signature encoding.
pub(crate) fn derived_signing_key<'a, S, C: ClassicalScheme, P: PqScheme>(
    secret: &'a [u8],
    public: &mut [u8],
    label: &[u8],
) -> Result<SigningKey<'a, S>> {
    let (classical_secret, pq_secret) = secret.split_at(C::SECRET_KEY_LEN);
    let (classical, pq) = public.split_at_mut(C::PUBLIC_KEY_LEN);
    C::public_key_from_secret(classical_secret, classical)?;
    if !C::public_key_is_valid(classical) {
        return Err(Error::ComponentFailure);
    }
    P::public_key_from_secret(pq_secret, pq)?;
    Ok(SigningKey {
        secret,
        commitment: public_key_commitment(label, public),
        suite: PhantomData,
    })
}

/// Check a key pair and return it as a [`SigningKey`].
///
/// `scratch` must hold at least [`Suite::PUBLIC_KEY_LEN`] bytes. It receives
/// the derived public key, which is public data.
///
/// # Errors
///
/// [`Error::BadLength`] if `secret` or `public` has the wrong length,
/// [`Error::OutputBufferTooSmall`] if `scratch` is too small, and
/// [`Error::ComponentFailure`] if `secret` is refused as
/// [`signing_key_from_secret`] refuses it, or `public` is not the public key
/// derived from it.
pub fn signing_key<'a, S: Suite>(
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
/// `scratch` must hold at least [`Suite::PUBLIC_KEY_LEN`] bytes. It receives
/// the derived public key, which is public data.
///
/// # Errors
///
/// [`Error::BadLength`] if `secret` has the wrong length,
/// [`Error::OutputBufferTooSmall`] if `scratch` is too small, and
/// [`Error::ComponentFailure`] if a half of `secret` does not decode, is
/// inconsistent with itself, or gives a classical public key that
/// verification refuses.
pub fn signing_key_from_secret<'a, S: Suite>(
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

/// Hedged composite signing.
///
/// Both components sign the same `M'`, which binds the suite label, the
/// complete public key and the application context into the message.
///
/// `rng` supplies fresh randomness to every component that accepts it:
/// sr25519 through schnorrkel, and ML-DSA-44 through the FIPS 204 hedged
/// `rnd` value. ed25519 is deterministic by RFC 8032 and takes no
/// randomness, so under EdMl44 the classical half repeats across calls while
/// the post-quantum half does not.
///
/// Without the `alloc` feature, `M'` is built in a 512-byte stack buffer.
/// `ctx.len() + msg.len()` above 452 bytes for the 26-byte ML-DSA-44 suite
/// labels returns [`Error::OutputBufferTooSmall`]; the message is never
/// truncated. [`sign_with_scratch`] signs such a message in storage the
/// caller provides.
///
/// `sig_out` must be at least [`Suite::SIGNATURE_LEN`] bytes; a larger
/// buffer is accepted, with only the first `SIGNATURE_LEN` bytes written, so
/// a caller can size one scratch buffer for the largest suite and reuse it
/// across suites. [`Error::OutputBufferTooSmall`] if it is smaller.
///
/// [`Error::ContextTooLong`] if `ctx` exceeds 255 bytes. `M'` carries the
/// context length in a single byte, so 255 is a hard ceiling rather than a
/// buffer limit, and no feature or buffer size raises it.
///
/// [`Error::TranscriptTooLong`] if `M'` is longer than the classical
/// component accepts. sr25519 takes at most `u32::MAX` bytes, and the check
/// runs before `M'` is built.
///
/// [`Error::ComponentFailure`] if a component rejects its key.
///
/// [`Error::EntropyFailure`] if `rng` reports an error. That failure is
/// transient and spends nothing, so the same call is safe to retry.
///
/// On any error, all of `sig_out` is zeroed, so it holds no usable data.
pub fn sign<S: Suite>(
    key: &SigningKey<'_, S>,
    msg: &[u8],
    ctx: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
    sig_out: &mut [u8],
) -> Result<()> {
    sign_with_scratch::<S>(key, msg, ctx, rng, sig_out, None)
}

/// [`sign`], with `M'` built in storage the caller chooses.
///
/// `Some(scratch)` builds `M'` in `scratch`, and never on the stack or the
/// heap. `scratch` must hold [`crate::message::m_prime_len`] bytes for the
/// suite label, `ctx` and `msg`. The bytes that held `M'` are zero when the
/// call returns, with a signature or with an error. `None` selects the
/// storage [`sign`] uses.
///
/// # Errors
///
/// [`Error::OutputBufferTooSmall`] if the storage is shorter than `M'`:
/// `needed` is the length of `M'`, and `scratch` is untouched. Otherwise the
/// same as [`sign`], and `sig_out` is zeroed on every error.
pub fn sign_with_scratch<S: Suite>(
    key: &SigningKey<'_, S>,
    msg: &[u8],
    ctx: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
    sig_out: &mut [u8],
    scratch: Option<&mut [u8]>,
) -> Result<()> {
    clear_on_error(sig_out, |sig_out| {
        with_m_prime::<S::Classical, ()>(S::LABEL, &key.commitment, msg, ctx, scratch, |m| {
            let (sk_halves, sig_halves) = split::<S>(key.secret, sig_out)?;
            // The label is the classical component's signing context.
            // Dropping it would leave sr25519 signatures unbound to the
            // suite.
            <S::Classical as ClassicalScheme>::sign(sk_halves.0, m, S::LABEL, rng, sig_halves.0)?;
            <S::Pq as PqScheme>::sign(sk_halves.1, m, rng, sig_halves.1)
        })
    })
}

/// Deterministic composite signing.
///
/// Not every component honours `nonce`, and the API cannot report that:
///
/// - sr25519 binds it. The Schnorr nonce is seeded from
///   `H(sk || nonce || msg)` and attached to the schnorrkel transcript, so
///   a different `nonce` gives a different classical half under SrMl44.
/// - ed25519 ignores it. RFC 8032 fixes `r = H(prefix || msg)`, and
///   `ed25519-zebra` exposes no hook for a caller-chosen `r`. The RFC 8032
///   nonce is already secret and unique per message, which is the property
///   `nonce` exists to provide.
/// - ML-DSA-44 ignores it. FIPS 204's deterministic variant fixes `rnd` to
///   all zeros.
///
/// The practical consequence: under EdMl44 both halves ignore `nonce`, so two
/// different nonces over the same message and context give byte-identical
/// signatures. Under SrMl44 only the classical half changes. Callers who need
/// distinct signatures over one message must either vary `ctx` or use
/// [`sign`].
///
/// The no-`alloc` message ceiling described on [`sign`] applies here too,
/// and so does its `sig_out` contract: at least [`Suite::SIGNATURE_LEN`]
/// bytes, [`Error::OutputBufferTooSmall`] otherwise, a larger buffer
/// accepted with only the first `SIGNATURE_LEN` bytes written. So does its
/// 255-byte context ceiling: [`Error::ContextTooLong`] above that, because
/// `M'` carries the context length in a single byte. On any error, all of
/// `sig_out` is zeroed, as for [`sign`].
pub fn sign_deterministic<S: Suite>(
    key: &SigningKey<'_, S>,
    msg: &[u8],
    ctx: &[u8],
    nonce: &[u8],
    sig_out: &mut [u8],
) -> Result<()> {
    sign_deterministic_with_scratch::<S>(key, msg, ctx, nonce, sig_out, None)
}

/// [`sign_deterministic`], with `M'` built in storage the caller chooses.
///
/// `scratch` works as it does for [`sign_with_scratch`].
///
/// # Errors
///
/// [`Error::OutputBufferTooSmall`] if the storage is shorter than `M'`.
/// Otherwise the same as [`sign_deterministic`], and `sig_out` is zeroed on
/// every error.
pub fn sign_deterministic_with_scratch<S: Suite>(
    key: &SigningKey<'_, S>,
    msg: &[u8],
    ctx: &[u8],
    nonce: &[u8],
    sig_out: &mut [u8],
    scratch: Option<&mut [u8]>,
) -> Result<()> {
    clear_on_error(sig_out, |sig_out| {
        with_m_prime::<S::Classical, ()>(S::LABEL, &key.commitment, msg, ctx, scratch, |m| {
            let (sk_halves, sig_halves) = split::<S>(key.secret, sig_out)?;
            <S::Classical as ClassicalScheme>::sign_deterministic(
                sk_halves.0,
                m,
                nonce,
                S::LABEL,
                sig_halves.0,
            )?;
            <S::Pq as PqScheme>::sign_deterministic(sk_halves.1, m, nonce, sig_halves.1)
        })
    })
}

/// Composite verification. Both components must accept.
///
/// `M'` commits to `pk` as a whole, so a signature only verifies under the
/// complete public key that produced it: a classical half from one key and a
/// post-quantum half from another fail.
///
/// The two component results combine with a bitwise `Choice` conjunction,
/// never `&&`: there is no short circuit, so neither the result nor the
/// running time reveals which component failed. Malformed input returns
/// `false` rather than an error for the same reason, since an error variant
/// would leak through the error channel exactly what the constant-time
/// combination hides.
///
/// Needs the `alloc` feature. A `bool` cannot report that `M'` did not fit
/// the storage, and without an allocator a valid signature over a long
/// message would then read as invalid. A build without `alloc` calls
/// [`verify_with_scratch`].
#[cfg(feature = "alloc")]
pub fn verify<S: Suite>(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    // The heap holds any `M'` that passes the length checks, so no storage
    // error reaches this point.
    verify_with_scratch::<S>(pk, msg, ctx, sig, None).unwrap_or(false)
}

/// A build without `alloc` has no boolean verifier.
///
/// ```compile_fail
/// let _ = pqhybridsign::composite::verify::<pqhybridsign::EdMl44>;
/// ```
///
/// ```compile_fail
/// let _ = pqhybridsign::composite_delta::verify::<pqhybridsign::EdFn512>;
/// ```
#[cfg(all(doctest, not(feature = "alloc")))]
struct BooleanVerifyNeedsAlloc;

/// Composite verification, with `M'` built in storage the caller chooses.
///
/// `Some(scratch)` builds `M'` in `scratch`, and never on the stack or the
/// heap. `scratch` must hold [`crate::message::m_prime_len`] bytes for the
/// suite label, `ctx` and `msg`, and the bytes that held `M'` are zero when
/// the call returns. `None` selects a 512-byte stack buffer, or the heap for
/// a longer `M'` when the `alloc` feature is on.
///
/// `Ok` carries the decision, and it is the same in every build and for
/// every storage that holds `M'`. `Ok(false)` covers an invalid signature and
/// input that no signer can produce a signature for: a wrong length, a `ctx`
/// above 255 bytes, or an `M'` longer than the classical component accepts.
///
/// # Errors
///
/// [`Error::OutputBufferTooSmall`] if the storage is shorter than `M'`:
/// `needed` is the length of `M'`, and `scratch` is untouched. The signature
/// is then not checked, so the error is not a rejection. Call again with
/// `needed` bytes. No other error is returned.
///
/// Read the `bool`, not only the `Result`: `Ok(false)` is a rejection, and
/// an `Err` turned into `false` is the build-dependent answer this function
/// exists to prevent.
pub fn verify_with_scratch<S: Suite>(
    pk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
    scratch: Option<&mut [u8]>,
) -> Result<bool> {
    if pk.len() != S::PUBLIC_KEY_LEN || sig.len() != S::SIGNATURE_LEN {
        return Ok(false);
    }
    let c_pk = <S::Classical as ClassicalScheme>::PUBLIC_KEY_LEN;
    let split = S::SPLIT;
    let commitment = public_key_commitment(S::LABEL, pk);

    let outcome =
        with_m_prime::<S::Classical, Choice>(S::LABEL, &commitment, msg, ctx, scratch, |m| {
            let classical_ok =
                <S::Classical as ClassicalScheme>::verify(&pk[..c_pk], m, S::LABEL, &sig[..split]);
            let pq_ok = <S::Pq as PqScheme>::verify(&pk[c_pk..], m, &sig[split..]);
            // Bitwise AND, never `&&`: no short circuit, no timing signal.
            Ok(classical_ok & pq_ok)
        });
    decision(outcome)
}

/// Turn the outcome of a verification over `M'` into the caller's result.
///
/// Shared with [`crate::composite_delta`], so both verifiers draw the line
/// between a rejection and an undecided check in the same place.
pub(crate) fn decision(outcome: Result<Choice>) -> Result<bool> {
    match outcome {
        // The only conversion to `bool`, at the API boundary.
        Ok(choice) => Ok(bool::from(choice)),
        // Short storage says nothing about the signature. Reporting it as a
        // rejection would make the answer depend on the build and the buffer.
        Err(short @ Error::OutputBufferTooSmall { .. }) => Err(short),
        // What remains is an `M'` that cannot be built for any storage: a
        // context or a frame over its limit. No signer can sign it either,
        // so the signature is invalid.
        Err(_) => Ok(false),
    }
}

type Halves<'a> = (&'a [u8], &'a [u8]);
type HalvesMut<'a> = (&'a mut [u8], &'a mut [u8]);

/// Split the secret key and the signature buffer into their two halves.
///
/// `sig_out` only needs to be *at least* [`Suite::SIGNATURE_LEN`]: see
/// [`at_least`]. Any bytes beyond that are excluded from the halves handed
/// to the component signers, so a caller that reuses one scratch buffer
/// sized for the largest suite works for every suite. A successful call
/// leaves those bytes untouched. A failed call zeroes them with the rest of
/// the buffer: see [`clear_on_error`].
fn split<'a, S: Suite>(sk: &'a [u8], sig_out: &'a mut [u8]) -> Result<(Halves<'a>, HalvesMut<'a>)> {
    exact(sk, S::SECRET_KEY_LEN)?;
    at_least(sig_out, S::SIGNATURE_LEN)?;
    let sk_split = <S::Classical as ClassicalScheme>::SECRET_KEY_LEN;
    Ok((
        sk.split_at(sk_split),
        sig_out[..S::SIGNATURE_LEN].split_at_mut(S::SPLIT),
    ))
}

pub(crate) fn exact(buf: &[u8], want: usize) -> Result<()> {
    if buf.len() == want {
        Ok(())
    } else {
        Err(Error::BadLength {
            expected: want,
            actual: buf.len(),
        })
    }
}

/// Check that an output buffer is large enough, without requiring it be
/// exactly that size. Every signing entry point that uses this reports the
/// number of bytes it actually wrote through a separate `sig_written`/return
/// value, so accepting a larger buffer loses no information and lets a
/// caller size one scratch buffer for the largest suite and reuse it for
/// every suite -- unlike [`exact`], which fixed-size inputs (a secret key, a
/// seed) still need, since there the length itself is part of the encoding.
pub(crate) fn at_least(buf: &[u8], needed: usize) -> Result<()> {
    if buf.len() >= needed {
        Ok(())
    } else {
        Err(Error::OutputBufferTooSmall {
            needed,
            actual: buf.len(),
        })
    }
}

/// Run `write` on `out`, and zero all of `out` unless it succeeds.
///
/// Every function that writes a hybrid signature or proof into a caller's
/// buffer goes through this. The components write in turn, so without it a
/// failure in a later component leaves the output of an earlier one behind.
/// In a reused buffer that output sits next to the rest of the previous
/// signature, and the two can verify together. The buffer holds public data,
/// so a plain fill is enough.
///
/// The clear runs from a drop guard, not after `write` returns. A caller's
/// RNG or budget store can panic between two components, and an unwinding
/// panic never returns here. A caller that catches it would otherwise find
/// the same mixed buffer.
pub(crate) fn clear_on_error<T>(
    out: &mut [u8],
    write: impl FnOnce(&mut [u8]) -> Result<T>,
) -> Result<T> {
    struct ClearUnlessDisarmed<'a> {
        out: &'a mut [u8],
        armed: bool,
    }
    impl Drop for ClearUnlessDisarmed<'_> {
        fn drop(&mut self) {
            if self.armed {
                self.out.fill(0);
            }
        }
    }
    let mut guard = ClearUnlessDisarmed { out, armed: true };
    let result = write(guard.out);
    guard.armed = result.is_err();
    result
}

/// Build `M' = Prefix || Label || C || len(ctx) || ctx || M` for `label` and
/// the key commitment `C`, hand it to `f`, then wipe the buffer.
///
/// The length of `M'` is checked against the limit of `C` first, so an
/// oversized message is refused before any storage is chosen or written.
/// `scratch` is the caller's storage for `M'`, as
/// [`with_frame_storage`] describes.
///
/// `pub(crate)` so [`crate::composite_delta`] can share it: `M'` does not
/// depend on how a suite's signature is split, only on its label and key, so
/// the delta-length composite functions reuse this rather than duplicate the
/// choice of storage.
pub(crate) fn with_m_prime<C: ClassicalScheme, T>(
    label: &'static [u8],
    commitment: &[u8; KEY_COMMITMENT_LEN],
    msg: &[u8],
    ctx: &[u8],
    scratch: Option<&mut [u8]>,
    f: impl FnOnce(&[u8]) -> Result<T>,
) -> Result<T> {
    let needed = m_prime_len_for::<C>(label, ctx, msg.len())?;
    with_frame_storage(needed, scratch, |frame| {
        write_m_prime(frame, label, commitment, ctx, msg)?;
        f(frame)
    })
}
