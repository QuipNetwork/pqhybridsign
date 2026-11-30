// SPDX-License-Identifier: AGPL-3.0-or-later
use crate::{AbiError, LeafJournal, StatefulKeyHandle, StatelessBudgetStore, Suite};
use pqhybridsign::{
    composite_v2::{self, SigningKey},
    shrincs::{EdSh, SrSh},
    stateful::StatefulHybridSignatureScheme,
    stateful_composite::{self, CommittedVerifyKey, PublicKey},
    suite::StatefulSuite,
    EdFn512, EdMl44, SrFn512, SrMl44,
};
use rand_core::CryptoRngCore;

/// Signature transcript selected by the enclosing protocol. The encoded
/// signature carries no version and verification uses only the selected one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureVersion {
    /// Original transcript.
    V1,
    /// Transcript bound to the complete composite public key.
    V2,
}

pub(crate) enum LatticeKey<'a> {
    EdMl44(SigningKey<'a, EdMl44>),
    SrMl44(SigningKey<'a, SrMl44>),
    EdFn512(SigningKey<'a, EdFn512>),
    SrFn512(SigningKey<'a, SrFn512>),
}

impl<'a> LatticeKey<'a> {
    pub(crate) fn derive(suite: Suite, sk: &'a [u8]) -> Result<Self, AbiError> {
        let mut public = vec![0; crate::public_key_len(suite)];
        Ok(match suite {
            Suite::EdMl44 => Self::EdMl44(composite_v2::fixed_signing_key_from_secret(
                sk,
                &mut public,
            )?),
            Suite::SrMl44 => Self::SrMl44(composite_v2::fixed_signing_key_from_secret(
                sk,
                &mut public,
            )?),
            Suite::EdFn512 => Self::EdFn512(composite_v2::delta_signing_key_from_secret(
                sk,
                &mut public,
            )?),
            Suite::SrFn512 => Self::SrFn512(composite_v2::delta_signing_key_from_secret(
                sk,
                &mut public,
            )?),
            Suite::EdSh | Suite::SrSh => return Err(AbiError::WrongEntryPointForSuite),
        })
    }
}

impl SignatureVersion {
    /// Parse the transcript selector used by the Python and JavaScript bindings.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "v1" => Some(Self::V1),
            "v2" => Some(Self::V2),
            _ => None,
        }
    }

    /// Version-selected counterpart of [`crate::sign`]. V2 derives the public key from `sk`.
    pub fn sign(
        self,
        suite: Suite,
        sk: &[u8],
        msg: &[u8],
        ctx: &[u8],
        rng: &mut impl CryptoRngCore,
        out: &mut [u8],
    ) -> Result<usize, AbiError> {
        if self == Self::V1 {
            return crate::sign(suite, sk, msg, ctx, rng, out);
        }
        match LatticeKey::derive(suite, sk)? {
            LatticeKey::EdMl44(key) => {
                composite_v2::sign_fixed_hedged(&key, msg, ctx, rng, out)?;
                Ok(crate::signature_len(suite))
            }
            LatticeKey::SrMl44(key) => {
                composite_v2::sign_fixed_hedged(&key, msg, ctx, rng, out)?;
                Ok(crate::signature_len(suite))
            }
            LatticeKey::EdFn512(key) => {
                Ok(composite_v2::sign_delta_hedged(&key, msg, ctx, rng, out)?)
            }
            LatticeKey::SrFn512(key) => {
                Ok(composite_v2::sign_delta_hedged(&key, msg, ctx, rng, out)?)
            }
        }
    }

    /// Version-selected counterpart of [`crate::sign_deterministic`]. V2 derives the public key from `sk`.
    pub fn sign_deterministic(
        self,
        suite: Suite,
        sk: &[u8],
        msg: &[u8],
        ctx: &[u8],
        nonce: &[u8],
        out: &mut [u8],
    ) -> Result<usize, AbiError> {
        if self == Self::V1 {
            return crate::sign_deterministic(suite, sk, msg, ctx, nonce, out);
        }
        match LatticeKey::derive(suite, sk)? {
            LatticeKey::EdMl44(key) => {
                composite_v2::sign_fixed(&key, msg, ctx, nonce, out)?;
                Ok(crate::signature_len(suite))
            }
            LatticeKey::SrMl44(key) => {
                composite_v2::sign_fixed(&key, msg, ctx, nonce, out)?;
                Ok(crate::signature_len(suite))
            }
            LatticeKey::EdFn512(key) => Ok(composite_v2::sign_delta(&key, msg, ctx, nonce, out)?),
            LatticeKey::SrFn512(key) => Ok(composite_v2::sign_delta(&key, msg, ctx, nonce, out)?),
        }
    }

    /// Version-selected counterpart of [`crate::verify`]. EdSh and SrSh require the stateful path.
    #[must_use]
    pub fn verify(self, suite: Suite, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        if self == Self::V1 {
            return crate::verify(suite, pk, msg, ctx, sig);
        }
        match suite {
            Suite::EdMl44 => composite_v2::verify_fixed::<EdMl44>(pk, msg, ctx, sig),
            Suite::SrMl44 => composite_v2::verify_fixed::<SrMl44>(pk, msg, ctx, sig),
            Suite::EdFn512 => composite_v2::verify_delta::<EdFn512>(pk, msg, ctx, sig),
            Suite::SrFn512 => composite_v2::verify_delta::<SrFn512>(pk, msg, ctx, sig),
            Suite::EdSh | Suite::SrSh => self
                .verify_stateful(suite, pk, msg, ctx, sig)
                .unwrap_or(false),
        }
    }

    /// Version-selected counterpart of [`crate::sign_stateful`]. After import,
    /// `sk_out` receives the updated key even when signing fails. On a rejected
    /// key length or failed import the output buffer is untouched.
    #[expect(
        clippy::too_many_arguments,
        reason = "the ABI supplies both caller-owned output buffers"
    )]
    pub fn sign_stateful(
        self,
        suite: Suite,
        sk: &[u8],
        journal: &mut impl LeafJournal,
        msg: &[u8],
        ctx: &[u8],
        sk_out: &mut [u8],
        sig_out: &mut [u8],
    ) -> Result<usize, AbiError> {
        if !suite.is_stateful() {
            return Err(AbiError::WrongEntryPointForSuite);
        }
        if sk_out.len() != crate::secret_key_len(suite) {
            return Err(AbiError::BadLength);
        }
        let mut handle = StatefulKeyHandle::open(suite, sk)?;
        let outcome = self.sign_stateful_bytes(&mut handle, journal, msg, ctx);
        // The journal may already have committed a leaf even when signing failed.
        handle.export(sk_out)?;
        crate::stateful_suites::write_sig(sig_out, &outcome?)
    }

    /// Sign with the serialized key's few-time stateless budget.
    pub fn sign_stateless(
        self,
        suite: Suite,
        sk: &[u8],
        budget: &mut impl StatelessBudgetStore,
        msg: &[u8],
        ctx: &[u8],
        sig_out: &mut [u8],
    ) -> Result<usize, AbiError> {
        let handle = StatefulKeyHandle::open(suite, sk)?;
        self.sign_stateless_with_handle(&handle, budget, msg, ctx, sig_out)
    }

    /// Version-selected counterpart of [`crate::verify_stateful`].
    pub fn verify_stateful(
        self,
        suite: Suite,
        pk: &[u8],
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8],
    ) -> Result<bool, AbiError> {
        VerifyKey::Full(pk).verify(suite, self, Path::Stateful, msg, ctx, sig)
    }

    /// Version-selected counterpart of [`crate::verify_with_stored_public_key_stateful`].
    pub fn verify_with_stored_public_key_stateful(
        self,
        suite: Suite,
        stored_public_key: &[u8],
        pq_verify_key: &[u8],
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8],
    ) -> Result<bool, AbiError> {
        VerifyKey::Stored {
            stored_public_key,
            pq_verify_key,
        }
        .verify(suite, self, Path::Stateful, msg, ctx, sig)
    }

    /// Version-selected counterpart of [`crate::verify_stateless`].
    pub fn verify_stateless(
        self,
        suite: Suite,
        pk: &[u8],
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8],
    ) -> Result<bool, AbiError> {
        VerifyKey::Full(pk).verify(suite, self, Path::Stateless, msg, ctx, sig)
    }

    /// Version-selected counterpart of [`crate::verify_with_stored_public_key_stateless`].
    pub fn verify_with_stored_public_key_stateless(
        self,
        suite: Suite,
        stored_public_key: &[u8],
        pq_verify_key: &[u8],
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8],
    ) -> Result<bool, AbiError> {
        VerifyKey::Stored {
            stored_public_key,
            pq_verify_key,
        }
        .verify(suite, self, Path::Stateless, msg, ctx, sig)
    }
}

#[derive(Clone, Copy)]
enum Path {
    Stateful,
    Stateless,
}

enum VerifyKey<'a> {
    Full(&'a [u8]),
    Stored {
        stored_public_key: &'a [u8],
        pq_verify_key: &'a [u8],
    },
}

impl VerifyKey<'_> {
    fn verify(
        self,
        suite: Suite,
        version: SignatureVersion,
        path: Path,
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8],
    ) -> Result<bool, AbiError> {
        match suite {
            Suite::EdSh => Ok(self.verify_suite::<EdSh>(version, path, msg, ctx, sig)),
            Suite::SrSh => Ok(self.verify_suite::<SrSh>(version, path, msg, ctx, sig)),
            _ => Err(AbiError::WrongEntryPointForSuite),
        }
    }

    fn verify_suite<S: StatefulSuite>(
        self,
        version: SignatureVersion,
        path: Path,
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8],
    ) -> bool
    where
        S::Pq: CommittedVerifyKey,
    {
        let pk = match self {
            Self::Full(bytes) => PublicKey::<S>::from_bytes(bytes),
            Self::Stored {
                stored_public_key,
                pq_verify_key,
            } => {
                PublicKey::<S>::from_stored_commitment_and_bundle(stored_public_key, pq_verify_key)
            }
        };
        let Ok(pk) = pk else {
            return false;
        };
        match (version, path) {
            (SignatureVersion::V1, Path::Stateful) => {
                S::verify_stateful(&pk, msg, ctx, &sig.to_vec())
            }
            (SignatureVersion::V1, Path::Stateless) => {
                S::verify_stateless(&pk, msg, ctx, &sig.to_vec())
            }
            (SignatureVersion::V2, Path::Stateful) => {
                stateful_composite::verify_stateful_v2(&pk, msg, ctx, sig)
            }
            (SignatureVersion::V2, Path::Stateless) => {
                stateful_composite::verify_stateless_v2(&pk, msg, ctx, sig)
            }
        }
    }
}
