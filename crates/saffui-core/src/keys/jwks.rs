//! The public keys of a realm, and the private key that signs for it.

use serde::Serialize;
use serde_json::Value;

use super::generations::read_data_key_ring;
use super::subjects::open_subject_secret;
use super::{SIGNING_KEY_PURPOSE, SealedSigningKey, SigningKey, is_served};
use crate::app::App;
use crate::clients::subject::SubjectType;
use crate::error::{ErrorCode, Failure};
use crate::ports::crypto::{KeyAlgorithm, SealPlace, SignatureAlgorithm, WrappedDataKey};
use crate::ports::storage::{StorageError, UnitOfWork};
use crate::secret::Secret;
use crate::tenancy::RealmScope;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KeySet {
    pub keys: Vec<Value>,
}

/// The key set a realm publishes: the public half of each of its keys of
/// tokens, the retired ones included, in the algorithms this build signs in.
///
/// # Errors
///
/// Returns the storage failure.
pub async fn publish_key_set(app: &App, scope: RealmScope) -> Result<KeySet, Failure> {
    let mut work = app.storage.begin(scope).await?;
    let keys = work.list_token_keys().await?;
    Ok(KeySet {
        keys: keys
            .into_iter()
            .filter(|key| app.signer.signs_in(key.algorithm))
            .map(|key| key.public_jwk)
            .collect(),
    })
}

/// The keys that sign for the realm in each of `algorithms`, in that
/// order, with their private halves opened: one read of the keys, one of the
/// data key, and one of the older generations their headers name, when they
/// name one. Only the active key of an algorithm signs: a token is never
/// signed in another algorithm than the one asked.
///
/// # Errors
///
/// Returns [`ErrorCode::CryptoUnavailable`] when the realm has no active key
/// of one of them, when this build does not sign in one, or when a private
/// half does not open where it is stored.
pub async fn open_signing_keys(
    app: &App,
    work: &mut dyn UnitOfWork,
    algorithms: &[SignatureAlgorithm],
) -> Result<Vec<(SigningKey, Secret)>, Failure> {
    let (keys, _) = open_signing_keys_and_secret(app, work, algorithms, DataKeyRead::Alone).await?;
    Ok(keys)
}

/// What is read with the data key of a realm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataKeyRead {
    Alone,
    /// The secret of the pairwise subjects too, in the same statement.
    WithSubjectSecret,
}

impl DataKeyRead {
    /// The secret is read where a client of one of `subject_types` is
    /// pairwise.
    pub(crate) fn naming<'a>(mut subject_types: impl Iterator<Item = &'a SubjectType>) -> Self {
        if subject_types.any(|kind| matches!(kind, SubjectType::Pairwise(_))) {
            Self::WithSubjectSecret
        } else {
            Self::Alone
        }
    }
}

async fn read_data_key_as(
    work: &mut dyn UnitOfWork,
    read: DataKeyRead,
) -> Result<(Option<WrappedDataKey>, Option<Vec<u8>>), StorageError> {
    match read {
        DataKeyRead::Alone => Ok((work.read_data_key().await?, None)),
        DataKeyRead::WithSubjectSecret => work.read_data_key_and_subject_secret().await,
    }
}

/// What a path opens: the private half of each key, and the secret.
fn list_sealed<'a>(active: &'a [SealedSigningKey], secret: Option<&'a [u8]>) -> Vec<&'a [u8]> {
    let private_keys = active.iter().map(|key| key.sealed_private_key.as_slice());
    private_keys.chain(secret).collect()
}

/// As [`open_signing_keys`], and the secret of the pairwise subjects of the
/// realm when `read` asks for it, read with the data key: the same reads.
/// None when the realm has none, or it does not open.
///
/// # Errors
///
/// As [`open_signing_keys`].
pub(crate) async fn open_signing_keys_and_secret(
    app: &App,
    work: &mut dyn UnitOfWork,
    algorithms: &[SignatureAlgorithm],
    read: DataKeyRead,
) -> Result<(Vec<(SigningKey, Secret)>, Option<Secret>), Failure> {
    let scope = work.scope();
    let unavailable = |detail: &str| Failure::with_detail(ErrorCode::CryptoUnavailable, detail);
    if !algorithms
        .iter()
        .all(|algorithm| app.signer.signs_in(*algorithm))
    {
        return Err(unavailable("this build does not sign in this algorithm"));
    }

    let asked: Vec<KeyAlgorithm> = algorithms.iter().map(|one| (*one).into()).collect();
    let mut active = work.read_active_keys(&asked).await?;
    let (data_key, sealed) = read_data_key_as(work, read).await?;
    let data_key = data_key.ok_or_else(|| unavailable("the realm has no data key"))?;
    let named = list_sealed(&active, sealed.as_deref());
    let ring = read_data_key_ring(app, work, Some(data_key), &named).await?;
    let mut opened = Vec::with_capacity(algorithms.len());
    for algorithm in algorithms {
        let at = active
            .iter()
            .position(|sealed| sealed.key.algorithm == (*algorithm).into())
            .ok_or_else(|| {
                let (realm, name) = (scope.realm().as_uuid(), algorithm.name());
                unavailable(&format!("realm {realm} has no active {name} key"))
            })?;
        let sealed = active.swap_remove(at);
        let place = SealPlace {
            tenant: scope.tenant().as_uuid(),
            realm: scope.realm().as_uuid(),
            purpose: SIGNING_KEY_PURPOSE,
            row: sealed.key.id,
        };
        let stored = &sealed.sealed_private_key;
        let private_key = ring
            .find_sealing_key(app, stored)
            .and_then(|data_key| app.sealer.open(data_key, &place, stored).ok())
            .ok_or_else(|| unavailable("a signing key does not open where it is stored"))?;
        opened.push((sealed.key.with_algorithm(*algorithm), private_key));
    }
    let secret = open_subject_secret(app, scope, &ring, sealed.as_deref());
    Ok((opened, secret))
}

/// A key with its private half, or why the realm does not sign with one now.
pub type OpenedKey<A> = Result<(SigningKey<A>, Secret), KeyFault>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyFault {
    /// It has no active key of it.
    Missing,
    /// It has one, in an algorithm this node does not sign in.
    Unserved,
    /// It has one, which does not open where it is stored.
    Unopenable,
}

/// The keys of a realm opened one algorithm apart from another, and its
/// latest data key, which seals.
pub struct OpenedKeys<A = SignatureAlgorithm> {
    pub data_key: Option<WrappedDataKey>,
    /// The secret of the pairwise subjects of the realm, when it was asked
    /// for and opens.
    pub subject_secret: Option<Secret>,
    /// In the order asked: the key of each algorithm, or why the realm cannot
    /// sign in it now.
    pub keys: Vec<(A, OpenedKey<A>)>,
}

/// The keys that sign for the realm in each of `algorithms`, as
/// [`open_signing_keys`] opens them, each apart: one the realm cannot sign in
/// now is missing alone. The reads of [`open_signing_keys`], whatever their
/// number, and the secret of the pairwise subjects with the data key when
/// `read` asks for it.
///
/// # Errors
///
/// Returns the storage failure.
pub async fn open_signing_keys_apart<A: Copy + Into<KeyAlgorithm>>(
    app: &App,
    work: &mut dyn UnitOfWork,
    algorithms: &[A],
    read: DataKeyRead,
) -> Result<OpenedKeys<A>, Failure> {
    let scope = work.scope();
    let asked: Vec<KeyAlgorithm> = algorithms.iter().map(|one| (*one).into()).collect();
    let active = work.read_active_keys(&asked).await?;
    let (data_key, sealed) = read_data_key_as(work, read).await?;
    let named = list_sealed(&active, sealed.as_deref());
    let ring = read_data_key_ring(app, work, data_key.clone(), &named).await?;
    let open = |algorithm: A| {
        let sealed = active
            .iter()
            .find(|sealed| sealed.key.algorithm == algorithm.into())
            .ok_or(KeyFault::Missing)?;
        if !is_served(app, algorithm.into()) {
            return Err(KeyFault::Unserved);
        }
        let place = SealPlace {
            tenant: scope.tenant().as_uuid(),
            realm: scope.realm().as_uuid(),
            purpose: SIGNING_KEY_PURPOSE,
            row: sealed.key.id,
        };
        let stored = &sealed.sealed_private_key;
        let private_key = ring
            .find_sealing_key(app, stored)
            .and_then(|data_key| app.sealer.open(data_key, &place, stored).ok())
            .ok_or(KeyFault::Unopenable)?;
        Ok((sealed.key.clone().with_algorithm(algorithm), private_key))
    };
    let keys = algorithms
        .iter()
        .map(|algorithm| (*algorithm, open(*algorithm)))
        .collect();
    let subject_secret = open_subject_secret(app, scope, &ring, sealed.as_deref());
    Ok(OpenedKeys {
        data_key,
        subject_secret,
        keys,
    })
}

/// The key that signs for the realm in `algorithm`, with its private half
/// opened.
///
/// # Errors
///
/// As [`open_signing_keys`].
pub async fn open_signing_key(
    app: &App,
    work: &mut dyn UnitOfWork,
    algorithm: SignatureAlgorithm,
) -> Result<(SigningKey, Secret), Failure> {
    open_signing_keys(app, work, &[algorithm])
        .await?
        .pop()
        .ok_or_else(|| Failure::new(ErrorCode::Internal))
}
