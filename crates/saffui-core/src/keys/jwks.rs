//! The public keys of a realm, and the private key that signs for it.

use serde::Serialize;
use serde_json::Value;

use super::subjects::open_subject_secret;
use super::{SIGNING_KEY_PURPOSE, SigningKey};
use crate::app::App;
use crate::clients::subject::SubjectType;
use crate::error::{ErrorCode, Failure};
use crate::ports::crypto::{SealPlace, SignatureAlgorithm, WrappedDataKey};
use crate::ports::storage::{StorageError, UnitOfWork};
use crate::secret::Secret;
use crate::tenancy::RealmScope;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KeySet {
    pub keys: Vec<Value>,
}

/// The key set a realm publishes: the public half of each of its keys, the
/// retired ones included, in the algorithms this build signs in.
///
/// # Errors
///
/// Returns the storage failure.
pub async fn publish_key_set(app: &App, scope: RealmScope) -> Result<KeySet, Failure> {
    let mut work = app.storage.begin(scope).await?;
    let keys = work.list_signing_keys().await?;
    Ok(KeySet {
        keys: keys
            .into_iter()
            .filter(|key| app.signer.signs_in(key.algorithm))
            .map(|key| key.public_jwk)
            .collect(),
    })
}

/// The keys that sign for the realm in each of `algorithms`, in that
/// order, with their private halves opened: one read of the keys, and one of
/// the data key. Only the active key of an algorithm signs: a token is never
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

/// As [`open_signing_keys`], and the secret of the pairwise subjects of the
/// realm when `read` asks for it, read with the data key that opens it: the
/// same two reads. None when the realm has none, or it does not open.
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

    let mut active = work.read_active_keys(algorithms).await?;
    let (data_key, sealed) = read_data_key_as(work, read).await?;
    let data_key = data_key.ok_or_else(|| unavailable("the realm has no data key"))?;
    let mut opened = Vec::with_capacity(algorithms.len());
    for algorithm in algorithms {
        let at = active
            .iter()
            .position(|sealed| sealed.key.algorithm == *algorithm)
            .ok_or_else(|| unavailable("the realm has no active signing key of this algorithm"))?;
        let sealed = active.swap_remove(at);
        let place = SealPlace {
            tenant: scope.tenant().as_uuid(),
            realm: scope.realm().as_uuid(),
            purpose: SIGNING_KEY_PURPOSE,
            row: sealed.key.id,
        };
        let private_key = app
            .sealer
            .open(&data_key, &place, &sealed.sealed_private_key)
            .map_err(|_| unavailable("a signing key does not open where it is stored"))?;
        opened.push((sealed.key, private_key));
    }
    let secret =
        sealed.and_then(|sealed| open_subject_secret(app, scope, Some(&data_key), Some(&sealed)));
    Ok((opened, secret))
}

/// The keys of a realm opened one algorithm apart from another, and the data
/// key they were opened by.
pub struct OpenedKeys {
    pub data_key: Option<WrappedDataKey>,
    /// The secret of the pairwise subjects of the realm, when it was asked
    /// for and opens.
    pub subject_secret: Option<Secret>,
    /// In the order asked: the key of each algorithm, or none when the realm
    /// cannot sign in it now.
    pub keys: Vec<(SignatureAlgorithm, Option<(SigningKey, Secret)>)>,
}

/// The keys that sign for the realm in each of `algorithms`, as
/// [`open_signing_keys`] opens them, each apart: one the realm cannot sign in
/// now is missing alone. One read of the keys, and one of the data key,
/// whatever their number, and the secret of the pairwise subjects with the
/// data key when `read` asks for it.
///
/// # Errors
///
/// Returns the storage failure.
pub async fn open_signing_keys_apart(
    app: &App,
    work: &mut dyn UnitOfWork,
    algorithms: &[SignatureAlgorithm],
    read: DataKeyRead,
) -> Result<OpenedKeys, Failure> {
    let scope = work.scope();
    let signed: Vec<SignatureAlgorithm> = algorithms
        .iter()
        .copied()
        .filter(|algorithm| app.signer.signs_in(*algorithm))
        .collect();
    let active = work.read_active_keys(&signed).await?;
    let (data_key, sealed) = read_data_key_as(work, read).await?;
    let open = |algorithm: SignatureAlgorithm| {
        if !app.signer.signs_in(algorithm) {
            return None;
        }
        let sealed = active
            .iter()
            .find(|sealed| sealed.key.algorithm == algorithm)?;
        let place = SealPlace {
            tenant: scope.tenant().as_uuid(),
            realm: scope.realm().as_uuid(),
            purpose: SIGNING_KEY_PURPOSE,
            row: sealed.key.id,
        };
        let private_key = app
            .sealer
            .open(data_key.as_ref()?, &place, &sealed.sealed_private_key)
            .ok()?;
        Some((sealed.key.clone(), private_key))
    };
    let keys = algorithms
        .iter()
        .map(|algorithm| (*algorithm, open(*algorithm)))
        .collect();
    let subject_secret =
        sealed.and_then(|sealed| open_subject_secret(app, scope, data_key.as_ref(), Some(&sealed)));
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
