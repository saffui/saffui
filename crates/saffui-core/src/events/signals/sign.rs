//! The signature of what a signal stream is sent, by the RS256 key of its
//! realm: the one algorithm a receiver of the framework has to read.

use std::time::Instant;

use serde::Serialize;

use super::translate::SignalClaims;
use crate::app::App;
use crate::error::{ErrorCode, Failure};
use crate::events::webhooks::turns::WebhookKey;
use crate::keys::jwks::{DataKeyRead, open_signing_keys_apart};
use crate::ports::crypto::{KeyMakingFailure, SignatureAlgorithm, SigningSet, SigningTurn};
use crate::tenancy::RealmName;
use crate::tenancy::resolve::resolve_realm;
use crate::tokens::EVENT_TOKEN_TYPE;
use crate::tokens::jws::{join_signature, write_signing_input};

/// The algorithm of every signal, whatever that of the other tokens.
pub(crate) const SIGNAL_ALGORITHM: SignatureAlgorithm = SignatureAlgorithm::Rs256;

/// Why a stream is not sent what it is to be sent. None of these is a failure
/// of its receiver, and each but the first three is that of its realm alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Unsigned {
    #[error("the places to sign of its tenant are taken")]
    TenantBusy,
    #[error("the places to sign of the node are taken")]
    NodeBusy,
    #[error("the storage cannot serve")]
    StorageUnavailable,
    #[error("its realm is gone or disabled")]
    RealmGone,
    #[error("the name of its realm leads to another one")]
    OtherRealm,
    #[error("its realm has no key to sign it with")]
    KeyMissing,
    #[error("its key does not sign")]
    KeyRefused,
    #[error("its realm cannot be read: {}", .0.slug())]
    RealmUnread(ErrorCode),
}

impl From<Failure> for Unsigned {
    fn from(failure: Failure) -> Self {
        match failure.code {
            ErrorCode::RealmNotFound => Self::RealmGone,
            ErrorCode::StorageUnavailable => Self::StorageUnavailable,
            code => Self::RealmUnread(code),
        }
    }
}

/// What a token says: when it is signed, then what the event says.
#[derive(Serialize)]
struct SignedClaims<'a> {
    iat: i64,
    #[serde(flatten)]
    said: &'a SignalClaims,
}

/// Signs what a stream of the realm of that name is sent, one token for each
/// of `said`, in one turn waited for `patience` at most. The unit of work that
/// reads the key is over before that wait: no connection is held for it, nor
/// for the calls that follow.
pub(crate) async fn sign_signals(
    app: &App,
    realm: &RealmName,
    stream: WebhookKey,
    said: &[&SignalClaims],
    patience: std::time::Duration,
) -> Result<Vec<String>, Unsigned> {
    let (_, scope) = resolve_realm(app, realm.as_str()).await?;
    let found = (scope.tenant().as_uuid(), scope.realm().as_uuid());
    if found != (stream.tenant, stream.realm) {
        return Err(Unsigned::OtherRealm);
    }
    let mut work = app.storage.begin(scope).await.map_err(Failure::from)?;
    let algorithms = [SIGNAL_ALGORITHM];
    let read = DataKeyRead::Alone;
    let opened = open_signing_keys_apart(app, work.as_mut(), &algorithms, read).await;
    work.abandon().await;
    let (key, private_key) = opened?
        .keys
        .into_iter()
        .find_map(|(_, opened)| opened.ok())
        .ok_or(Unsigned::KeyMissing)?;
    let iat = app.now().unix_timestamp();
    let written = said
        .iter()
        .map(|said| write_signing_input(&key, EVENT_TOKEN_TYPE, &SignedClaims { iat, said }))
        .collect::<Result<Vec<String>, _>>()
        .map_err(|_| Unsigned::KeyRefused)?;
    let set = SigningSet {
        algorithm: SIGNAL_ALGORITHM,
        private_key: &private_key,
        messages: written
            .iter()
            .map(|text| text.clone().into_bytes())
            .collect(),
    };
    let turn = SigningTurn {
        tenant: scope.tenant(),
        deadline: Instant::now() + patience,
    };
    let signed = app.signer.sign_all(vec![set], turn).await;
    match signed.map(|signed| signed.into_iter().next()) {
        Ok(Some(Ok(signatures))) if signatures.len() == written.len() => Ok(written
            .into_iter()
            .zip(signatures)
            .map(|(input, signature)| join_signature(input, &signature))
            .collect()),
        Err(KeyMakingFailure::TenantBusy) => Err(Unsigned::TenantBusy),
        Err(KeyMakingFailure::Busy) => Err(Unsigned::NodeBusy),
        Ok(_) | Err(KeyMakingFailure::Failed) => Err(Unsigned::KeyRefused),
    }
}

#[cfg(test)]
mod tests {
    use super::Unsigned;
    use crate::error::{ErrorCode, Failure};

    #[test]
    fn a_realm_that_does_not_read_is_told_from_a_storage_that_cannot_serve() {
        let read = |code| Unsigned::from(Failure::new(code));
        let (lost, broken) = (ErrorCode::StorageUnavailable, ErrorCode::Internal);
        assert_eq!(read(lost), Unsigned::StorageUnavailable);
        assert_eq!(read(broken), Unsigned::RealmUnread(broken));
    }
}
