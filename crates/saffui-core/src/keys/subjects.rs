//! The secret a realm names the pairwise subjects of its clients under: 32
//! bytes drawn by a node when the first pairwise client of the realm is
//! made, sealed under the data key of the realm, and never replaced, since
//! every subject would change with it. A copy of the database alone names
//! no subject: the secret does not open without the key of the deployment.

use zeroize::Zeroizing;

use super::generations::{DataKeyRing, read_data_key_ring};
use crate::app::App;
use crate::error::{ErrorCode, Failure};
use crate::ports::crypto::SealPlace;
use crate::ports::storage::UnitOfWork;
use crate::secret::Secret;
use crate::tenancy::RealmScope;

/// The purpose the secret is sealed for, on the row of its realm.
pub const SUBJECT_SECRET_PURPOSE: &str = "pairwise-subject";

fn place_secret(scope: RealmScope) -> SealPlace {
    SealPlace {
        tenant: scope.tenant().as_uuid(),
        realm: scope.realm().as_uuid(),
        purpose: SUBJECT_SECRET_PURPOSE,
        row: scope.realm().as_uuid(),
    }
}

/// Keeps a secret for the realm: read first, with the data key, in one
/// statement, and drawn, sealed and written only when the realm has none. Of
/// two first pairwise clients made at once, the second waits on the key the
/// first wrote, and leaves it as it is.
///
/// # Errors
///
/// Returns [`ErrorCode::CryptoUnavailable`] when the realm has no data key
/// or the secret cannot be sealed, [`ErrorCode::RandomUnavailable`], or the
/// storage failure.
pub(crate) async fn keep_subject_secret(
    app: &App,
    work: &mut dyn UnitOfWork,
) -> Result<(), Failure> {
    let (data_key, sealed) = work.read_data_key_and_subject_secret().await?;
    if sealed.is_some() {
        return Ok(());
    }
    let unavailable = |detail| Failure::with_detail(ErrorCode::CryptoUnavailable, detail);
    let data_key = data_key.ok_or_else(|| unavailable("the realm has no data key"))?;
    let mut drawn = Zeroizing::new([0_u8; 32]);
    app.random
        .fill(&mut drawn[..])
        .map_err(|_| Failure::new(ErrorCode::RandomUnavailable))?;
    let sealed = app
        .sealer
        .seal(
            &data_key,
            &place_secret(work.scope()),
            &Secret::new(drawn.to_vec()),
        )
        .map_err(|_| unavailable("the secret of the subjects cannot be sealed"))?;
    work.insert_sealed_subject_secret(&sealed, app.now())
        .await?;
    Ok(())
}

/// Opens the secret of the realm, sealed as `sealed`, with the key of `ring`
/// its header names. None when the realm has no secret, or it does not open
/// where it is stored: no pairwise subject is named then.
pub(crate) fn open_subject_secret(
    app: &App,
    scope: RealmScope,
    ring: &DataKeyRing,
    sealed: Option<&[u8]>,
) -> Option<Secret> {
    let sealed = sealed?;
    let opened = ring
        .find_sealing_key(app, sealed)
        .and_then(|data_key| app.sealer.open(data_key, &place_secret(scope), sealed).ok());
    if opened.is_none() {
        tracing::error!(
            realm = %scope.realm().as_uuid(),
            "the secret of the pairwise subjects does not open where it is stored"
        );
    }
    opened
}

/// Reads and opens the secret of the realm, with its data key, in one
/// statement, and one more when it was sealed before the latest: for what
/// names a pairwise subject and signs nothing.
///
/// # Errors
///
/// Returns the storage failure.
pub(crate) async fn read_subject_secret(
    app: &App,
    work: &mut dyn UnitOfWork,
) -> Result<Option<Secret>, Failure> {
    let (data_key, sealed) = work.read_data_key_and_subject_secret().await?;
    let sealed = sealed.as_deref();
    let ring = read_data_key_ring(app, work, data_key, sealed.as_slice()).await?;
    Ok(open_subject_secret(app, work.scope(), &ring, sealed))
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::place_secret;
    use crate::ports::crypto::SealPlace;
    use crate::tenancy::{RealmId, RealmScope, TenantId};

    #[test]
    fn the_secret_is_sealed_on_the_row_of_its_realm() {
        let (tenant, realm) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let scope = RealmScope::bind(TenantId::from_uuid(tenant), RealmId::from_uuid(realm));
        let place = SealPlace {
            tenant,
            realm,
            purpose: "pairwise-subject",
            row: realm,
        };
        assert_eq!(
            place_secret(scope),
            place,
            "a secret kept opens at its place alone"
        );
    }
}
