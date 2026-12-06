use time::Duration;

use super::{Channel, MailContent, OutboxMessage, locate_content};
use crate::app::App;
use crate::error::{ErrorCode, Failure};
use crate::ids::mint_id;
use crate::ports::storage::UnitOfWork;
use crate::secret::Secret;

/// Writes a message by mail in the outbox, in the unit of work of the change
/// that decided it, sealed for its row. It is due at once, and no attempt
/// starts once it lived for `lifetime`, by the clock of the storage.
///
/// # Errors
///
/// Returns [`ErrorCode::CryptoUnavailable`] when it cannot be sealed, or the
/// storage failure.
pub async fn enqueue_mail(
    app: &App,
    work: &mut dyn UnitOfWork,
    content: &MailContent,
    lifetime: Duration,
) -> Result<(), Failure> {
    let unavailable = |detail: &str| Failure::with_detail(ErrorCode::CryptoUnavailable, detail);
    let scope = work.scope();
    let data_key = work
        .read_data_key()
        .await?
        .ok_or_else(|| unavailable("the realm has no data key"))?;
    let id = mint_id(app)?;
    let place = locate_content(scope.tenant().as_uuid(), scope.realm().as_uuid(), id);
    let written = serde_json::to_vec(content).map(Secret::new).map_err(|_| {
        Failure::with_detail(ErrorCode::Internal, "a message that cannot be written")
    })?;
    let sealed_content = app
        .sealer
        .seal(&data_key, &place, &written)
        .map_err(|_| unavailable("a message cannot be sealed"))?;
    work.insert_outbox_message(&OutboxMessage {
        id,
        channel: Channel::Email,
        recipient: None,
        sealed_content,
        lifetime,
    })
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use time::Duration;
    use uuid::Uuid;

    use super::enqueue_mail;
    use crate::app::App;
    use crate::audit::EventKind;
    use crate::audit::append::record_event;
    use crate::error::{ErrorCode, Failure};
    use crate::events::MailContent;
    use crate::events::relay::{Claim, Claimed, ClaimedMessage, Relay};
    use crate::ids::mint_id;
    use crate::ports::crypto::SealPlace;
    use crate::tenancy::RealmScope;
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::create_realm;
    use crate::testkit::memory::MemoryStorage;

    fn describe() -> MailContent {
        MailContent {
            to: "ada@example.org".to_owned(),
            subject: "A subject".to_owned(),
            text: "A code".to_owned(),
        }
    }

    fn enqueue(app: &App, scope: RealmScope, kind: Option<EventKind>) -> Result<(), ErrorCode> {
        complete(async {
            let mut work = app.storage.begin(scope).await?;
            enqueue_mail(app, work.as_mut(), &describe(), Duration::minutes(10)).await?;
            if let Some(kind) = kind {
                record_event(app, work.as_mut(), kind, serde_json::json!({})).await?;
            }
            work.commit().await?;
            Ok(())
        })
        .map_err(|failure: Failure| failure.code)
    }

    fn claim(app: &App, relay: &MemoryStorage) -> Option<ClaimedMessage> {
        let claim = Claim {
            token: mint_id(app).expect("an identifier"),
            held_for: Duration::minutes(3),
            passed_over: Vec::new(),
        };
        match complete(relay.claim_message(&claim)).expect("an answer of the outbox") {
            Claimed::Message(claimed) => Some(claimed),
            Claimed::Nothing | Claimed::Undecodable => None,
        }
    }

    #[test]
    fn a_message_is_sealed_for_its_own_row_and_is_due_at_once() {
        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));

        assert_eq!(enqueue(&app, scope, None), Ok(()));

        let kept = claim(&app, &storage).expect("a message that waits");
        let (tenant, realm) = (scope.tenant().as_uuid(), scope.realm().as_uuid());
        let key = complete(storage.read_data_key(tenant, realm))
            .expect("an answer")
            .expect("a data key");
        let place = SealPlace {
            tenant,
            realm,
            purpose: "outbox-message",
            row: kept.id,
        };
        let open = |place: &SealPlace| app.sealer.open(&key, place, &kept.sealed_content);
        let opened = open(&place).expect("what it says");
        assert_eq!(
            opened.expose(),
            br#"{"to":"ada@example.org","subject":"A subject","text":"A code"}"#
        );
        let another_row = SealPlace {
            row: Uuid::from_u128(9),
            ..place
        };
        assert!(open(&another_row).is_err(), "sealed for its row");
    }

    #[test]
    fn a_message_is_there_with_its_change_and_never_without_it() {
        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        storage.refuse_commits_recording(EventKind::PersonEmailVerified);

        let refused = enqueue(&app, scope, Some(EventKind::PersonEmailVerified));

        assert_eq!(refused, Err(ErrorCode::StorageUnavailable));
        assert_eq!(claim(&app, &storage), None, "the change did not commit");
    }
}
