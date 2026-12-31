use time::Duration;

#[cfg(feature = "testkit")]
use super::MailContent;
use super::mail::{RenderedMail, write_rendered_mail};
use super::{Channel, MailPurpose, OutboxMessage, locate_content};
use crate::app::App;
use crate::error::{ErrorCode, Failure};
use crate::ids::mint_id;
use crate::ports::crypto::WrappedDataKey;
use crate::ports::delivery::MailAddress;
use crate::ports::storage::UnitOfWork;
use crate::secret::Secret;
use crate::tenancy::RealmScope;

/// What the outbox keeps of a message, sealed: as its table holds it.
const SEALED_MAIL_BYTES: usize = 16 * 1024;

/// Writes a message by mail in the outbox as an older version wrote it, its
/// text alone: tests write such rows, which a relay still reads.
///
/// # Errors
///
/// As `enqueue_rendered_mail`.
#[cfg(feature = "testkit")]
pub async fn enqueue_mail(
    app: &App,
    work: &mut dyn UnitOfWork,
    content: &MailContent,
    lifetime: Duration,
) -> Result<(), Failure> {
    let written = serde_json::to_vec(content).map_err(|_| {
        Failure::with_detail(ErrorCode::Internal, "a message that cannot be written")
    })?;
    enqueue_sealed_document(app, work, &Secret::new(written), None, lifetime).await
}

/// Writes a mail rendered with its markup, to `to`, in the outbox, in the
/// unit of work of the change that decided it, sealed for its row. It is due
/// at once, and no attempt starts once it lived for `lifetime`, by the clock
/// of the storage.
///
/// # Errors
///
/// Returns [`ErrorCode::Internal`] for a mail out of the bounds of the
/// outbox, [`ErrorCode::CryptoUnavailable`] when it cannot be sealed, or the
/// storage failure.
pub(crate) async fn enqueue_rendered_mail(
    app: &App,
    work: &mut dyn UnitOfWork,
    to: &MailAddress,
    mail: &RenderedMail,
    purpose: MailPurpose,
    lifetime: Duration,
) -> Result<(), Failure> {
    let written = write_mail_document(to, mail)?;
    enqueue_sealed_document(app, work, &written, Some(purpose), lifetime).await
}

/// Seals a rendered mail as [`enqueue_rendered_mail`] does, under a data key
/// read already, for the statement that writes it with what decided it.
///
/// # Errors
///
/// As [`enqueue_rendered_mail`], short of the storage failure.
pub(crate) fn seal_rendered_mail(
    app: &App,
    scope: RealmScope,
    data_key: Option<&WrappedDataKey>,
    (to, mail): (&MailAddress, &RenderedMail),
    purpose: MailPurpose,
    lifetime: Duration,
) -> Result<OutboxMessage, Failure> {
    let written = write_mail_document(to, mail)?;
    seal_outbox_document(app, scope, data_key, &written, Some(purpose), lifetime)
}

fn write_mail_document(to: &MailAddress, mail: &RenderedMail) -> Result<Secret, Failure> {
    write_rendered_mail(to, mail)
        .map(Secret::new)
        .ok_or_else(|| {
            Failure::with_detail(ErrorCode::Internal, "the rendered mail is out of bounds")
        })
}

async fn enqueue_sealed_document(
    app: &App,
    work: &mut dyn UnitOfWork,
    written: &Secret,
    purpose: Option<MailPurpose>,
    lifetime: Duration,
) -> Result<(), Failure> {
    let data_key = work.read_data_key().await?;
    let (scope, data_key) = (work.scope(), data_key.as_ref());
    let message = seal_outbox_document(app, scope, data_key, written, purpose, lifetime)?;
    work.insert_outbox_message(&message).await?;
    Ok(())
}

fn seal_outbox_document(
    app: &App,
    scope: RealmScope,
    data_key: Option<&WrappedDataKey>,
    written: &Secret,
    purpose: Option<MailPurpose>,
    lifetime: Duration,
) -> Result<OutboxMessage, Failure> {
    let unavailable = |detail: &str| Failure::with_detail(ErrorCode::CryptoUnavailable, detail);
    let data_key = data_key.ok_or_else(|| unavailable("the realm has no data key"))?;
    let id = mint_id(app)?;
    let place = locate_content(scope.tenant().as_uuid(), scope.realm().as_uuid(), id);
    let sealed_content = app
        .sealer
        .seal(data_key, &place, written)
        .map_err(|_| unavailable("a message cannot be sealed"))?;
    if sealed_content.len() > SEALED_MAIL_BYTES {
        let detail = "the sealed mail is too large";
        return Err(Failure::with_detail(ErrorCode::Internal, detail));
    }
    Ok(OutboxMessage {
        id,
        channel: Channel::Email,
        purpose,
        recipient: None,
        sealed_content,
        lifetime,
    })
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
    use crate::events::relay::{Claim, Claimed, ClaimedMessage, Relay, Share};
    use crate::events::{Channel, MailContent};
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
        match complete(relay.claim_message(Share::Codes, &claim)).expect("an answer of the outbox")
        {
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
        let key = complete(storage.read_data_key(tenant, realm, 1))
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
    fn a_message_is_kept_up_to_sixteen_kibibytes_sealed_and_never_past_them() {
        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let enqueue_text = |text: String| {
            complete(async {
                let mut work = app.storage.begin(scope).await?;
                let content = MailContent { text, ..describe() };
                enqueue_mail(&app, work.as_mut(), &content, Duration::minutes(10)).await?;
                work.commit().await?;
                Ok(())
            })
            .map_err(|failure: Failure| failure.code)
        };
        assert_eq!(enqueue_text("x".to_owned()), Ok(()), "a message");
        let sealed = |index: usize| {
            storage.list_outbox(Channel::Email)[index]
                .0
                .sealed_content
                .len()
        };
        let room = 16 * 1024 - sealed(0);

        assert_eq!(enqueue_text("x".repeat(1 + room)), Ok(()), "at the bound");
        assert_eq!(sealed(1), 16 * 1024, "sixteen kibibytes, sealed");
        let refused = enqueue_text("x".repeat(2 + room));
        assert_eq!(refused, Err(ErrorCode::Internal), "a byte past the bound");
        assert_eq!(
            storage.list_outbox(Channel::Email).len(),
            2,
            "nothing past the bound"
        );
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
