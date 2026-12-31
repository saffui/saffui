use uuid::Uuid;

use super::LogoutNotice;
use crate::app::App;
use crate::error::{ErrorCode, Failure};
use crate::events::{Channel, NoticeRecipient, NoticeSource, OutboxMessage, locate_content};
use crate::ids::mint_id;
use crate::ports::crypto::WrappedDataKey;
use crate::ports::storage::UnitOfWork;
use crate::secret::Secret;
use crate::tokens::LOGOUT_TOKEN_LIFETIME;

/// The most a sealed notice takes: what the outbox keeps of any message.
/// An address takes 2 000 bytes at most, and a token a few hundred.
const MOST_SEALED_BYTES: usize = 16 * 1024;

/// Writes notices in the outbox, in the unit of work that ended the sessions
/// they tell of, in one statement: each sealed under `data_key` for its row,
/// its client and what wrote it named in the clear, due at once, and alive as
/// long as its token, by the clock of the storage. Returns, for each, whether
/// it was written.
///
/// What cannot be sealed is written for nobody, and said: the sessions end
/// whatever their clients are told. A notice larger than the outbox keeps is
/// passed over too.
///
/// # Errors
///
/// Returns the storage failure, or [`ErrorCode::RandomUnavailable`].
pub async fn enqueue_logout_notices(
    app: &App,
    work: &mut dyn UnitOfWork,
    data_key: &WrappedDataKey,
    notices: &[LogoutNotice],
    source: NoticeSource,
) -> Result<Vec<bool>, Failure> {
    let scope = work.scope();
    let (tenant, realm) = (scope.tenant().as_uuid(), scope.realm().as_uuid());
    let mut written = Vec::with_capacity(notices.len());
    let mut messages = Vec::with_capacity(notices.len());
    for notice in notices {
        let id = mint_id(app)?;
        let place = locate_content(tenant, realm, id);
        let content = serde_json::to_vec(notice).map(Secret::new).map_err(|_| {
            Failure::with_detail(ErrorCode::Internal, "a notice that cannot be written")
        })?;
        let Ok(sealed_content) = app.sealer.seal(data_key, &place, &content) else {
            say_unwritten(realm, notice, "it cannot be sealed");
            written.push(false);
            continue;
        };
        if sealed_content.len() > MOST_SEALED_BYTES {
            say_unwritten(realm, notice, "it is larger than the outbox keeps");
            written.push(false);
            continue;
        }
        messages.push(OutboxMessage {
            id,
            channel: Channel::BackchannelLogout,
            purpose: None,
            recipient: Some(NoticeRecipient {
                client_id: notice.client_id.clone(),
                self_registered: notice.public_only,
                source,
            }),
            sealed_content,
            lifetime: LOGOUT_TOKEN_LIFETIME,
        });
        written.push(true);
    }
    if !messages.is_empty() {
        work.insert_outbox_messages(&messages).await?;
    }
    Ok(written)
}

/// The realm, the client and why: never where it is posted, nor its token.
pub(crate) fn say_unwritten(realm: Uuid, notice: &LogoutNotice, reason: &'static str) {
    tracing::warn!(
        %realm,
        client_id = %notice.client_id,
        reason,
        "a client is not told that a session it served ended"
    );
}

#[cfg(test)]
mod tests {
    use time::Duration;
    use uuid::Uuid;

    use super::enqueue_logout_notices;
    use crate::app::App;
    use crate::events::backchannel::LogoutNotice;
    use crate::events::{Channel, NoticeSource, locate_content};
    use crate::secret::Secret;
    use crate::tenancy::RealmScope;
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::create_realm;
    use crate::testkit::memory::MemoryStorage;

    fn notice_at(address: String) -> LogoutNotice {
        LogoutNotice {
            client_id: "posted".to_owned(),
            address,
            token: "a.logout.token".to_owned(),
            expires_at: 0,
            public_only: false,
        }
    }

    fn enqueue(app: &App, scope: RealmScope, notices: &[LogoutNotice]) -> Vec<bool> {
        complete(async {
            let mut work = app.storage.begin(scope).await.expect("a unit of work");
            let key = work.read_data_key().await.expect("a read");
            let key = key.expect("the data key of the realm");
            let ending = NoticeSource::Ending;
            let written = enqueue_logout_notices(app, work.as_mut(), &key, notices, ending).await;
            work.commit().await.expect("a commit");
            written.expect("an answer")
        })
    }

    #[test]
    fn a_notice_is_written_on_its_channel_for_its_client_due_at_once_for_as_long_as_its_token_lives()
     {
        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let address = || "https://rp.saffui.github.io/backchannel".to_owned();

        let written = enqueue(&app, scope, &[notice_at(address()), notice_at(address())]);

        assert_eq!(written, [true, true]);
        let held = storage.list_outbox(Channel::BackchannelLogout);
        assert_eq!(held.len(), 2);
        assert!(storage.list_outbox(Channel::Email).is_empty());
        let (message, expires_at) = &held[0];
        assert_eq!(message.lifetime, Duration::seconds(120));
        let recipient = message.recipient.as_ref().expect("a recipient");
        assert_eq!(recipient.client_id, "posted", "in the clear");
        assert!(!recipient.self_registered);
        assert_eq!(recipient.source, NoticeSource::Ending);
        assert!(*expires_at > app.now() + Duration::seconds(119));
        assert_ne!(held[0].0.id, held[1].0.id, "a row of its own each");
        assert!(enqueue(&app, scope, &[]).is_empty(), "nothing to write");
    }

    /// Sixteen KiB sealed, to the byte, are kept; one more is not.
    #[test]
    fn a_notice_larger_than_the_outbox_keeps_is_written_for_nobody_and_the_others_are() {
        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        // What the sealer of the double writes beside the address.
        let key = app
            .sealer
            .make_data_key(Uuid::nil(), Uuid::nil(), 1)
            .expect("a key");
        let place = locate_content(Uuid::nil(), Uuid::nil(), Uuid::nil());
        let empty = serde_json::to_vec(&notice_at(String::new())).expect("json");
        let sealed = app.sealer.seal(&key, &place, &Secret::new(empty));
        let around = sealed.expect("sealed").len();
        let sized = |bytes: usize| notice_at("a".repeat(bytes - around));

        let written = enqueue(
            &app,
            scope,
            &[sized(16 * 1024 + 1), sized(16 * 1024), sized(15 * 1024)],
        );

        assert_eq!(written, [false, true, true]);
        assert_eq!(storage.list_outbox(Channel::BackchannelLogout).len(), 2);
    }
}
