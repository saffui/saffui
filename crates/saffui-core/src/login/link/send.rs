//! Mailing a link to sign in, at the ask of whoever holds a pending request.

use std::net::IpAddr;

use time::OffsetDateTime;
use uuid::Uuid;

use super::rules::{
    MAX_SENDS_PER_REQUEST, RESEND_WAIT, digest_link, draw_link_token, end_link,
    keep_for_its_browser, waits_for_anybody, write_link_url,
};
use crate::app::App;
use crate::directory::email::{digest_address, find_mailbox};
use crate::directory::mail::render_sign_in_link;
use crate::directory::normalize_email;
use crate::error::{ErrorCode, Failure};
use crate::events::MailPurpose;
use crate::events::outbox::seal_rendered_mail;
use crate::features::Feature;
use crate::login::throttle::{
    MAX_DAILY_SIGN_IN_LINKS_PER_ADDRESS, admit_sign_in_link, list_link_counters, start_long_bucket,
};
use crate::oidc::code::{KeptLink, LinkStanding, NewLink};
use crate::secret::Secret;
use crate::tenancy::resolve::resolve_realm;

/// Mails a link to sign in to `typed`, for a pending request and the browser
/// that started it, when it is the verified address of somebody enabled.
/// Whether it is or not, the answer is the same, and so is what is read,
/// counted and written, short of the mail itself. Answers when the link
/// stops working.
///
/// Locks are taken in this order: the counters of the network, the caller
/// and the address, then in one statement the request, the counter of the
/// realm, and the link. Whoever takes a request away takes it before its
/// link too. No person is taken.
///
/// # Errors
///
/// Returns, before anything is counted or written:
/// [`ErrorCode::SignInLinkClosed`] on a node or in a realm that takes no
/// link, [`ErrorCode::MailUnavailable`] on one that sends no mail,
/// [`ErrorCode::EmailInvalid`] or [`ErrorCode::EmailUnsupported`] for what is
/// no address, [`ErrorCode::AuthorizationRequestExpired`] for a request that
/// is gone, of another browser, or that waits for somebody already,
/// [`ErrorCode::SignInLinkTooSoon`], [`ErrorCode::SignInRequestsTooFrequent`]
/// and [`ErrorCode::SignInLinksSpent`] past a bound. Returns the storage
/// failure otherwise. Refused, it leaves nothing written.
pub async fn send_sign_in_link(
    app: &App,
    realm: &str,
    request: Uuid,
    browser_secret: &Secret,
    caller: Option<IpAddr>,
    typed: &str,
) -> Result<OffsetDateTime, Failure> {
    let expired = || Failure::new(ErrorCode::AuthorizationRequestExpired);
    if !app.features.enabled(Feature::EmailSignIn) {
        return Err(Failure::new(ErrorCode::SignInLinkClosed));
    }
    let address = normalize_email(typed)?;
    let mailbox = find_mailbox(app, &address)?;
    let (realm, scope) = resolve_realm(app, realm).await?;
    let now = app.now();
    let counters = list_link_counters(app, scope, &address, now)?;

    let mut work = app.storage.begin(scope).await?;
    let read = work
        .read_link_standing(request, now, Some(&counters))
        .await?;
    let standing = keep_for_its_browser(app, read, browser_secret)
        .filter(waits_for_anybody)
        .filter(|read| read.link.is_none_or(|link| !link.spent))
        .ok_or_else(expired)?;
    let sent_at = judge_send(app, &standing, now)?;
    admit_sign_in_link(app, work.as_mut(), caller, &counters).await?;

    let recipient = work.read_link_recipient(&address).await?;
    let person = recipient
        .person
        .filter(|person| person.enabled && person.email_verified)
        .map(|person| person.id);
    let token = draw_link_token(app)?;
    let url = write_link_url(&app.settings.public_origin, &realm, request, &token);
    let expires_at = end_link(sent_at, standing.pending.expires_at);
    // Written and sealed for nobody too: only the statement leaves it out.
    let mail = render_sign_in_link(&recipient.locales, &app.settings.public_origin, &url, now);
    let mail = seal_rendered_mail(
        app,
        scope,
        recipient.data_key.as_ref(),
        (&mailbox, &mail),
        MailPurpose::SignInLink,
        expires_at - now,
    )?;
    let kept = work
        .keep_sign_in_link(&NewLink {
            request,
            person,
            link_digest: digest_link(app, scope, request, &token)?,
            address_digest: digest_address(app, scope, person.unwrap_or_default(), &address)?,
            sent_at,
            expires_at,
            last_sent_by: sent_at - RESEND_WAIT,
            most_sends: MAX_SENDS_PER_REQUEST,
            mail,
            counter: counters.realm,
            bucket_start: start_long_bucket(now),
            window_start: counters.window_start,
            most_mailed: app.settings.sign_in_links_per_realm,
        })
        .await?;
    let budget_left = match kept {
        KeptLink::Kept { budget_left } => budget_left,
        KeptLink::Gone => return Err(expired()),
        KeptLink::BudgetSpent => return Err(Failure::new(ErrorCode::SignInLinksSpent)),
        KeptLink::TooSoon => return Err(Failure::new(ErrorCode::SignInLinkTooSoon)),
    };
    work.commit().await?;
    if budget_left == 0 {
        tracing::warn!(
            realm = %scope.realm().as_uuid(),
            links = app.settings.sign_in_links_per_realm,
            "a realm was mailed every sign-in link it may be in a day: the next are refused until the first of them are a day old"
        );
    }
    Ok(expires_at)
}

/// Judges, on what was read alone, whether a request may be sent a link at
/// `now`, and answers the instant it is sent at: no earlier than the realm
/// was opened, whatever the clock of this node says.
fn judge_send(
    app: &App,
    standing: &LinkStanding,
    now: OffsetDateTime,
) -> Result<OffsetDateTime, Failure> {
    let refuse = |code| Err(Failure::new(code));
    let Some(since) = standing.open_since else {
        return refuse(ErrorCode::SignInLinkClosed);
    };
    let sent_at = now.max(since);
    if standing.link.is_some_and(|last| {
        last.sent_at > sent_at - RESEND_WAIT || last.sends >= MAX_SENDS_PER_REQUEST
    }) {
        return refuse(ErrorCode::SignInLinkTooSoon);
    }
    if standing.asked_for_address >= MAX_DAILY_SIGN_IN_LINKS_PER_ADDRESS {
        return refuse(ErrorCode::SignInRequestsTooFrequent);
    }
    if standing.mailed_in_realm >= app.settings.sign_in_links_per_realm {
        return refuse(ErrorCode::SignInLinksSpent);
    }
    Ok(sent_at)
}
