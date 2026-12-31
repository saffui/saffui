//! Mailing a link to set a new password, at the ask of anybody who types an
//! address.

use std::net::IpAddr;

use zeroize::Zeroizing;

use super::rules::{
    RESET_LIFETIME, digest_reset_token, require_offering_realm, require_resets, write_reset_url,
};
use crate::app::App;
use crate::directory::email::find_mailbox;
use crate::directory::mail::render_password_reset;
use crate::directory::normalize_email;
use crate::error::{ErrorCode, Failure};
use crate::events::MailPurpose;
use crate::events::outbox::seal_rendered_mail;
use crate::ids::mint_id;
use crate::login::link::rules::draw_link_token;
use crate::login::store::{NewResetLink, ResetKept};
use crate::login::throttle::{
    count_password_reset, digest_realm_reset_counter, start_long_bucket, start_long_window,
};
use crate::ports::delivery::MailAddress;
use crate::ports::storage::{StorageError, StorageUnavailable};
use crate::secret::Secret;
use crate::tenancy::resolve::resolve_realm;
use crate::tenancy::{RealmName, RealmScope};

/// Mails a link to set a new password to `typed`, when it is the verified
/// address of somebody enabled who has one. Whether it is or not, the answer
/// is the same, and so is what is counted, read, rendered and sealed.
///
/// Two units of work follow one another. The first counts the request, and
/// commits before anybody is looked up; the second reads whom to mail, and
/// one statement keeps the link and its mail. No commit of the second waits
/// for the disk, and that statement is given a short time: past it, or past
/// what the realm may be mailed in a day, nothing is mailed, the answer is
/// the same, and the journal says so.
///
/// # Errors
///
/// Returns, before anything is counted:
/// [`ErrorCode::PasswordResetNotOffered`] on a node or in a realm that offers
/// none, [`ErrorCode::MailUnavailable`] on one that sends no mail,
/// [`ErrorCode::EmailInvalid`] or [`ErrorCode::EmailUnsupported`] for what is
/// no address; then [`ErrorCode::PasswordResetsTooFrequent`] past a bound, or
/// the storage failure.
pub async fn ask_password_reset(
    app: &App,
    realm: &str,
    caller: Option<IpAddr>,
    typed: &Secret,
) -> Result<(), Failure> {
    require_resets(app)?;
    let typed = std::str::from_utf8(typed.expose()).map_err(|_| ErrorCode::EmailInvalid)?;
    let address = Zeroizing::new(normalize_email(typed)?);
    let mailbox = find_mailbox(app, &address)?;
    let (realm, scope) = resolve_realm(app, realm).await?;

    let mut work = app.storage.begin(scope).await?;
    require_offering_realm(work.as_mut()).await?;
    let has_room = count_password_reset(app, work.as_mut(), caller, &address).await?;
    // Committed past a bound too: what was counted stays counted.
    work.commit().await?;
    if !has_room {
        return Err(Failure::new(ErrorCode::PasswordResetsTooFrequent));
    }
    mail_reset_link(app, &realm, scope, address, &mailbox).await
}

async fn mail_reset_link(
    app: &App,
    realm: &RealmName,
    scope: RealmScope,
    address: Zeroizing<String>,
    mailbox: &MailAddress,
) -> Result<(), Failure> {
    let now = app.now();
    let most_mailed = app.settings.password_resets_per_realm;
    let mut work = app.storage.begin(scope).await?;
    let recipient = work.read_reset_recipient(&address).await?;
    let token = draw_link_token(app)?;
    let url = write_reset_url(&app.settings.public_origin, realm, &token);
    // Written and sealed for nobody too: only the statement leaves it out.
    let mail = render_password_reset(&recipient.locales, &app.settings.public_origin, &url, now);
    let data_key = recipient.data_key.as_ref();
    let (mail, purpose) = ((mailbox, &mail), MailPurpose::PasswordResetLink);
    let mail = seal_rendered_mail(app, scope, data_key, mail, purpose, RESET_LIFETIME)?;
    let nobody = mint_id(app)?;
    let link = NewResetLink {
        person: recipient.person.map_or(nobody, |person| person.id),
        address,
        token_digest: digest_reset_token(app, &token),
        expires_at: now + RESET_LIFETIME,
        mail,
        counter: digest_realm_reset_counter(app, scope)?,
        bucket_start: start_long_bucket(now),
        window_start: start_long_window(now),
        most_mailed,
    };
    let unsent = |why| {
        let realm = scope.realm().as_uuid();
        tracing::warn!(%realm, links = most_mailed, "a link to set a password was not mailed: {why}");
    };
    let kept = match work.keep_reset_link(&link).await {
        // Told as anything else: the answer never says what became of a link.
        Err(StorageError::Unavailable(StorageUnavailable::TimedOut)) => {
            unsent("the storage took too long to keep it");
            return Ok(());
        }
        kept => kept?,
    };
    work.commit().await?;
    match kept {
        ResetKept::BudgetSpent => unsent("the realm was mailed as many as it may be in a day"),
        ResetKept::Mailed | ResetKept::NobodyMailed => {}
    }
    Ok(())
}
