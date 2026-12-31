//! Setting a new password from a mailed link, and ending what the one before
//! opened.

use std::net::IpAddr;

use time::Duration;

use super::rules::{
    check_new_password, digest_reset_token, require_offering_realm, require_resets,
};
use crate::app::App;
use crate::audit::EventKind;
use crate::audit::append::record_event;
use crate::directory::create::translate_hashing_failure;
use crate::directory::email::find_mailbox;
use crate::directory::mail::render_password_replaced;
use crate::error::{ErrorCode, Failure};
use crate::events::MailPurpose;
use crate::events::outbox::seal_rendered_mail;
use crate::login::enroll::{Reach, close_sessions_of_factor_change, settle_ended_sessions};
use crate::login::fairness::HashingShare;
use crate::login::link::rules::read_link_token;
use crate::login::session::AuthenticationMethod;
use crate::login::store::ResetRecipient;
use crate::login::throttle::write_network_bucket;
use crate::oidc::discovery::name_issuer;
use crate::ports::delivery::MailAddress;
use crate::secret::Secret;
use crate::tenancy::resolve::resolve_realm;
use crate::tenancy::{RealmName, RealmScope};

/// How long the mail that tells of a new password waits to be sent: as long
/// as any may.
pub(crate) const NOTICE_LIFETIME: Duration = Duration::DAY;

/// A new password a live link was given with, and the share it is hashed
/// under. Neither copied nor shown: it is finished once.
pub struct AdmittedReset {
    realm: RealmName,
    scope: RealmScope,
    recipient: ResetRecipient,
    mailbox: MailAddress,
    token_digest: Vec<u8>,
    password: Secret,
    share: HashingShare,
}

/// Judges a new password and the link it was given with, and takes the share
/// it is hashed under. Nothing is written: refused here, the link still
/// works.
///
/// # Errors
///
/// Returns [`ErrorCode::PasswordResetNotOffered`] on a node or in a realm
/// that offers none, [`ErrorCode::MailUnavailable`] on one that sends no
/// mail, [`ErrorCode::PasswordResetLinkDead`] for a link that is unknown,
/// expired, sent for a password that was replaced, or whose person is
/// disabled or their address not verified, all alike,
/// [`ErrorCode::PasswordMismatch`] or [`ErrorCode::PasswordUnacceptable`] for
/// what was typed, [`ErrorCode::HashingBusy`] without a free share, or the
/// storage failure.
pub async fn admit_password_reset(
    app: &App,
    realm: &str,
    caller: Option<IpAddr>,
    presented: &Secret,
    password: Secret,
    confirmation: &Secret,
) -> Result<AdmittedReset, Failure> {
    let dead = || Failure::new(ErrorCode::PasswordResetLinkDead);
    require_resets(app)?;
    let token = read_link_token(presented).ok_or_else(dead)?;
    check_new_password(app, &password, confirmation)?;
    let (realm, scope) = resolve_realm(app, realm).await?;
    let token_digest = digest_reset_token(app, &token);

    let mut work = app.storage.begin(scope).await?;
    require_offering_realm(work.as_mut()).await?;
    let recipient = work.read_reset_link(&token_digest, app.now()).await?;
    let recipient = recipient.ok_or_else(dead)?;
    // No transaction is held while the password is hashed.
    drop(work);
    let mailbox = find_mailbox(app, &recipient.address)?;
    let network = caller.and_then(write_network_bucket);
    let share = app
        .hashing_shares
        .take(scope.realm(), network)
        .ok_or(Failure::new(ErrorCode::HashingBusy))?;
    Ok(AdmittedReset {
        realm,
        scope,
        recipient,
        mailbox,
        token_digest,
        password,
        share,
    })
}

/// Sets the password that was admitted, ends every session opened before it,
/// tells their clients and writes to the person, by one commit. To be run
/// where a call that is cut does not stop it: a password that is being hashed
/// spends its link.
///
/// The sessions another request holds are passed over, and named: they end
/// just after the commit, then the refresh tokens of all are revoked. None of
/// them answers from the commit on, whatever becomes of that.
///
/// # Errors
///
/// Returns [`ErrorCode::PasswordResetLinkDead`] when the link died meanwhile,
/// [`ErrorCode::HashingBusy`] when the hashers are all busy, or the storage
/// failure: nothing is written then.
pub async fn finish_password_reset(app: &App, admitted: AdmittedReset) -> Result<(), Failure> {
    let (scope, recipient) = (admitted.scope, admitted.recipient);
    let share = Box::new(admitted.share);
    let hashing = app.hasher.hash_password(admitted.password, share).await;
    let phc = hashing.map_err(translate_hashing_failure)?;
    let (now, origin) = (app.now(), &app.settings.public_origin);
    let notice = render_password_replaced(&recipient.locales, origin, now);
    let (notice, purpose) = ((&admitted.mailbox, &notice), MailPurpose::SecurityNotice);
    let data_key = recipient.data_key.as_ref();
    let notice = seal_rendered_mail(app, scope, data_key, notice, purpose, NOTICE_LIFETIME)?;

    let person = recipient.person;
    let issuer = name_issuer(&app.settings, &admitted.realm);
    let mut work = app.storage.begin(scope).await?;
    // Held by a statement of its own: the next one reads what committed while
    // this one waited, another password included.
    work.lock_person_sessions(person).await?;
    let replaced = work.replace_password(&admitted.token_digest, person, &phc, now);
    if replaced.await?.is_none() {
        return Err(Failure::new(ErrorCode::PasswordResetLinkDead));
    }
    // Each session is proved by one of these at least: they are all reached.
    let reach = Reach::ProvenWith(&AuthenticationMethod::ALL);
    let closed =
        close_sessions_of_factor_change(app, work.as_mut(), &issuer, person, reach).await?;
    work.insert_outbox_message(&notice).await?;
    let told = closed.describe_ends(person);
    record_event(app, work.as_mut(), EventKind::PersonPasswordReset, told).await?;
    work.commit().await?;
    settle_ended_sessions(app, scope, person, &closed).await;
    Ok(())
}
