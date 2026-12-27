//! Spending a mailed link, in the browser that asked for it: the button of
//! its page signs in, and opening the page spends nothing.

use std::net::IpAddr;

use time::OffsetDateTime;
use uuid::Uuid;

use super::rules::{
    LinkToken, digest_link, keep_for_its_browser, read_link_token, waits_for_anybody,
};
use crate::app::App;
use crate::directory::Person;
use crate::directory::email::digest_address;
use crate::error::{ErrorCode, Failure};
use crate::features::Feature;
use crate::login::flow::{SignedIn, sign_in_by_link};
use crate::login::throttle::admit_link_spend;
use crate::oidc::authorize::{SignInStep, answer_or_end_session};
use crate::oidc::code::PendingAuthorization;
use crate::secret::Secret;
use crate::tenancy::resolve::resolve_realm;
use crate::tenancy::{RealmName, RealmScope};

/// Signs in, for the pending request it was asked in, the person a link was
/// mailed to, and answers the request.
///
/// Three units of work follow one another. The first counts the try and
/// spends the link, and commits before what it spent is judged; the second
/// opens the session; the third answers the request. A link stays spent
/// whatever the last two are refused, and a session that answers nothing is
/// ended.
///
/// # Errors
///
/// Returns [`ErrorCode::SignInLinkInvalid`] for a link that is unknown,
/// spent, replaced, expired, older than the opening of its realm or than the
/// password of its person, or whose person changed, all alike,
/// [`ErrorCode::AuthorizationRequestExpired`] for a request that is gone or of
/// another browser, [`ErrorCode::SignInLinkClosed`] in a realm that takes no
/// link, [`ErrorCode::SignInRequestsTooFrequent`] past the bound of the caller,
/// [`ErrorCode::SignInLinkNotEnough`] for a person who holds a second factor,
/// or the storage failure.
pub async fn finish_sign_in_by_link(
    app: &App,
    realm: &str,
    request: Uuid,
    browser_secret: &Secret,
    presented: &Secret,
    caller: Option<IpAddr>,
) -> Result<SignInStep, Failure> {
    let invalid = || Failure::new(ErrorCode::SignInLinkInvalid);
    if !app.features.enabled(Feature::EmailSignIn) {
        return Err(invalid());
    }
    let token = read_link_token(presented).ok_or_else(invalid)?;
    let (realm, scope) = resolve_realm(app, realm).await?;
    let spent = spend_link(app, scope, request, browser_secret, &token, caller).await?;
    let (since, sent_at) = (spent.open_since, spent.sent_at);
    let signed_in = sign_in_by_link(app, scope, spent.person, since, sent_at)
        .await
        .map_err(tell_held_factor)?;
    answer_link_sign_in(app, &realm, scope, &spent.pending, signed_in).await
}

/// What a link that was just spent signs in.
struct Spent {
    pending: PendingAuthorization,
    person: Person,
    /// Since when the realm takes links, as it was read before the link.
    open_since: OffsetDateTime,
    sent_at: OffsetDateTime,
}

async fn spend_link(
    app: &App,
    scope: RealmScope,
    request: Uuid,
    browser_secret: &Secret,
    token: &LinkToken,
    caller: Option<IpAddr>,
) -> Result<Spent, Failure> {
    let invalid = || Failure::new(ErrorCode::SignInLinkInvalid);
    let now = app.now();
    let mut work = app.storage.begin(scope).await?;
    let read = work.read_link_standing(request, now, None).await?;
    let standing = keep_for_its_browser(app, read, browser_secret)
        .ok_or(Failure::new(ErrorCode::AuthorizationRequestExpired))?;
    if !waits_for_anybody(&standing) {
        return Err(invalid());
    }
    let open_since = standing
        .open_since
        .ok_or(Failure::new(ErrorCode::SignInLinkClosed))?;
    if standing.link.is_some_and(|link| link.sent_at < open_since) {
        return Err(invalid());
    }
    admit_link_spend(app, work.as_mut(), caller).await?;
    let digest = digest_link(app, scope, request, token)?;
    let spent = work.spend_sign_in_link(request, &digest, now).await?;
    // Before anything is judged: the try counts, and the link is spent.
    work.commit().await?;

    let spent = spent.ok_or_else(invalid)?;
    let person = spent
        .person
        .filter(|person| person.enabled && person.email_verified)
        .ok_or_else(invalid)?;
    let address = person.email.as_deref().unwrap_or_default();
    let held = digest_address(app, scope, person.id, address)?;
    let same_address = app
        .digester
        .equal_in_constant_time(&held, &spent.address_digest);
    if !same_address {
        return Err(invalid());
    }
    Ok(Spent {
        pending: standing.pending,
        person,
        open_since,
        sent_at: spent.sent_at,
    })
}

/// Answers the request of a person a link just signed in: judged again in the
/// unit that answers, since a factor or the realm may have changed meanwhile.
async fn answer_link_sign_in(
    app: &App,
    realm: &RealmName,
    scope: RealmScope,
    pending: &PendingAuthorization,
    signed_in: SignedIn,
) -> Result<SignInStep, Failure> {
    answer_or_end_session(app, realm, scope, pending, signed_in)
        .await
        .map_err(tell_held_factor)
}

/// Says to whoever used a link that it is not enough, where whoever typed a
/// password is asked for more.
fn tell_held_factor(refused: Failure) -> Failure {
    if refused.code == ErrorCode::SecondFactorNowRequired {
        Failure::new(ErrorCode::SignInLinkNotEnough)
    } else {
        refused
    }
}
