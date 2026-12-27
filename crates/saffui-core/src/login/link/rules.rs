//! What a link to sign in is: its secret and how it is written, how long it
//! works, and how often one request is sent one.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::app::App;
use crate::directory::email::{Digested, digest_proof};
use crate::error::{ErrorCode, Failure};
use crate::oidc::code::LinkStanding;
use crate::secret::Secret;
use crate::settings::PublicOrigin;
use crate::tenancy::{RealmName, RealmScope};

/// How long a link works, at most: never past its request.
pub const LINK_LIFETIME: Duration = Duration::minutes(10);
/// How long a request waits before it is sent another.
pub const RESEND_WAIT: Duration = Duration::minutes(1);
/// How many links one request is sent, ever.
pub const MAX_SENDS_PER_REQUEST: u32 = 3;
/// 32 bytes in base64url without padding.
const TOKEN_CHARS: usize = 43;

/// The secret of a link, as the link writes it: one to sign in, or one to set
/// a password.
pub(in crate::login) struct LinkToken(Zeroizing<String>);

impl LinkToken {
    pub(in crate::login) fn as_str(&self) -> &str {
        &self.0
    }
}

// Written by hand: what it holds signs somebody in.
impl fmt::Debug for LinkToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("LinkToken(..)")
    }
}

pub(in crate::login) fn draw_link_token(app: &App) -> Result<LinkToken, Failure> {
    let mut drawn = Zeroizing::new([0_u8; 32]);
    app.random
        .fill(drawn.as_mut_slice())
        .map_err(|_| Failure::new(ErrorCode::RandomUnavailable))?;
    let written = URL_SAFE_NO_PAD.encode(drawn.as_slice());
    Ok(LinkToken(Zeroizing::new(written)))
}

/// Reads the secret of a link as a browser hands it over. None for what
/// [`draw_link_token`] writes none like: nothing is read for it.
pub(in crate::login) fn read_link_token(presented: &Secret) -> Option<LinkToken> {
    let written = std::str::from_utf8(presented.expose()).ok()?;
    let is_written_so = written.len() == TOKEN_CHARS
        && written
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    is_written_so.then(|| LinkToken(Zeroizing::new(written.to_owned())))
}

/// The link as its mail writes it. The secret comes after `#`, which a
/// browser sends to no server.
pub(super) fn write_link_url(
    origin: &PublicOrigin,
    realm: &RealmName,
    request: Uuid,
    token: &LinkToken,
) -> Zeroizing<String> {
    let secret = token.as_str();
    Zeroizing::new(format!(
        "{origin}/realms/{realm}/login/link?request={request}#{secret}"
    ))
}

/// When a link sent at `sent_at` stops working.
pub(super) fn end_link(
    sent_at: OffsetDateTime,
    request_expires_at: OffsetDateTime,
) -> OffsetDateTime {
    request_expires_at.min(sent_at + LINK_LIFETIME)
}

/// The digest a link is kept by, bound to its request.
pub(super) fn digest_link(
    app: &App,
    scope: RealmScope,
    request: Uuid,
    token: &LinkToken,
) -> Result<Vec<u8>, Failure> {
    digest_proof(app, scope, Digested::SignInLink, &[request], &token.0)
}

/// Keeps what was read of a request for the browser that started it, and for
/// it alone.
pub(super) fn keep_for_its_browser(
    app: &App,
    read: Option<LinkStanding>,
    browser_secret: &Secret,
) -> Option<LinkStanding> {
    let presented = app.digester.sha256(browser_secret.expose());
    let expected = read
        .as_ref()
        .map_or(&[0_u8; 32][..], |read| &read.pending.browser_digest);
    let same_browser = app.digester.equal_in_constant_time(&presented, expected);
    read.filter(|_| same_browser)
}

/// Whether a request still waits for anybody to sign in: one whose password
/// was proven, or that waits for a consent, waits for that person.
pub(super) fn waits_for_anybody(read: &LinkStanding) -> bool {
    read.pending.first_factor.is_none() && read.pending.consent_session.is_none()
}
