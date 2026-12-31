//! What a link to set a password is, and who offers one: the node, by the
//! variable that opens it, then the realm, by its settings.

use time::Duration;
use zeroize::Zeroizing;

use crate::app::App;
use crate::directory::check_password_bounds;
use crate::error::{ErrorCode, Failure};
use crate::login::link::rules::LinkToken;
use crate::ports::storage::UnitOfWork;
use crate::secret::Secret;
use crate::settings::{MailService, PasswordResets, PublicOrigin};
use crate::tenancy::RealmName;
use crate::tenancy::settings::read_settings_closed;

/// How long a link works, at most: a password set meanwhile ends it.
pub const RESET_LIFETIME: Duration = Duration::minutes(30);
/// What the sign-in page calls the way to ask for one: the notices to a person
/// name it.
pub const RESET_LABEL: &str = "Forgot your password?";

/// Refuses, on a node that is closed to them, whatever is asked of a link.
///
/// # Errors
///
/// Returns [`ErrorCode::PasswordResetNotOffered`].
pub fn require_open_resets(app: &App) -> Result<(), Failure> {
    match app.settings.password_resets {
        PasswordResets::Open => Ok(()),
        PasswordResets::Closed => Err(Failure::new(ErrorCode::PasswordResetNotOffered)),
    }
}

/// As [`require_open_resets`], and mail must be served: a link goes by mail,
/// and so does what tells the person their password was changed.
///
/// # Errors
///
/// Returns [`ErrorCode::MailUnavailable`] too.
pub fn require_resets(app: &App) -> Result<(), Failure> {
    require_open_resets(app)?;
    match app.settings.mail {
        MailService::Served => Ok(()),
        MailService::Off => Err(Failure::new(ErrorCode::MailUnavailable)),
    }
}

/// Refuses a realm that offers no new password. One whose settings this node
/// cannot use offers none.
pub(super) async fn require_offering_realm(work: &mut dyn UnitOfWork) -> Result<(), Failure> {
    let settings = read_settings_closed(work.read_realm_settings().await?);
    if settings.password_reset.open {
        Ok(())
    } else {
        Err(Failure::new(ErrorCode::PasswordResetNotOffered))
    }
}

/// Judges a new password as it was typed, twice.
pub(super) fn check_new_password(
    app: &App,
    password: &Secret,
    confirmation: &Secret,
) -> Result<(), Failure> {
    let (password, confirmation) = (password.expose(), confirmation.expose());
    if !app.digester.equal_in_constant_time(password, confirmation) {
        return Err(Failure::new(ErrorCode::PasswordMismatch));
    }
    check_password_bounds(password)
}

/// The digest a link is kept by. It digests 32 random bytes: it needs no key
/// to stay unguessable.
pub(super) fn digest_reset_token(app: &App, token: &LinkToken) -> Vec<u8> {
    app.digester.sha256(token.as_str().as_bytes()).to_vec()
}

/// The link as its mail writes it. The secret comes after `#`, which a
/// browser sends to no server.
pub(super) fn write_reset_url(
    origin: &PublicOrigin,
    realm: &RealmName,
    token: &LinkToken,
) -> Zeroizing<String> {
    let secret = token.as_str();
    Zeroizing::new(format!("{origin}/realms/{realm}/password/reset#{secret}"))
}
