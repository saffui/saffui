//! Signing in by a link mailed to a verified address. A link proves that
//! whoever uses it read that mail, and works in the browser that asked alone.

pub mod opening;
pub(in crate::login) mod rules;
pub mod send;
pub mod spend;
#[cfg(test)]
mod tests;

use crate::app::App;
use crate::features::Feature;
use crate::settings::MailService;

pub use self::rules::{LINK_LIFETIME, MAX_SENDS_PER_REQUEST, RESEND_WAIT};

/// Whether this node serves sign-in by link, whatever a realm opened.
#[must_use]
pub fn serves_sign_in_links(app: &App) -> bool {
    app.features.enabled(Feature::EmailSignIn) && app.settings.mail == MailService::Served
}
