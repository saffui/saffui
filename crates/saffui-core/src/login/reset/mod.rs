//! Setting a new password from a link mailed to a verified address. The link
//! proves that whoever opens it read that mail: it sets the password of that
//! person, signs nobody in, and leaves a second factor as it is.

pub mod ask;
pub mod replace;
mod rules;
#[cfg(test)]
mod tests;

pub use self::rules::{RESET_LABEL, RESET_LIFETIME, require_open_resets, require_resets};
