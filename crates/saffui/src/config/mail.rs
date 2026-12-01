//! Where the mail of the deployment goes, from whom, who it says it is, and
//! how long the relay is waited for. Unset, no mail is sent: what would send
//! one is refused when it is asked. The password is given by reference, as
//! the root key is: never as a value.

use std::time::Duration;

use outbound::auth::{SmtpCredentials, SmtpCredentialsError};
use outbound::mail::{LoopbackRelay, MailPatience, MailRelay, MailRelayError, SecuredRelay};
use saffui_core::ports::delivery::MailAddress;
use saffui_core::secret::Secret;
use saffui_core::settings::MailService;

use super::crypto::{ReferenceFailure, follow_reference};

pub(crate) const SMTP_URL: &str = "SAFFUI_SMTP_URL";
pub(crate) const SMTP_USER: &str = "SAFFUI_SMTP_USER";
pub(crate) const SMTP_PASSWORD: &str = "SAFFUI_SMTP_PASSWORD";
pub(crate) const MAIL_FROM: &str = "SAFFUI_MAIL_FROM";
pub(crate) const MAIL_COMMAND_TIMEOUT: &str = "SAFFUI_MAIL_COMMAND_TIMEOUT";
pub(crate) const MAIL_MESSAGE_TIMEOUT: &str = "SAFFUI_MAIL_MESSAGE_TIMEOUT";

/// The longest either may be, in seconds: half of what a code lives, so that
/// a relay that never answers leaves a message the time of another attempt.
const MOST_SECONDS: u32 = 300;

/// The relay mail is handed over to: only one that proves who it is may be
/// told credentials.
pub(crate) enum MailRoute {
    Loopback(LoopbackRelay),
    Secured {
        relay: SecuredRelay,
        credentials: Option<SmtpCredentials>,
    },
}

/// The relay, the one sender of the deployment, and how long the relay is
/// waited for.
pub(crate) struct MailSettings {
    pub(crate) route: MailRoute,
    pub(crate) from: MailAddress,
    pub(crate) patience: MailPatience,
    /// What the journal says of the relay, and whether it is told credentials.
    pub(crate) described: String,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum MailSettingsError {
    #[error("{SMTP_URL}: {0}")]
    Relay(MailRelayError),
    #[error(
        "{MAIL_FROM} is required with {SMTP_URL}: the address mail is sent from, as no-reply@example.org"
    )]
    SenderMissing,
    #[error("{MAIL_FROM}: expected an address alone, as no-reply@example.org")]
    SenderUnreadable,
    #[error("{0} is set and {SMTP_URL} is not: no relay is named to send mail through")]
    RelayMissing(&'static str),
    #[error("{0} is set and {1} is not: credentials are a user and a password")]
    CredentialMissing(&'static str, &'static str),
    #[error(
        "{SMTP_USER} and {SMTP_PASSWORD} are set and {SMTP_URL} names a relay reached in clear, which is told no credentials"
    )]
    CredentialsInClear,
    #[error("{SMTP_PASSWORD}: {0}")]
    PasswordReference(ReferenceFailure),
    #[error("{SMTP_USER}: {}", SmtpCredentialsError::User)]
    User,
    #[error("{SMTP_PASSWORD}: {}", SmtpCredentialsError::Password)]
    Password,
    #[error("{variable}: {written:?} is not a whole number of seconds from 1 to {MOST_SECONDS}")]
    Timeout {
        variable: &'static str,
        written: String,
    },
    #[error(
        "{MAIL_COMMAND_TIMEOUT} is longer than {MAIL_MESSAGE_TIMEOUT}, which holds every command"
    )]
    CommandLongerThanMessage,
}

/// Reads what mail takes: the relay and the sender, both or neither.
pub(crate) fn resolve_mail(
    read_variable: impl Fn(&str) -> Option<String>,
) -> Result<Option<MailSettings>, MailSettingsError> {
    let Some(relay) = read_variable(SMTP_URL) else {
        let alone = [
            MAIL_FROM,
            SMTP_USER,
            SMTP_PASSWORD,
            MAIL_COMMAND_TIMEOUT,
            MAIL_MESSAGE_TIMEOUT,
        ]
        .into_iter()
        .find(|variable| read_variable(variable).is_some());
        return match alone {
            Some(variable) => Err(MailSettingsError::RelayMissing(variable)),
            None => Ok(None),
        };
    };
    let relay = MailRelay::parse(&relay).map_err(MailSettingsError::Relay)?;
    let from = read_variable(MAIL_FROM).ok_or(MailSettingsError::SenderMissing)?;
    let from = MailAddress::parse(&from).ok_or(MailSettingsError::SenderUnreadable)?;
    let credentials = resolve_credentials(&read_variable)?;
    let described = describe_relay(&relay, credentials.is_some());
    let route = match (relay, credentials) {
        (MailRelay::Loopback(_), Some(_)) => return Err(MailSettingsError::CredentialsInClear),
        (MailRelay::Loopback(relay), None) => MailRoute::Loopback(relay),
        (MailRelay::Secured(relay), credentials) => MailRoute::Secured { relay, credentials },
    };
    Ok(Some(MailSettings {
        route,
        from,
        patience: resolve_patience(read_variable)?,
        described,
    }))
}

/// Reads who the deployment is for its relay: a user and the reference to its
/// password, both or neither.
fn resolve_credentials(
    read_variable: impl Fn(&str) -> Option<String>,
) -> Result<Option<SmtpCredentials>, MailSettingsError> {
    let (user, reference) = match (read_variable(SMTP_USER), read_variable(SMTP_PASSWORD)) {
        (None, None) => return Ok(None),
        (Some(_), None) => {
            return Err(MailSettingsError::CredentialMissing(
                SMTP_USER,
                SMTP_PASSWORD,
            ));
        }
        (None, Some(_)) => {
            return Err(MailSettingsError::CredentialMissing(
                SMTP_PASSWORD,
                SMTP_USER,
            ));
        }
        (Some(user), Some(reference)) => (user, reference),
    };
    let password = follow_reference(&reference, read_variable)
        .map_err(|failure| MailSettingsError::PasswordReference(failure.keep_variable_untold()))?;
    // A file ends its last line, and a password may end with a space.
    let written = password.strip_suffix('\n').unwrap_or(&password);
    let written = written.strip_suffix('\r').unwrap_or(written);
    let password = Secret::new(written.as_bytes().to_vec());
    SmtpCredentials::new(Secret::new(user.into_bytes()), password)
        .map(Some)
        .map_err(|error| match error {
            SmtpCredentialsError::User => MailSettingsError::User,
            SmtpCredentialsError::Password => MailSettingsError::Password,
        })
}

/// What an operator is told of where mail goes, without who it is sent as.
fn describe_relay(relay: &MailRelay, told_credentials: bool) -> String {
    let credentials = match (relay, told_credentials) {
        (MailRelay::Loopback(_), _) => "without credentials",
        (MailRelay::Secured(_), true) => "with credentials",
        (MailRelay::Secured(_), false) => {
            "without credentials: it must take this node by its address"
        }
    };
    format!("mail goes to {relay}, {credentials}")
}

/// Reads how long the relay is waited for. A message that is given less than
/// a command of its own is a setting nobody meant: a command nobody set has
/// the time of the message, where its default is longer.
fn resolve_patience(
    read_variable: impl Fn(&str) -> Option<String>,
) -> Result<MailPatience, MailSettingsError> {
    let defaults = MailPatience::default();
    let read = |variable: &'static str, default: Duration| {
        let Some(written) = read_variable(variable) else {
            return Ok(default);
        };
        // Digits alone: `u32::from_str` also takes a sign.
        written
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| written.parse::<u32>().ok())
            .flatten()
            .filter(|seconds| (1..=MOST_SECONDS).contains(seconds))
            .map(|seconds| Duration::from_secs(seconds.into()))
            .ok_or(MailSettingsError::Timeout { variable, written })
    };
    let message = read(MAIL_MESSAGE_TIMEOUT, defaults.message)?;
    let patience = MailPatience {
        command: read(MAIL_COMMAND_TIMEOUT, defaults.command.min(message))?,
        message,
    };
    if patience.command > patience.message {
        return Err(MailSettingsError::CommandLongerThanMessage);
    }
    Ok(patience)
}

/// Whether the deployment sends mail: it does once a relay is named.
pub(crate) fn describe_service(mail: Option<&MailSettings>) -> MailService {
    match mail {
        Some(_) => MailService::Served,
        None => MailService::Off,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use outbound::mail::{MailPatience, MailRelayError};

    use super::{
        MAIL_COMMAND_TIMEOUT, MAIL_FROM, MAIL_MESSAGE_TIMEOUT, MailRoute, MailSettings,
        MailSettingsError, SMTP_PASSWORD, SMTP_URL, SMTP_USER, resolve_mail,
    };

    const RELAY: &str = "smtp://127.0.0.1:25";
    const SUBMISSIONS: &str = "smtps://mail.example.org:465";
    const FROM: &str = "no-reply@example.org";

    fn read(written: &[(&str, &str)]) -> Result<Option<MailSettings>, MailSettingsError> {
        resolve_mail(|asked| {
            let found = written.iter().find(|(name, _)| *name == asked);
            found.map(|(_, value)| (*value).to_owned())
        })
    }

    fn refuse(written: &[(&str, &str)]) -> MailSettingsError {
        read(written)
            .map(|_| ())
            .expect_err("settings that say no mail")
    }

    #[test]
    fn mail_has_a_relay_and_a_sender_or_nothing_is_said_of_it() {
        assert!(matches!(read(&[]), Ok(None)));
        let mail = read(&[(SMTP_URL, RELAY), (MAIL_FROM, FROM)])
            .expect("settings")
            .expect("mail is sent");
        assert!(matches!(mail.route, MailRoute::Loopback(_)));
        assert_eq!(mail.from.as_str(), FROM);
        assert_eq!(mail.patience, MailPatience::default());

        assert_eq!(
            refuse(&[(SMTP_URL, RELAY)]),
            MailSettingsError::SenderMissing
        );
        for alone in [
            MAIL_FROM,
            SMTP_USER,
            SMTP_PASSWORD,
            MAIL_COMMAND_TIMEOUT,
            MAIL_MESSAGE_TIMEOUT,
        ] {
            let refused = refuse(&[(alone, "60")]);
            assert_eq!(refused, MailSettingsError::RelayMissing(alone));
            assert!(refused.to_string().contains(alone), "{refused}");
        }
        for unreadable in [
            "",
            "no-reply",
            "saffui <no-reply@example.org>",
            "no-reply@example.org\r\nBcc: eve@example.org",
        ] {
            assert_eq!(
                refuse(&[(SMTP_URL, RELAY), (MAIL_FROM, unreadable)]),
                MailSettingsError::SenderUnreadable,
                "{unreadable:?}"
            );
        }
    }

    #[test]
    fn a_relay_that_is_none_is_named_by_its_variable_and_not_repeated() {
        for (written, refusal) in [
            ("mail.example.org:465", MailRelayError::Unreadable),
            (
                "smtp://mail.example.org:587?tls=hunter2",
                MailRelayError::Parameters,
            ),
            (
                "smtps://ada:hunter2@mail.example.org:465",
                MailRelayError::Credentials,
            ),
        ] {
            let refused = refuse(&[(SMTP_URL, written), (MAIL_FROM, FROM)]);

            assert_eq!(refused, MailSettingsError::Relay(refusal), "{written}");
            let told = refused.to_string();
            assert!(told.starts_with("SAFFUI_SMTP_URL: "), "{told}");
            assert!(!told.contains("hunter2"), "{told}");
        }
    }

    const USER: &str = "saffui@example.org";

    /// Reads mail that goes to `relay` as `USER`, the password as `password`
    /// refers to it, the variable `THE_PASSWORD` holding `held`.
    fn read_as(
        relay: &str,
        password: &str,
        held: &str,
    ) -> Result<Option<MailSettings>, MailSettingsError> {
        read(&[
            (SMTP_URL, relay),
            (MAIL_FROM, FROM),
            (SMTP_USER, USER),
            (SMTP_PASSWORD, password),
            ("THE_PASSWORD", held),
        ])
    }

    #[test]
    fn a_relay_that_proves_who_it_is_is_told_a_user_and_the_password_a_reference_leads_to() {
        // The line end of a file is none of the password, and a space is.
        for held in ["p", "p\n", "p\r\n", " p ", "p p\n"] {
            for relay in [SUBMISSIONS, "smtp://mail.example.org:587"] {
                let mail = read_as(relay, "env://THE_PASSWORD", held).expect("settings");
                let mail = mail.expect("mail is sent");
                assert!(matches!(
                    mail.route,
                    MailRoute::Secured {
                        credentials: Some(_),
                        ..
                    }
                ));
                assert!(mail.described.ends_with(", with credentials"));
                assert!(!mail.described.contains(USER), "{}", mail.described);
            }
        }
        let alone = read(&[(SMTP_URL, SUBMISSIONS), (MAIL_FROM, FROM)]).expect("settings");
        let alone = alone.expect("mail is sent");
        assert!(matches!(
            alone.route,
            MailRoute::Secured {
                credentials: None,
                ..
            }
        ));
    }

    #[test]
    fn where_mail_goes_is_described_by_its_relay_its_protection_and_its_credentials() {
        for (relay, described) in [
            (
                SUBMISSIONS,
                "mail goes to mail.example.org:465, TLS at once, without credentials: it must take this node by its address",
            ),
            (
                "smtp://mail.example.org:587",
                "mail goes to mail.example.org:587, STARTTLS required, without credentials: it must take this node by its address",
            ),
            (
                RELAY,
                "mail goes to 127.0.0.1:25, in clear over the loopback, without credentials",
            ),
        ] {
            let mail = read(&[(SMTP_URL, relay), (MAIL_FROM, FROM)]).expect("settings");
            assert_eq!(mail.expect("mail is sent").described, described);
        }
        let mail = read_as(SUBMISSIONS, "env://THE_PASSWORD", "p").expect("settings");
        assert_eq!(
            mail.expect("mail is sent").described,
            "mail goes to mail.example.org:465, TLS at once, with credentials"
        );
    }

    #[test]
    fn a_relay_reached_in_clear_is_given_no_credentials() {
        for relay in [RELAY, "smtp://[::1]:587"] {
            let refused = read_as(relay, "env://THE_PASSWORD", "hunter2")
                .map(|_| ())
                .expect_err("credentials in clear");
            assert_eq!(refused, MailSettingsError::CredentialsInClear);
            let told = refused.to_string();
            for kept in ["hunter2", USER] {
                assert!(!told.contains(kept), "{told}");
            }
        }
    }

    #[test]
    fn credentials_are_both_and_the_password_never_a_value() {
        let with = |variable, value| {
            [
                (SMTP_URL, SUBMISSIONS),
                (MAIL_FROM, FROM),
                (variable, value),
            ]
        };
        for (variable, missing) in [(SMTP_USER, SMTP_PASSWORD), (SMTP_PASSWORD, SMTP_USER)] {
            let refused = refuse(&with(variable, "env://HUNTER2"));
            assert_eq!(
                refused,
                MailSettingsError::CredentialMissing(variable, missing)
            );
            let told = refused.to_string();
            assert!(told.contains(variable) && told.contains(missing), "{told}");
            assert!(!told.contains("HUNTER2"), "{told}");
        }
        for (reference, reason) in [
            ("hunter2", "must start with file:// or env://"),
            ("", "must start with file:// or env://"),
            ("env://hunter2", "the variable it names is not set"),
            // As a password may be written, and the name of a variable.
            ("env://HUNTER2", "the variable it names is not set"),
            ("env://_HUNTER2", "the variable it names is not set"),
            ("file:///hunter2", "the file it names cannot be read"),
        ] {
            let refused = read_as(SUBMISSIONS, reference, "p")
                .map(|_| ())
                .expect_err("no password");
            let told = refused.to_string();
            assert!(told.starts_with("SAFFUI_SMTP_PASSWORD: "), "{told}");
            assert!(told.contains(reason), "{told}");
            assert!(!told.to_ascii_lowercase().contains("hunter2"), "{told}");
        }
    }

    #[test]
    fn what_no_mechanism_can_tell_is_refused_by_its_variable_and_not_repeated() {
        let long = "hunter2".repeat(40);
        for held in ["", "\n", "hunter2\n\n", "hunt\u{e9}r2", "hunter2\0", &long] {
            let refused = read_as(SUBMISSIONS, "env://THE_PASSWORD", held)
                .map(|_| ())
                .expect_err("no password");
            assert_eq!(refused, MailSettingsError::Password, "{held:?}");
            let told = refused.to_string();
            assert!(told.starts_with("SAFFUI_SMTP_PASSWORD: "), "{told}");
            assert!(!told.contains("hunt"), "{told}");
        }
        for user in ["", "hunt\u{e9}r2", "hunter2\n"] {
            let refused = refuse(&[
                (SMTP_URL, SUBMISSIONS),
                (MAIL_FROM, FROM),
                (SMTP_USER, user),
                (SMTP_PASSWORD, "env://THE_PASSWORD"),
                ("THE_PASSWORD", "p"),
            ]);
            assert_eq!(refused, MailSettingsError::User, "{user:?}");
            let told = refused.to_string();
            assert!(told.starts_with("SAFFUI_SMTP_USER: "), "{told}");
            assert!(!told.contains("hunt"), "{told}");
        }
    }

    #[test]
    fn the_relay_is_waited_for_a_whole_number_of_seconds_within_bounds() {
        let wait = |command: &str, message: &str| {
            read(&[
                (SMTP_URL, RELAY),
                (MAIL_FROM, FROM),
                (MAIL_COMMAND_TIMEOUT, command),
                (MAIL_MESSAGE_TIMEOUT, message),
            ])
            .map(|mail| mail.expect("mail is sent").patience)
        };
        for (command, message) in [(1, 1), (10, 20), (300, 300)] {
            assert_eq!(
                wait(&command.to_string(), &message.to_string()),
                Ok(MailPatience {
                    command: Duration::from_secs(command),
                    message: Duration::from_secs(message),
                })
            );
        }
        for refused in ["0", "301", "", "-1", "+5", "1.5", "soon", "4294967296"] {
            for (variable, outcome) in [
                (MAIL_COMMAND_TIMEOUT, wait(refused, "300")),
                (MAIL_MESSAGE_TIMEOUT, wait("1", refused)),
            ] {
                let told = outcome.expect_err("a wait out of bounds").to_string();
                assert!(told.starts_with(&format!("{variable}: ")), "{told}");
            }
        }
        assert_eq!(
            wait("61", "60"),
            Err(MailSettingsError::CommandLongerThanMessage)
        );
    }

    #[test]
    fn a_wait_that_is_set_alone_leaves_the_other_at_its_default_or_shorter() {
        let wait = |variable: &str, seconds: &str| {
            read(&[(SMTP_URL, RELAY), (MAIL_FROM, FROM), (variable, seconds)])
                .map(|mail| mail.expect("mail is sent").patience)
        };
        // The defaults are 60 seconds for a command and 120 for a message.
        for (variable, seconds, command, message) in [
            (MAIL_MESSAGE_TIMEOUT, "30", 30, 30),
            (MAIL_MESSAGE_TIMEOUT, "60", 60, 60),
            (MAIL_MESSAGE_TIMEOUT, "300", 60, 300),
            (MAIL_COMMAND_TIMEOUT, "120", 120, 120),
        ] {
            let patience = MailPatience {
                command: Duration::from_secs(command),
                message: Duration::from_secs(message),
            };
            assert_eq!(
                wait(variable, seconds),
                Ok(patience),
                "{variable} {seconds}"
            );
        }
        assert_eq!(
            wait(MAIL_COMMAND_TIMEOUT, "121"),
            Err(MailSettingsError::CommandLongerThanMessage)
        );
    }
}
