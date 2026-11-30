//! Where the mail of the deployment goes, from whom, and how long the relay
//! is waited for. Unset, no mail is sent: what would send one is refused when
//! it is asked.

use std::time::Duration;

use outbound::mail::{MailPatience, MailRelay, MailRelayError};
use saffui_core::ports::delivery::MailAddress;
use saffui_core::settings::MailService;

pub(crate) const SMTP_URL: &str = "SAFFUI_SMTP_URL";
pub(crate) const MAIL_FROM: &str = "SAFFUI_MAIL_FROM";
pub(crate) const MAIL_COMMAND_TIMEOUT: &str = "SAFFUI_MAIL_COMMAND_TIMEOUT";
pub(crate) const MAIL_MESSAGE_TIMEOUT: &str = "SAFFUI_MAIL_MESSAGE_TIMEOUT";

/// The longest either may be, in seconds: half of what a code lives, so that
/// a relay that never answers leaves a message the time of another attempt.
const MOST_SECONDS: u32 = 300;

/// The relay mail is handed over to, the one sender of the deployment, and
/// how long the relay is waited for.
#[derive(Clone, Debug)]
pub(crate) struct MailSettings {
    pub(crate) relay: MailRelay,
    pub(crate) from: MailAddress,
    pub(crate) patience: MailPatience,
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
        let alone = [MAIL_FROM, MAIL_COMMAND_TIMEOUT, MAIL_MESSAGE_TIMEOUT]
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
    Ok(Some(MailSettings {
        relay,
        from,
        patience: resolve_patience(read_variable)?,
    }))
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

    use outbound::mail::{MailPatience, MailRelay, MailRelayError};

    use super::{
        MAIL_COMMAND_TIMEOUT, MAIL_FROM, MAIL_MESSAGE_TIMEOUT, MailSettings, MailSettingsError,
        SMTP_URL, resolve_mail,
    };

    const RELAY: &str = "smtp://127.0.0.1:25";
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
        assert_eq!(mail.relay, MailRelay::parse(RELAY).expect("a relay"));
        assert_eq!(mail.from.as_str(), FROM);
        assert_eq!(mail.patience, MailPatience::default());

        assert_eq!(
            refuse(&[(SMTP_URL, RELAY)]),
            MailSettingsError::SenderMissing
        );
        for alone in [MAIL_FROM, MAIL_COMMAND_TIMEOUT, MAIL_MESSAGE_TIMEOUT] {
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
    fn a_relay_this_build_does_not_reach_is_named_by_its_variable_and_not_repeated() {
        for (written, refusal) in [
            ("smtps://mail.example.org:465", MailRelayError::TlsNotServed),
            (
                "smtp://mail.example.org:587",
                MailRelayError::NotOfThisMachine,
            ),
            (
                "smtp://ada:hunter2@127.0.0.1:25",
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
