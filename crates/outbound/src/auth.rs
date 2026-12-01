//! The credentials of the deployment, and the two ways they are told (SMTP
//! AUTH, RFC 4954): PLAIN, or LOGIN where that is all a relay takes. Both
//! show the password to the other end: nothing here is written before that
//! end proved who it is.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use saffui_core::secret::Secret;

/// The longest user and the longest password. PLAIN holds no more than that
/// of either (RFC 4616, section 2).
const CREDENTIAL_MAX_BYTES: usize = 255;

/// Which of the two cannot be told. What was given is not repeated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SmtpCredentialsError {
    #[error("the user is not 1 to 255 printable ASCII characters")]
    User,
    #[error("the password is not 1 to 255 printable ASCII characters")]
    Password,
}

/// Who the deployment is for its relay. Neither half is ever shown: not in a
/// debug form, not in an error.
pub struct SmtpCredentials {
    user: Secret,
    password: Secret,
}

impl SmtpCredentials {
    /// Takes a user and a password in printable ASCII: no other preparation
    /// of them is needed (RFC 4616, section 2), and neither holds the byte
    /// that separates them.
    ///
    /// # Errors
    ///
    /// Returns which one is not.
    pub fn new(user: Secret, password: Secret) -> Result<Self, SmtpCredentialsError> {
        let readable = |secret: &Secret| {
            let written = secret.expose();
            (1..=CREDENTIAL_MAX_BYTES).contains(&written.len())
                && written.iter().all(|byte| (b' '..=b'~').contains(byte))
        };
        if !readable(&user) {
            return Err(SmtpCredentialsError::User);
        }
        if !readable(&password) {
            return Err(SmtpCredentialsError::Password);
        }
        Ok(Self { user, password })
    }

    /// What is answered to each challenge, a line each.
    pub(crate) fn write_responses(&self, mechanism: Mechanism) -> Vec<Secret> {
        match mechanism {
            Mechanism::Plain => {
                let (user, password) = (self.user.expose(), self.password.expose());
                let mut both = Vec::with_capacity(user.len() + password.len() + 2);
                both.push(0);
                both.extend_from_slice(user);
                both.push(0);
                both.extend_from_slice(password);
                vec![encode_line(&Secret::new(both))]
            }
            Mechanism::Login => vec![encode_line(&self.user), encode_line(&self.password)],
        }
    }
}

/// Writes a line of base64, in a buffer that is never moved: what a move
/// leaves behind is not wiped.
fn encode_line(secret: &Secret) -> Secret {
    let encoded_bytes = secret.expose().len().div_ceil(3) * 4;
    let mut line = vec![0; encoded_bytes + 2];
    let written = STANDARD.encode_slice(secret.expose(), &mut line);
    debug_assert_eq!(written.ok(), Some(encoded_bytes));
    line[encoded_bytes..].copy_from_slice(b"\r\n");
    Secret::new(line)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mechanism {
    Plain,
    Login,
}

impl Mechanism {
    pub(crate) fn write_command(self) -> &'static [u8] {
        match self {
            Self::Plain => b"AUTH PLAIN\r\n",
            Self::Login => b"AUTH LOGIN\r\n",
        }
    }
}

/// What a relay says it does, as far as this client asks. Read again once
/// the link is secured: what was offered in clear, anyone may have written.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Capabilities {
    pub(crate) starts_tls: bool,
    /// PLAIN where it is offered, and LOGIN where it alone is.
    pub(crate) mechanism: Option<Mechanism>,
}

impl Capabilities {
    /// Reads the lines of an answer to EHLO. The first names the relay, and
    /// offers nothing.
    pub(crate) fn read(lines: &[Vec<u8>]) -> Self {
        let mut read = Self::default();
        for line in lines.iter().skip(1) {
            let mut words = line.split(|byte| *byte == b' ');
            let keyword = words.next().unwrap_or_default();
            if keyword.eq_ignore_ascii_case(b"STARTTLS") {
                read.starts_tls = true;
            }
            if !keyword.eq_ignore_ascii_case(b"AUTH") {
                continue;
            }
            for offered in words {
                if offered.eq_ignore_ascii_case(b"PLAIN") {
                    read.mechanism = Some(Mechanism::Plain);
                } else if offered.eq_ignore_ascii_case(b"LOGIN") {
                    read.mechanism = read.mechanism.or(Some(Mechanism::Login));
                }
            }
        }
        read
    }
}

/// Whether a challenge can be decoded, every character of it (RFC 4954,
/// section 4). What it says is of no use to either mechanism.
pub(crate) fn is_readable_challenge(lines: &[Vec<u8>]) -> bool {
    matches!(lines, [challenge] if STANDARD.decode(challenge).is_ok())
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use saffui_core::secret::Secret;

    use super::{
        Capabilities, Mechanism, SmtpCredentials, SmtpCredentialsError, is_readable_challenge,
    };

    fn secret(written: &str) -> Secret {
        Secret::new(written.as_bytes().to_vec())
    }

    fn lines(written: &[&str]) -> Vec<Vec<u8>> {
        written
            .iter()
            .map(|line| line.as_bytes().to_vec())
            .collect()
    }

    #[test]
    fn a_user_and_a_password_are_printable_ascii_of_255_bytes_at_most() {
        let longest = "a".repeat(255);
        for written in ["a", " ", "~", "pass word", longest.as_str()] {
            assert!(SmtpCredentials::new(secret(written), secret("p")).is_ok());
            assert!(SmtpCredentials::new(secret("u"), secret(written)).is_ok());
        }
        let too_long = "a".repeat(256);
        for written in [
            "", "p\0", "p\n", "p\r", "\t", "p\u{7f}", "m\u{e9}t", &too_long,
        ] {
            let user = SmtpCredentials::new(secret(written), secret("p"));
            assert_eq!(user.err(), Some(SmtpCredentialsError::User), "{written:?}");
            let password = SmtpCredentials::new(secret("u"), secret(written));
            assert_eq!(
                password.err(),
                Some(SmtpCredentialsError::Password),
                "{written:?}"
            );
        }
    }

    /// The vector of RFC 4616, section 4, without its authorization identity.
    #[test]
    fn plain_tells_both_at_once_and_login_one_at_a_time() {
        let credentials = SmtpCredentials::new(secret("tim"), secret("tanstaaftanstaaf"));
        let credentials = credentials.expect("credentials");
        let write = |mechanism| -> Vec<Vec<u8>> {
            let responses = credentials.write_responses(mechanism);
            let lines = responses.iter().map(|line| {
                let written = line.expose().strip_suffix(b"\r\n").expect("a line");
                STANDARD.decode(written).expect("base64")
            });
            lines.collect()
        };
        assert_eq!(write(Mechanism::Plain), [b"\0tim\0tanstaaftanstaaf"]);
        assert_eq!(
            write(Mechanism::Login),
            [&b"tim"[..], &b"tanstaaftanstaaf"[..]]
        );
        for length in 1..=255 {
            let written = "p".repeat(length);
            let credentials = SmtpCredentials::new(secret("u"), secret(&written));
            let responses = credentials
                .expect("credentials")
                .write_responses(Mechanism::Login);
            let line = format!("{}\r\n", STANDARD.encode(&written));
            assert_eq!(responses[1].expose(), line.as_bytes(), "{length}");
        }
    }

    #[test]
    fn plain_is_chosen_where_it_is_offered_and_login_where_it_alone_is() {
        for (offered, mechanism) in [
            (&["AUTH PLAIN"][..], Some(Mechanism::Plain)),
            (&["AUTH LOGIN PLAIN"], Some(Mechanism::Plain)),
            (&["AUTH PLAIN LOGIN"], Some(Mechanism::Plain)),
            (&["AUTH LOGIN", "AUTH PLAIN"], Some(Mechanism::Plain)),
            (&["AUTH PLAIN", "AUTH LOGIN"], Some(Mechanism::Plain)),
            (&["AUTH XOAUTH2 LOGIN"], Some(Mechanism::Login)),
            (&["auth login"], Some(Mechanism::Login)),
            (&["AUTH plain"], Some(Mechanism::Plain)),
            (&["AUTH CRAM-MD5 XOAUTH2"], None),
            (&["AUTH PLAIN-CLIENTTOKEN LOGINS"], None),
            (&["AUTH=PLAIN"], None),
            (&["AUTH"], None),
            (&["SIZE PLAIN"], None),
            (&[], None),
        ] {
            let mut answer = lines(&["relay greets you"]);
            answer.extend(lines(offered));
            let read = Capabilities::read(&answer);
            assert_eq!(read.mechanism, mechanism, "{offered:?}");
            assert!(!read.starts_tls);
        }
    }

    #[test]
    fn what_names_the_relay_offers_nothing() {
        let named = Capabilities::read(&lines(&["STARTTLS"]));
        assert_eq!(named, Capabilities::default());
        let named = Capabilities::read(&lines(&["AUTH PLAIN", "SIZE 1000", ""]));
        assert_eq!(named, Capabilities::default());

        for offered in ["STARTTLS", "starttls", "STARTTLS now"] {
            let read = Capabilities::read(&lines(&["relay greets you", offered]));
            assert!(read.starts_tls, "{offered}");
        }
        for other in ["STARTTLSX", "XSTARTTLS", " STARTTLS", "SIZE STARTTLS"] {
            let read = Capabilities::read(&lines(&["relay greets you", other]));
            assert!(!read.starts_tls, "{other}");
        }
    }

    #[test]
    fn a_challenge_is_one_line_of_base64_whatever_it_says() {
        for readable in ["", "VXNlcm5hbWU6", "UGFzc3dvcmQ6", "eA=="] {
            assert!(is_readable_challenge(&lines(&[readable])), "{readable}");
        }
        for unreadable in [
            "Username:",
            "VXNlcm5hbWU",
            "VXNlcm5hbWU6 ",
            " VXNlcm5hbWU6",
            "eA==eA==",
            "\u{e9}",
        ] {
            assert!(
                !is_readable_challenge(&lines(&[unreadable])),
                "{unreadable}"
            );
        }
        assert!(!is_readable_challenge(&lines(&["", ""])));
        assert!(!is_readable_challenge(&[]));
    }
}
