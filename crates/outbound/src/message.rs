//! A message as it is written on the wire (RFC 5322): a few headers, then a
//! body of text, or a text and HTML alternative, in base64. No value reaches
//! a header unchecked: a line break in one would write headers of its own.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use saffui_core::ports::delivery::{DeliveryFailure, Mail, MailAddress, MailBody};
use time::UtcOffset;
use time::format_description::well_known::Rfc2822;

/// The longest subject written as it is: with its name, its line stays under
/// the 78 characters of RFC 5322, section 2.1.1.
const PLAIN_SUBJECT_MAX_BYTES: usize = 69;
/// What one encoded word holds (RFC 2047, section 2): 75 characters, less
/// `=?utf-8?B?` and `?=`, hold 45 bytes in base64.
const ENCODED_WORD_MAX_BYTES: usize = 45;
/// The longest line of base64 (RFC 2045, section 6.8), in the bytes it holds.
const BODY_LINE_BYTES: usize = 57;

/// Writes a message, the same at each attempt: its identifier and its date
/// are those of its row.
pub(crate) fn write_message(from: &MailAddress, mail: &Mail) -> Result<String, DeliveryFailure> {
    let date = mail
        .created_at
        .to_offset(UtcOffset::UTC)
        .format(&Rfc2822)
        .map_err(|_| DeliveryFailure::Unwritable)?;
    let mut message = String::new();
    for (name, value) in [
        ("Date", date),
        ("From", format!("<{}>", from.as_str())),
        ("To", format!("<{}>", mail.to.as_str())),
        ("Message-ID", format!("<{}@{}>", mail.id, from.domain())),
        ("Subject", write_subject(&mail.subject)?),
        ("MIME-Version", "1.0".to_owned()),
    ] {
        let _ = write!(message, "{name}: {value}\r\n");
    }
    match &mail.body {
        MailBody::Text(text) => write_body(&mut message, "text/plain", text),
        MailBody::Alternative {
            text,
            html,
            language,
        } => {
            let boundary = format!("saffui-{}", mail.id.simple());
            let _ = write!(
                message,
                "Content-Language: {}\r\nContent-Type: multipart/alternative; boundary=\"{boundary}\"\r\n\r\n",
                language.tag(),
            );
            let _ = write!(message, "--{boundary}\r\n");
            write_body(&mut message, "text/plain", text);
            let _ = write!(message, "--{boundary}\r\n");
            write_body(&mut message, "text/html", html.as_str());
            let _ = write!(message, "--{boundary}--\r\n");
        }
    }
    Ok(message)
}

fn write_body(message: &mut String, media_type: &str, body: &str) {
    let _ = write!(
        message,
        "Content-Type: {media_type}; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n"
    );
    for line in end_lines(body).as_bytes().chunks(BODY_LINE_BYTES) {
        message.push_str(&STANDARD.encode(line));
        message.push_str("\r\n");
    }
}

/// Writes a subject as it is when it is short printable ASCII, in encoded
/// words otherwise, one a line. A control character is no part of a subject.
fn write_subject(subject: &str) -> Result<String, DeliveryFailure> {
    if subject.chars().any(char::is_control) {
        return Err(DeliveryFailure::Unwritable);
    }
    // What reads as the start of an encoded word is encoded: it would be
    // decoded at the other end.
    let plain =
        subject.len() <= PLAIN_SUBJECT_MAX_BYTES && subject.is_ascii() && !subject.contains("=?");
    if plain {
        return Ok(subject.to_owned());
    }
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    for character in subject.chars() {
        if word.len() + character.len_utf8() > ENCODED_WORD_MAX_BYTES {
            words.push(std::mem::take(&mut word));
        }
        word.push(character);
    }
    words.push(word);
    let encoded: Vec<String> = words
        .iter()
        .map(|word| format!("=?utf-8?B?{}?=", STANDARD.encode(word)))
        .collect();
    Ok(encoded.join("\r\n "))
}

/// Ends each line of a text as a text is ended in a message.
fn end_lines(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\n', "\r\n")
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use saffui_core::ports::delivery::{DeliveryFailure, Mail, MailAddress, MailBody};
    use saffui_core::testkit::delivery::render_alternative_mail;
    use time::OffsetDateTime;
    use uuid::Uuid;

    use super::{write_message, write_subject};

    fn address(written: &str) -> MailAddress {
        MailAddress::parse(written).expect("an address")
    }

    fn mail(subject: &str, text: &str) -> Mail {
        Mail {
            id: Uuid::from_u128(7),
            created_at: OffsetDateTime::from_unix_timestamp(1_767_268_800).expect("an instant"),
            to: address("ada@example.org"),
            subject: subject.to_owned(),
            body: MailBody::Text(text.to_owned()),
        }
    }

    fn write(mail: &Mail) -> String {
        write_message(&address("no-reply@id.example.test"), mail).expect("a message")
    }

    fn decode_body(message: &str) -> String {
        let (_, body) = message.split_once("\r\n\r\n").expect("a body");
        let body = STANDARD.decode(body.replace("\r\n", "")).expect("base64");
        String::from_utf8(body).expect("text")
    }

    #[test]
    fn a_message_is_its_headers_then_its_text_in_base64() {
        let message = write(&mail("Your verification code", "Your code is 123456.\n"));

        assert_eq!(
            message,
            "Date: Thu, 01 Jan 2026 12:00:00 +0000\r\n\
             From: <no-reply@id.example.test>\r\n\
             To: <ada@example.org>\r\n\
             Message-ID: <00000000-0000-0000-0000-000000000007@id.example.test>\r\n\
             Subject: Your verification code\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\
             Content-Transfer-Encoding: base64\r\n\
             \r\n\
             WW91ciBjb2RlIGlzIDEyMzQ1Ni4NCg==\r\n"
        );
        assert_eq!(
            message,
            write(&mail("Your verification code", "Your code is 123456.\n")),
            "the same at each attempt"
        );
    }

    #[test]
    fn a_mail_with_its_markup_is_two_parts_of_an_alternative_bounded_by_its_row() {
        let created_at = OffsetDateTime::from_unix_timestamp(1_767_268_800).expect("an instant");
        let to = address("ada@example.org");
        let mail = render_alternative_mail(Uuid::from_u128(7), created_at, to);
        let MailBody::Alternative { text, html, .. } = &mail.body else {
            panic!("a text and its markup");
        };

        let message = write(&mail);

        let boundary = "saffui-00000000000000000000000000000007";
        let (head, body) = message.split_once("\r\n\r\n").expect("a body");
        assert!(
            head.ends_with(&format!(
                "Subject: Un sujet\r\n\
                 MIME-Version: 1.0\r\n\
                 Content-Language: fr\r\n\
                 Content-Type: multipart/alternative; boundary=\"{boundary}\""
            )),
            "{head}"
        );
        let parts: Vec<&str> = body.split(&format!("--{boundary}")).collect();
        let ["", plain, markup, "--\r\n"] = parts.as_slice() else {
            panic!("two parts between boundaries: {parts:?}");
        };
        for (part, media_type, written) in [
            (plain, "text/plain", text.as_str()),
            (markup, "text/html", html.as_str()),
        ] {
            let part = part.strip_prefix("\r\n").expect("a line of its own");
            let headers = format!(
                "Content-Type: {media_type}; charset=utf-8\r\nContent-Transfer-Encoding: base64"
            );
            assert_eq!(
                part.split_once("\r\n\r\n").map(|(head, _)| head),
                Some(headers.as_str())
            );
            assert_eq!(
                decode_body(part),
                written.replace('\n', "\r\n"),
                "{media_type}"
            );
        }
        assert_eq!(message, write(&mail), "the same at each attempt");
    }

    #[test]
    fn a_text_of_any_length_and_script_is_read_back_with_the_line_ends_of_a_message() {
        let text = "Bonjour \u{e9}t\u{e9}\n.\nFrom here\r\n".repeat(40);

        let message = write(&mail("Hello", &text));

        assert_eq!(
            decode_body(&message),
            text.replace("\r\n", "\n").replace('\n', "\r\n")
        );
        assert!(message.is_ascii());
        let bare = message.replace("\r\n", "");
        assert!(
            !bare.contains(['\r', '\n']),
            "no line ends otherwise than as a line ends"
        );
        for line in message.split("\r\n") {
            assert!(line.len() <= 78, "{line}");
            assert!(!line.starts_with('.'), "{line}");
        }
    }

    #[test]
    fn a_subject_beyond_short_ascii_is_written_in_encoded_words_of_whole_characters() {
        let decode = |written: &str| -> String {
            written
                .split("\r\n ")
                .map(|word| {
                    assert!(word.len() <= 75, "{word}");
                    let word = word
                        .strip_prefix("=?utf-8?B?")
                        .and_then(|rest| rest.strip_suffix("?="))
                        .expect("an encoded word");
                    String::from_utf8(STANDARD.decode(word).expect("base64"))
                        .expect("a word of whole characters")
                })
                .collect()
        };
        assert_eq!(write_subject("Your code").as_deref(), Ok("Your code"));
        assert_eq!(
            write_subject(&"a".repeat(69)).as_deref(),
            Ok("a".repeat(69).as_str())
        );
        for subject in [
            "Votre code \u{e0} usage unique".to_owned(),
            "\u{20ac}".repeat(60),
            "a".repeat(70),
            "=?utf-8?B?ZXZpbA==?=".to_owned(),
        ] {
            let written = write_subject(&subject).expect("a subject");
            assert!(written.is_ascii(), "{written}");
            assert_eq!(decode(&written), subject);
        }
    }

    #[test]
    fn a_subject_that_would_write_a_header_of_its_own_is_refused() {
        for subject in [
            "Code\r\nBcc: eve@example.org",
            "Code\nBcc: eve@example.org",
            "Code\rBcc: eve@example.org",
            "Code\r\n\r\nBody",
            "Code\0",
            "Code\u{85}",
            "\u{e9}\r\nBcc: eve@example.org",
        ] {
            assert_eq!(
                write_message(&address("no-reply@id.example.test"), &mail(subject, "Text")),
                Err(DeliveryFailure::Unwritable),
                "{subject:?}"
            );
        }
    }
}
