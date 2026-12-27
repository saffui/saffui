//! A mail with markup, from its rendering to the document it is sealed as.
//! Markup is written by the compiled layout alone, every value it takes
//! through one escaper, or read back from a document of the outbox: no other
//! code of the crate makes any.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::ports::delivery::{MailAddress, MailBody, MailLanguage};

const MAIL_SUBJECT_BYTES: usize = 160;
const MAIL_TEXT_BYTES: usize = 2048;
const MAIL_HTML_BYTES: usize = 4096;
/// A document with markup, as it is written in the outbox and read back.
const MAIL_DOCUMENT_BYTES: usize = 12 * 1024;

/// The markup of a mail, as the compiled layout wrote it. Wiped when it goes:
/// it may carry a link that signs somebody in.
#[derive(Clone)]
pub struct MailHtml(Zeroizing<String>);

impl MailHtml {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A mail rendered in one language: its text, and the same as markup.
pub(crate) struct RenderedMail {
    subject: &'static str,
    text: Zeroizing<String>,
    html: MailHtml,
    language: MailLanguage,
}

struct Escaped(Zeroizing<String>);

impl Escaped {
    fn text(value: &str) -> Self {
        let mut written = Zeroizing::new(String::with_capacity(value.len()));
        for character in value.chars() {
            match character {
                '&' => written.push_str("&amp;"),
                '<' => written.push_str("&lt;"),
                '>' => written.push_str("&gt;"),
                '"' => written.push_str("&quot;"),
                '\'' => written.push_str("&#39;"),
                _ => written.push(character),
            }
        }
        Self(written)
    }
}

/// Fills the slots of the compiled layout. A value is never read as layout.
fn render_mail_layout(
    language: MailLanguage,
    title: &Escaped,
    paragraphs: &[Escaped; 3],
) -> MailHtml {
    let mut pieces = include_str!("mail-layout.html").split("{{");
    let mut html = Zeroizing::new(pieces.next().unwrap_or_default().to_owned());
    for piece in pieces {
        let Some((slot, rest)) = piece.split_once("}}") else {
            unreachable!("every slot of the compiled layout ends");
        };
        let value = match slot {
            "language" => language.tag(),
            "title" => &title.0,
            "first" => &paragraphs[0].0,
            "second" => &paragraphs[1].0,
            "third" => &paragraphs[2].0,
            _ => unreachable!("every slot of the compiled layout is known"),
        };
        html.push_str(value);
        html.push_str(rest);
    }
    MailHtml(html)
}

/// Renders a mail of three paragraphs, as text and as markup.
pub(crate) fn render_mail(
    language: MailLanguage,
    subject: &'static str,
    paragraphs: [String; 3],
) -> RenderedMail {
    let mut text = Zeroizing::new(paragraphs.join("\n\n"));
    text.push('\n');
    let html = render_mail_layout(
        language,
        &Escaped::text(subject),
        &paragraphs.map(|paragraph| Escaped::text(&Zeroizing::new(paragraph))),
    );
    RenderedMail {
        subject,
        text,
        html,
        language,
    }
}

#[cfg(feature = "testkit")]
impl RenderedMail {
    /// Its subject, and the body a relay reads of it.
    pub(crate) fn into_parts(self) -> (&'static str, MailBody) {
        let body = MailBody::Alternative {
            text: self.text.to_string(),
            html: self.html,
            language: self.language,
        };
        (self.subject, body)
    }
}

fn holds_mail_bounds(subject: &str, text: &str, html: &str) -> bool {
    !subject.is_empty()
        && subject.len() <= MAIL_SUBJECT_BYTES
        && !subject.chars().any(char::is_control)
        && !text.is_empty()
        && text.len() <= MAIL_TEXT_BYTES
        && !html.is_empty()
        && html.len() <= MAIL_HTML_BYTES
        && [text, html].iter().all(|body| {
            body.chars()
                .all(|character| !character.is_control() || character == '\n')
        })
}

#[derive(Serialize)]
struct WrittenMail<'a> {
    to: &'a str,
    subject: &'a str,
    text: &'a str,
    html: &'a str,
    language: MailLanguage,
}

/// The document a rendered mail is sealed as. None for one out of bounds:
/// what rendered it is wrong.
pub(super) fn write_rendered_mail(to: &MailAddress, mail: &RenderedMail) -> Option<Vec<u8>> {
    if !holds_mail_bounds(mail.subject, &mail.text, mail.html.as_str()) {
        return None;
    }
    let written = serde_json::to_vec(&WrittenMail {
        to: to.as_str(),
        subject: mail.subject,
        text: &mail.text,
        html: mail.html.as_str(),
        language: mail.language,
    })
    .ok()?;
    (written.len() <= MAIL_DOCUMENT_BYTES).then_some(written)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadMail {
    to: String,
    subject: String,
    text: String,
    #[serde(default, deserialize_with = "read_present")]
    html: Option<String>,
    #[serde(default, deserialize_with = "read_present")]
    language: Option<MailLanguage>,
}

fn read_present<'de, D, T>(reader: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(reader).map(Some)
}

/// Reads a document of the outbox: the text alone, as an older version wrote
/// it, or the text and its markup within the bounds they were written in.
/// None for any other: the address, the subject and the body.
pub(super) fn read_mail(opened: &[u8]) -> Option<(String, String, MailBody)> {
    let read: ReadMail = serde_json::from_slice(opened).ok()?;
    let body = match (read.html, read.language) {
        (None, None) => MailBody::Text(read.text),
        (Some(html), Some(language))
            if opened.len() <= MAIL_DOCUMENT_BYTES
                && holds_mail_bounds(&read.subject, &read.text, &html) =>
        {
            MailBody::Alternative {
                text: read.text,
                html: MailHtml(html.into()),
                language,
            }
        }
        _ => return None,
    };
    Some((read.to, read.subject, body))
}

#[cfg(test)]
mod tests {
    use super::{
        Escaped, MAIL_DOCUMENT_BYTES, MailAddress, MailBody, MailHtml, MailLanguage, RenderedMail,
        read_mail, render_mail, render_mail_layout, write_rendered_mail,
    };
    use crate::testkit::delivery::find_unlisted_markup;

    fn address() -> MailAddress {
        MailAddress::parse("ada@example.org").expect("an address")
    }

    /// A mail as no layout renders it, to try the bounds of its document.
    fn shape(subject: &'static str, text: &str, html: &str) -> RenderedMail {
        RenderedMail {
            subject,
            text: text.to_owned().into(),
            html: MailHtml(html.to_owned().into()),
            language: MailLanguage::Fr,
        }
    }

    fn read_body(document: &str) -> Option<MailBody> {
        read_mail(document.as_bytes()).map(|(_, _, body)| body)
    }

    #[test]
    fn every_value_is_escaped_and_never_read_as_layout() {
        let value = "<&>\"'{{language}}";
        let html = render_mail_layout(
            MailLanguage::Fr,
            &Escaped::text(value),
            &[
                Escaped::text(value),
                Escaped::text(value),
                Escaped::text(value),
            ],
        );
        assert_eq!(
            html.as_str()
                .matches("&lt;&amp;&gt;&quot;&#39;{{language}}")
                .count(),
            5,
            "the title twice and three paragraphs, escaped"
        );
        assert!(html.as_str().contains("<html lang=\"fr\">"), "its language");
        assert_eq!(find_unlisted_markup(html.as_str()), None);
    }

    #[test]
    fn markup_the_layout_does_not_write_is_unlisted() {
        for markup in [
            "<p style=\"color:red\">Code</p>",
            "<img src=\"https://x.example/a.png\">",
            "<body background=\"https://x.example/a.png\">",
            "<img srcset=\"https://x.example/a.png 2x\">",
            "Code > 1",
            "<p",
        ] {
            assert!(find_unlisted_markup(markup).is_some(), "{markup}");
        }
    }

    #[test]
    fn a_rendered_mail_is_its_paragraphs_as_text_and_as_markup_of_the_layout() {
        let paragraphs = ["One <a>".to_owned(), "Two".to_owned(), "Three".to_owned()];
        let mail = render_mail(MailLanguage::En, "A <b>subject</b>", paragraphs);

        assert_eq!(*mail.text, "One <a>\n\nTwo\n\nThree\n");
        assert!(mail.html.as_str().contains("<p>One &lt;a&gt;</p>"));
        let title = "<title>A &lt;b&gt;subject&lt;/b&gt;</title>";
        assert!(mail.html.as_str().contains(title), "the subject, escaped");
        assert_eq!(find_unlisted_markup(mail.html.as_str()), None);
    }

    #[test]
    fn a_document_is_written_only_within_each_bound_of_a_mail() {
        let written = |mail: &RenderedMail| write_rendered_mail(&address(), mail).is_some();
        let long_subject: &'static str = "S".repeat(160).leak();
        let longer_subject: &'static str = "S".repeat(161).leak();

        assert!(written(&shape("Code", "Code", "<p>Code</p>")), "a mail");
        assert!(
            written(&shape(long_subject, "a\nb", "<p>\n</p>")),
            "160 bytes of subject, lines"
        );
        assert!(
            written(&shape("Code", &"t".repeat(2048), &"h".repeat(4096))),
            "full bodies"
        );
        for (case, mail) in [
            ("no subject", shape("", "Code", "<p>Code</p>")),
            (
                "161 bytes of subject",
                shape(longer_subject, "Code", "<p>Code</p>"),
            ),
            (
                "a line in the subject",
                shape("Code\nBcc: x", "Code", "<p>Code</p>"),
            ),
            (
                "a control in the subject",
                shape("Code\u{7f}", "Code", "<p>Code</p>"),
            ),
            ("no text", shape("Code", "", "<p>Code</p>")),
            (
                "2049 bytes of text",
                shape("Code", &"t".repeat(2049), "<p>Code</p>"),
            ),
            (
                "a return in the text",
                shape("Code", "Code\r\n", "<p>Code</p>"),
            ),
            ("no markup", shape("Code", "Code", "")),
            (
                "4097 bytes of markup",
                shape("Code", "Code", &"h".repeat(4097)),
            ),
            (
                "a return in the markup",
                shape("Code", "Code", "<p>Code</p>\r"),
            ),
        ] {
            assert!(!written(&mail), "{case}");
        }
    }

    #[test]
    fn a_document_is_written_up_to_twelve_kibibytes_as_its_values_are_escaped() {
        let at_most: &'static str = "S".repeat(159).leak();
        let one_more: &'static str = "S".repeat(160).leak();
        let (text, html) = ("\n".repeat(1932), "\\".repeat(4096));

        let document = write_rendered_mail(&address(), &shape(at_most, &text, &html));

        assert_eq!(
            document.map(|written| written.len()),
            Some(MAIL_DOCUMENT_BYTES),
            "twelve kibibytes, once escaped"
        );
        let refused = write_rendered_mail(&address(), &shape(one_more, &text, &html));
        assert!(refused.is_none(), "a byte more than the outbox reads back");
    }

    #[test]
    fn a_document_is_read_as_text_alone_or_as_text_and_markup_and_as_nothing_else() {
        let old = r#"{"to":"a@example.org","subject":"Code","text":"Your code"}"#;
        assert!(
            matches!(read_body(old), Some(MailBody::Text(text)) if text == "Your code"),
            "an older document"
        );
        let new = r#"{"to":"a@example.org","subject":"Code","text":"Code","html":"<p>Code</p>","language":"en"}"#;
        assert!(
            matches!(read_body(new), Some(MailBody::Alternative { .. })),
            "a document with markup"
        );
        assert!(
            serde_json::from_str::<crate::events::MailContent>(new).is_err(),
            "an older relay gives a document with markup back"
        );
        for (case, document) in [
            (
                "markup alone",
                r#"{"to":"a@example.org","subject":"Code","text":"Code","html":"<p>Code</p>"}"#,
            ),
            (
                "a language alone",
                r#"{"to":"a@example.org","subject":"Code","text":"Code","language":"fr"}"#,
            ),
            (
                "nulls",
                r#"{"to":"a@example.org","subject":"Code","text":"Code","html":null,"language":null}"#,
            ),
            (
                "a member of no version",
                r#"{"to":"a@example.org","subject":"Code","text":"Code","extra":true}"#,
            ),
            (
                "a language of no catalog",
                r#"{"to":"a@example.org","subject":"Code","text":"Code","html":"<p>Code</p>","language":"de"}"#,
            ),
            (
                "a line in the subject",
                r#"{"to":"a@example.org","subject":"Code\nBcc: x","text":"Code","html":"<p>Code</p>","language":"fr"}"#,
            ),
            (
                "no markup",
                r#"{"to":"a@example.org","subject":"Code","text":"Code","html":"","language":"fr"}"#,
            ),
            (
                "a return in the markup",
                r#"{"to":"a@example.org","subject":"Code","text":"Code","html":"<p>\r</p>","language":"fr"}"#,
            ),
        ] {
            assert!(read_body(document).is_none(), "{case}");
        }
    }

    #[test]
    fn a_document_with_markup_is_read_up_to_twelve_kibibytes_and_one_of_text_past_them() {
        let pad = |document: &str, length: usize| {
            let (head, tail) = document.split_at(1);
            format!("{head}{}{tail}", " ".repeat(length - document.len()))
        };
        let new = r#"{"to":"a@example.org","subject":"Code","text":"Code","html":"<p>Code</p>","language":"en"}"#;
        let old = r#"{"to":"a@example.org","subject":"Code","text":"Code"}"#;

        let at_most = pad(new, MAIL_DOCUMENT_BYTES);
        assert!(read_body(&at_most).is_some(), "twelve kibibytes");
        let one_more = pad(new, MAIL_DOCUMENT_BYTES + 1);
        assert!(read_body(&one_more).is_none(), "a byte more");
        let older = pad(old, MAIL_DOCUMENT_BYTES + 1);
        assert!(
            read_body(&older).is_some(),
            "an older document has the bound of its row"
        );
    }
}
