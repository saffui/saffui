//! The mail that carries a code, in each language of the catalog, of values
//! the verification flow supplies alone, and the language it is written in.

use serde_json::Value;
use time::{OffsetDateTime, UtcOffset};

use super::email::VerificationCode;
use crate::claims::store::MailLocales;
use crate::events::mail::{RenderedMail, render_mail};
use crate::ports::delivery::MailLanguage;
use crate::settings::PublicOrigin;

pub(super) fn render_verification(
    language: MailLanguage,
    origin: &PublicOrigin,
    code: &VerificationCode,
    asked_at: OffsetDateTime,
) -> RenderedMail {
    let code = code.as_str();
    let asked_at = asked_at.to_offset(UtcOffset::UTC);
    let day = asked_at.date();
    let time = asked_at.time();
    let date = format!(
        "{:04}-{:02}-{:02}",
        day.year(),
        u8::from(day.month()),
        day.day()
    );
    let hour = format!(
        "{:02}:{:02}:{:02} UTC",
        time.hour(),
        time.minute(),
        time.second()
    );
    let (subject, paragraphs) = match language {
        MailLanguage::En => (
            "Your verification code",
            [
                format!(
                    "Your code is {code}. It was asked for on {date} at {hour}, and expires ten minutes later at the latest."
                ),
                format!(
                    "It proves that this address belongs to an account at {origin}. Type it on the page where you asked for it, which takes the last code asked for there and no other, and never read it to anyone: nobody needs it but you."
                ),
                "If you did not ask for a code, you can ignore this message.".to_owned(),
            ],
        ),
        MailLanguage::Fr => (
            "Votre code de v\u{e9}rification",
            [
                format!(
                    "Votre code est {code}. Il a \u{e9}t\u{e9} demand\u{e9} le {date} \u{e0} {hour} et expire au plus tard dix minutes apr\u{e8}s."
                ),
                format!(
                    "Il confirme que cette adresse appartient \u{e0} un compte sur {origin}. Saisissez-le sur la page o\u{f9} vous l'avez demand\u{e9}. Seul le dernier code demand\u{e9} sur cette page est valable. Ne le communiquez \u{e0} personne : personne d'autre que vous n'en a besoin."
                ),
                "Si vous n'avez pas demand\u{e9} de code, vous pouvez ignorer ce message."
                    .to_owned(),
            ],
        ),
    };
    render_mail(language, subject, paragraphs)
}

/// The language a mail to a person is written in: hers when the catalog
/// has it, else the one the realm prefers, else English. A value the catalog
/// does not know is passed over, as one that is not written.
pub(super) fn choose_mail_language(locales: &MailLocales) -> MailLanguage {
    let person = locales.locale.as_ref().and_then(Value::as_str);
    let realm = locales.mail_locale.as_ref().and_then(Value::as_str);
    person
        .and_then(read_person_language)
        .or_else(|| realm.and_then(MailLanguage::read))
        .unwrap_or_default()
}

/// The language of the catalog a tag of BCP 47 names: its primary subtag,
/// with a script and a region at most.
fn read_person_language(tag: &str) -> Option<MailLanguage> {
    let mut parts = tag.split('-');
    let language = MailLanguage::read(&parts.next()?.to_ascii_lowercase())?;
    let mut region = parts.next();
    if region.is_some_and(|part| part.len() == 4 && part.bytes().all(|c| c.is_ascii_alphabetic())) {
        region = parts.next();
    }
    if region.is_some_and(|part| {
        !((part.len() == 2 && part.bytes().all(|c| c.is_ascii_alphabetic()))
            || (part.len() == 3 && part.bytes().all(|c| c.is_ascii_digit())))
    }) || parts.next().is_some()
    {
        return None;
    }
    Some(language)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{MailLanguage, MailLocales, choose_mail_language, read_person_language};

    #[test]
    fn language_uses_supported_primary_script_and_region() {
        for (tag, language) in [
            ("fr-CA", MailLanguage::Fr),
            ("FR-Latn-419", MailLanguage::Fr),
            ("en", MailLanguage::En),
            ("en-GB", MailLanguage::En),
        ] {
            assert_eq!(read_person_language(tag), Some(language), "{tag}");
        }
        for tag in [
            "de",
            "fr-",
            "en,fr",
            "fr-US-Latn",
            "fr-US-x-private",
            "en-\n",
            "fr-\u{c7}A",
            "",
        ] {
            assert_eq!(read_person_language(tag), None, "{tag:?}");
        }
    }

    #[test]
    fn a_mail_is_written_in_the_language_of_its_person_then_of_its_realm_then_in_english() {
        let choose = |locale: Option<Value>, mail_locale: Option<Value>| {
            choose_mail_language(&MailLocales {
                locale,
                mail_locale,
            })
        };
        let (fr, en) = (MailLanguage::Fr, MailLanguage::En);

        assert_eq!(
            choose(Some(json!("fr-CA")), Some(json!("en"))),
            fr,
            "the person first"
        );
        assert_eq!(
            choose(Some(json!("en-GB")), Some(json!("fr"))),
            en,
            "the person first"
        );
        assert_eq!(
            choose(Some(json!("de")), Some(json!("fr"))),
            fr,
            "no catalog for hers"
        );
        assert_eq!(
            choose(Some(json!(7)), Some(json!("fr"))),
            fr,
            "no tag of hers"
        );
        assert_eq!(choose(None, Some(json!("fr"))), fr, "nothing of hers");
        assert_eq!(
            choose(None, Some(json!("fr-CA"))),
            en,
            "the realm names a catalog"
        );
        assert_eq!(
            choose(None, Some(json!("es"))),
            en,
            "no catalog for the realm"
        );
        assert_eq!(choose(None, None), en, "nothing written");
    }
}
