//! The mails that carry a code or a link, and the one that says a password
//! was changed, in each language of the catalog, of values their flow supplies
//! alone, and the language they are written in.

use serde_json::Value;
use time::OffsetDateTime;

use super::email::VerificationCode;
use crate::claims::store::MailLocales;
use crate::events::mail::{RenderedMail, render_mail};
use crate::instant::write_day_and_hour;
use crate::ports::delivery::MailLanguage;
use crate::settings::PublicOrigin;

pub(super) fn render_verification(
    language: MailLanguage,
    origin: &PublicOrigin,
    code: &VerificationCode,
    asked_at: OffsetDateTime,
) -> RenderedMail {
    let code = code.as_str();
    let (date, hour) = write_day_and_hour(asked_at);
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

/// Renders the mail that carries the link `url`, in the language `locales`
/// choose. The link is written as text in both parts, never as an anchor.
pub(crate) fn render_sign_in_link(
    locales: &MailLocales,
    origin: &PublicOrigin,
    url: &str,
    asked_at: OffsetDateTime,
) -> RenderedMail {
    let language = choose_mail_language(locales);
    let (date, hour) = write_day_and_hour(asked_at);
    let (subject, paragraphs) = match language {
        MailLanguage::En => (
            "Your link to sign in",
            [
                format!(
                    "Someone asked on {date} at {hour} to sign in to {origin} with this address. Open this link in the browser where you asked: {url}"
                ),
                "It works once, for ten minutes at most, and only in that browser. Never paste it into another page or give it to anyone.".to_owned(),
                "If you did not ask to sign in, someone else typed your address. The link works only in their browser, and only if they can read this message too: do not forward it. If someone else may read your mail, tell your administrator.".to_owned(),
            ],
        ),
        MailLanguage::Fr => (
            "Votre lien de connexion",
            [
                format!(
                    "Quelqu'un a demand\u{e9} le {date} \u{e0} {hour} \u{e0} se connecter \u{e0} {origin} avec cette adresse. Ouvrez ce lien dans le navigateur o\u{f9} vous l'avez demand\u{e9} : {url}"
                ),
                "Il ne marche qu'une fois, dix minutes au plus, et seulement dans ce navigateur. Ne le collez jamais dans une autre page et ne le donnez \u{e0} personne.".to_owned(),
                "Si vous n'avez pas demand\u{e9} \u{e0} vous connecter, quelqu'un d'autre a saisi votre adresse. Le lien ne marche que dans son navigateur, et seulement s'il peut lire ce message aussi : ne le transf\u{e9}rez pas. Si quelqu'un d'autre peut lire votre courrier, pr\u{e9}venez votre administrateur.".to_owned(),
            ],
        ),
    };
    render_mail(language, subject, paragraphs)
}

/// Renders the mail that carries the link `url` to set a password, in the
/// language `locales` choose, as text in both parts.
pub(crate) fn render_password_reset(
    locales: &MailLocales,
    origin: &PublicOrigin,
    url: &str,
    asked_at: OffsetDateTime,
) -> RenderedMail {
    let language = choose_mail_language(locales);
    let (date, hour) = write_day_and_hour(asked_at);
    let (subject, paragraphs) = match language {
        MailLanguage::En => (
            "Set a new password",
            [
                format!(
                    "Someone asked on {date} at {hour} to set a new password on {origin} for this address. To set one, open: {url}"
                ),
                "It works for thirty minutes, until a new password is set. Give it to nobody: whoever opens it can set the password.".to_owned(),
                "If you did not ask for it, ignore this message: nothing has changed. If it keeps coming, tell your administrator.".to_owned(),
            ],
        ),
        MailLanguage::Fr => (
            "Choisir un nouveau mot de passe",
            [
                format!(
                    "Quelqu'un a demand\u{e9} le {date} \u{e0} {hour} un nouveau mot de passe sur {origin} pour cette adresse. Pour en choisir un, ouvrez : {url}"
                ),
                "Il marche trente minutes, jusqu'\u{e0} ce qu'un nouveau mot de passe soit choisi. Ne le donnez \u{e0} personne : qui l'ouvre peut choisir le mot de passe.".to_owned(),
                "Si vous ne l'avez pas demand\u{e9}, ignorez ce message : rien n'a chang\u{e9}. S'il revient souvent, pr\u{e9}venez votre administrateur.".to_owned(),
            ],
        ),
    };
    render_mail(language, subject, paragraphs)
}

/// Renders the mail that tells a person their password was changed at
/// `changed_at`, in the language `locales` choose.
pub(crate) fn render_password_replaced(
    locales: &MailLocales,
    origin: &PublicOrigin,
    changed_at: OffsetDateTime,
) -> RenderedMail {
    let language = choose_mail_language(locales);
    let (date, hour) = write_day_and_hour(changed_at);
    let host = origin.authority();
    let (subject, paragraphs) = match language {
        MailLanguage::En => (
            "Your password was changed",
            [
                format!(
                    "The password of your account on {host} was changed on {date} at {hour}, from a link sent to this address."
                ),
                "No session opened before works any more. Sign in again with the new password.".to_owned(),
                "If it was not you, someone else can read your mail: change the password of your mailbox first, then tell your administrator.".to_owned(),
            ],
        ),
        MailLanguage::Fr => (
            "Votre mot de passe a \u{e9}t\u{e9} chang\u{e9}",
            [
                format!(
                    "Le mot de passe de votre compte sur {host} a \u{e9}t\u{e9} chang\u{e9} le {date} \u{e0} {hour}, depuis un lien envoy\u{e9} \u{e0} cette adresse."
                ),
                "Aucune session ouverte avant ne marche plus. Reconnectez-vous avec le nouveau mot de passe.".to_owned(),
                "Si ce n'\u{e9}tait pas vous, quelqu'un d'autre peut lire votre courrier : changez d'abord le mot de passe de votre bo\u{ee}te, puis pr\u{e9}venez votre administrateur.".to_owned(),
            ],
        ),
    };
    render_mail(language, subject, paragraphs)
}

/// Renders the mail that tells a person an administrator set another password
/// for them at `changed_at`, in the language `locales` choose.
pub(super) fn render_password_given(
    locales: &MailLocales,
    origin: &PublicOrigin,
    changed_at: OffsetDateTime,
) -> RenderedMail {
    let language = choose_mail_language(locales);
    let (date, hour) = write_day_and_hour(changed_at);
    let host = origin.authority();
    let (subject, paragraphs) = match language {
        MailLanguage::En => (
            "Your password was changed",
            [
                format!(
                    "An administrator set a new password for your account on {host} on {date} at {hour}."
                ),
                "No session opened before works any more. The administrator gives you the new password in another way than by mail.".to_owned(),
                "If you did not expect this, tell your administrator.".to_owned(),
            ],
        ),
        MailLanguage::Fr => (
            "Votre mot de passe a \u{e9}t\u{e9} chang\u{e9}",
            [
                format!(
                    "Un administrateur a choisi un nouveau mot de passe pour votre compte sur {host} le {date} \u{e0} {hour}."
                ),
                "Aucune session ouverte avant ne marche plus. L'administrateur vous donne le nouveau mot de passe autrement que par courrier.".to_owned(),
                "Si vous ne vous y attendiez pas, pr\u{e9}venez votre administrateur.".to_owned(),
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
