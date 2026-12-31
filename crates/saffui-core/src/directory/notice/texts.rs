//! What the notices say, in each language of the catalog: one table, and what
//! its rows share.

use time::OffsetDateTime;

use super::Change;
use crate::directory::mail::choose_mail_language;
use crate::directory::store::PersonToTell;
use crate::events::mail::{RenderedMail, render_mail};
use crate::instant::write_day_and_hour;
use crate::login::reset::RESET_LABEL;
use crate::ports::delivery::MailLanguage;
use crate::settings::PublicOrigin;

/// What a notice says of one change, empty where it says nothing.
struct Text {
    subject: &'static str,
    happened: &'static str,
    means: &'static str,
    /// What the person may do again, once their account is open.
    again: &'static str,
    /// What the steps open with, and the last of them.
    opening: &'static str,
    last: &'static str,
}

/// What the notices of a language share.
struct Shared {
    steps: &'static str,
    /// In place of the steps, for an account that is closed.
    blocked: &'static str,
    /// Of recovery codes that went with the last factor.
    codes_gone: &'static str,
}

/// Renders the mail that tells of `change`, made at `made_at`, in the language
/// the locales of the person choose. An account that is closed is told no step
/// it could not follow.
pub(super) fn render_notice(
    person: &PersonToTell,
    origin: &PublicOrigin,
    change: Change,
    made_at: OffsetDateTime,
) -> RenderedMail {
    let language = choose_mail_language(&person.locales);
    let (text, shared) = (find_text(change, language), find_shared_text(language));
    let (date, hour) = write_day_and_hour(made_at);
    // No value of a slot holds a brace.
    let fill = |sentences: &[&str]| {
        let said: Vec<&str> = sentences
            .iter()
            .copied()
            .filter(|said| !said.is_empty())
            .collect();
        [
            ("{last}", text.last),
            ("{label}", RESET_LABEL),
            ("{realm}", &person.realm),
            ("{host}", origin.authority()),
            ("{date}", &date),
            ("{hour}", &hour),
        ]
        .iter()
        .fold(said.join(" "), |filled, (slot, value)| {
            filled.replace(slot, value)
        })
    };
    let codes_gone = change.voided_codes().then_some(shared.codes_gone);
    let (again, steps) = if change.is_made_by_an_administrator() && !person.enabled {
        ("", [shared.blocked, ""])
    } else {
        (text.again, [text.opening, shared.steps])
    };
    let means = [text.means, codes_gone.unwrap_or_default(), again];
    render_mail(
        language,
        text.subject,
        [fill(&[text.happened]), fill(&means), fill(&steps)],
    )
}

const fn find_shared_text(language: MailLanguage) -> Shared {
    match language {
        MailLanguage::En => Shared {
            steps: "First, change the password of this mailbox and sign it out everywhere else. Next, change your {realm} password: on its sign-in page, ask for a link with \"{label}\", then open it. Last, {last} If a step fails, or if nothing comes, ask your administrator to block your account. Never give a password or a code to anyone.",
            blocked: "Your account is blocked: nobody can sign in to it. Only your administrator can open it again, once they are sure that you are the one asking. Meanwhile, change the password of this mailbox and sign it out everywhere else. Never give a password or a code to anyone.",
            codes_gone: "Your recovery codes no longer work either.",
        },
        MailLanguage::Fr => Shared {
            steps: "D'abord, changez le mot de passe de cette bo\u{ee}te mail et d\u{e9}connectez-la partout ailleurs. Ensuite, changez votre mot de passe {realm} : sur la page de connexion, demandez un lien avec \"{label}\", puis ouvrez-le. Enfin, {last} Si une \u{e9}tape \u{e9}choue, ou si rien n'arrive, demandez-lui de bloquer votre compte. Ne donnez ni mot de passe ni code \u{e0} personne.",
            blocked: "Votre compte est bloqu\u{e9} : personne ne peut s'y connecter. Seul votre administrateur peut le rouvrir, apr\u{e8}s s'\u{ea}tre assur\u{e9} que c'est bien vous qui le demandez. En attendant, changez le mot de passe de cette bo\u{ee}te mail et d\u{e9}connectez-la partout ailleurs. Ne donnez ni mot de passe ni code \u{e0} personne.",
            codes_gone: "Vos codes de secours ne marchent plus non plus.",
        },
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one table, whose languages are read side by side"
)]
const fn find_text(change: Change, language: MailLanguage) -> Text {
    match (change, language) {
        (Change::ApplicationAdded, MailLanguage::En) => Text {
            subject: "An authenticator application was added to your account",
            happened: "An authenticator application was added to your account at {realm} ({host}) on {date} at {hour}.",
            means: "A code of this application may now be asked of you after your password. If it was you, there is nothing to do.",
            again: "",
            opening: "If it was not you, someone else has your password.",
            last: "ask your administrator to take this application away.",
        },
        (Change::ApplicationAdded, MailLanguage::Fr) => Text {
            subject: "Une application d'authentification a \u{e9}t\u{e9} ajout\u{e9}e \u{e0} votre compte",
            happened: "Une application d'authentification a \u{e9}t\u{e9} ajout\u{e9}e \u{e0} votre compte chez {realm} ({host}) le {date} \u{e0} {hour}.",
            means: "Un code de cette application peut maintenant vous \u{ea}tre demand\u{e9} apr\u{e8}s votre mot de passe. Si c'\u{e9}tait vous, il n'y a rien \u{e0} faire.",
            again: "",
            opening: "Si ce n'\u{e9}tait pas vous, quelqu'un d'autre a votre mot de passe.",
            last: "demandez \u{e0} votre administrateur de retirer cette application.",
        },
        (Change::KeyAdded, MailLanguage::En) => Text {
            subject: "A security key was added to your account",
            happened: "A security key was added to your account at {realm} ({host}) on {date} at {hour}.",
            means: "This key may now be asked of you after your password. If it was you, there is nothing to do.",
            again: "",
            opening: "If it was not you, someone else has your password.",
            last: "ask your administrator to take your security keys away.",
        },
        (Change::KeyAdded, MailLanguage::Fr) => Text {
            subject: "Une cl\u{e9} de s\u{e9}curit\u{e9} a \u{e9}t\u{e9} ajout\u{e9}e \u{e0} votre compte",
            happened: "Une cl\u{e9} de s\u{e9}curit\u{e9} a \u{e9}t\u{e9} ajout\u{e9}e \u{e0} votre compte chez {realm} ({host}) le {date} \u{e0} {hour}.",
            means: "Cette cl\u{e9} peut maintenant vous \u{ea}tre demand\u{e9}e apr\u{e8}s votre mot de passe. Si c'\u{e9}tait vous, il n'y a rien \u{e0} faire.",
            again: "",
            opening: "Si ce n'\u{e9}tait pas vous, quelqu'un d'autre a votre mot de passe.",
            last: "demandez \u{e0} votre administrateur de retirer vos cl\u{e9}s de s\u{e9}curit\u{e9}.",
        },
        (Change::CodesDrawn, MailLanguage::En) => Text {
            subject: "You have new recovery codes",
            happened: "New recovery codes were made for your account at {realm} ({host}) on {date} at {hour}.",
            means: "The codes made before no longer work. If it was you, there is nothing to do.",
            again: "",
            opening: "If it was not you, someone else has your password.",
            last: "ask your administrator to void these codes.",
        },
        (Change::CodesDrawn, MailLanguage::Fr) => Text {
            subject: "Vous avez de nouveaux codes de secours",
            happened: "De nouveaux codes de secours ont \u{e9}t\u{e9} cr\u{e9}\u{e9}s pour votre compte chez {realm} ({host}) le {date} \u{e0} {hour}.",
            means: "Les codes d'avant ne marchent plus. Si c'\u{e9}tait vous, il n'y a rien \u{e0} faire.",
            again: "",
            opening: "Si ce n'\u{e9}tait pas vous, quelqu'un d'autre a votre mot de passe.",
            last: "demandez \u{e0} votre administrateur d'annuler ces codes.",
        },
        (Change::CodeSpent, MailLanguage::En) => Text {
            subject: "A recovery code was used to sign in to your account",
            happened: "Someone signed in to your account at {realm} ({host}) on {date} at {hour}, with your password and one of your recovery codes.",
            means: "This code no longer works. If it was you, there is nothing to do.",
            again: "",
            opening: "If it was not you, someone else is in your account.",
            last: "ask your administrator to void your recovery codes.",
        },
        (Change::CodeSpent, MailLanguage::Fr) => Text {
            subject: "Un code de secours a servi \u{e0} ouvrir votre compte",
            happened: "Quelqu'un s'est connect\u{e9} \u{e0} votre compte chez {realm} ({host}) le {date} \u{e0} {hour}, avec votre mot de passe et un de vos codes de secours.",
            means: "Ce code ne marche plus. Si c'\u{e9}tait vous, il n'y a rien \u{e0} faire.",
            again: "",
            opening: "Si ce n'\u{e9}tait pas vous, quelqu'un d'autre est dans votre compte.",
            last: "demandez \u{e0} votre administrateur d'annuler vos codes de secours.",
        },
        (Change::CodesSuspended, MailLanguage::En) => Text {
            subject: "The codes of your account no longer work",
            happened: "Too many wrong codes were typed after the password of your account at {realm} ({host}). Since {date} at {hour}, the codes of your application and your recovery codes are no longer accepted.",
            means: "A security key still works. If you typed all these wrong codes, ask your administrator to accept your codes again.",
            again: "",
            opening: "If it was not you, someone else has your password.",
            last: "ask your administrator to accept your codes again.",
        },
        (Change::CodesSuspended, MailLanguage::Fr) => Text {
            subject: "Les codes de votre compte ne marchent plus",
            happened: "Trop de codes faux ont \u{e9}t\u{e9} saisis apr\u{e8}s le mot de passe de votre compte chez {realm} ({host}). Depuis le {date} \u{e0} {hour}, les codes de votre application et vos codes de secours ne sont plus accept\u{e9}s.",
            means: "Une cl\u{e9} de s\u{e9}curit\u{e9} marche toujours. Si vous avez saisi tous ces codes faux, demandez \u{e0} votre administrateur d'accepter de nouveau vos codes.",
            again: "",
            opening: "Si ce n'\u{e9}tait pas vous, quelqu'un d'autre a votre mot de passe.",
            last: "demandez \u{e0} votre administrateur d'accepter de nouveau vos codes.",
        },
        (Change::KeyCopySuspected, MailLanguage::En) => Text {
            subject: "A security key of your account may have been copied",
            happened: "A security key of your account at {realm} ({host}) answered as a copy would on {date} at {hour}. This sign-in was refused.",
            means: "Even if it was you, someone may have signed in before you with a copy. A damaged key can also cause this. In every case, do the following.",
            again: "",
            opening: "",
            last: "ask your administrator to take your security keys away. Then add a new key yourself, not the old one.",
        },
        (Change::KeyCopySuspected, MailLanguage::Fr) => Text {
            subject: "Une cl\u{e9} de s\u{e9}curit\u{e9} de votre compte a peut-\u{ea}tre \u{e9}t\u{e9} copi\u{e9}e",
            happened: "Une cl\u{e9} de s\u{e9}curit\u{e9} de votre compte chez {realm} ({host}) a r\u{e9}pondu comme une copie le {date} \u{e0} {hour}. Cette connexion a \u{e9}t\u{e9} refus\u{e9}e.",
            means: "M\u{ea}me si c'\u{e9}tait vous, quelqu'un a pu se connecter avant vous avec une copie. Une cl\u{e9} ab\u{ee}m\u{e9}e peut aussi en \u{ea}tre la cause. Dans tous les cas, faites ce qui suit.",
            again: "",
            opening: "",
            last: "demandez \u{e0} votre administrateur de retirer vos cl\u{e9}s de s\u{e9}curit\u{e9}, puis ajoutez vous-m\u{ea}me une cl\u{e9} neuve, pas l'ancienne.",
        },
        (Change::ApplicationRemoved { .. }, MailLanguage::En) => Text {
            subject: "Your authenticator application was removed",
            happened: "An administrator removed the authenticator application of your account at {realm} ({host}) on {date} at {hour}.",
            means: "Your application's codes no longer work, and the devices signed in with them are signed out.",
            again: "Set up another application, or a security key, as soon as you can.",
            opening: "If you did not ask for this, someone may have asked in your name.",
            last: "tell your administrator.",
        },
        (Change::ApplicationRemoved { .. }, MailLanguage::Fr) => Text {
            subject: "Votre application d'authentification a \u{e9}t\u{e9} retir\u{e9}e",
            happened: "Un administrateur a retir\u{e9} l'application d'authentification de votre compte chez {realm} ({host}) le {date} \u{e0} {hour}.",
            means: "Les codes de cette application ne marchent plus, et les appareils connect\u{e9}s avec eux sont d\u{e9}connect\u{e9}s.",
            again: "Ajoutez une autre application, ou une cl\u{e9} de s\u{e9}curit\u{e9}, d\u{e8}s que vous pouvez.",
            opening: "Si vous ne l'avez pas demand\u{e9}, quelqu'un l'a peut-\u{ea}tre fait en votre nom.",
            last: "pr\u{e9}venez votre administrateur.",
        },
        (Change::KeysRemoved { .. }, MailLanguage::En) => Text {
            subject: "Your security keys were removed",
            happened: "An administrator removed the security keys of your account at {realm} ({host}) on {date} at {hour}.",
            means: "They no longer work, and the devices signed in with them are signed out.",
            again: "Set up another key, or an authenticator application if you have none, as soon as you can.",
            opening: "If you did not ask for this, someone may have asked in your name.",
            last: "tell your administrator.",
        },
        (Change::KeysRemoved { .. }, MailLanguage::Fr) => Text {
            subject: "Vos cl\u{e9}s de s\u{e9}curit\u{e9} ont \u{e9}t\u{e9} retir\u{e9}es",
            happened: "Un administrateur a retir\u{e9} les cl\u{e9}s de s\u{e9}curit\u{e9} de votre compte chez {realm} ({host}) le {date} \u{e0} {hour}.",
            means: "Elles ne marchent plus, et les appareils connect\u{e9}s avec elles sont d\u{e9}connect\u{e9}s.",
            again: "Ajoutez une autre cl\u{e9}, ou une application d'authentification si vous n'en avez pas, d\u{e8}s que vous pouvez.",
            opening: "Si vous ne l'avez pas demand\u{e9}, quelqu'un l'a peut-\u{ea}tre fait en votre nom.",
            last: "pr\u{e9}venez votre administrateur.",
        },
        (Change::CodesVoided, MailLanguage::En) => Text {
            subject: "Your recovery codes were voided",
            happened: "An administrator voided the recovery codes of your account at {realm} ({host}) on {date} at {hour}.",
            means: "They no longer work, and the devices signed in with them are signed out.",
            again: "You can make new ones once you have signed in.",
            opening: "If you did not ask for this, someone may have asked in your name.",
            last: "tell your administrator.",
        },
        (Change::CodesVoided, MailLanguage::Fr) => Text {
            subject: "Vos codes de secours ont \u{e9}t\u{e9} annul\u{e9}s",
            happened: "Un administrateur a annul\u{e9} les codes de secours de votre compte chez {realm} ({host}) le {date} \u{e0} {hour}.",
            means: "Ils ne marchent plus, et les appareils connect\u{e9}s avec eux sont d\u{e9}connect\u{e9}s.",
            again: "Vous pourrez en cr\u{e9}er de nouveaux \u{e0} votre prochaine connexion.",
            opening: "Si vous ne l'avez pas demand\u{e9}, quelqu'un l'a peut-\u{ea}tre fait en votre nom.",
            last: "pr\u{e9}venez votre administrateur.",
        },
    }
}
