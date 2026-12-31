//! Proving an address: a code is sent to it, and the person signed in types
//! it back in the session that asked for it. Proven, the address is said
//! verified in what the realm issues.

use serde_json::json;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::Person;
use super::mail::{choose_mail_language, render_verification};
use crate::app::App;
use crate::audit::EventKind;
use crate::audit::append::record_event;
use crate::error::{ErrorCode, Failure};
use crate::events::MailPurpose;
use crate::events::outbox::enqueue_rendered_mail;
use crate::login::session::{SessionTicket, find_answering_session};
use crate::login::throttle::{RealmEmailCodes, admit_email_code, admit_realm_email_code};
use crate::ports::delivery::MailAddress;
use crate::ports::storage::UnitOfWork;
use crate::settings::MailService;
use crate::tenancy::RealmScope;
use crate::tenancy::resolve::resolve_realm;

/// How long a code proves an address, at most: never past its session.
pub const EMAIL_CODE_LIFETIME: Duration = Duration::minutes(10);
/// How long a session waits before another code is sent at its ask.
pub const EMAIL_CODE_WAIT: Duration = Duration::minutes(1);
/// How many codes are judged against one that was sent.
pub const MAX_EMAIL_CODE_ATTEMPTS: u32 = 5;

/// A code that was sent, and the address it was sent to: both by a digest
/// under a key the database does not hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmailChallenge {
    /// The session that asked for it, the only one it is confirmed in.
    pub session: Uuid,
    pub person: Uuid,
    pub address_digest: Vec<u8>,
    pub code_digest: Vec<u8>,
    pub sent_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

/// What a code is judged against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmailProof {
    pub address_digest: Vec<u8>,
    pub code_digest: Vec<u8>,
    /// How many codes were judged against it, this one included.
    pub attempts: u32,
}

/// Where a person stands with their address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EmailState {
    Missing,
    Verified {
        address: String,
    },
    /// A code can be sent to it.
    Unverified {
        address: String,
    },
    /// No code can: this deployment sends no mail.
    Unavailable,
    /// No code can: mail is sent to no address written as this one.
    Unsupported,
}

/// What a digest is of. All are made under one key: each starts with a byte
/// of its own, so that no two agree, whatever they are made from.
#[derive(Clone, Copy)]
pub(crate) enum Digested {
    Address = 1,
    Code = 2,
    SignInLink = 3,
}

/// Digests `written`, bound to each of `owners` in turn.
pub(crate) fn digest_proof(
    app: &App,
    scope: RealmScope,
    digested: Digested,
    owners: &[Uuid],
    written: &str,
) -> Result<Vec<u8>, Failure> {
    let length = 1 + 16 * owners.len() + written.len();
    let mut message = Zeroizing::new(Vec::with_capacity(length));
    message.push(digested as u8);
    for owner in owners {
        message.extend_from_slice(owner.as_bytes());
    }
    message.extend_from_slice(written.as_bytes());
    app.sealer
        .digest_email_proof(scope.tenant().as_uuid(), scope.realm().as_uuid(), &message)
        .map_err(|_| Failure::with_detail(ErrorCode::CryptoUnavailable, "a code has no digest"))
}

/// The digest of the address of `person`.
pub(crate) fn digest_address(
    app: &App,
    scope: RealmScope,
    person: Uuid,
    address: &str,
) -> Result<Vec<u8>, Failure> {
    digest_proof(app, scope, Digested::Address, &[person], address)
}

/// The digest of a code sent to `person` at the ask of `session`: the same
/// code typed in another session has another.
fn digest_code(
    app: &App,
    scope: RealmScope,
    person: Uuid,
    session: Uuid,
    code: &str,
) -> Result<Vec<u8>, Failure> {
    digest_proof(app, scope, Digested::Code, &[person, session], code)
}

/// A code drawn to be sent: eight digits, and nothing else.
pub(super) struct VerificationCode(String);

impl VerificationCode {
    pub(super) fn as_str(&self) -> &str {
        &self.0
    }
}

/// Eight digits, each code as likely as the others.
fn draw_code(app: &App) -> Result<VerificationCode, Failure> {
    const CODES: u32 = 100_000_000;
    // The draws past the last whole range of codes are drawn again: kept,
    // they would make the first codes likelier.
    const WHOLE_RANGES: u32 = u32::MAX / CODES * CODES;
    loop {
        let mut drawn = [0_u8; 4];
        app.random
            .fill(&mut drawn)
            .map_err(|_| Failure::new(ErrorCode::RandomUnavailable))?;
        let drawn = u32::from_be_bytes(drawn);
        if drawn < WHOLE_RANGES {
            return Ok(VerificationCode(format!("{:08}", drawn % CODES)));
        }
    }
}

/// Who a ticket proves, in a unit of work that stays open.
struct SignedIn {
    scope: RealmScope,
    work: Box<dyn UnitOfWork>,
    session: Uuid,
    session_expires_at: OffsetDateTime,
    person: Person,
}

impl SignedIn {
    /// What the chain keeps of who did it, and nothing more.
    fn describe_author(&self) -> serde_json::Value {
        json!({
            "person_id": self.person.id.to_string(),
            "session_id": self.session.to_string(),
        })
    }
}

/// Finds who a ticket proves, when their session still answers for them.
async fn require_signed_in_person(
    app: &App,
    realm: &str,
    ticket: Option<&SessionTicket>,
) -> Result<SignedIn, Failure> {
    let required = || Failure::new(ErrorCode::SessionRequired);
    let ticket = ticket.ok_or_else(required)?;
    let (_, scope) = resolve_realm(app, realm).await?;
    let mut work = app.storage.begin(scope).await?;
    let session = find_answering_session(app, work.as_mut(), ticket)
        .await?
        .ok_or_else(required)?;
    let person = work
        .read_person(session.person)
        .await?
        .filter(|person| person.enabled)
        .ok_or_else(required)?;
    Ok(SignedIn {
        scope,
        work,
        session: session.id,
        session_expires_at: session.expires_at,
        person,
    })
}

/// Reads where a message for `address` would be sent, when one can be.
pub(crate) fn find_mailbox(app: &App, address: &str) -> Result<MailAddress, Failure> {
    if app.settings.mail == MailService::Off {
        return Err(Failure::new(ErrorCode::MailUnavailable));
    }
    MailAddress::parse(address).ok_or(Failure::new(ErrorCode::EmailUnsupported))
}

/// Reads the address of a person that is still to prove.
fn require_unproven_address(person: &Person) -> Result<&str, Failure> {
    let address = person
        .email
        .as_deref()
        .ok_or(Failure::new(ErrorCode::EmailMissing))?;
    if person.email_verified {
        return Err(Failure::new(ErrorCode::EmailAlreadyVerified));
    }
    Ok(address)
}

/// Tells where the person signed in stands with their address.
///
/// # Errors
///
/// Returns [`ErrorCode::SessionRequired`] without a live session that
/// answers for its person, or the storage failure.
pub async fn describe_email(
    app: &App,
    realm: &str,
    ticket: Option<&SessionTicket>,
) -> Result<EmailState, Failure> {
    let person = require_signed_in_person(app, realm, ticket).await?.person;
    let Some(address) = person.email else {
        return Ok(EmailState::Missing);
    };
    if person.email_verified {
        return Ok(EmailState::Verified { address });
    }
    Ok(
        match find_mailbox(app, &address).map_err(|refusal| refusal.code) {
            Ok(_) => EmailState::Unverified { address },
            Err(ErrorCode::EmailUnsupported) => EmailState::Unsupported,
            Err(_) => EmailState::Unavailable,
        },
    )
}

/// Sends a code to the address of the person signed in, at the ask of their
/// session: it is kept by its digest in that session and written in the
/// outbox in one unit of work, and leaves after. It replaces the code the
/// session asked for before, which proves nothing any more, and no code of
/// another session. It counts against what the session, the person, then the
/// realm may be sent in a day, unless it is refused.
///
/// Locks are taken in this order: the counters of the session, the person
/// and the realm, the challenge of the session, the session by the key that
/// leads to it as the challenge is first written, then the outbox. A
/// confirmation takes the challenge, then the person as it proves her
/// address, then the head of the chain: no unit takes a counter after a
/// challenge.
///
/// # Errors
///
/// Returns [`ErrorCode::SessionRequired`] without a live session that
/// answers for its person, [`ErrorCode::EmailMissing`] or
/// [`ErrorCode::EmailAlreadyVerified`] when there is nothing to prove,
/// [`ErrorCode::MailUnavailable`] when the deployment sends no mail,
/// [`ErrorCode::EmailUnsupported`] when it sends none to such an address,
/// [`ErrorCode::EmailCodeTooSoon`] within a minute of the last one of the
/// session, [`ErrorCode::EmailCodesSpent`] for a person who was sent as many
/// in a day as they may, [`ErrorCode::EmailSessionCodesSpent`] for a session
/// that asked for as many, [`ErrorCode::EmailRealmCodesSpent`] for a realm
/// that was sent as many, or the storage failure.
pub async fn send_email_code(
    app: &App,
    realm: &str,
    ticket: Option<&SessionTicket>,
) -> Result<(), Failure> {
    let SignedIn {
        scope,
        mut work,
        session,
        session_expires_at,
        person,
    } = require_signed_in_person(app, realm, ticket).await?;
    let address = require_unproven_address(&person)?;
    let mailbox = find_mailbox(app, address)?;
    let now = app.now();
    let sent_until = now - EMAIL_CODE_WAIT;
    // Read before anything is counted, so that who hammers locks nothing and
    // writes nothing. What judges it is the statement that keeps the challenge.
    if (work.read_email_code_instant(session).await?).is_some_and(|sent| sent > sent_until) {
        return Err(Failure::new(ErrorCode::EmailCodeTooSoon));
    }
    admit_email_code(app, work.as_mut(), session, person.id).await?;
    let codes_of_realm = admit_realm_email_code(app, work.as_mut()).await?;
    let code = draw_code(app)?;
    let expires_at = session_expires_at.min(now + EMAIL_CODE_LIFETIME);
    let challenge = EmailChallenge {
        session,
        person: person.id,
        address_digest: digest_address(app, scope, person.id, address)?,
        code_digest: digest_code(app, scope, person.id, session, code.as_str())?,
        sent_at: now,
        expires_at,
    };
    if !work.replace_email_challenge(&challenge, sent_until).await? {
        return Err(Failure::new(ErrorCode::EmailCodeTooSoon));
    }
    let language = choose_mail_language(&work.read_mail_locales(person.id).await?);
    let mail = render_verification(language, &app.settings.public_origin, &code, now);
    let (purpose, lifetime) = (MailPurpose::VerificationCode, expires_at - now);
    enqueue_rendered_mail(app, work.as_mut(), &mailbox, &mail, purpose, lifetime).await?;
    work.commit().await?;
    if codes_of_realm == RealmEmailCodes::LastSpent {
        tracing::warn!(
            realm = %scope.realm().as_uuid(),
            codes = app.settings.email_codes_per_realm,
            "a realm was sent every code it may be in a day: the next are refused until the first of them are a day old"
        );
    }
    Ok(())
}

/// Takes the code a person typed, judged against the one their session asked
/// for. Its attempt is counted and committed before anything is compared,
/// and the last one is said to the chain with it: nothing that was judged
/// waits for a commit, so that whoever cuts a request short is told nothing
/// of a code that was not counted. Right, it proves the address it was sent
/// to, while it is still theirs, and is spent, in a unit of work of its own:
/// the session is asked again, and the challenge is spent if it still is the
/// one that was judged, alive, and its session still active.
///
/// # Errors
///
/// Returns [`ErrorCode::SessionRequired`] without a live session that
/// answers for its person, [`ErrorCode::EmailMissing`] or
/// [`ErrorCode::EmailAlreadyVerified`] when there is nothing to prove,
/// [`ErrorCode::EmailCodeRejected`] for a code that is wrong, expired, spent,
/// tried too often, never sent, sent to another address, asked for in another
/// session or of an account closed since, all alike, or the storage failure.
pub async fn confirm_email_code(
    app: &App,
    realm: &str,
    ticket: Option<&SessionTicket>,
    code: &str,
) -> Result<(), Failure> {
    let rejected = || Failure::new(ErrorCode::EmailCodeRejected);
    let signed_in = require_signed_in_person(app, realm, ticket).await?;
    let author = signed_in.describe_author();
    let SignedIn {
        scope,
        mut work,
        session,
        person,
        ..
    } = signed_in;
    let address = require_unproven_address(&person)?;
    let proof = work
        .count_email_attempt(session, person.id, app.now(), MAX_EMAIL_CODE_ATTEMPTS)
        .await?
        .ok_or_else(rejected)?;
    if proof.attempts >= MAX_EMAIL_CODE_ATTEMPTS {
        let kind = EventKind::PersonEmailCodeExhausted;
        record_event(app, work.as_mut(), kind, author).await?;
    }
    work.commit().await?;

    let typed = digest_code(app, scope, person.id, session, code.trim())?;
    let right_code = app
        .digester
        .equal_in_constant_time(&typed, &proof.code_digest);
    let held = digest_address(app, scope, person.id, address)?;
    let same_address = app
        .digester
        .equal_in_constant_time(&held, &proof.address_digest);
    if !right_code {
        return Err(rejected());
    }

    let signed_in = require_signed_in_person(app, realm, ticket).await?;
    let author = signed_in.describe_author();
    let mut work = signed_in.work;
    let spent = work.spend_email_challenge(session, person.id, &proof.code_digest, app.now());
    if !spent.await? {
        return Err(rejected());
    }
    // Asked of the row: since it was read, the address may have changed, or
    // the account may have closed.
    if !same_address || !work.mark_email_verified(person.id, address).await? {
        work.commit().await?;
        return Err(rejected());
    }
    record_event(app, work.as_mut(), EventKind::PersonEmailVerified, author).await?;
    work.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use serde_json::{Value, json};
    use uuid::Uuid;

    use super::{
        EmailState, RealmEmailCodes, admit_realm_email_code, confirm_email_code, describe_email,
        digest_address, digest_code, draw_code, send_email_code,
    };
    use crate::audit::EventKind;
    use crate::error::{ErrorCode, Failure};
    use crate::events::{Channel, MailPurpose};
    use crate::login::session::{SessionTicket, open_session};
    use crate::oidc::scenario::Scenario;
    use crate::ports::crypto::{CryptoFailure, Digester};
    use crate::ports::delivery::{Mail, MailBody, MailLanguage};
    use crate::ports::random::{Random, RandomUnavailable};
    use crate::secret::Secret;
    use crate::settings::MailService;
    use crate::testkit::delivery::{RecordingMailer, find_unlisted_markup, run_unhurried_pass};
    use crate::testkit::digest::WeakDigester;
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::{create_person, create_realm, prove_password_of};

    const ADDRESS: &str = "ada@example.org";

    /// The realm `acme`, which sends mail, and `ada` signed in.
    struct Scene {
        scenario: Scenario,
        ticket: SessionTicket,
        mailer: RecordingMailer,
    }

    impl Scene {
        fn start() -> Self {
            let mut scenario = Scenario::start();
            scenario.app.settings.mail = MailService::Served;
            let ticket = scenario.sign_in("openid email").ticket;
            Self {
                scenario,
                ticket,
                mailer: RecordingMailer::default(),
            }
        }

        fn describe(&self) -> Result<EmailState, ErrorCode> {
            let asked = describe_email(&self.scenario.app, "acme", Some(&self.ticket));
            complete(asked).map_err(|failure| failure.code)
        }

        fn send(&self) -> Result<(), ErrorCode> {
            self.send_as(&self.ticket)
        }

        fn send_as(&self, ticket: &SessionTicket) -> Result<(), ErrorCode> {
            let sent = send_email_code(&self.scenario.app, "acme", Some(ticket));
            complete(sent).map_err(|failure| failure.code)
        }

        fn confirm(&self, code: &str) -> Result<(), ErrorCode> {
            self.confirm_as(&self.ticket, code)
        }

        fn confirm_as(&self, ticket: &SessionTicket, code: &str) -> Result<(), ErrorCode> {
            let confirmed = confirm_email_code(&self.scenario.app, "acme", Some(ticket), code);
            complete(confirmed).map_err(|failure| failure.code)
        }

        /// Another session of `ada`, beside the one of the scene.
        fn sign_in_again(&self) -> SessionTicket {
            self.scenario.sign_in("openid email").ticket
        }

        fn advance(&self, seconds: u64) {
            self.scenario.clock.advance(Duration::from_secs(seconds));
        }

        /// What the relay hands over now, of all that waits.
        fn relay(&self) -> Vec<Mail> {
            let known = self.mailer.read_handed().len();
            let pass = run_unhurried_pass(
                &self.scenario.app,
                self.scenario.storage.as_ref(),
                Some(&self.mailer),
            );
            complete(pass).expect("a pass");
            self.mailer.read_handed().split_off(known)
        }

        /// Asks for a code, and reads it where it was sent.
        fn receive_code(&self) -> String {
            self.receive_code_as(&self.ticket)
        }

        /// As [`Self::receive_code`], in the session of `ticket`.
        fn receive_code_as(&self, ticket: &SessionTicket) -> String {
            assert_eq!(self.send_as(ticket), Ok(()));
            let mails = self.relay();
            assert_eq!(mails.len(), 1, "one code, one message");
            read_code(&mails[0])
        }

        /// As [`Self::receive_code`], the last of as many that wait.
        fn receive_code_among(&self, waiting: usize) -> String {
            assert_eq!(self.send(), Ok(()));
            let mails = self.relay();
            assert_eq!(mails.len(), waiting, "one code, one message");
            read_code(mails.last().expect("a message"))
        }

        fn is_verified(&self) -> bool {
            matches!(self.describe(), Ok(EmailState::Verified { .. }))
        }

        /// Writes the settings of the realm, in place of those it had.
        fn write_realm_settings(&self, settings: &Value) {
            let scenario = &self.scenario;
            let mut work = complete(scenario.app.storage.begin(scenario.scope)).expect("a unit");
            complete(work.lock_realm_settings()).expect("a lock");
            complete(work.write_realm_settings(settings)).expect("settings");
            complete(work.commit()).expect("a commit");
        }

        /// How many statements read the attributes of a person.
        fn count_attribute_reads(&self) -> usize {
            self.scenario.storage.count_attribute_reads()
        }

        /// How many events of that kind the chain of the realm holds.
        fn count_events(&self, kind: EventKind) -> usize {
            let kinds = self.scenario.read_event_kinds();
            kinds.iter().filter(|told| *told == kind.name()).count()
        }
    }

    fn read_code(mail: &Mail) -> String {
        let (_, rest) = mail
            .body
            .text()
            .split_once("Your code is ")
            .expect("a code");
        let (code, _) = rest.split_once('.').expect("the end of the code");
        assert_eq!(code.len(), 8, "{code}");
        assert!(code.bytes().all(|byte| byte.is_ascii_digit()), "{code}");
        code.to_owned()
    }

    /// Another code than this one, as well written.
    fn mistype(code: &str) -> String {
        let last = if code.ends_with('0') { '1' } else { '0' };
        format!("{}{last}", &code[..7])
    }

    #[test]
    fn a_code_typed_back_proves_the_address_it_was_sent_to_in_what_the_realm_issues() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let scene = Scene::start();
        let address = ADDRESS.to_owned();
        assert_eq!(scene.describe(), Ok(EmailState::Unverified { address }));

        assert_eq!(scene.send(), Ok(()));
        assert!(
            scene.mailer.read_handed().is_empty(),
            "the request sends nothing: the relay does, after"
        );
        let (waiting, _) = scene.scenario.storage.list_outbox(Channel::Email).remove(0);
        assert_eq!(waiting.purpose, Some(MailPurpose::VerificationCode));
        assert_eq!(waiting.lifetime, time::Duration::minutes(10));
        let mails = scene.relay();
        let [mail] = mails.as_slice() else {
            panic!("one message: {mails:?}");
        };
        assert_eq!(mail.to.as_str(), ADDRESS);
        assert_eq!(mail.subject, "Your verification code");
        let code = read_code(mail);
        assert_eq!(
            mail.body.text(),
            format!(
                "Your code is {code}. It was asked for on 2026-01-01 at 12:00:00 UTC, and \
                 expires ten minutes later at the latest.\n\n\
                 It proves that this address belongs to an account at https://id.example.test. \
                 Type it on the page where you asked for it, which takes the last code asked for \
                 there and no other, and never read it to anyone: nobody needs it but you.\n\n\
                 If you did not ask for a code, you can ignore this message.\n"
            )
        );
        for named in ["ada", "acme"] {
            assert!(
                !mail.body.text().contains(named),
                "{named}: {}",
                mail.body.text()
            );
        }

        assert_eq!(
            scene.confirm(&mistype(&code)),
            Err(ErrorCode::EmailCodeRejected)
        );
        assert!(!scene.is_verified());
        assert_eq!(scene.count_events(EventKind::PersonEmailVerified), 0);
        assert_eq!(scene.confirm(&format!(" {code}\n")), Ok(()), "as pasted");

        assert!(scene.is_verified());
        assert_eq!(scene.count_events(EventKind::PersonEmailVerified), 1);
        let realm = scene.scenario.scope.realm();
        let event = scene
            .scenario
            .storage
            .read_audit_envelopes(realm)
            .pop()
            .expect("an event");
        assert_eq!(event["kind"], "person.email_verified");
        assert_author(&event, &scene.ticket);
        assert!(!event.to_string().contains(ADDRESS), "{event}");

        let token = scene.scenario.sign_in("openid email").tokens.id_token;
        let claims = token.expect("an identity token");
        let claims = claims.split('.').nth(1).expect("claims");
        let claims = URL_SAFE_NO_PAD.decode(claims).expect("base64url");
        let claims: serde_json::Value = serde_json::from_slice(&claims).expect("JSON");
        assert_eq!(claims["email"], ADDRESS);
        assert_eq!(claims["email_verified"], true);
    }

    /// An event says who it is of, and by which session: nothing more.
    fn assert_author(event: &serde_json::Value, ticket: &SessionTicket) {
        let payload = event["payload"].as_object().expect("a payload");
        assert_eq!(payload.len(), 2, "{event}");
        assert!(payload["person_id"].is_string(), "{event}");
        let session = ticket.session.to_string();
        assert_eq!(payload["session_id"], session.as_str(), "{event}");
    }

    #[test]
    fn a_code_is_sent_in_the_language_of_its_person_else_of_its_realm_read_at_once() {
        let (fr, en) = (MailLanguage::Fr, MailLanguage::En);
        for (case, locale, mail_locale, language) in [
            ("hers", Some(json!("fr-CA")), Some(json!("en")), fr),
            (
                "no catalog for hers",
                Some(json!("de")),
                Some(json!("fr")),
                fr,
            ),
            ("no tag of hers", Some(json!(7)), Some(json!("fr")), fr),
            ("that of the realm", None, Some(json!("fr")), fr),
            ("nothing written", None, None, en),
        ] {
            let scene = Scene::start();
            if let Some(locale) = locale {
                scene
                    .scenario
                    .write_ada_attributes(&json!({ "locale": locale }));
            }
            if let Some(mail_locale) = mail_locale {
                scene.write_realm_settings(&json!({ "mail_locale": mail_locale }));
            }
            let reads = scene.count_attribute_reads();

            assert_eq!(scene.send(), Ok(()), "{case}");

            assert_eq!(scene.count_attribute_reads(), reads + 1, "{case}: one read");
            let mails = scene.relay();
            let [mail] = mails.as_slice() else {
                panic!("{case}: one message");
            };
            let MailBody::Alternative {
                text,
                html,
                language: written,
            } = &mail.body
            else {
                panic!("{case}: a text and its markup");
            };
            assert_eq!(*written, language, "{case}");
            let (opening, warning) = match language {
                MailLanguage::Fr => ("Votre code est ", "Ne le communiquez \u{e0} personne"),
                MailLanguage::En => ("Your code is ", "never read it to anyone"),
            };
            assert!(text.starts_with(opening), "{case}: {text}");
            for body in [text.as_str(), html.as_str()] {
                assert!(body.contains(warning), "{case}: no warning in {body}");
            }
            assert_eq!(find_unlisted_markup(html.as_str()), None, "{case}");
        }
    }

    #[test]
    fn a_code_refused_reads_no_language() {
        let mut scene = Scene::start();
        scene.scenario.app.settings.email_codes_per_realm = 3;
        scene
            .scenario
            .write_ada_attributes(&json!({ "locale": "fr" }));
        let reads = scene.count_attribute_reads();
        for sent in 1..=3 {
            assert_eq!(scene.send(), Ok(()), "{sent}");
            assert_eq!(scene.send(), Err(ErrorCode::EmailCodeTooSoon), "{sent}");
            scene.advance(60);
        }
        assert_eq!(scene.send(), Err(ErrorCode::EmailSessionCodesSpent));
        let elsewhere = scene.sign_in_again();
        let refused = scene.send_as(&elsewhere);
        assert_eq!(refused, Err(ErrorCode::EmailRealmCodesSpent));

        assert_eq!(
            scene.count_attribute_reads(),
            reads + 3,
            "one read a code sent"
        );
    }

    #[test]
    fn an_address_is_proven_once_and_a_code_serves_once() {
        let scene = Scene::start();
        let code = scene.receive_code();
        assert_eq!(scene.confirm(&code), Ok(()));

        assert_eq!(scene.confirm(&code), Err(ErrorCode::EmailAlreadyVerified));
        scene.advance(60);
        assert_eq!(scene.send(), Err(ErrorCode::EmailAlreadyVerified));
        assert!(scene.relay().is_empty());
        assert_eq!(scene.count_events(EventKind::PersonEmailVerified), 1);
    }

    #[test]
    fn five_codes_are_judged_and_the_sixth_is_not_though_it_be_right() {
        let scene = Scene::start();
        let code = scene.receive_code();
        let exhausted = || scene.count_events(EventKind::PersonEmailCodeExhausted);
        for wrong in [&mistype(&code), "", "1234567", "123456789"] {
            assert_eq!(scene.confirm(wrong), Err(ErrorCode::EmailCodeRejected));
            assert_eq!(exhausted(), 0, "attempts are left");
        }
        let fifth = scene.confirm("\u{ff11}2345678");
        assert_eq!(fifth, Err(ErrorCode::EmailCodeRejected));
        assert_eq!(exhausted(), 1, "said to the chain with the last of them");
        assert_eq!(scene.confirm(&code), Err(ErrorCode::EmailCodeRejected));
        assert_eq!(scene.confirm(&code), Err(ErrorCode::EmailCodeRejected));
        assert_eq!(exhausted(), 1, "once for each code");
        assert!(!scene.is_verified());
        let realm = scene.scenario.scope.realm();
        let events = scene.scenario.storage.read_audit_envelopes(realm);
        let event = events.last().expect("an event");
        assert_eq!(event["kind"], "person.email_code_exhausted");
        assert_author(event, &scene.ticket);

        // Four wrong, then the right one; and another code starts again.
        scene.advance(60);
        let code = scene.receive_code();
        for _ in 0..4 {
            assert_eq!(
                scene.confirm(&mistype(&code)),
                Err(ErrorCode::EmailCodeRejected)
            );
        }
        assert_eq!(scene.confirm(&code), Ok(()));
        // Said before it was judged: its fifth was right, and the proof follows.
        assert_eq!(exhausted(), 2, "its fifth was the last");
        assert_eq!(scene.count_events(EventKind::PersonEmailVerified), 1);
        let kinds = scene.scenario.read_event_kinds();
        let last = &kinds[kinds.len() - 2..];
        assert_eq!(
            last,
            ["person.email_code_exhausted", "person.email_verified"]
        );
    }

    /// Does what a test has it do where a code is judged: once its attempt is
    /// committed, and before what it proves is written.
    struct Between {
        compared: AtomicUsize,
        then: Box<dyn Fn() + Send + Sync>,
    }

    impl Digester for Between {
        fn sha256(&self, data: &[u8]) -> [u8; 32] {
            WeakDigester.sha256(data)
        }

        fn sha384(&self, data: &[u8]) -> Result<[u8; 48], CryptoFailure> {
            WeakDigester.sha384(data)
        }

        fn sha512(&self, data: &[u8]) -> Result<[u8; 64], CryptoFailure> {
            WeakDigester.sha512(data)
        }

        fn hmac_sha256(&self, key: &Secret, data: &[u8]) -> Result<[u8; 32], CryptoFailure> {
            WeakDigester.hmac_sha256(key, data)
        }

        fn equal_in_constant_time(&self, left: &[u8], right: &[u8]) -> bool {
            // The secret of the session is compared first, the code next.
            if self.compared.fetch_add(1, Ordering::Relaxed) == 1 {
                (self.then)();
            }
            WeakDigester.equal_in_constant_time(left, right)
        }
    }

    /// Types `code`, with `then` done where it is judged.
    fn confirm_with(
        scene: &Scene,
        code: &str,
        then: impl Fn() + Send + Sync + 'static,
    ) -> Result<(), ErrorCode> {
        let mut app = scene.scenario.app.clone();
        app.digester = Arc::new(Between {
            compared: AtomicUsize::new(0),
            then: Box::new(then),
        });
        let confirmed = confirm_email_code(&app, "acme", Some(&scene.ticket), code);
        complete(confirmed).map_err(|failure| failure.code)
    }

    #[test]
    fn a_session_that_ended_since_its_code_was_judged_proves_nothing_nor_does_any_other() {
        let scene = Scene::start();
        let code = scene.receive_code();
        let storage = Arc::clone(&scene.scenario.storage);

        let refused = confirm_with(&scene, &code, move || storage.end_every_session());

        assert_eq!(refused, Err(ErrorCode::SessionRequired));
        let elsewhere = scene.sign_in_again();
        assert_eq!(
            scene.confirm_as(&elsewhere, &code),
            Err(ErrorCode::EmailCodeRejected),
            "a code is confirmed in the session that asked for it"
        );
        assert_eq!(scene.count_events(EventKind::PersonEmailVerified), 0);
        assert_eq!(
            scene.receive_code_as(&elsewhere).len(),
            8,
            "its own is sent"
        );
    }

    #[test]
    fn a_code_proves_nothing_once_its_session_ended_nor_in_another() {
        let scene = Scene::start();
        let code = scene.receive_code();
        let elsewhere = scene.sign_in_again();

        scene.scenario.end_session(&scene.ticket);

        assert_eq!(scene.confirm(&code), Err(ErrorCode::SessionRequired));
        assert_eq!(
            scene.confirm_as(&elsewhere, &code),
            Err(ErrorCode::EmailCodeRejected)
        );
        assert_eq!(scene.count_events(EventKind::PersonEmailVerified), 0);
    }

    #[test]
    fn a_code_that_expired_since_it_was_judged_proves_nothing() {
        let scene = Scene::start();
        let code = scene.receive_code();
        scene.advance(599);
        let clock = Arc::clone(&scene.scenario.clock);

        let refused = confirm_with(&scene, &code, move || {
            clock.advance(Duration::from_secs(1));
        });

        assert_eq!(refused, Err(ErrorCode::EmailCodeRejected));
        assert!(!scene.is_verified());
        assert_eq!(scene.count_events(EventKind::PersonEmailVerified), 0);
    }

    #[test]
    fn a_code_replaced_since_it_was_judged_proves_nothing() {
        let scene = Scene::start();
        let code = scene.receive_code();
        scene.advance(60);
        let app = scene.scenario.app.clone();
        let ticket = SessionTicket {
            session: scene.ticket.session,
            secret: Secret::new(scene.ticket.secret.expose().to_vec()),
        };

        let refused = confirm_with(&scene, &code, move || {
            let sent = send_email_code(&app, "acme", Some(&ticket));
            complete(sent).expect("another code");
        });

        assert_eq!(refused, Err(ErrorCode::EmailCodeRejected));
        assert!(!scene.is_verified());
        assert_eq!(scene.count_events(EventKind::PersonEmailVerified), 0);
        let mails = scene.relay();
        assert_eq!(mails.len(), 1);
        let another = read_code(&mails[0]);
        assert_eq!(scene.confirm(&another), Ok(()), "the new one is not spent");
    }

    #[test]
    fn an_address_that_changed_since_its_code_was_judged_is_not_proven_and_the_code_is_spent() {
        let scene = Scene::start();
        let code = scene.receive_code();
        let storage = Arc::clone(&scene.scenario.storage);

        let refused = confirm_with(&scene, &code, move || {
            storage.give_address("ada", Some("eve@example.org"));
        });

        assert_eq!(refused, Err(ErrorCode::EmailCodeRejected));
        assert!(!scene.is_verified());
        assert_eq!(scene.count_events(EventKind::PersonEmailVerified), 0);
        scene
            .scenario
            .storage
            .give_address("ada", Some("ada@example.org"));
        assert_eq!(scene.confirm(&code), Err(ErrorCode::EmailCodeRejected));
    }

    /// A request cut short where its code is judged: what it is told, it is
    /// told of an attempt that counts.
    #[test]
    fn an_attempt_cut_short_once_it_was_judged_is_counted() {
        let scene = Scene::start();
        let code = scene.receive_code();
        for _ in 0..4 {
            let wrong = scene.confirm(&mistype(&code));
            assert_eq!(wrong, Err(ErrorCode::EmailCodeRejected));
        }
        let cut = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            confirm_with(&scene, &mistype(&code), || panic!("the request is cut"))
        }));
        assert!(cut.is_err());

        assert_eq!(scene.count_events(EventKind::PersonEmailCodeExhausted), 1);
        assert_eq!(scene.confirm(&code), Err(ErrorCode::EmailCodeRejected));
        assert!(!scene.is_verified());
    }

    #[test]
    fn a_last_attempt_whose_event_is_not_kept_is_not_counted_either() {
        let scene = Scene::start();
        let code = scene.receive_code();
        for _ in 0..4 {
            let wrong = scene.confirm(&mistype(&code));
            assert_eq!(wrong, Err(ErrorCode::EmailCodeRejected));
        }
        let storage = &scene.scenario.storage;
        storage.refuse_commits_recording(EventKind::PersonEmailCodeExhausted);

        let fifth = scene.confirm(&mistype(&code));
        assert_eq!(fifth, Err(ErrorCode::StorageUnavailable));

        storage.refuse_commits_recording(EventKind::RealmCreated);
        assert_eq!(scene.confirm(&code), Ok(()), "the fifth is this one");
    }

    #[test]
    fn a_last_attempt_whose_event_cannot_be_written_is_not_counted_either() {
        let mut scene = Scene::start();
        let code = scene.receive_code();
        for _ in 0..4 {
            let wrong = scene.confirm(&mistype(&code));
            assert_eq!(wrong, Err(ErrorCode::EmailCodeRejected));
        }
        let random = scene.scenario.app.random.clone();
        scene.scenario.app.random = Arc::new(Scripted(Mutex::default()));

        let fifth = scene.confirm(&mistype(&code));
        assert_eq!(fifth, Err(ErrorCode::RandomUnavailable));

        scene.scenario.app.random = random;
        assert_eq!(scene.confirm(&code), Ok(()), "the fifth is this one");
    }

    #[test]
    fn a_code_proves_nothing_once_it_expired() {
        let scene = Scene::start();
        let code = scene.receive_code();
        scene.advance(600);
        assert_eq!(scene.confirm(&code), Err(ErrorCode::EmailCodeRejected));

        let code = scene.receive_code();
        scene.advance(599);
        assert_eq!(scene.confirm(&code), Ok(()), "a second before");
    }

    #[test]
    fn a_message_leaves_while_its_code_proves_something_and_never_after() {
        let scene = Scene::start();
        assert_eq!(scene.send(), Ok(()));
        scene.advance(600);
        assert!(scene.relay().is_empty(), "it expired with its code");

        assert_eq!(scene.send(), Ok(()));
        scene.advance(599);
        assert_eq!(scene.relay().len(), 1, "a second before");
    }

    #[test]
    fn a_code_never_sent_is_refused_as_a_wrong_one() {
        let scene = Scene::start();

        assert_eq!(scene.confirm("00000000"), Err(ErrorCode::EmailCodeRejected));
    }

    #[test]
    fn a_second_code_is_sent_a_minute_later_and_the_first_proves_nothing_any_more() {
        let scene = Scene::start();
        let first = scene.receive_code();
        scene.advance(59);
        assert_eq!(scene.send(), Err(ErrorCode::EmailCodeTooSoon));
        assert!(scene.relay().is_empty(), "what is refused sends nothing");

        scene.advance(1);
        let second = scene.receive_code();
        assert_ne!(first, second);
        assert_eq!(scene.confirm(&first), Err(ErrorCode::EmailCodeRejected));
        assert_eq!(scene.confirm(&second), Ok(()));
    }

    #[test]
    fn a_code_refused_for_the_wait_leaves_the_one_before_good() {
        let scene = Scene::start();
        let code = scene.receive_code();
        assert_eq!(scene.send(), Err(ErrorCode::EmailCodeTooSoon));

        assert_eq!(scene.confirm(&code), Ok(()));
    }

    #[test]
    fn another_session_asks_for_a_code_within_the_minute_of_this_one() {
        let scene = Scene::start();
        let elsewhere = scene.sign_in_again();
        assert_eq!(scene.send(), Ok(()));

        assert_eq!(scene.send_as(&elsewhere), Ok(()), "its minute is its own");
        assert_eq!(scene.send(), Err(ErrorCode::EmailCodeTooSoon));
        assert_eq!(scene.send_as(&elsewhere), Err(ErrorCode::EmailCodeTooSoon));
        assert_eq!(scene.relay().len(), 2);
    }

    #[test]
    fn a_code_asked_for_in_another_session_leaves_the_one_of_this_session_good() {
        let scene = Scene::start();
        let code = scene.receive_code();
        let elsewhere = scene.sign_in_again();
        scene.advance(60);

        let other = scene.receive_code_as(&elsewhere);

        assert_eq!(scene.confirm(&code), Ok(()));
        assert_eq!(
            scene.confirm_as(&elsewhere, &other),
            Err(ErrorCode::EmailAlreadyVerified)
        );
    }

    /// Typed in another session, a code is judged against the one of that
    /// session, if it has one: nothing is counted against this one, nothing
    /// is said of it, and its five attempts are left whole.
    #[test]
    fn codes_typed_in_another_session_take_no_attempt_of_this_one() {
        let scene = Scene::start();
        let code = scene.receive_code();
        let elsewhere = scene.sign_in_again();
        let exhausted = || scene.count_events(EventKind::PersonEmailCodeExhausted);
        let wrong = mistype(&code);
        let type_elsewhere = || {
            for typed in [code.as_str(), &wrong, &code, "00000000", &code] {
                let refused = scene.confirm_as(&elsewhere, typed);
                assert_eq!(refused, Err(ErrorCode::EmailCodeRejected), "{typed}");
            }
        };

        type_elsewhere();
        assert_eq!(
            exhausted(),
            0,
            "that session has no code: nothing is judged"
        );
        let own = scene.receive_code_as(&elsewhere);
        assert!(![code.as_str(), &wrong, "00000000"].contains(&own.as_str()));
        type_elsewhere();
        assert_eq!(exhausted(), 1, "its own code has no try left");
        let realm = scene.scenario.scope.realm();
        let events = scene.scenario.storage.read_audit_envelopes(realm);
        assert_author(events.last().expect("an event"), &elsewhere);

        for _ in 0..3 {
            assert_eq!(scene.confirm(&wrong), Err(ErrorCode::EmailCodeRejected));
        }
        assert_eq!(scene.confirm(&code), Ok(()), "at the fourth of its five");
        assert_eq!(exhausted(), 1);
        assert_eq!(scene.count_events(EventKind::PersonEmailVerified), 1);
    }

    /// A message asked for late in a session leaves no later than the session
    /// expires.
    #[test]
    fn a_code_asked_for_late_in_a_session_leaves_no_later_than_it_expires() {
        let scene = Scene::start();
        scene.advance(12 * 3_600 - 300);
        assert_eq!(scene.send(), Ok(()));

        scene.advance(300);

        assert!(scene.relay().is_empty(), "it expired with its session");
    }

    /// Sends a code in each of these sessions in turn, a minute apart, and
    /// answers what each was told.
    fn send_in_turn(scene: &Scene, tickets: &[&SessionTicket]) -> Vec<Result<(), ErrorCode>> {
        let told = tickets.iter().map(|ticket| scene.send_as(ticket));
        let told = told.inspect(|_| scene.advance(60)).collect();
        scene.relay();
        told
    }

    /// Ten codes in four sessions of the person: three, three, three and one.
    fn send_ten_codes(scene: &Scene) {
        let sessions: Vec<_> = (0..4).map(|_| scene.sign_in_again()).collect();
        let [b, c, d, e] = [&sessions[0], &sessions[1], &sessions[2], &sessions[3]];
        let told = send_in_turn(scene, &[b, b, b, c, c, c, d, d, d, e]);
        assert_eq!(told, [Ok(()); 10]);
    }

    #[test]
    fn a_session_is_sent_three_codes_a_day_its_person_ten_and_a_refusal_takes_none() {
        let scene = Scene::start();
        let others: Vec<_> = (0..3).map(|_| scene.sign_in_again()).collect();
        let [b, c, d] = [&others[0], &others[1], &others[2]];
        // Two other sessions take three each, and are refused the fourth.
        let spent = Err(ErrorCode::EmailSessionCodesSpent);
        let told = send_in_turn(&scene, &[b, b, b, b, c, c, c, c]);
        assert_eq!(
            told,
            [Ok(()), Ok(()), Ok(()), spent, Ok(()), Ok(()), Ok(()), spent]
        );
        let mut last = String::new();
        for sent in 1..=3 {
            last = scene.receive_code();
            for _ in 0..3 {
                assert_eq!(
                    scene.send(),
                    Err(ErrorCode::EmailCodeTooSoon),
                    "{sent}: refused for the wait, a code is not counted"
                );
            }
            scene.advance(60);
        }
        assert_eq!(send_in_turn(&scene, &[&scene.ticket]), [spent]);

        // The person has the tenth, then no other, whichever session asks.
        let told = send_in_turn(&scene, &[d, d, &scene.ticket, b]);
        let person = Err(ErrorCode::EmailCodesSpent);
        assert_eq!(
            told,
            [Ok(()), person, person, person],
            "the person is told first"
        );

        assert!(scene.relay().is_empty(), "no message for a refused code");
        assert_eq!(
            scene.confirm(&mistype(&last)),
            Err(ErrorCode::EmailCodeRejected),
            "what is refused replaces no challenge"
        );
        assert_eq!(scene.confirm(&last), Ok(()));
    }

    /// One, two or three other sessions of the person ask for codes and type
    /// wrong ones as often as they may, before and while she types hers: she
    /// is sent what the bounds leave her, and proves her address.
    #[test]
    fn other_sessions_that_ask_and_type_in_a_loop_leave_a_person_her_codes_and_her_proof() {
        for (others, left) in [(1, 3), (2, 3), (3, 1)] {
            let scene = Scene::start();
            let tickets: Vec<_> = (0..others).map(|_| scene.sign_in_again()).collect();
            let hammer = || {
                for ticket in &tickets {
                    let _ = scene.send_as(ticket);
                    for _ in 0..6 {
                        let refused = scene.confirm_as(ticket, "00000000");
                        assert_eq!(refused, Err(ErrorCode::EmailCodeRejected));
                    }
                }
            };
            for _ in 0..4 {
                hammer();
                scene.advance(60);
            }
            scene.relay();

            let mut codes = Vec::new();
            for _ in 0..left {
                codes.push(scene.receive_code());
                hammer();
                scene.advance(60);
            }
            assert!(
                scene.send().is_err(),
                "{others}: {left} codes are left to her"
            );
            hammer();
            let code = codes.pop().expect("a code");
            assert_eq!(scene.confirm(&code), Ok(()), "{others} other sessions");
        }
    }

    #[test]
    fn the_codes_of_a_day_come_back_a_day_later_and_are_each_persons_own() {
        let scene = Scene::start();
        send_ten_codes(&scene);
        assert_eq!(scene.send(), Err(ErrorCode::EmailCodesSpent));

        // `bob` has the codes of his own day.
        let app = &scene.scenario.app;
        let bob = sign_in_another(&scene, "bob");
        assert!(complete(send_email_code(app, "acme", Some(&bob))).is_ok());

        // A day counts in hours: those of noon come back at noon.
        scene.advance(23 * 3_600 + 49 * 60);
        let later = || {
            let ticket = scene.scenario.sign_in("openid").ticket;
            let sent = complete(send_email_code(app, "acme", Some(&ticket)));
            sent.map_err(|failure| failure.code)
        };
        assert_eq!(later(), Err(ErrorCode::EmailCodesSpent));
        scene.advance(60);
        assert_eq!(later(), Ok(()));
    }

    /// Opens a session for one more person of the realm, whose address is
    /// `name@example.org`.
    fn sign_in_another(scene: &Scene, name: &str) -> SessionTicket {
        let (app, scope) = (&scene.scenario.app, scene.scenario.scope);
        let person = complete(create_person(app, scope, name, "a password")).id;
        complete(async {
            let mut work = app.storage.begin(scope).await?;
            let password = prove_password_of(app, work.as_mut(), person).await;
            let (_, ticket, _) = open_session(app, work.as_mut(), person, password, None).await?;
            work.commit().await?;
            Ok::<_, Failure>(ticket)
        })
        .expect("a session")
    }

    #[test]
    fn a_realm_is_sent_as_many_codes_a_day_as_its_node_lets_it_whoever_asks() {
        let mut scene = Scene::start();
        scene.scenario.app.settings.email_codes_per_realm = 3;
        let send = |ticket: &SessionTicket| {
            let sent = send_email_code(&scene.scenario.app, "acme", Some(ticket));
            complete(sent).map_err(|failure| failure.code)
        };
        let bob = sign_in_another(&scene, "bob");
        assert_eq!(scene.send(), Ok(()));
        assert_eq!(
            scene.send(),
            Err(ErrorCode::EmailCodeTooSoon),
            "refused for the wait, a code is not counted"
        );
        assert_eq!(send(&bob), Ok(()));
        scene.advance(60);
        let last = scene.receive_code_among(3);

        let eve = sign_in_another(&scene, "eve");
        for ticket in [&scene.ticket, &bob, &eve] {
            scene.advance(60);
            let refused = send(ticket);
            assert_eq!(refused, Err(ErrorCode::EmailRealmCodesSpent));
        }
        assert!(scene.relay().is_empty(), "no message for a refused code");
        assert_eq!(scene.confirm(&last), Ok(()), "nor another challenge");

        // Another realm has the codes of its own day.
        let globex = complete(create_realm(&scene.scenario.app, "globex"));
        let person = complete(create_person(
            &scene.scenario.app,
            globex,
            "ada",
            "a password",
        ))
        .id;
        let ticket = complete(async {
            let app = &scene.scenario.app;
            let mut work = app.storage.begin(globex).await?;
            let password = prove_password_of(app, work.as_mut(), person).await;
            let (_, ticket, _) = open_session(app, work.as_mut(), person, password, None).await?;
            work.commit().await?;
            Ok::<_, Failure>(ticket)
        })
        .expect("a session");
        let elsewhere = send_email_code(&scene.scenario.app, "globex", Some(&ticket));
        assert!(complete(elsewhere).is_ok());
    }

    /// Refused for the realm, a code counts for nothing of the three of its
    /// session nor of the ten of its person.
    #[test]
    fn a_code_refused_for_its_realm_is_not_counted_against_its_session_or_person() {
        let mut scene = Scene::start();
        scene.scenario.app.settings.email_codes_per_realm = 1;
        assert_eq!(scene.send(), Ok(()));
        for _ in 0..20 {
            scene.advance(60);
            assert_eq!(scene.send(), Err(ErrorCode::EmailRealmCodesSpent));
        }

        scene.scenario.app.settings.email_codes_per_realm = 100;
        let more = send_in_turn(&scene, &[&scene.ticket, &scene.ticket]);
        assert_eq!(more, [Ok(()); 2], "the second and the third of the session");
        let others: Vec<_> = (0..3).map(|_| scene.sign_in_again()).collect();
        let [b, c, d] = [&others[0], &others[1], &others[2]];
        let told = send_in_turn(&scene, &[b, b, b, c, c, c, d, d]);
        let person = Err(ErrorCode::EmailCodesSpent);
        assert_eq!(told[..7], [Ok(()); 7], "the tenth of the person");
        assert_eq!(told[7], person);

        // Both are spent: the person's own is told, as the first that is asked.
        scene.scenario.app.settings.email_codes_per_realm = 1;
        assert_eq!(scene.send_as(d), person);
        // The session and the realm are: the session is told first.
        let mut scene = Scene::start();
        scene.scenario.app.settings.email_codes_per_realm = 3;
        let spent = send_in_turn(&scene, &[&scene.ticket; 4]);
        assert_eq!(spent[3], Err(ErrorCode::EmailSessionCodesSpent));
        let elsewhere = scene.sign_in_again();
        assert_eq!(
            scene.send_as(&elsewhere),
            Err(ErrorCode::EmailRealmCodesSpent)
        );
    }

    #[test]
    fn the_last_code_of_the_day_of_a_realm_is_told_from_those_before_it() {
        let mut scene = Scene::start();
        scene.scenario.app.settings.email_codes_per_realm = 3;
        let (app, scope) = (&scene.scenario.app, scene.scenario.scope);
        let admit = || {
            complete(async {
                let mut work = app.storage.begin(scope).await?;
                let admitted = admit_realm_email_code(app, work.as_mut()).await?;
                work.commit().await?;
                Ok::<_, Failure>(admitted)
            })
            .map_err(|failure| failure.code)
        };

        assert_eq!(admit(), Ok(RealmEmailCodes::Left));
        scene.advance(3_600);
        assert_eq!(admit(), Ok(RealmEmailCodes::Left));
        assert_eq!(admit(), Ok(RealmEmailCodes::LastSpent), "over the day");
        assert_eq!(admit(), Err(ErrorCode::EmailRealmCodesSpent));
        // The hour of the first is no longer of the day: one place is free.
        scene.advance(23 * 3_600);
        assert_eq!(admit(), Ok(RealmEmailCodes::LastSpent));
    }

    #[test]
    fn where_no_mail_is_sent_a_code_is_refused_at_once_and_nothing_is_kept() {
        let mut scene = Scene::start();
        scene.scenario.app.settings.mail = MailService::Off;

        assert_eq!(scene.describe(), Ok(EmailState::Unavailable));
        for _ in 0..11 {
            assert_eq!(scene.send(), Err(ErrorCode::MailUnavailable));
        }

        // Served again: none was counted, none was kept, none waits.
        scene.scenario.app.settings.mail = MailService::Served;
        assert!(scene.relay().is_empty());
        let code = scene.receive_code();
        assert_eq!(scene.confirm(&code), Ok(()));
    }

    #[test]
    fn an_address_no_message_is_sent_to_yet_is_said_so() {
        let scene = Scene::start();
        for address in ["ad\u{e9}@example.org", "\"ada\"@example.org"] {
            scene.scenario.storage.give_address("ada", Some(address));

            assert_eq!(scene.describe(), Ok(EmailState::Unsupported), "{address}");
            assert_eq!(
                scene.send(),
                Err(ErrorCode::EmailUnsupported),
                "{address}: not a deployment that sends no mail"
            );
        }
        assert!(scene.relay().is_empty());
    }

    #[test]
    fn a_person_without_an_address_has_none_to_prove() {
        let scene = Scene::start();
        scene.scenario.storage.give_address("ada", None);

        assert_eq!(scene.describe(), Ok(EmailState::Missing));
        assert_eq!(scene.send(), Err(ErrorCode::EmailMissing));
        assert_eq!(scene.confirm("00000000"), Err(ErrorCode::EmailMissing));
    }

    #[test]
    fn a_code_proves_no_other_address_than_the_one_it_was_sent_to() {
        let scene = Scene::start();
        let code = scene.receive_code();
        let storage = &scene.scenario.storage;
        storage.give_address("ada", Some("eve@example.org"));

        assert_eq!(scene.confirm(&code), Err(ErrorCode::EmailCodeRejected));
        assert!(!scene.is_verified());
        assert_eq!(scene.count_events(EventKind::PersonEmailVerified), 0);

        storage.give_address("ada", Some(ADDRESS));
        assert_eq!(
            scene.confirm(&code),
            Err(ErrorCode::EmailCodeRejected),
            "spent: it was right"
        );
    }

    #[test]
    fn a_proof_whose_commit_fails_proves_nothing_and_leaves_the_code_good() {
        let scene = Scene::start();
        let code = scene.receive_code();
        let storage = &scene.scenario.storage;
        storage.refuse_commits_recording(EventKind::PersonEmailVerified);

        assert_eq!(scene.confirm(&code), Err(ErrorCode::StorageUnavailable));

        assert!(!scene.is_verified());
        storage.refuse_commits_recording(EventKind::RealmCreated);
        assert_eq!(scene.confirm(&code), Ok(()));
    }

    /// Every one of the three asks a session that answers for its person.
    fn refuse_everything(scene: &Scene, realm: &str, ticket: Option<&SessionTicket>) {
        let app = &scene.scenario.app;
        let required = Some(ErrorCode::SessionRequired);
        let described = complete(describe_email(app, realm, ticket));
        assert_eq!(described.err().map(|failure| failure.code), required);
        let sent = complete(send_email_code(app, realm, ticket));
        assert_eq!(sent.err().map(|failure| failure.code), required);
        let confirmed = complete(confirm_email_code(app, realm, ticket, "00000000"));
        assert_eq!(confirmed.err().map(|failure| failure.code), required);
        assert!(scene.relay().is_empty());
    }

    #[test]
    fn nobody_proves_an_address_without_a_session_that_answers_for_them() {
        let scene = Scene::start();
        refuse_everything(&scene, "acme", None);
        let forged = SessionTicket {
            session: scene.ticket.session,
            secret: crate::secret::Secret::new(vec![0; 32]),
        };
        refuse_everything(&scene, "acme", Some(&forged));
        // The session of one realm proves nobody in another.
        complete(create_realm(&scene.scenario.app, "globex"));
        refuse_everything(&scene, "globex", Some(&scene.ticket));

        let scene = Scene::start();
        scene.scenario.end_session(&scene.ticket);
        refuse_everything(&scene, "acme", Some(&scene.ticket));

        let scene = Scene::start();
        scene.advance(12 * 3_600);
        refuse_everything(&scene, "acme", Some(&scene.ticket));

        let scene = Scene::start();
        scene.scenario.storage.disable_person("ada");
        refuse_everything(&scene, "acme", Some(&scene.ticket));

        // Once she holds a second factor, the password alone no longer
        // answers for her, whoever kept the session it opened.
        let scene = Scene::start();
        let elsewhere = scene.scenario.sign_in("openid").ticket;
        scene.scenario.enroll_authenticator(&scene.ticket);
        refuse_everything(&scene, "acme", Some(&elsewhere));
        refuse_everything(&scene, "acme", Some(&scene.ticket));
    }

    /// One key digests both: a digest of an address must be no digest of a
    /// code, whatever the two are written as. A code is bound to its person
    /// and to its session, an address to its person.
    #[test]
    fn a_code_and_an_address_written_alike_have_no_digest_in_common() {
        let scene = Scene::start();
        let (app, scope) = (&scene.scenario.app, scene.scenario.scope);
        let (ada, bob) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let (here, elsewhere) = (Uuid::from_u128(3), Uuid::from_u128(4));
        let code = |person, session, written| {
            digest_code(app, scope, person, session, written).expect("a digest")
        };
        let address =
            |person, written| digest_address(app, scope, person, written).expect("a digest");

        for written in ["12345678", ADDRESS, ""] {
            let typed = code(ada, here, written);
            assert_ne!(typed, address(ada, written), "{written}");
            assert_ne!(typed, code(bob, here, written), "{written}");
            assert_ne!(
                typed,
                code(ada, elsewhere, written),
                "{written}: another session"
            );
            assert_eq!(typed, code(ada, here, written), "{written}");
        }
        assert_ne!(address(ada, ADDRESS), address(bob, ADDRESS));
    }

    /// Draws what it was given, in order, then nothing.
    struct Scripted(Mutex<Vec<u32>>);

    impl Random for Scripted {
        fn fill(&self, buffer: &mut [u8]) -> Result<(), RandomUnavailable> {
            let drawn = self.0.lock().expect("the draws").pop();
            buffer.copy_from_slice(&drawn.ok_or(RandomUnavailable)?.to_be_bytes());
            Ok(())
        }
    }

    #[test]
    fn each_code_is_eight_digits_as_likely_as_the_others() {
        let draw = |draws: &[u32]| {
            let mut scene = Scene::start();
            let draws = draws.iter().rev().copied().collect();
            scene.scenario.app.random = Arc::new(Scripted(Mutex::new(draws)));
            draw_code(&scene.scenario.app)
                .map(|code| code.as_str().to_owned())
                .map_err(|failure| failure.code)
        };

        assert_eq!(draw(&[0]), Ok("00000000".to_owned()));
        assert_eq!(draw(&[42]), Ok("00000042".to_owned()));
        assert_eq!(draw(&[199_999_999]), Ok("99999999".to_owned()));
        assert_eq!(draw(&[4_199_999_999]), Ok("99999999".to_owned()));
        // Past the last whole range of codes, the first would come up more.
        for past in [4_200_000_000, u32::MAX] {
            assert_eq!(draw(&[past, 7]), Ok("00000007".to_owned()), "{past}");
        }
        assert_eq!(draw(&[]), Err(ErrorCode::RandomUnavailable));
    }
}
