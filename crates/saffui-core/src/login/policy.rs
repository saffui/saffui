//! What a realm asks of every sign-in beyond the defaults: a second factor,
//! and how old a sign-in may be for its session to answer a request.

use serde_json::json;
use time::{Duration, OffsetDateTime};

use crate::app::App;
use crate::audit::EventKind;
use crate::audit::append::record_event;
use crate::authz::admin::{AdminCaller, commit_admin_change};
use crate::authz::roles::describe_actor;
use crate::error::{ErrorCode, Failure};
use crate::login::session::SESSION_LIFETIME;
use crate::settings::SignInPolicySwitch;

/// What a realm asks of every sign-in. The default asks nothing more.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SignInPolicy {
    pub second_factor: SecondFactorRule,
    /// Past it, a session no longer answers an authorization request.
    pub max_authentication_age: Option<Duration>,
}

impl SignInPolicy {
    /// The policy as the administration plane says it: the age in seconds.
    #[must_use]
    pub fn from_seconds(second_factor: SecondFactorRule, seconds: Option<u32>) -> Self {
        Self {
            second_factor,
            max_authentication_age: seconds.map(|seconds| Duration::seconds(i64::from(seconds))),
        }
    }
}

/// Whether a session answers for its person only once it proved two factors.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SecondFactorRule {
    /// Of those who set one up, and of nobody else.
    #[default]
    Optional,
    /// Of everyone: a person who holds none only sets one up.
    Required,
}

impl SecondFactorRule {
    pub const ALL: [Self; 2] = [Self::Optional, Self::Required];

    /// The name the administration plane and the audit chain give it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Optional => "optional",
            Self::Required => "required",
        }
    }

    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|rule| rule.name() == name)
    }
}

pub const SHORTEST_AUTHENTICATION_AGE: Duration = Duration::minutes(5);
pub const LONGEST_AUTHENTICATION_AGE: Duration = SESSION_LIFETIME;

/// Checks a policy against its bounds, both included.
///
/// # Errors
///
/// Returns [`ErrorCode::RealmSettingsInvalid`].
pub fn check_sign_in_policy(policy: &SignInPolicy) -> Result<(), Failure> {
    let bounded = policy.max_authentication_age.is_none_or(|age| {
        (SHORTEST_AUTHENTICATION_AGE..=LONGEST_AUTHENTICATION_AGE).contains(&age)
    });
    if bounded {
        Ok(())
    } else {
        Err(Failure::new(ErrorCode::RealmSettingsInvalid))
    }
}

/// Reads what the realm of the caller asks of every sign-in: the defaults
/// when no administrator wrote it, never when it cannot be read.
///
/// # Errors
///
/// Returns the storage failure.
pub async fn read_sign_in_policy(app: &App, caller: &AdminCaller) -> Result<SignInPolicy, Failure> {
    let mut work = app.storage.begin(caller.scope).await?;
    Ok(work.read_sign_in_policy().await?.unwrap_or_default())
}

/// Replaces what the realm of the caller asks of every sign-in, whole. A
/// node closed to it writes the defaults alone.
///
/// # Errors
///
/// Returns [`ErrorCode::RealmSettingsInvalid`], or the storage failure.
pub async fn change_sign_in_policy(
    app: &App,
    caller: &AdminCaller,
    wanted: SignInPolicy,
) -> Result<SignInPolicy, Failure> {
    check_sign_in_policy(&wanted)?;
    if app.settings.sign_in_policy == SignInPolicySwitch::Closed
        && wanted != SignInPolicy::default()
    {
        return Err(Failure::with_detail(
            ErrorCode::RealmSettingsInvalid,
            "closed on this node",
        ));
    }
    let mut work = app.storage.begin(caller.scope).await?;
    // The row is held until the commit, the head of the chain taken last:
    // of two changes at once, the second waits for the first whole.
    work.write_sign_in_policy(&wanted).await?;
    let told = json!({
        "part": "sign_in",
        "actor": describe_actor(caller),
        "second_factor": wanted.second_factor.name(),
        "max_authentication_age": wanted.max_authentication_age.map(Duration::whole_seconds),
    });
    record_event(app, work.as_mut(), EventKind::RealmSettingsChanged, told).await?;
    commit_admin_change(work, caller).await?;
    Ok(wanted)
}

/// Whether a sign-in is recent enough for what the client asked and what
/// the realm allows: a side absent bounds nothing, the shorter bounds.
pub(crate) fn is_recent_enough(
    authenticated_at: OffsetDateTime,
    now: OffsetDateTime,
    asked_seconds: Option<i64>,
    allowed: Option<Duration>,
) -> bool {
    // Never negative: `max_age=0` asks for a sign-in whatever the session.
    let age = (now - authenticated_at).whole_seconds().max(0);
    asked_seconds.is_none_or(|asked| age < asked)
        && allowed.is_none_or(|allowed| age < allowed.whole_seconds())
}

#[cfg(test)]
mod tests {
    use std::time::Duration as Elapsed;

    use serde_json::{Value, json};
    use time::Duration;

    use super::{
        SecondFactorRule, SignInPolicy, change_sign_in_policy, check_sign_in_policy,
        is_recent_enough, read_sign_in_policy,
    };
    use crate::authz::capability::Capability;
    use crate::authz::decide::{DecisionRequest, decide};
    use crate::error::ErrorCode;
    use crate::login::session::SessionTicket;
    use crate::oidc::authorize::{
        Authorization, AuthorizationParameters, AuthorizationRefusal, SignInAnswer, SignInStep,
        begin_authorization,
    };
    use crate::oidc::response::ResponseType;
    use crate::oidc::scenario::{CALLBACK, PASSWORD, Scenario, VERIFIER};
    use crate::secret::Secret;
    use crate::settings::SignInPolicySwitch;
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::{
        Application, SignedInApplication, register_answered_application,
    };

    fn required() -> SignInPolicy {
        SignInPolicy {
            second_factor: SecondFactorRule::Required,
            max_authentication_age: None,
        }
    }

    fn bounded(seconds: i64) -> SignInPolicy {
        SignInPolicy {
            max_authentication_age: Some(Duration::seconds(seconds)),
            ..SignInPolicy::default()
        }
    }

    fn open() -> Scenario {
        let mut scenario = start_with_spa();
        scenario.app.settings.sign_in_policy = SignInPolicySwitch::Open;
        scenario
    }

    fn password(typed: &str) -> SignInAnswer<'_> {
        SignInAnswer::Password {
            name: "ada",
            password: Secret::new(typed.as_bytes().to_vec()),
        }
    }

    /// A request of `client_id` that waits for a sign-in on the page.
    fn wait_for_sign_in(scenario: &Scenario, client_id: &str) -> (uuid::Uuid, Secret) {
        match scenario.ask_code(client_id, None, None, None) {
            Ok(Authorization::SignInRequired {
                request,
                browser_secret,
            }) => (request, browser_secret),
            asked => panic!("a person without a session signs in first: {asked:?}"),
        }
    }

    fn is_given_a_code(scenario: &Scenario, ticket: &SessionTicket) -> bool {
        let asked = scenario.ask_code("webapp", Some(ticket), None, None);
        matches!(asked, Ok(Authorization::Granted { .. }))
    }

    /// `acme` with `spa`, a public client handed tokens at the authorization
    /// endpoint.
    fn start_with_spa() -> Scenario {
        let scenario = Scenario::start();
        let spa = Application {
            client_id: "spa",
            redirect_uri: CALLBACK,
            post_logout_redirect_uri: None,
            public: true,
            requires_consent: false,
        };
        let answered = [ResponseType::IdTokenToken];
        let app = &scenario.app;
        complete(register_answered_application(
            app,
            scenario.scope,
            spa,
            &answered,
        ));
        scenario
    }

    /// Whether the session and the tokens it gave are served: a code, tokens
    /// at the authorization endpoint, the access token told active, what
    /// userinfo says, and a decision about its subject.
    fn is_served(scenario: &Scenario, signed_in: &SignedInApplication) -> bool {
        let token = &signed_in.tokens.access_token;
        let read = complete(crate::oidc::userinfo::read_user_info(
            &scenario.app,
            "acme",
            token,
        ));
        let implicit = AuthorizationParameters {
            response_type: Some("id_token token"),
            client_id: Some("spa"),
            redirect_uri: Some(CALLBACK),
            scope: Some("openid"),
            nonce: Some("a-nonce"),
            ..AuthorizationParameters::default()
        };
        let ticket = Some(&signed_in.ticket);
        let implicit = complete(begin_authorization(&scenario.app, "acme", implicit, ticket));
        let attributes = serde_json::Map::new();
        let asked = DecisionRequest {
            subject_token: Some(token),
            action: "approve",
            resource_type: "invoice",
            resource_id: None,
            attributes: &attributes,
        };
        let secret = Some(scenario.copy_service_secret());
        let decided = complete(decide(
            &scenario.app,
            "acme",
            Some("billing"),
            secret,
            asked,
        ));
        let served = [
            is_given_a_code(scenario, &signed_in.ticket),
            matches!(implicit, Ok(Authorization::Granted { .. })),
            scenario.is_token_active(token),
            read.is_ok(),
            decided.expect("a decision").reason != "subject_unknown",
        ];
        assert!(served.iter().all(|kept| *kept == served[0]), "{served:?}");
        served[0]
    }

    fn read_last_change(scenario: &Scenario) -> Value {
        let chain = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm());
        let last = chain.last().expect("an event");
        assert_eq!(
            last["kind"], "realm.settings_changed",
            "the change comes last"
        );
        last["payload"].clone()
    }

    #[test]
    fn a_bound_from_five_minutes_to_twelve_hours_or_none_is_kept_and_another_is_refused() {
        for kept in [
            bounded(300),
            bounded(43_200),
            SignInPolicy::default(),
            required(),
        ] {
            assert_eq!(check_sign_in_policy(&kept), Ok(()), "{kept:?}");
        }
        for refused in [bounded(299), bounded(43_201), bounded(0)] {
            assert_eq!(
                check_sign_in_policy(&refused).map_err(|failure| failure.code),
                Err(ErrorCode::RealmSettingsInvalid),
                "{refused:?}"
            );
        }
        for rule in SecondFactorRule::ALL {
            assert_eq!(SecondFactorRule::parse(rule.name()), Some(rule));
        }
        assert_eq!(SecondFactorRule::parse("Required"), None);
    }

    #[test]
    fn the_age_of_the_realm_never_lengthens_what_max_age_asks() {
        let signed_in = time::OffsetDateTime::UNIX_EPOCH;
        let at = |seconds| signed_in + Duration::seconds(seconds);
        let minutes = |count| Some(Duration::minutes(count));
        for (now, asked, allowed, recent) in [
            (at(120), Some(60), minutes(60), false),
            (at(900), Some(3600), minutes(10), false),
            (at(900), None, minutes(10), false),
            (at(120), Some(60), None, false),
            (at(39_600), None, None, true),
            (at(599), None, minutes(10), true),
            (at(600), None, minutes(10), false),
            (at(59), Some(60), minutes(10), true),
            // Dated after `now`: of no age, never of a negative one.
            (at(-600), Some(0), None, false),
        ] {
            assert_eq!(
                is_recent_enough(signed_in, now, asked, allowed),
                recent,
                "{now} {asked:?} {allowed:?}"
            );
        }
    }

    #[test]
    fn a_closed_node_refuses_to_ask_and_lets_the_defaults_be_written() {
        let scenario = Scenario::start();
        let operator = scenario.name_operator(&[Capability::RealmWrite]);

        for asked in [required(), bounded(600)] {
            let refused = complete(change_sign_in_policy(&scenario.app, &operator, asked));
            assert_eq!(
                refused.map_err(|failure| failure.code),
                Err(ErrorCode::RealmSettingsInvalid),
                "{asked:?}"
            );
        }
        let defaults = SignInPolicy::default();
        let written = complete(change_sign_in_policy(&scenario.app, &operator, defaults));
        assert_eq!(written, Ok(defaults));
    }

    #[test]
    fn a_policy_written_while_open_is_served_when_closed() {
        let mut scenario = open();
        let operator = scenario.name_operator(&[Capability::RealmWrite]);
        let signed_in = scenario.sign_in("openid");
        let written = complete(change_sign_in_policy(&scenario.app, &operator, required()));
        assert_eq!(written, Ok(required()));

        scenario.app.settings.sign_in_policy = SignInPolicySwitch::Closed;

        let read = complete(read_sign_in_policy(&scenario.app, &operator));
        assert_eq!(read, Ok(required()));
        assert!(!is_served(&scenario, &signed_in));
    }

    #[test]
    fn a_changed_sign_in_policy_is_traced_last_with_its_part_actor_and_values() {
        let scenario = open();
        let operator = scenario.name_operator(&[Capability::RealmWrite]);
        let asked = SignInPolicy {
            max_authentication_age: Some(Duration::hours(1)),
            ..required()
        };

        complete(change_sign_in_policy(&scenario.app, &operator, asked)).expect("a change");
        assert_eq!(
            read_last_change(&scenario),
            json!({
                "part": "sign_in",
                "actor": { "client_id": "operator" },
                "second_factor": "required",
                "max_authentication_age": 3600,
            })
        );
        let defaults = SignInPolicy::default();
        complete(change_sign_in_policy(&scenario.app, &operator, defaults)).expect("a change");
        assert_eq!(
            read_last_change(&scenario),
            json!({
                "part": "sign_in",
                "actor": { "client_id": "operator" },
                "second_factor": "optional",
                "max_authentication_age": null,
            })
        );
    }

    #[test]
    fn a_session_of_the_password_alone_answers_nothing_where_the_realm_asks_a_second_factor() {
        let scenario = start_with_spa();
        scenario.register_partner();
        let offline = scenario.sign_in_and_consent("partner", "openid offline_access");
        let signed_in = scenario.sign_in("openid");
        assert!(is_served(&scenario, &signed_in));

        scenario.ask_sign_in_policy(required());

        assert!(!is_served(&scenario, &signed_in));
        let refresh_token = signed_in.tokens.refresh_token.expect("a refresh token");
        assert!(scenario.refresh(&refresh_token).is_err());
        let kept = offline.tokens.refresh_token.expect("an offline token");
        assert!(scenario.refresh_as("partner", &kept, None).is_err());
    }

    #[test]
    fn a_realm_that_asks_nothing_again_lets_its_sessions_answer() {
        let scenario = start_with_spa();
        let signed_in = scenario.sign_in("openid");
        scenario.ask_sign_in_policy(required());
        assert!(!is_served(&scenario, &signed_in));

        scenario.ask_sign_in_policy(SignInPolicy::default());

        assert!(is_served(&scenario, &signed_in));
        let refresh_token = signed_in.tokens.refresh_token.expect("a refresh token");
        assert!(scenario.refresh(&refresh_token).is_ok());
    }

    #[test]
    fn a_session_that_proved_a_second_factor_answers_where_the_realm_asks_one() {
        let scenario = Scenario::start();
        let owner = scenario.sign_in("openid");
        let typed = scenario.enroll_authenticator(&owner.ticket);
        let with_code = scenario.sign_in_with_code(&typed);
        scenario.ask_sign_in_policy(required());
        assert!(is_given_a_code(&scenario, &with_code));

        let scenario = Scenario::start();
        let owner = scenario.sign_in("openid");
        scenario.enroll_security_key(&owner.ticket, "key");
        let with_key = scenario.sign_in_with_key("key", 1);
        scenario.ask_sign_in_policy(required());
        assert!(is_given_a_code(&scenario, &with_key));
    }

    #[test]
    fn a_person_without_a_factor_is_sent_to_set_one_up_and_the_request_waits() {
        use crate::consent::manage::list_my_consents;
        use crate::directory::email::describe_email;
        use crate::login::enroll::begin_totp_enrollment;
        use crate::login::manage::{end_my_other_session, list_my_sessions};

        let scenario = Scenario::start();
        scenario.register_partner();
        scenario.ask_sign_in_policy(required());
        let waiting = wait_for_sign_in(&scenario, "partner");

        let step = scenario.answer_on_the_page(&waiting, password(PASSWORD));

        let Ok(SignInStep::SecondFactorSetUpRequired(owed)) = step else {
            panic!("the person sets a factor up: {step:?}");
        };
        let chain = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm());
        let opened = chain
            .iter()
            .rfind(|event| event["kind"] == "session.opened");
        assert_eq!(
            opened.expect("an opening")["payload"]["methods"],
            json!(["pwd"])
        );
        let mut work = complete(scenario.app.storage.begin(scenario.scope)).expect("a unit");
        let pending = complete(work.read_pending_authorization(waiting.0, scenario.app.now()));
        let pending = pending.expect("a read").expect("the request waits");
        assert_eq!(pending.consent_session, None, "nothing is marked");
        drop(work);
        let ticket = Some(&owed.ticket);
        let set_up = complete(begin_totp_enrollment(&scenario.app, "acme", ticket));
        assert!(set_up.is_ok(), "the session sets a factor up");
        let consents = complete(list_my_consents(&scenario.app, "acme", ticket));
        let email = complete(describe_email(&scenario.app, "acme", ticket));
        let sessions = complete(list_my_sessions(&scenario.app, "acme", ticket));
        // Refused before the password is read: a wrong one is not said wrong.
        let (other, wrong) = (uuid::Uuid::nil(), Some(Secret::new(b"a guess".to_vec())));
        let end = end_my_other_session(&scenario.app, "acme", ticket, other, wrong, None, &[]);
        let ended = complete(end).map(|_| ());
        for refused in [
            consents.map(|_| ()),
            email.map(|_| ()),
            sessions.map(|_| ()),
            ended,
        ] {
            assert_eq!(
                refused.map_err(|failure| failure.code),
                Err(ErrorCode::SessionRequired)
            );
        }
        assert!(!is_given_a_code(&scenario, &owed.ticket));
    }

    #[test]
    fn a_person_is_sent_to_set_up_a_security_key_only_where_this_node_serves_keys() {
        use crate::testkit::crypto::UnservedKeys;

        for served in [true, false] {
            let mut scenario = Scenario::start();
            if !served {
                scenario.app.security_keys = std::sync::Arc::new(UnservedKeys);
            }
            scenario.ask_sign_in_policy(required());
            let waiting = wait_for_sign_in(&scenario, "webapp");
            let step = scenario.answer_on_the_page(&waiting, password(PASSWORD));
            let Ok(SignInStep::SecondFactorSetUpRequired(owed)) = step else {
                panic!("the person sets a factor up: {step:?}");
            };
            assert_eq!(owed.keys_served, served);
        }
    }

    #[test]
    fn a_code_given_before_the_realm_asked_a_second_factor_is_refused_after() {
        use crate::oidc::token::{TokenRequest, grant_token};

        let scenario = Scenario::start();
        let ticket = scenario.sign_in("openid").ticket;
        let Ok(Authorization::Granted { response }) =
            scenario.ask_code("webapp", Some(&ticket), None, None)
        else {
            panic!("a session that answers is given a code");
        };
        let code = response.read_parameter("code").expect("a code").to_owned();

        scenario.ask_sign_in_policy(required());

        let exchange = TokenRequest {
            grant_type: Some("authorization_code"),
            client_id: Some("webapp"),
            code: Some(&code),
            redirect_uri: Some(CALLBACK),
            code_verifier: Some(VERIFIER),
            ..TokenRequest::default()
        };
        let exchanged = complete(grant_token(&scenario.app, "acme", exchange));
        assert!(exchanged.is_err(), "the code dies with what made it");
    }

    #[test]
    fn a_session_older_than_the_realm_allows_is_asked_to_sign_in_again() {
        let scenario = Scenario::start();
        let ticket = scenario.sign_in("openid").ticket;
        scenario.ask_sign_in_policy(bounded(300));

        scenario.clock.advance(Elapsed::from_secs(299));
        assert!(is_given_a_code(&scenario, &ticket));
        scenario.clock.advance(Elapsed::from_secs(1));
        let asked = scenario.ask_code("webapp", Some(&ticket), None, None);
        assert!(matches!(asked, Ok(Authorization::SignInRequired { .. })));
        let silent = scenario.ask_code("webapp", Some(&ticket), None, Some("none"));
        let Err(AuthorizationRefusal::Returned { response }) = silent else {
            panic!("a silent request is told: {silent:?}");
        };
        assert_eq!(response.read_parameter("error"), Some("login_required"));
    }

    #[test]
    fn the_age_of_the_realm_leaves_refresh_and_offline_sessions_alone() {
        let scenario = Scenario::start();
        scenario.register_partner();
        let offline = scenario.sign_in_and_consent("partner", "openid offline_access");
        let online = scenario.sign_in("openid");
        scenario.ask_sign_in_policy(bounded(300));

        scenario.clock.advance(Elapsed::from_mins(10));

        assert!(!is_given_a_code(&scenario, &online.ticket));
        let refresh_token = online.tokens.refresh_token.expect("a refresh token");
        assert!(scenario.refresh(&refresh_token).is_ok());
        let refresh_token = offline.tokens.refresh_token.expect("a refresh token");
        assert!(scenario.refresh_as("partner", &refresh_token, None).is_ok());
    }

    #[test]
    fn an_unknown_name_and_a_wrong_password_are_refused_alike_where_the_realm_asks_a_second_factor()
    {
        let scenario = Scenario::start();
        scenario.ask_sign_in_policy(required());
        let waiting = wait_for_sign_in(&scenario, "webapp");

        let unknown = SignInAnswer::Password {
            name: "grace",
            password: Secret::new(PASSWORD.as_bytes().to_vec()),
        };
        for answer in [unknown, password("not her password")] {
            let refused = scenario.answer_on_the_page(&waiting, answer);
            assert_eq!(
                refused.map(|_| ()).map_err(|failure| failure.code),
                Err(ErrorCode::SignInFailed)
            );
        }
    }

    #[test]
    fn a_session_that_does_not_answer_still_logs_out_and_tells_its_clients() {
        use crate::oidc::logout::{LogoutParameters, begin_logout, confirm_logout};

        let scenario = Scenario::start();
        scenario.register_posted(
            "posted",
            "https://rp.saffui.github.io/backchannel?from=idp",
            None,
        );
        let hinted = scenario.sign_in("openid");
        let confirmed = scenario.sign_in("openid");
        for signed_in in [&hinted, &confirmed] {
            scenario.grant_in_session("posted", "openid", None, &signed_in.ticket);
        }
        scenario.ask_sign_in_policy(required());

        let identity = hinted
            .tokens
            .id_token
            .as_deref()
            .expect("an identity token");
        let hint = LogoutParameters {
            id_token_hint: Some(identity),
            ..LogoutParameters::default()
        };
        let ended = complete(begin_logout(
            &scenario.app,
            "acme",
            hint,
            Some(&hinted.ticket),
        ));
        ended.expect("a sign-out");
        complete(confirm_logout(&scenario.app, "acme", &confirmed.ticket)).expect("a sign-out");

        let told = scenario.read_notices();
        assert_eq!(told.len(), 2, "each session tells the client it served");
        let chain = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm());
        let endings = chain
            .iter()
            .filter(|event| event["kind"] == "session.ended");
        let queued = endings.map(|event| event["payload"]["backchannel_notices_queued"].clone());
        assert_eq!(queued.collect::<Vec<_>>(), [json!(1), json!(1)]);
    }

    fn refused(
        scenario: &Scenario,
        waiting: &(uuid::Uuid, Secret),
        answer: SignInAnswer<'_>,
    ) -> Result<(), ErrorCode> {
        let step = scenario.answer_on_the_page(waiting, answer);
        step.map(|_| ()).map_err(|failure| failure.code)
    }

    /// Ends every session of the realm, as a sign-out or a sign-in past the
    /// most a person keeps would.
    fn end_every_session(state: &mut crate::testkit::memory::State) {
        use crate::login::session::SessionState;

        for session in state.sessions.values_mut().flatten() {
            session.state = SessionState::Ended;
        }
    }

    #[test]
    fn a_sign_in_whose_session_stops_standing_is_answered_by_how() {
        use crate::audit::EventKind::SessionOpened;
        use crate::login::store::SecurityKey;

        // A key set up between the opening of the session and its reading.
        let scenario = Scenario::start();
        let waiting = wait_for_sign_in(&scenario, "webapp");
        let (realm, ada, now) = (
            scenario.scope.realm().as_uuid(),
            scenario.find_ada(),
            scenario.app.now(),
        );
        scenario
            .storage
            .change_after_commit_recording(SessionOpened, move |state| {
                let key = SecurityKey {
                    credential_id: b"meanwhile".to_vec(),
                    person: ada,
                    record: Vec::new(),
                    created_at: now,
                    last_used_at: None,
                };
                state.security_keys.entry(realm).or_default().push(key);
            });
        assert_eq!(
            refused(&scenario, &waiting, password(PASSWORD)),
            Err(ErrorCode::SecondFactorNowRequired)
        );
        let kinds = scenario.read_event_kinds();
        assert_eq!(kinds.last().map(String::as_str), Some("session.ended"));
        // A session ended meanwhile, by a sign-out or past the most sessions
        // of a person alike, under either rule.
        for policy in [SignInPolicy::default(), required()] {
            let scenario = Scenario::start();
            scenario.ask_sign_in_policy(policy);
            let waiting = wait_for_sign_in(&scenario, "webapp");
            let storage = &scenario.storage;
            storage.change_after_commit_recording(SessionOpened, end_every_session);
            assert_eq!(
                refused(&scenario, &waiting, password(PASSWORD)),
                Err(ErrorCode::AuthorizationRequestExpired),
                "{policy:?}"
            );
        }
    }

    /// A session two factors opened is read again as any other: ended since,
    /// or its application taken away, whether a key is left or nothing.
    #[test]
    fn a_sign_in_by_two_factors_whose_session_stops_standing_starts_again() {
        use crate::audit::EventKind::SessionOpened;
        use crate::testkit::memory::State;

        let losses: [fn(&mut State); 3] = [
            end_every_session,
            |state| state.totp.clear(),
            |state| {
                state.totp.clear();
                state.security_keys.clear();
            },
        ];
        for policy in [SignInPolicy::default(), required()] {
            for (loss, lose) in losses.into_iter().enumerate() {
                let scenario = Scenario::start();
                let owner = scenario.sign_in("openid").ticket;
                let typed = scenario.enroll_authenticator(&owner);
                let proved = scenario.sign_in_with_code(&typed);
                scenario.enroll_security_key(&proved, "k1");
                scenario.clock.advance(Elapsed::from_secs(30));
                scenario.ask_sign_in_policy(policy);
                let waiting = wait_for_sign_in(&scenario, "webapp");
                let step = scenario.answer_on_the_page(&waiting, password(PASSWORD));
                assert!(matches!(step, Ok(SignInStep::SecondFactorRequired(_))));
                let storage = &scenario.storage;
                storage.change_after_commit_recording(SessionOpened, lose);
                let code = scenario.read_code_now(&typed);
                assert_eq!(
                    refused(&scenario, &waiting, SignInAnswer::Code(&code)),
                    Err(ErrorCode::AuthorizationRequestExpired),
                    "{loss} {policy:?}"
                );
            }
        }
    }

    /// A request of `partner` that waits for the consent of `ada`, signed in
    /// on its page, and what the page shows.
    fn wait_for_consent(scenario: &Scenario) -> ((uuid::Uuid, Secret), SessionTicket, String) {
        use crate::consent::answer::describe_consent;

        scenario.register_partner();
        let waiting = wait_for_sign_in(scenario, "partner");
        let step = scenario.answer_on_the_page(&waiting, password(PASSWORD));
        let Ok(SignInStep::ConsentRequired(signed_in)) = step else {
            panic!("the person allows the client first: {step:?}");
        };
        let ticket = Some(&signed_in.ticket);
        let page = complete(describe_consent(
            &scenario.app,
            "acme",
            waiting.0,
            &waiting.1,
            ticket,
        ));
        let shown = page.expect("the page").shown;
        (waiting, signed_in.ticket, shown)
    }

    fn answer_consent(
        scenario: &Scenario,
        waiting: &(uuid::Uuid, Secret),
        ticket: &SessionTicket,
        shown: String,
    ) -> Result<(), ErrorCode> {
        use crate::consent::answer::{ConsentDecision, answer_consent};

        let (request, browser_secret) = waiting;
        let allowed = ConsentDecision::Allow { shown };
        let answered = answer_consent(
            &scenario.app,
            "acme",
            *request,
            browser_secret,
            Some(ticket),
            allowed,
        );
        complete(answered)
            .map(|_| ())
            .map_err(|failure| failure.code)
    }

    #[test]
    fn a_consent_answered_past_the_age_of_the_realm_gives_no_code() {
        let scenario = Scenario::start();
        scenario.ask_sign_in_policy(bounded(300));
        let (waiting, ticket, shown) = wait_for_consent(&scenario);

        scenario.clock.advance(Elapsed::from_mins(5));

        let answered = answer_consent(&scenario, &waiting, &ticket, shown);
        assert_eq!(answered, Err(ErrorCode::AuthorizationRequestExpired));
    }

    #[test]
    fn a_consent_answered_after_the_realm_asked_a_second_factor_gives_no_code() {
        let scenario = Scenario::start();
        let (waiting, ticket, shown) = wait_for_consent(&scenario);

        scenario.ask_sign_in_policy(required());

        let answered = answer_consent(&scenario, &waiting, &ticket, shown);
        assert_eq!(answered, Err(ErrorCode::AuthorizationRequestExpired));
    }
}
