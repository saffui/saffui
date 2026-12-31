use time::Duration;
use uuid::Uuid;

use super::outbox::Passage;
use crate::app::App;
use crate::clients::register::ClientChecker;
use crate::clients::subject::WantedSubject;
use crate::events::backchannel::{
    CatchUpClient, CatchUpRoom, ClaimedNotice, DeferringRealm, NoticeChoice, NoticeClaim,
    NoticeClaimed, NoticeClient, NoticeCrowds, NoticeRelay,
};
use crate::events::relay::{Claim, Claimed, ClaimedMessage, Relay, Settled, Settlement, Share};
use crate::events::{Channel, NoticeRecipient, NoticeSource, OutboxMessage};
use crate::ids::mint_id;
use crate::login::store::{ClientAllowances, DeferredPairs, Keeping};
use crate::ports::storage::UnitOfWork;
use crate::tenancy::RealmScope;
use crate::testkit::fixtures::{create_person, create_realm};

/// What a claim asks be left of a notice: a call of ten seconds that starts
/// within five. And the life of a notice.
const LEFT: Duration = Duration::seconds(15);
const LIFETIME: Duration = Duration::seconds(120);
const LEASE: Duration = Duration::seconds(30);
/// More than a step of the contract takes on a database, whose clock runs.
const MARGIN: Duration = Duration::seconds(5);

/// What a take may remove of each client, when none is bounded.
pub const NO_CLIENT_BOUND: ClientAllowances = ClientAllowances {
    admin_made: u32::MAX,
    self_registered: u32::MAX,
    named: Vec::new(),
};

fn describe(app: &App, channel: Channel) -> OutboxMessage {
    let recipient = (channel == Channel::BackchannelLogout).then(|| NoticeRecipient {
        client_id: "posted".to_owned(),
        self_registered: false,
        source: NoticeSource::Ending,
    });
    OutboxMessage {
        id: mint_id(app).expect("an identifier"),
        channel,
        purpose: None,
        recipient,
        sealed_content: b"sealed".to_vec(),
        lifetime: LIFETIME,
    }
}

/// A notice of `client_id`, a client an administrator made.
fn describe_for(app: &App, client_id: &str) -> OutboxMessage {
    describe_of(app, client_id, false)
}

fn describe_of(app: &App, client_id: &str, self_registered: bool) -> OutboxMessage {
    OutboxMessage {
        recipient: Some(NoticeRecipient {
            client_id: client_id.to_owned(),
            self_registered,
            source: NoticeSource::Ending,
        }),
        ..describe(app, Channel::BackchannelLogout)
    }
}

async fn write(app: &App, scope: RealmScope, messages: &[&OutboxMessage]) {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let messages: Vec<OutboxMessage> = messages.iter().map(|message| (*message).clone()).collect();
    work.insert_outbox_messages(&messages)
        .await
        .expect("the messages");
    work.commit().await.expect("a commit");
}

fn make_claim(app: &App) -> Claim {
    Claim {
        token: mint_id(app).expect("an identifier"),
        held_for: LEASE,
        passed_over: Vec::new(),
    }
}

async fn claim_of(
    app: &App,
    relay: &dyn NoticeRelay,
    choice: NoticeChoice<'_>,
) -> Option<ClaimedNotice> {
    claim_crowded(app, relay, choice, &NoticeCrowds::default()).await
}

/// The same, with the realms and tenants whose names wait.
async fn claim_crowded(
    app: &App,
    relay: &dyn NoticeRelay,
    choice: NoticeChoice<'_>,
    crowded: &NoticeCrowds,
) -> Option<ClaimedNotice> {
    let claim = make_claim(app);
    let asked = NoticeClaim {
        claim: &claim,
        left: LEFT,
        choice,
        crowded,
    };
    match relay.claim_notice(&asked).await.expect("an answer") {
        NoticeClaimed::Notice(claimed) => {
            assert_eq!(claimed.message.token, claim.token);
            Some(claimed)
        }
        NoticeClaimed::Nothing => None,
        NoticeClaimed::Undecodable => panic!("a row it wrote and cannot decode"),
    }
}

async fn claim(app: &App, relay: &dyn NoticeRelay) -> Option<ClaimedMessage> {
    claim_of(app, relay, NoticeChoice::AdminsFirst)
        .await
        .map(|claimed| claimed.message)
}

async fn claim_one(app: &App, relay: &dyn NoticeRelay) -> ClaimedMessage {
    claim(app, relay).await.expect("a notice that is due")
}

async fn settle(
    relay: &dyn NoticeRelay,
    claimed: &ClaimedMessage,
    settlement: Settlement,
) -> Settled {
    let settled = relay.settle_notice(claimed, settlement, LEFT).await;
    settled.expect("an answer")
}

async fn count_removed(relay: &dyn NoticeRelay, most: u32) -> usize {
    let removed = relay.remove_expired_notices(most, LEFT).await;
    removed.expect("an answer").len()
}

/// What every storage must answer of the notices of back-channel logout,
/// rows of the outbox on a channel of their own, to the passes that post
/// them. The outbox must be empty, and the clock of `app` the one it judges
/// by. `mail` is the relay of the same outbox for the mail.
///
/// # Panics
///
/// Panics at the first answer the contract does not allow.
pub async fn check_notices_contract(
    app: &App,
    relay: &dyn NoticeRelay,
    mail: &dyn Relay,
    passage: &dyn Passage,
) {
    let scope = create_realm(app, "contract-notices").await;
    check_that_each_channel_is_taken_by_its_own_relay(app, relay, mail, passage, scope).await;
    check_that_a_claim_reads_the_client_and_the_key_of_its_notice(app, relay, scope).await;
    check_that_a_claim_takes_clients_an_administrator_made_first_and_alone_when_it_names(
        app, relay,
    )
    .await;
    check_that_a_claim_by_age_takes_the_oldest_and_a_crowded_realm_its_own_alone(app, relay).await;
    check_that_a_claim_passes_over_a_crowded_realm_or_tenant_and_takes_the_others(app, relay).await;
    check_that_a_notice_is_claimed_while_a_call_ends_before_it_expires(app, relay, passage, scope)
        .await;
    check_that_a_notice_waits_only_when_a_call_ends_before_it_expires(app, relay, passage, scope)
        .await;
    check_that_a_claim_that_ran_out_settles_nothing(app, relay, passage, scope).await;
    check_that_the_realms_that_keep_pairs_are_listed_tenants_with_room_first(app, relay).await;
    check_that_a_client_is_counted_in_its_own_realm_alone(app, relay).await;
    check_that_the_pair_of_a_client_disabled_since_is_removed_untold(app).await;
    check_that_a_take_passes_over_a_client_allowed_none_and_bounds_the_others(app, passage).await;
    check_that_a_take_without_the_share_reads_no_pair_of_clients_that_registered_themselves(app)
        .await;
    check_that_a_take_reads_past_a_client_that_registered_itself_passed_over(app, passage).await;
}

/// A client allowed none: none of its pairs is taken, kept first and more
/// than a take reads though they are; of the others, as many as each is
/// allowed, by its name or by its kind, those kept first, and the take says
/// it left some, of a client an administrator made or of one that registered
/// itself. None allowed any, none is taken and none said left; each allowed
/// any, the rest is taken, and none left.
async fn check_that_a_take_passes_over_a_client_allowed_none_and_bounds_the_others(
    app: &App,
    passage: &dyn Passage,
) {
    let scope = create_realm(app, "contract-pairs-allowed").await;
    let administrator = ClientChecker::Administrator(scope.tenant());
    let mut clients = Vec::new();
    for checker in [
        administrator,
        administrator,
        administrator,
        ClientChecker::Registration(scope.realm()),
    ] {
        clients.push(register_client_to_tell(app, scope, checker).await);
    }
    keep_pairs_of_client(app, scope, &clients[0], 30).await;
    let mut oldest = keep_pairs_of_client(app, scope, &clients[1], 2).await;
    passage.let_pass(Duration::seconds(1)).await;
    for (client_id, pairs) in clients[1..].iter().zip([1, 1, 3]) {
        keep_pairs_of_client(app, scope, client_id, pairs).await;
    }
    let allowed = ClientAllowances {
        admin_made: 25,
        self_registered: 1,
        named: vec![(clients[0].clone(), 0), (clients[1].clone(), 2)],
    };
    let count_of = |taken: &DeferredPairs| -> Vec<usize> {
        let count = |id: &String| {
            let of_client = taken
                .pairs
                .iter()
                .filter(|pair| pair.client.client_id == *id);
            of_client.count()
        };
        clients.iter().map(count).collect()
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");

    let taken = work.take_deferred_pairs(25, 0, &allowed, app.now()).await;

    let taken = taken.expect("the pairs");
    assert_eq!(
        (count_of(&taken), taken.cut_short),
        (vec![0, 2, 1, 0], true),
        "the share spent, a client an administrator made alone left some"
    );
    let mut bounded: Vec<Uuid> = taken
        .pairs
        .iter()
        .filter(|pair| pair.client.client_id == clients[1])
        .map(|pair| pair.session)
        .collect();
    bounded.sort_unstable();
    oldest.sort_unstable();
    assert_eq!(bounded, oldest, "the pairs of a bounded client kept first");
    let shared = work.take_deferred_pairs(25, 25, &allowed, app.now()).await;
    let shared = shared.expect("the pairs");
    assert_eq!(
        (count_of(&shared), shared.cut_short),
        (vec![0, 1, 0, 1], true),
        "a client that registered itself alone left some"
    );
    let none = ClientAllowances::default();
    let untaken = work.take_deferred_pairs(25, 25, &none, app.now()).await;
    let untaken = untaken.expect("the pairs");
    assert_eq!(
        (count_of(&untaken), untaken.cut_short),
        (vec![0; 4], false),
        "none taken, none said left"
    );
    let rest = work
        .take_deferred_pairs(50, 50, &NO_CLIENT_BOUND, app.now())
        .await
        .expect("the pairs");
    assert_eq!(
        (count_of(&rest), rest.cut_short),
        (vec![30, 0, 0, 2], false)
    );
    work.commit().await.expect("a commit");
}

/// The share of clients that registered themselves spent, a take reads none
/// of their pairs: those of one past its allowance alone, it takes none and
/// is not cut short; beside them, it takes those of a client an
/// administrator made allowed as many as it keeps, and is not cut short.
async fn check_that_a_take_without_the_share_reads_no_pair_of_clients_that_registered_themselves(
    app: &App,
) {
    let scope = create_realm(app, "contract-pairs-no-share").await;
    let checker = ClientChecker::Registration(scope.realm());
    let itself = register_client_to_tell(app, scope, checker).await;
    keep_pairs_of_client(app, scope, &itself, 30).await;
    let allowed = |named| ClientAllowances {
        admin_made: 25,
        self_registered: 5,
        named,
    };
    let unnamed = allowed(Vec::new());
    let mut work = app.storage.begin(scope).await.expect("a unit of work");

    let alone = work.take_deferred_pairs(25, 0, &unnamed, app.now()).await;

    let alone = alone.expect("the pairs");
    assert_eq!((alone.pairs.len(), alone.cut_short), (0, false));
    work.commit().await.expect("a commit");
    let checker = ClientChecker::Administrator(scope.tenant());
    let made = register_client_to_tell(app, scope, checker).await;
    keep_pairs_of_client(app, scope, &made, 3).await;
    let exactly = allowed(vec![(made.clone(), 3)]);
    let mut work = app.storage.begin(scope).await.expect("a unit of work");

    let beside = work.take_deferred_pairs(25, 0, &exactly, app.now()).await;

    let beside = beside.expect("the pairs");
    let told: Vec<&str> = beside
        .pairs
        .iter()
        .map(|pair| pair.client.client_id.as_str())
        .collect();
    assert_eq!((told, beside.cut_short), (vec![made.as_str(); 3], false));
    work.commit().await.expect("a commit");
}

/// A client that registered itself allowed none, whose pairs were kept
/// first and more than a take reads: the take reads past them, and answers
/// the pair of another that registered itself.
async fn check_that_a_take_reads_past_a_client_that_registered_itself_passed_over(
    app: &App,
    passage: &dyn Passage,
) {
    let scope = create_realm(app, "contract-pairs-passed-itself").await;
    let checker = ClientChecker::Registration(scope.realm());
    let passed = register_client_to_tell(app, scope, checker).await;
    let other = register_client_to_tell(app, scope, checker).await;
    keep_pairs_of_client(app, scope, &passed, 30).await;
    passage.let_pass(Duration::seconds(1)).await;
    keep_pairs_of_client(app, scope, &other, 1).await;
    let allowed = ClientAllowances {
        admin_made: 25,
        self_registered: 5,
        named: vec![(passed, 0)],
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");

    let taken = work.take_deferred_pairs(25, 25, &allowed, app.now()).await;

    let taken = taken.expect("the pairs");
    let told: Vec<&str> = taken
        .pairs
        .iter()
        .map(|pair| pair.client.client_id.as_str())
        .collect();
    assert_eq!((told, taken.cut_short), (vec![other.as_str()], false));
    work.commit().await.expect("a commit");
}

/// Two realms of one tenant whose tokens of the catch-up name a client of
/// one identifier: each realm is listed with those of its own.
async fn check_that_a_client_is_counted_in_its_own_realm_alone(app: &App, relay: &dyn NoticeRelay) {
    let first = create_realm(app, "contract-twins-one").await;
    let second = create_realm_beside(app, first, "contract-twins-two").await;
    for (scope, count) in [(first, 25), (second, 3)] {
        keep_pairs_to_tell(app, scope, 1).await;
        let tokens: Vec<OutboxMessage> = (0..count)
            .map(|_| describe_deferred(app, "twin", false, NoticeSource::Deferred))
            .collect();
        write(app, scope, &tokens.iter().collect::<Vec<_>>()).await;
    }
    let bounds = CatchUpRoom {
        tokens: 100,
        self_registered: 25,
        set: 25,
    };

    let listed = relay.list_deferring_realms(100, bounds).await;

    let twins: Vec<(String, Vec<CatchUpClient>)> = listed
        .expect("the realms")
        .into_iter()
        .filter(|realm| realm.name.starts_with("contract-twins"))
        .map(|realm| (realm.name, realm.clients))
        .collect();
    let twin = |unposted| CatchUpClient {
        client_id: "twin".to_owned(),
        self_registered: false,
        unposted,
    };
    assert_eq!(
        twins,
        [
            ("contract-twins-one".to_owned(), vec![twin(25)]),
            ("contract-twins-two".to_owned(), vec![twin(3)]),
        ]
    );
}

/// Creates a realm of that name in the tenant of `scope`, born as the first
/// realm of a tenant is, and returns its scope.
pub(crate) async fn create_realm_beside(app: &App, scope: RealmScope, name: &str) -> RealmScope {
    use crate::audit::EventKind;
    use crate::audit::append::record_event;
    use crate::keys::generate::{create_first_keys, generate_first_keys};
    use crate::tenancy::{Realm, RealmId, RealmName};

    let realm = Realm {
        id: RealmId::from_uuid(mint_id(app).expect("an identifier")),
        tenant: scope.tenant(),
        name: RealmName::parse(name).expect("a realm name"),
        enabled: true,
        created_at: app.now(),
    };
    let beside = RealmScope::bind(realm.tenant, realm.id);
    let keys = generate_first_keys(app).await.expect("its keys");
    let mut work = app.storage.begin(beside).await.expect("a unit of work");
    work.insert_realm(&realm).await.expect("a realm");
    let created = serde_json::json!({ "name": name });
    let recorded = record_event(app, work.as_mut(), EventKind::RealmCreated, created).await;
    recorded.expect("its creation");
    create_first_keys(app, work.as_mut(), keys)
        .await
        .expect("its keys");
    work.commit().await.expect("a commit");
    beside
}

/// A client disabled since its pair was kept: the pair is removed unsigned,
/// and counted; that of a client still enabled is taken.
async fn check_that_the_pair_of_a_client_disabled_since_is_removed_untold(app: &App) {
    let scope = create_realm(app, "contract-pairs-disabled").await;
    let names = keep_pairs_to_tell(app, scope, 2).await;
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.disable_client(&names[0]).await, Ok(true));

    let taken = work
        .take_deferred_pairs(10, 10, &NO_CLIENT_BOUND, app.now())
        .await;

    let taken = taken.expect("the pairs");
    let told: Vec<&str> = taken
        .pairs
        .iter()
        .map(|pair| pair.client.client_id.as_str())
        .collect();
    assert_eq!((told, taken.dropped), (vec![names[1].as_str()], 1));
}

/// Keeps the pairs of a session and each of `clients` clients to tell in the
/// realm of `scope`, as an ending past the hundred tokens it signs does, and
/// returns the identifiers of those clients.
///
/// # Panics
///
/// Panics when the pairs cannot be kept.
pub async fn keep_pairs_to_tell(app: &App, scope: RealmScope, clients: usize) -> Vec<String> {
    keep_pairs_of(
        app,
        scope,
        clients,
        ClientChecker::Administrator(scope.tenant()),
    )
    .await
}

/// As [`keep_pairs_to_tell`], of clients that registered themselves.
///
/// # Panics
///
/// Panics when the pairs cannot be kept.
pub async fn keep_self_registered_pairs_to_tell(
    app: &App,
    scope: RealmScope,
    clients: usize,
) -> Vec<String> {
    keep_pairs_of(
        app,
        scope,
        clients,
        ClientChecker::Registration(scope.realm()),
    )
    .await
}

/// A session of a person of its own, and the clients an administrator made
/// that it served, none of them told yet.
pub struct ServedToTell {
    pub person: Uuid,
    pub session: Uuid,
    pub clients: Vec<String>,
}

/// Registers `clients` clients an administrator made, each posted its logout
/// tokens, and a session that served them all, in the realm of `scope`: no
/// pair is kept yet.
///
/// # Panics
///
/// Panics when they cannot be written.
pub async fn serve_clients_to_tell(app: &App, scope: RealmScope, clients: usize) -> ServedToTell {
    let checker = ClientChecker::Administrator(scope.tenant());
    let person = create_person_of_its_own(app, scope).await;
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let served = serve_in(app, work.as_mut(), (person, clients), checker).await;
    work.commit().await.expect("a commit");
    served
}

/// Keeps the pairs of a session and each client it served, as an ending past
/// the hundred tokens it signs does: the unit writes nothing else.
///
/// # Panics
///
/// Panics when the pairs cannot be kept.
pub async fn keep_served_pairs(app: &App, scope: RealmScope, served: &ServedToTell) {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    keep_in(app, work.as_mut(), served).await;
    work.commit().await.expect("a commit");
}

async fn keep_pairs_of(
    app: &App,
    scope: RealmScope,
    clients: usize,
    checker: ClientChecker,
) -> Vec<String> {
    let person = create_person_of_its_own(app, scope).await;
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let served = serve_in(app, work.as_mut(), (person, clients), checker).await;
    keep_in(app, work.as_mut(), &served).await;
    work.commit().await.expect("a commit");
    served.clients
}

/// Its own person: a realm may keep the pairs of many.
async fn create_person_of_its_own(app: &App, scope: RealmScope) -> Uuid {
    let tag = mint_id(app).expect("an identifier").simple().to_string();
    let username = format!("p{tag}");
    let person = create_person(app, scope, &username, "correct horse battery").await;
    person.id
}

/// Registers the clients of `person`, as `checker` would, and a session of
/// hers that served them.
async fn serve_in(
    app: &App,
    work: &mut dyn UnitOfWork,
    (person, clients): (Uuid, usize),
    checker: ClientChecker,
) -> ServedToTell {
    // The head of an identifier is the instant it was made, which two calls
    // may share: its tail is drawn.
    let tag = mint_id(app).expect("an identifier").simple().to_string();
    let names: Vec<String> = (0..clients)
        .map(|at| format!("posted-{at}-{}", &tag[tag.len() - 12..]))
        .collect();
    for name in &names {
        register_posted(app, work, name, checker).await;
    }
    let now = app.now();
    let session = describe_session(app, person);
    work.insert_session(&session).await.expect("a session");
    for name in &names {
        work.record_served_client(session.id, name, now)
            .await
            .expect("a line");
    }
    ServedToTell {
        person,
        session: session.id,
        clients: names,
    }
}

/// An active browser session of `person`, opened an hour ago.
fn describe_session(app: &App, person: Uuid) -> crate::login::session::Session {
    use crate::login::session::{AuthenticationMethod, Session, SessionKind, SessionState};

    let now = app.now();
    Session {
        id: mint_id(app).expect("an identifier"),
        person,
        secret_digest: vec![4; 32],
        state: SessionState::Active,
        kind: SessionKind::Browser,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: now - Duration::hours(1),
        expires_at: now + Duration::hours(1),
    }
}

/// Registers one client posted its logout tokens in the realm of `scope`, as
/// `checker` would, and returns its identifier.
///
/// # Panics
///
/// Panics when it cannot be written.
pub async fn register_client_to_tell(
    app: &App,
    scope: RealmScope,
    checker: ClientChecker,
) -> String {
    let tag = mint_id(app).expect("an identifier").simple().to_string();
    let client_id = format!("one-{}", &tag[tag.len() - 12..]);
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    register_posted(app, work.as_mut(), &client_id, checker).await;
    work.commit().await.expect("a commit");
    client_id
}

/// Keeps the pairs of `sessions` sessions of a person of its own, each
/// served by `client_id` alone, as endings past the hundred tokens they sign
/// do: one client, as many pairs. Returns those sessions.
///
/// # Panics
///
/// Panics when the pairs cannot be kept.
pub async fn keep_pairs_of_client(
    app: &App,
    scope: RealmScope,
    client_id: &str,
    sessions: usize,
) -> Vec<Uuid> {
    let person = create_person_of_its_own(app, scope).await;
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let now = app.now();
    let mut ended = Vec::with_capacity(sessions);
    for _ in 0..sessions {
        let session = describe_session(app, person);
        work.insert_session(&session).await.expect("a session");
        let served = work.record_served_client(session.id, client_id, now).await;
        served.expect("a line");
        ended.push(session.id);
    }
    let keeping = Keeping {
        person,
        ended: now,
        until: now + crate::login::session::DEFERRED_LIFETIME,
    };
    let kept = work.list_served_clients(&ended, 0, 0, Some(keeping)).await;
    let count = u64::try_from(sessions).expect("a count");
    assert_eq!(kept.map(|listed| listed.kept), Ok(count));
    work.commit().await.expect("a commit");
    ended
}

async fn keep_in(app: &App, work: &mut dyn UnitOfWork, served: &ServedToTell) {
    let now = app.now();
    let keeping = Keeping {
        person: served.person,
        ended: now,
        until: now + crate::login::session::DEFERRED_LIFETIME,
    };
    let kept = work
        .list_served_clients(&[served.session], 0, 0, Some(keeping))
        .await;
    let kept = kept.map(|listed| listed.kept);
    let clients = u64::try_from(served.clients.len()).expect("a count");
    assert_eq!(kept, Ok(clients));
}

/// Registers `client_id`, posted its logout tokens, as `checker` would.
async fn register_posted(
    app: &App,
    work: &mut dyn UnitOfWork,
    client_id: &str,
    checker: ClientChecker,
) {
    use crate::clients::register::{NewClient, check_new_client, register_client};

    let callbacks = ["https://app.example.org/cb".to_owned()];
    let scopes = ["openid".to_owned()];
    let wanted = NewClient {
        client_id,
        name: client_id,
        scopes: &scopes,
        capabilities: &[],
        redirect_uris: &callbacks,
        post_logout_redirect_uris: &[],
        frontchannel_logout_uri: None,
        backchannel_logout_uri: Some("https://rp.saffui.github.io/backchannel"),
        response_types: &[],
        public: true,
        requires_consent: false,
        id_token_signed_response_alg: None,
        auth_method: None,
        jwks: None,
        jwks_uri: None,
        request_uris: &[],
        initiate_login_uri: None,
        auth_signing_alg: None,
        request_object_signing_alg: None,
        require_signed_request_object: false,
        require_pkce: true,
        require_pushed_authorization_requests: false,
        created_by: None,
        subject: WantedSubject::Public,
    };
    let allowed = check_new_client(app, checker, wanted)
        .await
        .expect("a client");
    register_client(app, work, allowed)
        .await
        .expect("an application");
}

/// The realms of every tenant that keep pairs are listed, as many as asked,
/// each with the tokens of the catch-up of its tenant in the outbox, those of
/// clients an administrator made counted to one past room for a set and the
/// others to their share, of them those of clients that registered
/// themselves, and those same tokens by client: those of tenants with room
/// for a set first, then by name. One that keeps none is not listed; a token
/// a request wrote counts for none.
async fn check_that_the_realms_that_keep_pairs_are_listed_tenants_with_room_first(
    app: &App,
    relay: &dyn NoticeRelay,
) {
    let names = [
        "contract-keeps-c",
        "contract-keeps-b",
        "contract-keeps-a",
        "contract-keeps-none",
    ];
    let mut scopes = Vec::new();
    for name in names {
        scopes.push(create_realm(app, name).await);
    }
    assert_ne!(scopes[0].tenant(), scopes[1].tenant(), "two tenants");
    for scope in &scopes[..3] {
        keep_pairs_to_tell(app, *scope, 1).await;
    }
    // Past its room, thirty of them of clients that registered themselves.
    let full: Vec<OutboxMessage> = (0..120)
        .map(|at| {
            let (client_id, itself) = [("admin", false), ("itself", true)][usize::from(at < 30)];
            describe_deferred(app, client_id, itself, NoticeSource::Deferred)
        })
        .collect();
    write(app, scopes[2], &full.iter().collect::<Vec<_>>()).await;
    // Room for one set exactly, beside what requests wrote.
    let room: Vec<OutboxMessage> = (0..125)
        .map(|at| {
            let source = [NoticeSource::Deferred, NoticeSource::Ending][usize::from(at >= 75)];
            describe_deferred(app, "posted", false, source)
        })
        .collect();
    write(app, scopes[1], &room.iter().collect::<Vec<_>>()).await;
    // Of clients that registered themselves alone: their share takes the room.
    let shared: Vec<OutboxMessage> = (0..60)
        .map(|_| describe_deferred(app, "posted", true, NoticeSource::Deferred))
        .collect();
    write(app, scopes[0], &shared.iter().collect::<Vec<_>>()).await;
    let client = |client_id: &str, self_registered, unposted| CatchUpClient {
        client_id: client_id.to_owned(),
        self_registered,
        unposted,
    };
    let listed = |name: &str, scope: RealmScope, counts: (u32, u32), clients| DeferringRealm {
        name: name.to_owned(),
        tenant: scope.tenant().as_uuid(),
        unposted: counts.0,
        unposted_self_registered: counts.1,
        clients,
    };
    let bounds = CatchUpRoom {
        tokens: 100,
        self_registered: 25,
        set: 25,
    };
    let first = || {
        listed(
            "contract-keeps-b",
            scopes[1],
            (75, 0),
            vec![client("posted", false, 75)],
        )
    };

    assert_eq!(
        relay.list_deferring_realms(10, bounds).await,
        Ok(vec![
            first(),
            listed(
                "contract-keeps-c",
                scopes[0],
                (25, 25),
                vec![client("posted", true, 25)]
            ),
            listed(
                "contract-keeps-a",
                scopes[2],
                (76 + 25, 25),
                vec![client("admin", false, 76), client("itself", true, 25)]
            ),
        ])
    );
    assert_eq!(
        relay.list_deferring_realms(1, bounds).await,
        Ok(vec![first()]),
        "as many as asked"
    );
}

/// A notice of `client_id`, written by `source`.
fn describe_deferred(
    app: &App,
    client_id: &str,
    self_registered: bool,
    source: NoticeSource,
) -> OutboxMessage {
    OutboxMessage {
        recipient: Some(NoticeRecipient {
            client_id: client_id.to_owned(),
            self_registered,
            source,
        }),
        ..describe(app, Channel::BackchannelLogout)
    }
}

async fn check_that_each_channel_is_taken_by_its_own_relay(
    app: &App,
    relay: &dyn NoticeRelay,
    mail: &dyn Relay,
    passage: &dyn Passage,
    scope: RealmScope,
) {
    let (notice, message) = (
        describe(app, Channel::BackchannelLogout),
        describe(app, Channel::Email),
    );
    write(app, scope, &[&notice, &message]).await;

    let taken = claim_one(app, relay).await;
    assert_eq!(taken.id, notice.id, "the notice, and no message by mail");
    assert_eq!(claim(app, relay).await, None);
    let claim = make_claim(app);
    let Claimed::Message(by_mail) = mail
        .claim_message(Share::Codes, &claim)
        .await
        .expect("an answer")
    else {
        panic!("the message by mail");
    };
    assert_eq!(by_mail.id, message.id, "the message, and no notice");
    assert_eq!(
        mail.claim_message(Share::Codes, &make_claim(app)).await,
        Ok(Claimed::Nothing)
    );
    assert_eq!(
        settle(relay, &taken, Settlement::Returned).await,
        Settled::Written
    );
    assert_eq!(
        mail.settle_message(&by_mail, Settlement::Returned).await,
        Ok(Settled::Written)
    );

    // Each relay removes what it would not take any more of its own channel.
    passage.let_pass(LIFETIME).await;
    assert_eq!(count_removed(relay, 10).await, 1, "the notice alone");
    assert_eq!(count_removed(relay, 10).await, 0);
    let removed = mail.remove_expired_messages(10).await.expect("an answer");
    assert_eq!(removed.len(), 1, "the message alone");
}

async fn check_that_a_claim_reads_the_client_and_the_key_of_its_notice(
    app: &App,
    relay: &dyn NoticeRelay,
    scope: RealmScope,
) {
    let notice = describe_for(app, "told");
    write(app, scope, &[&notice]).await;
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let data_key = work.read_data_key().await.expect("the data key");
    drop(work);

    let claimed = claim_of(app, relay, NoticeChoice::AdminsFirst)
        .await
        .expect("the notice");

    assert_eq!(claimed.message.id, notice.id);
    assert_eq!(claimed.client_id, "told");
    assert!(data_key.is_some(), "a realm the contract made has one");
    assert_eq!(claimed.data_key, data_key, "its latest generation");
    assert_eq!(
        settle(relay, &claimed.message, Settlement::Removed).await,
        Settled::Written
    );
}

/// A claim takes the notices of clients an administrator made before those
/// of clients that registered themselves, due longer though these are; and
/// one that names clients takes a notice of a client an administrator made,
/// among them or none of them, never of one that registered itself.
/// A claim by age takes the notice due longest whatever its client; of a
/// realm whose names are asked already, those of clients that registered
/// themselves wait, never those of clients an administrator made, and the
/// other way.
async fn check_that_a_claim_by_age_takes_the_oldest_and_a_crowded_realm_its_own_alone(
    app: &App,
    relay: &dyn NoticeRelay,
) {
    let realm = create_realm(app, "contract-notices-age").await;
    let (itself, admins, later) = (
        describe_of(app, "itself", true),
        describe_for(app, "admins"),
        describe_of(app, "later", true),
    );
    write(app, realm, &[&itself]).await;
    write(app, realm, &[&admins]).await;
    write(app, realm, &[&later]).await;
    let crowded = vec![realm.realm().as_uuid()];

    let oldest = claim_of(app, relay, NoticeChoice::ByAge).await;
    let oldest = oldest.expect("the notice due longest");
    assert_eq!(
        oldest.message.id, itself.id,
        "whatever its client, before one an administrator made"
    );
    let apart = NoticeCrowds {
        self_registered_realms: crowded.clone(),
        ..NoticeCrowds::default()
    };
    let first = claim_crowded(app, relay, NoticeChoice::ByAge, &apart).await;
    let first = first.expect("the notice of a client an administrator made");
    assert_eq!(
        first.message.id, admins.id,
        "those that registered themselves wait"
    );
    let of_admins = NoticeCrowds {
        realms: crowded,
        ..NoticeCrowds::default()
    };
    let last = claim_crowded(app, relay, NoticeChoice::ByAge, &of_admins).await;
    let last = last.expect("the notice of a client that registered itself");
    assert_eq!(
        last.message.id, later.id,
        "those an administrator made wait, never the others"
    );
    for held in [&first.message, &oldest.message, &last.message] {
        assert_eq!(
            settle(relay, held, Settlement::Removed).await,
            Settled::Written
        );
    }
}

/// A claim passes over a realm whose names are asked already, and a tenant,
/// and takes a notice of another realm of the tenant, then of another tenant
/// and none of the tenant passed over: by age, and of clients an
/// administrator made first, as for clients that registered themselves.
async fn check_that_a_claim_passes_over_a_crowded_realm_or_tenant_and_takes_the_others(
    app: &App,
    relay: &dyn NoticeRelay,
) {
    let acme = create_realm(app, "contract-crowds").await;
    let beside = create_realm_beside(app, acme, "contract-crowds-beside").await;
    let other = create_realm(app, "contract-crowds-other").await;
    let (realm, tenant) = (acme.realm().as_uuid(), acme.tenant().as_uuid());
    let all = [NoticeChoice::ByAge, NoticeChoice::AdminsFirst];
    let sorts = all.map(|choice| (choice, false)).into_iter();
    for (choice, itself) in sorts.chain([(NoticeChoice::ByAge, true)]) {
        let notices = [acme, beside, other].map(|scope| (scope, describe_of(app, "rp", itself)));
        for (scope, notice) in &notices {
            write(app, *scope, &[notice]).await;
        }
        let crowds = |realms: Vec<Uuid>, tenants: Vec<Uuid>| {
            if itself {
                NoticeCrowds {
                    self_registered_realms: realms,
                    self_registered_tenants: tenants,
                    ..NoticeCrowds::default()
                }
            } else {
                NoticeCrowds {
                    realms,
                    tenants,
                    ..NoticeCrowds::default()
                }
            }
        };
        let (by_realm, by_tenant) = (crowds(vec![realm], vec![]), crowds(vec![], vec![tenant]));

        let beside_one = claim_crowded(app, relay, choice, &by_realm).await;
        let beside_one = beside_one.expect("a notice of another realm of the tenant");
        assert_eq!(beside_one.message.id, notices[1].1.id, "{choice:?}");
        let other_one = claim_crowded(app, relay, choice, &by_tenant).await;
        let other_one = other_one.expect("a notice of another tenant");
        assert_eq!(other_one.message.id, notices[2].1.id, "{choice:?}");
        let none = claim_crowded(app, relay, choice, &by_tenant).await;
        assert!(none.is_none(), "none of the tenant passed over");

        let last = claim_of(app, relay, choice).await.expect("the last notice");
        for held in [&beside_one.message, &other_one.message, &last.message] {
            assert_eq!(
                settle(relay, held, Settlement::Removed).await,
                Settled::Written
            );
        }
    }
}

async fn check_that_a_claim_takes_clients_an_administrator_made_first_and_alone_when_it_names(
    app: &App,
    relay: &dyn NoticeRelay,
) {
    let first = create_realm(app, "contract-notices-named").await;
    let second = create_realm(app, "contract-notices-other").await;
    let (itself, mute, quick, quick_elsewhere) = (
        describe_of(app, "itself", true),
        describe_for(app, "mute"),
        describe_for(app, "quick"),
        describe_for(app, "quick"),
    );
    write(app, first, &[&itself]).await;
    write(app, first, &[&mute, &quick]).await;
    write(app, second, &[&quick_elsewhere]).await;
    let name = |realm: RealmScope, client_id: &str| NoticeClient {
        realm: realm.realm().as_uuid(),
        client_id: client_id.to_owned(),
    };
    let named = [name(first, "quick")];

    let admins = claim_one(app, relay).await;

    assert_eq!(
        admins.id, mute.id,
        "of a client an administrator made, though one that registered itself is due longer"
    );
    let claimed = claim_of(app, relay, NoticeChoice::AmongThese(&named))
        .await
        .expect("its notice");
    assert_eq!(claimed.message.id, quick.id, "of the client named");
    let among = |named| claim_of(app, relay, NoticeChoice::AmongThese(named));
    assert_eq!(
        among(&named).await,
        None,
        "neither of another client nor of the same identifier in another realm"
    );
    assert_eq!(among(&[]).await, None, "none named");
    let itself_named = [name(first, "itself")];
    assert_eq!(
        among(&itself_named).await,
        None,
        "never one that registered itself"
    );
    let none_of = [name(second, "quick")];
    assert_eq!(
        claim_of(app, relay, NoticeChoice::NoneOfThese(&none_of)).await,
        None,
        "none of those named"
    );
    let other = claim_of(app, relay, NoticeChoice::NoneOfThese(&[])).await;
    let other = other.expect("a notice of a client not named");
    assert_eq!(other.message.id, quick_elsewhere.id);
    assert_eq!(
        claim_of(app, relay, NoticeChoice::NoneOfThese(&[])).await,
        None,
        "never one that registered itself"
    );
    let last = claim_one(app, relay).await;
    assert_eq!(last.id, itself.id, "of any client, last");
    for held in [&admins, &claimed.message, &other.message, &last] {
        assert_eq!(
            settle(relay, held, Settlement::Removed).await,
            Settled::Written
        );
    }
}

async fn check_that_a_notice_is_claimed_while_a_call_ends_before_it_expires(
    app: &App,
    relay: &dyn NoticeRelay,
    passage: &dyn Passage,
    scope: RealmScope,
) {
    let notice = describe(app, Channel::BackchannelLogout);
    write(app, scope, &[&notice]).await;

    // Thirty-five seconds left: fifteen fit.
    passage
        .let_pass(LIFETIME - LEFT - Duration::seconds(20))
        .await;
    let taken = claim_one(app, relay).await;
    assert_eq!(
        settle(relay, &taken, Settlement::Returned).await,
        Settled::Written
    );
    assert_eq!(count_removed(relay, 10).await, 0, "a claim would take it");

    // Ten left: no claim takes it, and it is removed unposted.
    passage.let_pass(Duration::seconds(25)).await;
    assert_eq!(claim(app, relay).await, None, "a call would outlive it");
    assert_eq!(count_removed(relay, 10).await, 1, "no claim would take it");
    assert_eq!(count_removed(relay, 10).await, 0);

    // Held as it comes to its end: whoever holds it settles it.
    let notice = describe(app, Channel::BackchannelLogout);
    write(app, scope, &[&notice]).await;
    passage.let_pass(LIFETIME - LEFT - MARGIN).await;
    let taken = claim_one(app, relay).await;
    passage.let_pass(MARGIN * 2).await;
    assert_eq!(count_removed(relay, 10).await, 0, "held, it stays");
    assert_eq!(
        settle(relay, &taken, Settlement::Removed).await,
        Settled::Written
    );
}

async fn check_that_a_notice_waits_only_when_a_call_ends_before_it_expires(
    app: &App,
    relay: &dyn NoticeRelay,
    passage: &dyn Passage,
    scope: RealmScope,
) {
    let notice = describe(app, Channel::BackchannelLogout);
    write(app, scope, &[&notice]).await;

    // Forty-five seconds, and fifteen after them, fit in the two minutes.
    let taken = claim_one(app, relay).await;
    let wait = Duration::seconds(45);
    let delayed = Settlement::Delayed { wait };
    assert_eq!(settle(relay, &taken, delayed).await, Settled::Written);
    passage.let_pass(wait - MARGIN).await;
    assert_eq!(claim(app, relay).await, None, "not due again yet");
    passage.let_pass(MARGIN).await;
    let again = claim_one(app, relay).await;
    assert_eq!((again.id, again.attempts), (notice.id, 2));

    // Seventy-five left: forty-five and fifteen fit, sixty-five do not.
    let late = Settlement::Delayed {
        wait: Duration::seconds(65),
    };
    assert_eq!(settle(relay, &again, late).await, Settled::NoTimeLeft);
    assert_eq!(
        settle(relay, &again, late).await,
        Settled::ClaimLost,
        "it left"
    );
    assert_eq!(claim(app, relay).await, None);
    passage.let_pass(LIFETIME).await;
    assert_eq!(count_removed(relay, 10).await, 0, "nothing is left of it");
}

async fn check_that_a_claim_that_ran_out_settles_nothing(
    app: &App,
    relay: &dyn NoticeRelay,
    passage: &dyn Passage,
    scope: RealmScope,
) {
    let notice = describe(app, Channel::BackchannelLogout);
    write(app, scope, &[&notice]).await;
    let taken = claim_one(app, relay).await;
    passage.let_pass(LEASE - MARGIN).await;
    assert_eq!(claim(app, relay).await, None, "held");
    assert_eq!(count_removed(relay, 10).await, 0, "held, it stays");

    // A node that stalled: once its claim ran out another takes the row, and
    // whatever the first says of it changes nothing.
    passage.let_pass(MARGIN).await;
    let taken_over = claim_one(app, relay).await;
    assert_eq!((taken_over.id, taken_over.attempts), (notice.id, 2));
    for settlement in [
        Settlement::Removed,
        Settlement::Delayed {
            wait: Duration::seconds(5),
        },
        Settlement::Delayed {
            wait: Duration::hours(1),
        },
        Settlement::Returned,
    ] {
        assert_eq!(
            settle(relay, &taken, settlement).await,
            Settled::ClaimLost,
            "{settlement:?}"
        );
    }
    assert_eq!(
        settle(relay, &taken_over, Settlement::Returned).await,
        Settled::Written,
        "the row is as the second claim left it"
    );
    let last = claim_one(app, relay).await;
    assert_eq!(
        (last.id, last.attempts),
        (notice.id, 2),
        "neither removed nor put off, its attempts as they were"
    );
    assert_eq!(
        settle(relay, &last, Settlement::Removed).await,
        Settled::Written
    );
}
