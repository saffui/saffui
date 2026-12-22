//! The notices of back-channel logout on Postgres: rows of the outbox on a
//! channel of their own, sealed for their row, that the relay of the mail
//! leaves and several nodes post once.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use async_trait::async_trait;
use pgcore::RELAY_ROLE;
use saffui_core::app::App;
use saffui_core::clients::register::ClientChecker;
use saffui_core::events::backchannel::deferred::write_deferred_notices;
use saffui_core::events::backchannel::enqueue::enqueue_logout_notices;
use saffui_core::events::backchannel::pace::NoticePaces;
use saffui_core::events::backchannel::send::{NoticeReport, NoticeSender, run_notice_pass};
use saffui_core::events::backchannel::{
    CatchUpRoom, LogoutNotice, NoticeChoice, NoticeClaim, NoticeClaimed, NoticeCrowds, NoticeLane,
    NoticeRelay,
};
use saffui_core::events::relay::{
    Claim, ClaimedMessage, Parts, PassBounds, RelayReport, Settled, Settlement,
};
use saffui_core::events::{NoticeSource, OUTBOX_MESSAGE_PURPOSE};
use saffui_core::ids::mint_id;
use saffui_core::login::store::ClientAllowances;
use saffui_core::ports::crypto::{
    CryptoFailure, GeneratedSigningKey, KeyCheckLane, KeyMakingFailure, KeyMakingGuard, SealPlace,
    SignatureAlgorithm, SignedSet, Signer, SigningSet, SigningTurn,
};
use saffui_core::ports::delivery::{CallFailure, LogoutCaller, LogoutRequest};
use saffui_core::secret::Secret;
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::contract::notices::{
    NO_CLIENT_BOUND, keep_pairs_of_client, keep_pairs_to_tell, register_client_to_tell,
};
use saffui_core::testkit::crypto::WeakSigner;
use saffui_core::testkit::delivery::{RecordingMailer, run_unhurried_pass};
use saffui_core::testkit::fixtures::create_realm;
use store::notice_relay::PgNoticeRelay;
use time::Duration;
use uuid::Uuid;

use super::count_waiting;
use crate::support;

/// What a round asks of each tenant, as the catch-up asks it.
const ROOM: CatchUpRoom = CatchUpRoom {
    tokens: 100,
    self_registered: 25,
    set: 25,
};

/// The realms a round lists, in its order, each with the tokens of the
/// catch-up of its tenant, and of them of clients that registered themselves.
async fn list_counted(relay: &PgNoticeRelay) -> Vec<(String, u32, u32)> {
    let listed = relay.list_deferring_realms(10, ROOM).await;
    let listed = listed.expect("the realms").into_iter();
    listed
        .map(|realm| (realm.name, realm.unposted, realm.unposted_self_registered))
        .collect()
}

fn count_as(name: &str, unposted: u32, unposted_self_registered: u32) -> (String, u32, u32) {
    (name.to_owned(), unposted, unposted_self_registered)
}

/// Writes as many notices for a realm as an ending does, in one statement.
async fn enqueue_notices(app: &App, scope: RealmScope, clients: u32) {
    let notices: Vec<LogoutNotice> = (0..clients)
        .map(|at| LogoutNotice {
            client_id: format!("client-{at}"),
            address: "https://rp.saffui.github.io/backchannel".to_owned(),
            token: format!("a.logout.token-{at}"),
            expires_at: 1_800_000_000,
            public_only: false,
        })
        .collect();
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let key = work.read_data_key().await.expect("a read").expect("a key");
    let source = NoticeSource::Ending;
    let written = enqueue_logout_notices(app, work.as_mut(), &key, &notices, source).await;
    let written = written.expect("the notices");
    assert_eq!(written.len(), usize::try_from(clients).expect("a count"));
    assert!(written.iter().all(|written| *written));
    work.commit().await.expect("a commit");
}

#[tokio::test]
async fn a_notice_is_sealed_for_its_row_and_the_relay_of_the_mail_leaves_it() {
    let (app, database) = support::wire_on_the_clock_of_postgres().await;
    let scope = create_realm(&app, "acme").await;
    enqueue_notices(&app, scope, 1).await;
    let (relay, mail) = (
        support::open_notice_relay(&database, RELAY_ROLE),
        support::open_relay(&database, RELAY_ROLE),
    );

    let mailer = RecordingMailer::default();
    let passed = run_unhurried_pass(&app, &mail, Some(&mailer)).await;
    assert_eq!(passed, Ok(RelayReport::default()), "nothing for the mail");
    let claim = Claim {
        token: mint_id(&app).expect("an identifier"),
        held_for: Duration::seconds(30),
        passed_over: Vec::new(),
    };
    let asked = NoticeClaim {
        claim: &claim,
        left: Duration::seconds(15),
        choice: NoticeChoice::AdminsFirst,
        crowded: &NoticeCrowds::default(),
    };
    let Ok(NoticeClaimed::Notice(notice)) = relay.claim_notice(&asked).await else {
        panic!("the notice");
    };
    assert_eq!(notice.client_id, "client-0", "in the clear");
    let (claimed, key) = (
        notice.message,
        notice.data_key.expect("the key, by the claim"),
    );
    let (tenant, realm) = (scope.tenant().as_uuid(), scope.realm().as_uuid());
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let latest = work.read_data_key().await.expect("a read");
    assert_eq!(Some(&key), latest.as_ref(), "the latest of its realm");
    drop(work);
    let place = SealPlace {
        tenant,
        realm,
        purpose: OUTBOX_MESSAGE_PURPOSE,
        row: claimed.id,
    };
    let opened = app.sealer.open(&key, &place, &claimed.sealed_content);
    let opened = opened.expect("sealed for its row");
    assert_eq!(
        opened.expose(),
        concat!(
            r#"{"client_id":"client-0","address":"https://rp.saffui.github.io/backchannel","#,
            r#""token":"a.logout.token-0","expires_at":1800000000,"public_only":false}"#
        )
        .as_bytes()
    );
    let another = SealPlace {
        row: uuid::Uuid::from_u128(9),
        ..place
    };
    assert!(
        app.sealer
            .open(&key, &another, &claimed.sealed_content)
            .is_err()
    );
    let lifetime: f64 = support::connect(&database, RELAY_ROLE)
        .await
        .query_one(
            "SELECT extract(epoch FROM expires_at - created_at)::float8 FROM outbox_messages",
            &[],
        )
        .await
        .expect("a row")
        .get(0);
    assert!(
        (lifetime - 120.0).abs() < 1e-6,
        "as long as its token: {lifetime}"
    );
}

/// The claim reads the data key of the realm at its latest generation, of
/// that realm alone, under the role of the relay and the rights it had. A
/// key larger than the rule of the table, which a hand in the database may
/// lift, is none: the one before it is read.
#[tokio::test]
async fn a_claim_reads_the_latest_data_key_of_the_realm_of_its_notice() {
    let (app, database) = support::wire_on_the_clock_of_postgres().await;
    let scope = create_realm(&app, "acme").await;
    let other = create_realm(&app, "globex").await;
    enqueue_notices(&app, scope, 1).await;
    let (tenant, realm) = (scope.tenant().as_uuid(), scope.realm().as_uuid());
    let (other_tenant, other_realm) = (other.tenant().as_uuid(), other.realm().as_uuid());
    support::run_as_superuser(
        &database,
        &format!(
            "ALTER TABLE realm_data_keys DROP CONSTRAINT realm_data_keys_wrapped_bounded;
             INSERT INTO realm_data_keys (tenant_id, realm_id, generation, wrapped)
             VALUES ('{tenant}', '{realm}', 7, '\\x07'), ('{tenant}', '{realm}', 3, '\\x03'),
                    ('{tenant}', '{realm}', 8, decode(repeat('08', 1025), 'hex')),
                    ('{other_tenant}', '{other_realm}', 9, '\\x09')"
        ),
    )
    .await;
    let relay = support::open_notice_relay(&database, RELAY_ROLE);
    let claim = Claim {
        token: mint_id(&app).expect("an identifier"),
        held_for: Duration::seconds(30),
        passed_over: Vec::new(),
    };
    let asked = NoticeClaim {
        claim: &claim,
        left: Duration::seconds(15),
        choice: NoticeChoice::AdminsFirst,
        crowded: &NoticeCrowds::default(),
    };

    let Ok(NoticeClaimed::Notice(notice)) = relay.claim_notice(&asked).await else {
        panic!("the notice");
    };

    let key = notice.data_key.expect("a key");
    assert_eq!((key.generation, key.wrapped), (7, vec![7]));
}

/// Answers each call after a while, long enough for nodes to run into each
/// other, and counts the posts.
#[derive(Default)]
struct SlowReceiver(AtomicU32);

#[async_trait]
impl LogoutCaller for SlowReceiver {
    fn budget(&self) -> std::time::Duration {
        std::time::Duration::from_secs(10)
    }

    async fn post_logout(&self, _request: LogoutRequest) -> Result<u16, CallFailure> {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(200)
    }
}

const NOTICES_TO_SHARE: u32 = 40;

/// Four nodes pass at once over the notices that wait, each over a link of
/// its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nodes_that_post_at_once_post_each_notice_once() {
    let (app, database) = support::wire_on_the_clock_of_postgres().await;
    let scope = create_realm(&app, "acme").await;
    enqueue_notices(&app, scope, NOTICES_TO_SHARE).await;
    let receiver = Arc::new(SlowReceiver::default());

    let nodes: Vec<_> = (0..4)
        .map(|_| {
            let (app, receiver) = (app.clone(), Arc::clone(&receiver));
            let relay = support::open_notice_relay(&database, RELAY_ROLE);
            tokio::spawn(async move {
                let bounds = PassBounds {
                    budget: std::time::Duration::from_mins(1),
                    stopping: &AtomicBool::new(false),
                };
                let paces = NoticePaces::default();
                let sender = NoticeSender {
                    lane: NoticeLane::AdminsFirst,
                    paces: &paces,
                };
                let mut parts = Parts::default();
                let mut taken = 0;
                for _ in 0..4 {
                    let passed = run_notice_pass(
                        &app,
                        &relay,
                        receiver.as_ref(),
                        sender,
                        bounds,
                        &mut parts,
                    );
                    let report: NoticeReport = passed.await.expect("a pass");
                    assert_eq!((report.delayed, report.given_up, report.lost), (0, 0, 0));
                    taken += report.taken;
                }
                taken
            })
        })
        .collect();
    let mut taken = Vec::new();
    for node in nodes {
        taken.push(node.await.expect("a node"));
    }

    assert_eq!(taken.iter().sum::<u32>(), NOTICES_TO_SHARE, "{taken:?}");
    assert_eq!(receiver.0.load(Ordering::SeqCst), NOTICES_TO_SHARE);
    assert!(
        taken.iter().filter(|taken| **taken > 0).count() > 1,
        "the nodes shared the work, or nothing raced: {taken:?}"
    );
    assert_eq!(count_waiting(&database).await, 0);
}

/// Two settlements wait on rows another transaction holds, the second for the
/// link the first holds: each is given up within the patience of the link,
/// the wait for the link itself included. The margin of a claim counts on it.
#[tokio::test]
async fn a_settlement_waits_no_longer_than_the_patience_of_its_link_all_included() {
    use saffui_core::events::relay::Settlement;
    use saffui_core::ports::storage::{StorageError, StorageUnavailable};
    use store::notice_relay::PgNoticeRelay;

    let (app, database) = support::wire_on_the_clock_of_postgres().await;
    let scope = create_realm(&app, "acme").await;
    enqueue_notices(&app, scope, 2).await;
    let patience = std::time::Duration::from_secs(1);
    let relay = Arc::new(PgNoticeRelay::new(database.plan(RELAY_ROLE), patience));
    let mut held = Vec::new();
    for _ in 0..2 {
        let claim = Claim {
            token: mint_id(&app).expect("an identifier"),
            held_for: Duration::seconds(30),
            passed_over: Vec::new(),
        };
        let asked = NoticeClaim {
            claim: &claim,
            left: Duration::seconds(15),
            choice: NoticeChoice::AdminsFirst,
            crowded: &NoticeCrowds::default(),
        };
        let Ok(NoticeClaimed::Notice(notice)) = relay.claim_notice(&asked).await else {
            panic!("a notice");
        };
        held.push(notice.message);
    }
    let holder = support::connect(&database, RELAY_ROLE).await;
    holder
        .batch_execute("BEGIN; SELECT 1 FROM outbox_messages FOR UPDATE")
        .await
        .expect("the rows held");

    let settling: Vec<_> = held
        .into_iter()
        .map(|message| {
            let relay = Arc::clone(&relay);
            tokio::spawn(async move {
                let started = std::time::Instant::now();
                let settled = relay
                    .settle_notice(&message, Settlement::Returned, Duration::seconds(15))
                    .await;
                (settled, started.elapsed())
            })
        })
        .collect();

    for settled in settling {
        let (settled, took) = settled.await.expect("a settlement");
        // Given up by its patience, or by the link the other gave up.
        let unavailable = StorageError::Unavailable(StorageUnavailable::TimedOut);
        assert!(
            settled == Err(unavailable) || settled == Err(StorageError::Failed),
            "{settled:?}"
        );
        assert!(
            took < patience + std::time::Duration::from_millis(600),
            "{took:?}"
        );
    }
    holder.batch_execute("ROLLBACK").await.expect("a rollback");
}

/// A realm disabled since it kept pairs is not listed: the pairs it keeps
/// wait for it to be enabled again, and nothing removes them meanwhile, past
/// their lifetime included.
#[tokio::test]
async fn a_disabled_realm_that_keeps_pairs_is_not_listed() {
    let (app, database) = support::wire_on_the_clock_of_postgres().await;
    for name in ["acme", "closed"] {
        let scope = create_realm(&app, name).await;
        keep_pairs_to_tell(&app, scope, 1).await;
    }
    let relay = support::open_notice_relay(&database, RELAY_ROLE);
    assert_eq!(
        list_counted(&relay).await,
        [count_as("acme", 0, 0), count_as("closed", 0, 0)]
    );

    support::run_as_superuser(
        &database,
        "UPDATE realms SET enabled = false WHERE name = 'closed'",
    )
    .await;

    assert_eq!(list_counted(&relay).await, [count_as("acme", 0, 0)]);
}

/// The tokens of the catch-up of a tenant are counted whichever of its realms
/// wrote them, and those of clients that registered themselves to their
/// share: the tokens a request wrote, and those of another tenant, count for
/// none of it.
#[tokio::test]
async fn the_tokens_of_the_catch_up_are_counted_by_tenant_alone() {
    let (app, database) = support::wire_on_the_clock_of_postgres().await;
    let acme = create_realm(&app, "acme").await;
    keep_pairs_to_tell(&app, acme, 1).await;
    enqueue_notices(&app, acme, 50).await;
    let globex = create_realm(&app, "globex").await;
    keep_pairs_to_tell(&app, globex, 1).await;
    let (tenant, realm) = (acme.tenant().as_uuid(), acme.realm().as_uuid());
    let second = Uuid::from_u128(7);
    support::run_as_superuser(
        &database,
        &format!(
            "INSERT INTO realms VALUES ('{tenant}', '{second}', 'acme-two', true, now());
             INSERT INTO outbox_messages (tenant_id, realm_id, message_id, channel, client_id,
                                          self_registered, sealed_content, expires_at, deferred)
                 SELECT '{tenant}', realm_id, gen_random_uuid(), 'backchannel-logout', 'posted',
                        at <= 20, '\\x00', now() + interval '2 minutes', true
                 FROM (VALUES ('{realm}'::uuid), ('{second}'::uuid)) AS realm (realm_id),
                      generate_series(1, 30) AS at"
        ),
    )
    .await;
    let relay = support::open_notice_relay(&database, RELAY_ROLE);

    let listed = list_counted(&relay).await;

    assert_eq!(
        listed,
        [count_as("acme", 20 + 25, 25), count_as("globex", 0, 0)],
        "twenty of clients an administrator made, beside fifty a request wrote, \
         and twenty-five of forty of the others"
    );
}

/// Sixty tokens of the catch-up of clients that registered themselves wait in
/// the outbox of a tenant, none of clients an administrator made: their share
/// alone takes its room, and a round writes seventy-five pairs of the others.
/// Those of clients an administrator made count whole: a tenant with sixty of
/// them beside the share of the others is held back, though first by name.
#[tokio::test]
async fn the_tokens_of_clients_that_registered_themselves_take_their_share_of_the_room_alone() {
    let (app, database) = support::wire_on_the_clock_of_postgres().await;
    let held = create_realm(&app, "acme").await;
    keep_pairs_to_tell(&app, held, 1).await;
    let shared = create_realm(&app, "zeta").await;
    keep_pairs_to_tell(&app, shared, 100).await;
    let (acme, acme_realm) = (held.tenant().as_uuid(), held.realm().as_uuid());
    let (zeta, zeta_realm) = (shared.tenant().as_uuid(), shared.realm().as_uuid());
    support::run_as_superuser(
        &database,
        &format!(
            "INSERT INTO outbox_messages (tenant_id, realm_id, message_id, channel, client_id,
                                          self_registered, sealed_content, expires_at, deferred)
                 SELECT tenant_id, realm_id, gen_random_uuid(), 'backchannel-logout', 'posted',
                        self_registered, '\\x00', now() + interval '2 minutes', true
                 FROM (VALUES ('{acme}'::uuid, '{acme_realm}'::uuid, false, 60),
                              ('{acme}', '{acme_realm}', true, 30),
                              ('{zeta}', '{zeta_realm}', true, 60))
                      AS written (tenant_id, realm_id, self_registered, count),
                      generate_series(1, count)"
        ),
    )
    .await;
    let relay = support::open_notice_relay(&database, RELAY_ROLE);
    let listed = list_counted(&relay).await;
    assert_eq!(
        listed,
        [count_as("zeta", 25, 25), count_as("acme", 60 + 25, 25)]
    );

    let round = write_deferred_notices(&app, &relay).await;

    let round = round.expect("a round");
    assert_eq!((round.written, round.held_back), (75, 1), "{round:?}");
}

/// The tokens of the catch-up each client has in the outbox, read past row
/// security.
async fn count_tokens_by_client(database: &pgcore::testkit::TestDatabase) -> Vec<(String, i64)> {
    let superuser = support::connect(database, "postgres").await;
    let rows = superuser
        .query(
            "SELECT client_id, count(*) FROM outbox_messages WHERE deferred
             GROUP BY client_id ORDER BY client_id",
            &[],
        )
        .await
        .expect("the tokens");
    rows.iter().map(|row| (row.get(0), row.get(1))).collect()
}

/// Twenty-five tokens of the catch-up of a client wait in the outbox, as
/// another node wrote them: a round writes the pair of another client kept
/// after its own, and none of its; once one of them left, one of its.
#[tokio::test]
async fn a_round_passes_over_a_client_at_its_bound_whichever_node_wrote_its_tokens() {
    let (app, database) = support::wire_on_the_clock_of_postgres().await;
    let scope = create_realm(&app, "acme").await;
    let administrator = ClientChecker::Administrator(scope.tenant());
    let failing = register_client_to_tell(&app, scope, administrator).await;
    keep_pairs_of_client(&app, scope, &failing, 10).await;
    let (tenant, realm) = (scope.tenant().as_uuid(), scope.realm().as_uuid());
    support::run_as_superuser(
        &database,
        &format!(
            "INSERT INTO outbox_messages (tenant_id, realm_id, message_id, channel, client_id,
                                          self_registered, sealed_content, expires_at, deferred)
                 SELECT '{tenant}', '{realm}', gen_random_uuid(), 'backchannel-logout',
                        '{failing}', false, '\\x00', now() + interval '2 minutes', true
                 FROM generate_series(1, 25)"
        ),
    )
    .await;
    let other = keep_pairs_to_tell(&app, scope, 1).await.remove(0);
    let relay = support::open_notice_relay(&database, RELAY_ROLE);

    let passed = write_deferred_notices(&app, &relay).await;
    let passed = passed.map(|round| round.written);
    support::run_as_superuser(
        &database,
        &format!(
            "DELETE FROM outbox_messages WHERE message_id IN (
                 SELECT message_id FROM outbox_messages WHERE client_id = '{failing}' LIMIT 1)"
        ),
    )
    .await;
    let served = write_deferred_notices(&app, &relay).await;

    assert_eq!((passed, served.map(|round| round.written)), (Ok(1), Ok(1)));
    assert_eq!(
        count_tokens_by_client(&database).await,
        [(failing, 25), (other, 1)]
    );
}

/// Nineteen hundred pairs of a client passed over were kept before those of
/// twenty-five other clients: one take answers those twenty-five, and none
/// of its.
#[tokio::test]
async fn a_take_reads_past_the_pairs_of_a_client_passed_over() {
    let (app, database) = support::wire_on_the_clock_of_postgres().await;
    let scope = create_realm(&app, "acme").await;
    let (tenant, realm) = (scope.tenant().as_uuid(), scope.realm().as_uuid());
    support::run_as_superuser(
        &database,
        &format!(
            "SET session_replication_role = replica;
             INSERT INTO backchannel_deferred
                 SELECT '{tenant}', '{realm}', gen_random_uuid(), 'passed', gen_random_uuid(),
                        false, now() - interval '1 minute', now() + interval '9 minutes'
                 FROM generate_series(1, 1900);
             ANALYZE backchannel_deferred"
        ),
    )
    .await;
    let mut others = keep_pairs_to_tell(&app, scope, 25).await;
    let allowed = ClientAllowances {
        admin_made: 25,
        self_registered: 5,
        named: vec![("passed".to_owned(), 0)],
    };

    let mut work = app.storage.begin(scope).await.expect("a unit");
    let taken = work.take_deferred_pairs(25, 25, &allowed, app.now()).await;
    let taken = taken.expect("the pairs");
    work.commit().await.expect("a commit");

    let mut told: Vec<String> = taken
        .pairs
        .iter()
        .map(|pair| pair.client.client_id.clone())
        .collect();
    told.sort_unstable();
    others.sort_unstable();
    assert_eq!((told, taken.dropped, taken.cut_short), (others, 0, false));
    assert_eq!(
        count_pairs_by_realm(&database).await,
        [("acme".to_owned(), 1_900)]
    );
}

/// Claims a notice of the outbox, of any client.
async fn claim_any(app: &App, relay: &PgNoticeRelay) -> ClaimedMessage {
    let claim = Claim {
        token: mint_id(app).expect("an identifier"),
        held_for: Duration::seconds(30),
        passed_over: Vec::new(),
    };
    let asked = NoticeClaim {
        claim: &claim,
        left: Duration::seconds(15),
        choice: NoticeChoice::ByAge,
        crowded: &NoticeCrowds::default(),
    };
    let Ok(NoticeClaimed::Notice(notice)) = relay.claim_notice(&asked).await else {
        panic!("a notice");
    };
    notice.message
}

/// A token of the catch-up counts while it is in the outbox, held by a claim
/// or waiting for another attempt; once settled, or removed past its life,
/// it does not.
#[tokio::test]
async fn a_token_of_the_catch_up_counts_until_it_leaves_the_outbox() {
    let (app, database) = support::wire_on_the_clock_of_postgres().await;
    let acme = create_realm(&app, "acme").await;
    keep_pairs_to_tell(&app, acme, 4).await;
    let relay = support::open_notice_relay(&database, RELAY_ROLE);
    let round = write_deferred_notices(&app, &relay).await;
    assert_eq!(round.map(|round| round.written), Ok(4));
    keep_pairs_to_tell(&app, acme, 1).await;
    assert_eq!(list_counted(&relay).await, [count_as("acme", 4, 0)]);
    let left = Duration::seconds(15);
    let (posted, waiting) = (claim_any(&app, &relay).await, claim_any(&app, &relay).await);
    let _held = claim_any(&app, &relay).await;
    let posted = relay
        .settle_notice(&posted, Settlement::Removed, left)
        .await;
    assert_eq!(posted, Ok(Settled::Written));
    let wait = Settlement::Delayed {
        wait: Duration::seconds(5),
    };
    assert_eq!(
        relay.settle_notice(&waiting, wait, left).await,
        Ok(Settled::Written)
    );
    support::run_as_superuser(
        &database,
        "UPDATE outbox_messages SET created_at = now() - interval '3 minutes',
                                    expires_at = now() - interval '1 minute'
         WHERE claim_token IS NULL AND next_attempt_at <= now()",
    )
    .await;
    let removed = relay.remove_expired_notices(10, left).await;
    assert_eq!(removed.map(|removed| removed.len()), Ok(1));

    let listed = list_counted(&relay).await;

    assert_eq!(
        listed,
        [count_as("acme", 2, 0)],
        "the one held and the one that waits"
    );
}

/// Realms of two tenants keep pairs, three of them of one tenant: the first
/// realm of each tenant is listed before the second of either, each rank by
/// name. The two realms more are written past the provisioning, which makes
/// one realm a tenant.
#[tokio::test]
async fn the_first_realm_of_each_tenant_is_listed_before_the_second_of_either() {
    let (app, database) = support::wire_on_the_clock_of_postgres().await;
    let first = create_realm(&app, "b-one").await;
    keep_pairs_to_tell(&app, first, 1).await;
    let other = create_realm(&app, "d-other").await;
    keep_pairs_to_tell(&app, other, 1).await;
    let tenant = first.tenant().as_uuid();
    let (two, three) = (Uuid::from_u128(7), Uuid::from_u128(8));
    support::run_as_superuser(
        &database,
        &format!(
            "SET session_replication_role = replica;
             INSERT INTO realms VALUES ('{tenant}', '{two}', 'a-two', true, now()),
                                       ('{tenant}', '{three}', 'c-three', true, now());
             INSERT INTO backchannel_deferred
                 SELECT '{tenant}', realm_id, gen_random_uuid(), 'posted', gen_random_uuid(),
                        false, now(), now() + interval '10 minutes'
                 FROM (VALUES ('{two}'::uuid), ('{three}'::uuid)) AS realm (realm_id)"
        ),
    )
    .await;
    let relay = support::open_notice_relay(&database, RELAY_ROLE);

    let listed = list_counted(&relay).await;

    let names: Vec<&str> = listed.iter().map(|(name, _, _)| name.as_str()).collect();
    assert_eq!(names, ["a-two", "d-other", "b-one", "c-three"]);
}

/// The role that serves says which notices the catch-up wrote: those of a
/// round, and neither a notice a request wrote nor a mail.
#[tokio::test]
async fn the_role_that_serves_says_which_notices_the_catch_up_wrote() {
    let (app, database) = support::wire_on_the_clock_of_postgres().await;
    let acme = create_realm(&app, "acme").await;
    keep_pairs_to_tell(&app, acme, 2).await;
    enqueue_notices(&app, acme, 3).await;
    super::enqueue(&app, acme, "ada@example.org").await;
    let relay = support::open_notice_relay(&database, RELAY_ROLE);
    let round = write_deferred_notices(&app, &relay).await;
    assert_eq!(round.map(|round| round.written), Ok(2));

    let rows: Vec<(String, bool, i64)> = support::connect(&database, RELAY_ROLE)
        .await
        .query(
            "SELECT channel, deferred, count(*) FROM outbox_messages
             GROUP BY channel, deferred ORDER BY channel, deferred",
            &[],
        )
        .await
        .expect("the rows")
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect();

    let rows: Vec<(&str, bool, i64)> = rows
        .iter()
        .map(|(channel, deferred, count)| (channel.as_str(), *deferred, *count))
        .collect();
    assert_eq!(
        rows,
        [
            ("backchannel-logout", false, 3),
            ("backchannel-logout", true, 2),
            ("email", false, 1)
        ]
    );
}

/// A signer of one place for every tenant, taken as the signer of a node
/// takes it: at once when the deadline of a turn has come, or waited for
/// until it, a place given back going to the first that waits for it. A
/// turn holds it 50 ms.
struct ShareOfOne(WeakSigner, Arc<tokio::sync::Semaphore>);

#[async_trait]
impl Signer for ShareOfOne {
    fn signs_in(&self, algorithm: SignatureAlgorithm) -> bool {
        self.0.signs_in(algorithm)
    }

    async fn generate_key(
        &self,
        algorithm: SignatureAlgorithm,
        guard: KeyMakingGuard,
    ) -> Result<GeneratedSigningKey, KeyMakingFailure> {
        self.0.generate_key(algorithm, guard).await
    }

    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        private_key: &Secret,
        message: &[u8],
    ) -> Result<Vec<u8>, CryptoFailure> {
        self.0.sign(algorithm, private_key, message)
    }

    async fn sign_all(
        &self,
        sets: Vec<SigningSet<'_>>,
        turn: SigningTurn,
    ) -> Result<Vec<SignedSet>, KeyMakingFailure> {
        let place = if turn.deadline <= std::time::Instant::now() {
            Arc::clone(&self.1).try_acquire_owned().ok()
        } else {
            let deadline = tokio::time::Instant::from_std(turn.deadline);
            let waiting = Arc::clone(&self.1).acquire_owned();
            tokio::time::timeout_at(deadline, waiting)
                .await
                .ok()
                .and_then(Result::ok)
        };
        let _place = place.ok_or(KeyMakingFailure::TenantBusy)?;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        self.0.sign_all(sets, turn).await
    }

    async fn check_client_keys(
        &self,
        keys: Vec<(SignatureAlgorithm, serde_json::Value)>,
        lane: KeyCheckLane,
        guard: KeyMakingGuard,
    ) -> Result<bool, KeyMakingFailure> {
        self.0.check_client_keys(keys, lane, guard).await
    }

    fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        public_jwk: &serde_json::Value,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoFailure> {
        self.0.verify(algorithm, public_jwk, message, signature)
    }
}

/// A person of the tenant keeps its share taken without a gap, a request
/// after another, each asking its place at once: the pairs kept of the
/// realm, those of `bank` among them, are written within three rounds, each
/// set waiting its turn.
#[tokio::test]
async fn pairs_kept_are_written_while_a_person_keeps_the_share_of_the_tenant_taken() {
    let (mut app, database) = support::wire_on_the_clock_of_postgres().await;
    let scope = create_realm(&app, "acme").await;
    keep_pairs_to_tell(&app, scope, 3).await;
    let share = Arc::new(ShareOfOne(
        WeakSigner::default(),
        Arc::new(tokio::sync::Semaphore::new(1)),
    ));
    app.signer = share.clone();
    let relay = support::open_notice_relay(&database, RELAY_ROLE);
    let stopping = Arc::new(AtomicBool::new(false));
    let holding = {
        let (share, stopping) = (Arc::clone(&share), Arc::clone(&stopping));
        tokio::spawn(async move {
            let mut held = 0_u32;
            while !stopping.load(Ordering::SeqCst) {
                let at_once = SigningTurn {
                    tenant: scope.tenant(),
                    deadline: std::time::Instant::now(),
                };
                if share.sign_all(Vec::new(), at_once).await.is_ok() {
                    held += 1;
                } else {
                    tokio::task::yield_now().await;
                }
            }
            held
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    let mut written = 0;
    for _ in 0..3 {
        let round = write_deferred_notices(&app, &relay).await;
        written += round.expect("a round").written;
    }

    stopping.store(true, Ordering::SeqCst);
    let held = holding.await.expect("the person");
    assert_eq!(written, 3);
    assert!(held >= 2, "the share was held: {held}");
}

/// How many pairs each realm keeps, read past row security.
async fn count_pairs_by_realm(database: &pgcore::testkit::TestDatabase) -> Vec<(String, i64)> {
    let superuser = support::connect(database, "postgres").await;
    let rows = superuser
        .query(
            "SELECT realm.name, count(*) FROM backchannel_deferred AS pair
             JOIN realms AS realm USING (tenant_id, realm_id)
             GROUP BY realm.name ORDER BY realm.name",
            &[],
        )
        .await
        .expect("the pairs");
    rows.iter().map(|row| (row.get(0), row.get(1))).collect()
}

/// Row security lifted from the table, as a relaxed policy or a scope left
/// unset would: a unit of a realm still takes and removes its own pairs
/// alone, by the keys its statements name.
#[tokio::test]
async fn a_unit_takes_and_removes_the_pairs_of_its_realm_alone_without_row_security() {
    let (app, database) = support::wire_on_the_clock_of_postgres().await;
    let mut scopes = Vec::new();
    for name in ["acme", "globex", "initech"] {
        let scope = create_realm(&app, name).await;
        keep_pairs_to_tell(&app, scope, 2).await;
        scopes.push(scope);
    }
    support::run_as_superuser(
        &database,
        "ALTER TABLE backchannel_deferred DISABLE ROW LEVEL SECURITY",
    )
    .await;
    let counted = |acme: i64, globex: i64, initech: i64| {
        let mut said = Vec::new();
        for (name, count) in [("acme", acme), ("globex", globex), ("initech", initech)] {
            if count > 0 {
                said.push((name.to_owned(), count));
            }
        }
        said
    };

    // Past their lifetime, the pairs of its realm alone are removed.
    let mut work = app.storage.begin(scopes[0]).await.expect("a unit");
    let later = app.now() + Duration::minutes(11);
    let gone = work
        .take_deferred_pairs(10, 10, &NO_CLIENT_BOUND, later)
        .await
        .expect("the pairs");
    work.commit().await.expect("a commit");
    assert_eq!((gone.pairs.len(), gone.dropped), (0, 2));
    assert_eq!(count_pairs_by_realm(&database).await, counted(0, 2, 2));

    // Taken, its own alone, though the others were kept as long.
    let mut work = app.storage.begin(scopes[1]).await.expect("a unit");
    let taken = work
        .take_deferred_pairs(10, 10, &NO_CLIENT_BOUND, app.now())
        .await
        .expect("the pairs");
    work.commit().await.expect("a commit");
    assert_eq!(taken.pairs.len(), 2);
    assert_eq!(count_pairs_by_realm(&database).await, counted(0, 0, 2));
}

/// A client removed since its pair was kept, as retention removes one whose
/// registration ended: the pair is removed unsigned, and counted; that of a
/// client still there is taken. The client is an administrator's, removed
/// past the triggers that keep it.
#[tokio::test]
async fn the_pair_of_a_client_removed_since_is_removed_untold() {
    let (app, database) = support::wire_on_the_clock_of_postgres().await;
    let scope = create_realm(&app, "acme").await;
    let names = keep_pairs_to_tell(&app, scope, 2).await;
    let removing = format!(
        "SET session_replication_role = replica;
         DELETE FROM clients WHERE client_id = '{}'",
        names[0]
    );
    support::run_as_superuser(&database, &removing).await;

    let mut work = app.storage.begin(scope).await.expect("a unit");
    let taken = work
        .take_deferred_pairs(10, 10, &NO_CLIENT_BOUND, app.now())
        .await
        .expect("the pairs");
    work.commit().await.expect("a commit");

    let told: Vec<&str> = taken
        .pairs
        .iter()
        .map(|pair| pair.client.client_id.as_str())
        .collect();
    assert_eq!((told, taken.dropped), (vec![names[1].as_str()], 1));
    assert!(count_pairs_by_realm(&database).await.is_empty());
}

/// Past a thousand pairs expired, a take removes a thousand, and the next
/// the rest.
#[tokio::test]
async fn a_take_removes_a_thousand_expired_pairs_at_most() {
    let (app, _database) = support::wire_on_the_clock_of_postgres().await;
    let scope = create_realm(&app, "acme").await;
    keep_pairs_to_tell(&app, scope, 1_001).await;
    let later = app.now() + Duration::minutes(11);

    let mut removed = Vec::new();
    for _ in 0..2 {
        let mut work = app.storage.begin(scope).await.expect("a unit");
        let gone = work
            .take_deferred_pairs(10, 10, &NO_CLIENT_BOUND, later)
            .await;
        let gone = gone.expect("the pairs");
        work.commit().await.expect("a commit");
        removed.push((gone.pairs.len(), gone.dropped));
    }

    assert_eq!(removed, [(0, 1_000), (0, 1)]);
}

/// Two units take the pairs of one realm at once: the second waits for the
/// first, then finds them gone. No pair is taken twice.
#[tokio::test]
async fn a_unit_that_takes_pairs_another_took_waits_for_it_and_finds_none() {
    let (app, _database) = support::wire_on_the_clock_of_postgres().await;
    let scope = create_realm(&app, "acme").await;
    keep_pairs_to_tell(&app, scope, 3).await;
    let app = std::sync::Arc::new(app);

    let mut first = app.storage.begin(scope).await.expect("a unit");
    let taken = first
        .take_deferred_pairs(10, 10, &NO_CLIENT_BOUND, app.now())
        .await
        .expect("the pairs");
    let then = {
        let app = std::sync::Arc::clone(&app);
        tokio::spawn(async move {
            let mut second = app.storage.begin(scope).await.expect("a unit");
            let started = std::time::Instant::now();
            let taken = second
                .take_deferred_pairs(10, 10, &NO_CLIENT_BOUND, app.now())
                .await;
            (taken.map(|taken| taken.pairs.len()), started.elapsed())
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    first.commit().await.expect("a commit");

    let (second, waited) = then.await.expect("the second unit");
    assert_eq!(taken.pairs.len(), 3);
    assert_eq!(second, Ok(0));
    assert!(
        waited >= std::time::Duration::from_millis(150),
        "{waited:?}"
    );
}

/// One connection takes the pairs of a realm more than five times: each run
/// of the statements of the take is planned for its realm and its bounds,
/// never by a plan made once for any, which reads every pair of a large
/// realm to take a set.
#[tokio::test]
async fn the_take_of_the_pairs_is_planned_for_its_values_at_each_run() {
    use pgcore::APP_ROLE;
    use pgcore::migrate::EMBEDDED;
    use pgcore::migrate::window::SchemaWindow;
    use pgcore::pool::{PoolSettings, build_pool};
    use store::PgStorage;

    let (mut app, database) = support::wire_on_the_clock_of_postgres().await;
    let one = PoolSettings {
        max_size: 1,
        ..PoolSettings::default()
    };
    let pool = build_pool(&database.plan(APP_ROLE), one).expect("a pool");
    let window = SchemaWindow::of_exactly(EMBEDDED);
    app.storage = Arc::new(PgStorage::new(pool.clone(), window));
    let scope = create_realm(&app, "acme").await;
    keep_pairs_to_tell(&app, scope, 1).await;

    for _ in 0..7 {
        let mut work = app.storage.begin(scope).await.expect("a unit");
        let taken = work
            .take_deferred_pairs(25, 25, &NO_CLIENT_BOUND, app.now())
            .await;
        taken.expect("the pairs");
        work.commit().await.expect("a commit");
    }

    let link = pool.get().await.expect("the connection of the units");
    let plans = link
        .query(
            "SELECT generic_plans, custom_plans FROM pg_prepared_statements
             WHERE statement LIKE '%DELETE FROM backchannel_deferred%'
               AND statement NOT LIKE '%pg_prepared_statements%'",
            &[],
        )
        .await
        .expect("the statements");
    let plans: Vec<(i64, i64)> = plans.iter().map(|row| (row.get(0), row.get(1))).collect();
    assert_eq!(
        plans,
        [(0, 7); 2],
        "the removal of those expired, then the take"
    );
}
