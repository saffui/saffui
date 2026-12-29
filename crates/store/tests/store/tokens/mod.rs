//! What only SQL holds of refresh tokens: whatever takes several of them, or
//! several offline sessions, takes them in the order the core says.

use pgcore::APP_ROLE;
use pgcore::pool::PoolSettings;
use saffui_core::app::App;
use saffui_core::login::session::{AuthenticationMethod, Session, SessionKind, SessionState};
use saffui_core::ports::storage::UnitOfWork;
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::fixtures::{create_person, create_realm};
use saffui_core::tokens::store::RefreshToken;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::support::locks::{ON_A_ROW, wait_for_waiter};
use crate::support::{self, begin_as_owner, connect};

const TOKENS: (&str, &str) = ("refresh_tokens", "token_digest");
const SESSIONS: (&str, &str) = ("sessions", "session_id");

/// What takes several rows at once.
#[derive(Clone, Copy, Debug)]
enum Taking {
    TokensOfSessions,
    GrantsOfClient,
    GrantsOfEveryPerson,
    OldestSessions,
}

/// Eight offline sessions of `person`, of a token each, written from the last
/// to the first, their families, instants and expiries the other way.
async fn write_eight_grants(app: &App, scope: RealmScope, person: Uuid) {
    let now = app.now();
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for rank in (1..=8_u8).rev() {
        let place = 9 - rank;
        let lead = Duration::minutes(place.into());
        let session = Session {
            id: Uuid::from_u128(rank.into()),
            person,
            secret_digest: Vec::new(),
            state: SessionState::Active,
            kind: SessionKind::Offline,
            methods: vec![AuthenticationMethod::Password],
            authenticated_at: now,
            expires_at: now + Duration::hours(1) + lead,
        };
        let token = RefreshToken {
            token_digest: vec![rank; 32],
            family: Uuid::from_u128(place.into()),
            client_id: "webapp".to_owned(),
            person,
            session: session.id,
            scopes: vec!["openid".to_owned()],
            claims: None,
            issued_at: now + lead,
            expires_at: session.expires_at,
        };
        work.insert_session(&session).await.expect("a session");
        work.insert_refresh_token(&token).await.expect("a token");
    }
    work.commit().await.expect("a commit");
}

/// The first row in the order of its key is held: what comes to wait for it
/// holds none of the seven others yet. No plan may read an index, hash or
/// merge: the statement alone orders them.
#[tokio::test]
async fn several_tokens_or_offline_sessions_are_waited_for_in_one_order_whatever_the_plan() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let owner = connect(&database, "saffui_owner").await;
    let name = database.name();
    for plan in "indexscan indexonlyscan bitmapscan hashjoin mergejoin".split(' ') {
        let refused = format!("ALTER DATABASE {name} SET enable_{plan} = off");
        owner.batch_execute(&refused).await.expect("a plan refused");
    }
    let scope = create_realm(&app, "acme").await;
    let ada = create_person(&app, scope, "ada", "correct horse battery").await;
    let (person, now) = (ada.id, app.now());
    write_eight_grants(&app, scope, person).await;
    let observer = connect(&database, APP_ROLE).await;

    let mut left = Vec::new();
    for (taking, (table, key)) in [
        (Taking::TokensOfSessions, TOKENS),
        (Taking::GrantsOfClient, TOKENS),
        (Taking::GrantsOfEveryPerson, TOKENS),
        (Taking::GrantsOfClient, SESSIONS),
        (Taking::GrantsOfEveryPerson, SESSIONS),
        (Taking::OldestSessions, SESSIONS),
    ] {
        let holder = begin_as_owner(&database, scope).await;
        holder
            .batch_execute(&format!(
                "SELECT FROM {table} ORDER BY {key} LIMIT 1 FOR NO KEY UPDATE"
            ))
            .await
            .expect("the first row, held");
        let storage = app.storage.clone();
        let taken = tokio::spawn(async move {
            let mut work = storage.begin(scope).await.expect("a unit of work");
            let sessions: Vec<Uuid> = (1..=8).map(Uuid::from_u128).collect();
            let taken = match taking {
                Taking::TokensOfSessions => {
                    let revoked = work.revoke_refresh_tokens_of_sessions(&sessions, now);
                    revoked.await.map(drop)
                }
                Taking::GrantsOfClient => {
                    let revoked = work.revoke_refresh_families_of_client(person, "webapp", now, 1);
                    revoked.await.map(drop)
                }
                Taking::GrantsOfEveryPerson => {
                    let revoked = work.revoke_every_refresh_family_of_client("webapp", now, 1);
                    revoked.await.map(drop)
                }
                Taking::OldestSessions => {
                    let ended = work.end_oldest_offline_sessions(person, "webapp", 0, 0, now);
                    ended.await.map(drop)
                }
            };
            work.abandon().await;
            taken
        });
        let waited = wait_for_waiter(&observer, ON_A_ROW, &taken).await;
        let free = holder
            .query_one(
                &format!(
                    "SELECT count(*) FROM (SELECT FROM {table} ORDER BY {key} OFFSET 1
                                           FOR NO KEY UPDATE SKIP LOCKED) AS free"
                ),
                &[],
            )
            .await
            .expect("the rows left");
        holder.batch_execute("ROLLBACK").await.expect("a rollback");
        assert_eq!(taken.await.expect("a taking"), Ok(()), "{taking:?}");
        left.push((taking, table, waited, free.get::<_, i64>(0)));
    }

    assert!(left.iter().all(|left| left.2 && left.3 == 7), "{left:#?}");
}

/// What a unit of work does to the eight grants while another holds one.
#[derive(Clone, Copy, Debug)]
enum Racing {
    Rotation,
    TokensOfSessions,
    GrantsOfClient,
    GrantsOfEveryPerson,
}

/// Returns, with its unit left open, how many tokens it spent, or how many
/// tokens or grants it took back.
async fn race(
    mut work: Box<dyn UnitOfWork>,
    racing: Racing,
    person: Uuid,
    now: OffsetDateTime,
) -> (Box<dyn UnitOfWork>, u64) {
    let counted = match racing {
        Racing::Rotation => {
            let mut spent = 0;
            for digest in [4, 5] {
                let took = work.spend_refresh_token(&[digest; 32], "webapp", now).await;
                if let Some(mut next) = took.expect("a spend") {
                    next.token_digest = vec![digest + 8; 32];
                    work.insert_refresh_token(&next).await.expect("a token");
                    spent += 1;
                }
            }
            Ok(spent)
        }
        Racing::TokensOfSessions => {
            let sessions: Vec<Uuid> = (1..=8).map(Uuid::from_u128).collect();
            work.revoke_refresh_tokens_of_sessions(&sessions, now).await
        }
        Racing::GrantsOfClient => {
            let revoked = work.revoke_refresh_families_of_client(person, "webapp", now, 1);
            revoked.await.map(|revoked| revoked.families)
        }
        Racing::GrantsOfEveryPerson => {
            let revoked = work.revoke_every_refresh_family_of_client("webapp", now, 1);
            revoked.await.map(|revoked| revoked.families)
        }
    };
    (work, counted.expect("a count"))
}

/// The second of two units waits for a token the first holds: the grants end
/// once, whatever the order. Told last: the tokens out of sight, not written.
#[tokio::test]
async fn grants_taken_back_while_another_unit_holds_one_end_once_in_either_order() {
    use Racing::{GrantsOfClient, GrantsOfEveryPerson, Rotation, TokensOfSessions};

    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let observer = connect(&database, APP_ROLE).await;
    let now = app.now();
    for (one, other, told) in [
        (Rotation, TokensOfSessions, (2, 9, 2)),
        (Rotation, GrantsOfClient, (2, 8, 2)),
        (Rotation, GrantsOfEveryPerson, (2, 8, 2)),
        (TokensOfSessions, Rotation, (9, 0, 0)),
        (GrantsOfClient, Rotation, (8, 0, 0)),
        (GrantsOfEveryPerson, Rotation, (8, 0, 0)),
        (TokensOfSessions, TokensOfSessions, (9, 0, 0)),
        (TokensOfSessions, GrantsOfClient, (9, 0, 0)),
        (TokensOfSessions, GrantsOfEveryPerson, (9, 0, 0)),
    ] {
        let name = format!("{one:?}-{other:?}").to_lowercase();
        let scope = create_realm(&app, &name).await;
        let ada = create_person(&app, scope, "ada", "correct horse battery").await;
        write_eight_grants(&app, scope, ada.id).await;
        let begin = async || app.storage.begin(scope).await.expect("a unit of work");
        let mut work = begin().await;
        let fifth = work.read_refresh_token(&[5; 32]).await.expect("a read");
        let mut later = fifth.expect("the fifth token").token;
        later.token_digest = vec![10; 32];
        later.issued_at += Duration::minutes(1);
        work.insert_refresh_token(&later).await.expect("a token");
        work.commit().await.expect("a commit");
        let (first, took) = race(begin().await, one, ada.id, now).await;
        let second = tokio::spawn(race(begin().await, other, ada.id, now));
        let waited = wait_for_waiter(&observer, ON_A_ROW, &second).await;
        first.commit().await.expect("a commit");
        let (second, found) = second.await.expect("the second unit");
        second.commit().await.expect("a commit");
        let owner = begin_as_owner(&database, scope).await;
        let left = "SELECT count(*) FROM refresh_tokens WHERE revoked_at IS NULL";
        let left: i64 = owner.query_one(left, &[]).await.expect("a count").get(0);
        let seen = (waited, (took, found, left));
        assert_eq!(seen, (true, told), "{one:?}, {other:?}");
        let mut work = begin().await;
        for digest in [4, 5, 12, 13] {
            let read = work.read_refresh_token(&[digest; 32]).await;
            let live = read.expect("a read").is_some_and(|read| read.is_live(now));
            assert!(!live, "{one:?}, {other:?}: token {digest}");
        }
    }
}
