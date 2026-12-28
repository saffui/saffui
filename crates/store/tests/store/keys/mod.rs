//! The keys of a realm are turned over under the lock of its data key: of
//! two rotations at once on two nodes, the second waits for the first, then
//! counts and retires what the first kept. On one node, a tenant makes one
//! key at a time, and the core holds that. A retirement takes its turn with
//! them: one that comes second finds the key retired, and says nothing of it.
//! Of two removals of one key at once, the second waits for the first, then
//! finds nothing to remove.

use std::future::Future;
use std::sync::Arc;

use pgcore::pool::PoolSettings;
use pgcore::testkit::TestDatabase;
use pgcore::{APP_ROLE, MAINTENANCE_ROLE};
use saffui_core::app::App;
use saffui_core::authz::admin::{AdminCaller, authorize_admin_call};
use saffui_core::authz::capability::Capability;
use saffui_core::error::ErrorCode;
use saffui_core::keys::rotate::{
    list_realm_keys, remove_retired_key, retire_active_key, rotate_signing_key,
};
use saffui_core::keys::{KeyStatus, MAX_SIGNING_KEYS};
use saffui_core::ports::crypto::SignatureAlgorithm;
use saffui_core::ports::storage::StorageError;
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::crypto::WeakSigner;
use saffui_core::testkit::fixtures::{create_administrator, create_realm};

use crate::support::locks::race_two_writers;
use crate::support::{self, connect};

async fn name_operator(app: &App, scope: RealmScope) -> AdminCaller {
    let token = create_administrator(app, "acme", scope, "operator", &[Capability::KeyWrite]).await;
    authorize_admin_call(app, "acme", Some(&token), Capability::KeyWrite)
        .await
        .expect("an operator")
}

/// The same product on the same database, as a second node runs it: what
/// one process holds for its tenants, the other does not see.
fn start_second_node(app: &App) -> App {
    App {
        key_shares: Arc::default(),
        registration_key_shares: Arc::default(),
        ..app.clone()
    }
}

/// Lets the keys be read and not written: a rotation stops at its first
/// write, once it holds the data key.
const KEYS_READ_ONLY: &str = "LOCK TABLE signing_keys IN SHARE MODE";

fn rotate(
    app: &App,
    caller: &AdminCaller,
    algorithm: SignatureAlgorithm,
) -> impl Future<Output = Result<String, ErrorCode>> + Send + 'static {
    let (app, caller) = (app.clone(), caller.clone());
    async move {
        rotate_signing_key(&app, &caller, algorithm)
            .await
            .map(|key| key.key_id)
            .map_err(|failure| failure.code)
    }
}

#[tokio::test]
async fn two_rotations_at_once_leave_one_active_key_of_their_algorithm() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scope = create_realm(&app, "acme").await;
    let caller = name_operator(&app, scope).await;
    let other = start_second_node(&app);

    let (waited, first, second) = race_two_writers(
        &database,
        KEYS_READ_ONLY,
        rotate(&app, &caller, SignatureAlgorithm::Es256),
        rotate(&other, &caller, SignatureAlgorithm::Es256),
    )
    .await;

    assert!(waited, "the second rotation waits for the first");
    let (first, second) = (
        first.expect("a key"),
        second.expect("a key, after the first"),
    );
    let keys = list_realm_keys(&app, scope).await.expect("the keys");
    let es256: Vec<(&str, KeyStatus)> = keys
        .iter()
        .filter(|key| key.algorithm == SignatureAlgorithm::Es256.into())
        .map(|key| (key.key_id.as_str(), key.status))
        .collect();
    assert_eq!(es256.len(), 3, "the first key and one for each rotation");
    let active: Vec<&str> = es256
        .iter()
        .filter(|(_, status)| *status == KeyStatus::Active)
        .map(|(kid, _)| *kid)
        .collect();
    assert_eq!(active, [second.as_str()], "the second retired the first's");
    assert!(
        es256.contains(&(first.as_str(), KeyStatus::Retired)),
        "{es256:?}"
    );
}

#[tokio::test]
async fn two_rotations_at_once_with_room_for_one_keep_one() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scope = create_realm(&app, "acme").await;
    let caller = name_operator(&app, scope).await;
    let held = list_realm_keys(&app, scope).await.expect("the keys").len();
    for _ in held + 1..MAX_SIGNING_KEYS {
        rotate(&app, &caller, SignatureAlgorithm::Es256)
            .await
            .expect("room for one more");
    }

    let other = start_second_node(&app);

    // Of two algorithms: neither retires a key the other would make.
    let (waited, first, second) = race_two_writers(
        &database,
        KEYS_READ_ONLY,
        rotate(&app, &caller, SignatureAlgorithm::Es256),
        rotate(&other, &caller, SignatureAlgorithm::Es384),
    )
    .await;

    assert!(waited, "the second rotation waits for the first");
    assert!(first.is_ok(), "{first:?}");
    assert_eq!(
        second,
        Err(ErrorCode::SigningKeyLimitReached),
        "no room was left"
    );
    let keys = list_realm_keys(&app, scope).await.expect("the keys");
    assert_eq!(keys.len(), MAX_SIGNING_KEYS);
}

fn remove(
    app: &App,
    caller: &AdminCaller,
    key_id: &str,
) -> impl Future<Output = Result<(), ErrorCode>> + Send + 'static {
    let (app, caller, key_id) = (app.clone(), caller.clone(), key_id.to_owned());
    async move {
        remove_retired_key(&app, &caller, &key_id)
            .await
            .map_err(|failure| failure.code)
    }
}

fn retire(
    app: &App,
    caller: &AdminCaller,
    key_id: &str,
) -> impl Future<Output = Result<(), ErrorCode>> + Send + 'static {
    let (app, caller, key_id) = (app.clone(), caller.clone(), key_id.to_owned());
    async move {
        retire_active_key(&app, &caller, &key_id)
            .await
            .map_err(|failure| failure.code)
    }
}

/// What the chain says of the key of that `kid`, in order.
async fn list_said_of(database: &TestDatabase, key_id: &str) -> Vec<String> {
    connect(database, MAINTENANCE_ROLE)
        .await
        .query(
            "SELECT kind FROM audit_events
             WHERE convert_from(envelope, 'UTF8')::jsonb -> 'payload' ->> 'kid' = $1
             ORDER BY seq",
            &[&key_id],
        )
        .await
        .expect("the chain")
        .iter()
        .map(|row| row.get(0))
        .collect()
}

#[tokio::test]
async fn two_retirements_of_one_key_at_once_retire_it_once_and_say_so_once() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scope = create_realm(&app, "acme").await;
    let caller = name_operator(&app, scope).await;
    let key_id = rotate(&app, &caller, SignatureAlgorithm::Ps256)
        .await
        .expect("a key");

    let (waited, first, second) = race_two_writers(
        &database,
        KEYS_READ_ONLY,
        retire(&app, &caller, &key_id),
        retire(&start_second_node(&app), &caller, &key_id),
    )
    .await;

    assert!(waited, "the second retirement waits for the first");
    assert_eq!((first, second), (Ok(()), Ok(())));
    let said = list_said_of(&database, &key_id).await;
    assert_eq!(said, ["key.created", "key.retired"]);
}

#[tokio::test]
async fn a_retirement_beside_a_rotation_retires_the_old_key_once_and_never_the_new_one() {
    let (es256, ps256) = (SignatureAlgorithm::Es256, SignatureAlgorithm::Ps256);
    for (algorithm, retired_first) in [(es256, false), (ps256, true), (ps256, false)] {
        let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
        let scope = create_realm(&app, "acme").await;
        let caller = name_operator(&app, scope).await;
        let old = rotate(&app, &caller, algorithm).await.expect("a key");
        let retirement = retire(&app, &caller, &old);
        let rotation = rotate(&start_second_node(&app), &caller, algorithm);

        let (waited, retired, new) = if retired_first {
            race_two_writers(&database, KEYS_READ_ONLY, retirement, rotation).await
        } else {
            let raced = race_two_writers(&database, KEYS_READ_ONLY, rotation, retirement).await;
            (raced.0, raced.2, raced.1)
        };

        let case = format!("{algorithm:?}, retired first: {retired_first}");
        assert!(waited, "{case}: the second waits for the first");
        assert_eq!(retired, Ok(()), "{case}");
        let new = new.expect("a new key");
        let keys = list_realm_keys(&app, scope).await.expect("the keys");
        let find = |key_id: &str| keys.iter().find(|key| key.key_id == key_id);
        assert_eq!(find(&old).map(|key| key.status), Some(KeyStatus::Retired));
        assert_eq!(find(&new).map(|key| key.status), Some(KeyStatus::Active));
        let said = list_said_of(&database, &old).await;
        assert_eq!(said, ["key.created", "key.retired"], "{case}");
        let said = list_said_of(&database, &new).await;
        assert_eq!(said, ["key.created"], "{case}");
    }
}

/// The first removal stops on the head of the chain, which it writes right
/// after the key went.
#[tokio::test]
async fn two_removals_of_one_key_at_once_remove_it_once_and_say_so_once() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scope = create_realm(&app, "acme").await;
    let caller = name_operator(&app, scope).await;
    let first_key = list_realm_keys(&app, scope)
        .await
        .expect("the keys")
        .into_iter()
        .find(|key| key.algorithm == SignatureAlgorithm::Rs256.into())
        .expect("the first RSA key");
    rotate(&app, &caller, SignatureAlgorithm::Rs256)
        .await
        .expect("a key that retires the first");

    let (waited, first, second) = race_two_writers(
        &database,
        "LOCK TABLE audit_chain_heads IN ACCESS EXCLUSIVE MODE",
        remove(&app, &caller, &first_key.key_id),
        remove(&app, &caller, &first_key.key_id),
    )
    .await;

    assert!(waited, "the second removal waits for the first");
    assert_eq!(first, Ok(()));
    assert_eq!(
        second,
        Err(ErrorCode::KeyNotFound),
        "nothing was left to remove"
    );
    let said: i64 = connect(&database, MAINTENANCE_ROLE)
        .await
        .query_one(
            "SELECT count(*) FROM audit_events WHERE kind = 'key.deleted'",
            &[],
        )
        .await
        .expect("a count")
        .get(0);
    assert_eq!(said, 1, "the chain says the removal once");
}

/// Writes a key of the realm as the role that serves may: the product writes
/// none of these.
async fn plant_key(database: &TestDatabase, scope: RealmScope, columns: &str) {
    plant_key_of(database, scope, "gen_random_uuid()", columns).await;
}

async fn plant_key_of(database: &TestDatabase, scope: RealmScope, id: &str, columns: &str) {
    connect(database, APP_ROLE)
        .await
        .batch_execute(&format!(
            "BEGIN;
             SELECT set_config('saffui.tenant', '{}', true),
                    set_config('saffui.realm', '{}', true);
             INSERT INTO signing_keys (tenant_id, realm_id, signing_key_id, kid, sealed_private_key,
                                       algorithm, status, public_jwk, created_at)
                 SELECT saffui_current_tenant(), saffui_current_realm(), {id},
                        gen_random_uuid()::text, '', {columns};
             COMMIT",
            scope.tenant().as_uuid(),
            scope.realm().as_uuid()
        ))
        .await
        .expect("a key the serving role may write");
}

/// They are read in the order of their identifiers, whatever it is.
#[tokio::test]
async fn the_keys_of_a_realm_are_listed_oldest_first_and_by_identifier_at_one_instant() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scope = create_realm(&app, "acme").await;
    for (number, year) in [(3, 2020), (2, 2021), (1, 2021)] {
        let id = format!("'00000000-0000-0000-0000-00000000000{number}'");
        let columns = format!("'ES256', 'retired', '{{}}', '{year}-01-01'");
        plant_key_of(&database, scope, &id, &columns).await;
    }

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let listed = work.list_signing_keys().await.expect("the keys");

    let first: Vec<u128> = listed.iter().take(3).map(|key| key.id.as_u128()).collect();
    assert_eq!(first, [3, 1, 2]);
    assert_eq!(listed.len(), 5, "and the two the realm was born with, last");
}

/// At its bound, a realm goes on: a retired key is removed, and another is
/// made. Past it, which only a hand in the database does, it makes none and
/// reads none: no token is verified, and only such a hand removes one. It
/// goes on from there.
#[tokio::test]
async fn a_realm_at_its_bound_turns_its_keys_over_and_past_it_until_one_is_removed_does_not() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scope = create_realm(&app, "acme").await;
    let caller = name_operator(&app, scope).await;
    let retired = "'ES256', 'retired', '{}', '2020-01-01'";
    for _ in list_realm_keys(&app, scope).await.expect("the keys").len()..MAX_SIGNING_KEYS {
        plant_key(&database, scope, retired).await;
    }
    let list = async || {
        let keys = list_realm_keys(&app, scope).await;
        keys.map(|keys| (keys.len(), keys[0].key_id.clone()))
            .map_err(|failure| failure.code)
    };
    let (held, oldest) = list().await.expect("as many as it may hold");
    assert_eq!(held, MAX_SIGNING_KEYS);

    assert_eq!(remove(&app, &caller, &oldest).await, Ok(()));
    let made = rotate(&app, &caller, SignatureAlgorithm::Es384).await;
    assert!(made.is_ok(), "room for one: {made:?}");
    let (held, oldest) = list().await.expect("as many as it may hold");
    assert_eq!(held, MAX_SIGNING_KEYS);

    plant_key(&database, scope, retired).await;
    assert_eq!(list().await, Err(ErrorCode::Internal));
    assert_eq!(
        rotate(&app, &caller, SignatureAlgorithm::EdDsa).await,
        Err(ErrorCode::SigningKeyLimitReached)
    );
    assert_eq!(remove(&app, &caller, &oldest).await, Ok(()));
    let (held, _) = list().await.expect("as many as it may hold");
    assert_eq!(held, MAX_SIGNING_KEYS);
}

/// The database takes what no node reads: a document nested past what is
/// parsed, an instant past the calendar. A node answers a failure, for that
/// realm alone, and goes on.
#[tokio::test]
async fn a_key_no_node_can_read_is_a_failure_of_its_realm_alone() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let globex = create_realm(&app, "globex").await;
    let nested = format!("'{}{}'", "[".repeat(130), "]".repeat(130));
    for (number, (public, created)) in [(nested.as_str(), "now()"), ("'{}'", "'infinity'")]
        .into_iter()
        .enumerate()
    {
        let scope = create_realm(&app, &format!("acme-{number}")).await;
        let columns = format!("'ES384', 'active', {public}, {created}");
        plant_key(&database, scope, &columns).await;

        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        let failed = Some(StorageError::Failed);
        assert_eq!(work.list_signing_keys().await.err(), failed, "{columns}");
        let es384 = SignatureAlgorithm::Es384.into();
        let signing = work.read_active_keys(&[es384]).await;
        assert_eq!(signing.err(), failed, "{columns}");
    }
    let keys = list_realm_keys(&app, globex).await.expect("the keys");
    assert_eq!(keys.len(), 2, "another realm reads its own");

    // A key of a head is not read with those of tokens: it stops none of them.
    let of_a_head = format!("'ML-DSA-87', 'active', {nested}, now()");
    plant_key(&database, globex, &of_a_head).await;
    let mut work = app.storage.begin(globex).await.expect("a unit of work");
    assert_eq!(work.list_token_keys().await.map(|keys| keys.len()), Ok(2));
}

/// Under the rules of the schema, the serving role retires an active key,
/// then removes it, on a node that does not sign in its algorithm too.
#[tokio::test]
async fn a_key_this_build_does_not_sign_in_is_retired_then_removed() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scope = create_realm(&app, "acme").await;
    let caller = name_operator(&app, scope).await;
    let eddsa = rotate(&app, &caller, SignatureAlgorithm::EdDsa)
        .await
        .expect("a key, made by a build that may");
    let without_eddsa = App {
        signer: Arc::new(WeakSigner::refusing(SignatureAlgorithm::EdDsa)),
        ..app.clone()
    };

    let at_once = remove(&without_eddsa, &caller, &eddsa).await;
    let retired = retire(&without_eddsa, &caller, &eddsa).await;
    let removed = remove(&without_eddsa, &caller, &eddsa).await;

    assert_eq!(at_once, Err(ErrorCode::KeyStillActive));
    assert_eq!((retired, removed), (Ok(()), Ok(())));
    let keys = list_realm_keys(&app, scope).await.expect("the keys");
    assert!(keys.iter().all(|key| key.key_id != eddsa));
    let said = list_said_of(&database, &eddsa).await;
    assert_eq!(said, ["key.created", "key.retired", "key.deleted"]);
}
