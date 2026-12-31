//! What every storage adapter must do, written once and played on the double
//! and on Postgres: they must answer alike.

pub mod chronicle;
pub mod deliveries;
pub mod email;
pub mod notices;
pub mod outbox;
pub mod password_resets;
pub mod recovery_codes;
pub mod reopenings;
mod session_clients;
pub mod sign_in_links;
pub mod subjects;
pub mod webhooks;

use uuid::Uuid;

use crate::app::App;
use crate::audit::canonical::canonicalize;
use crate::audit::verify::{ChainVerdict, verify_chain};
use crate::clients::subject::{SubjectType, WantedSubject};
use crate::directory::Person;
use crate::ids::mint_id;
use crate::ports::storage::StorageError;
use crate::tenancy::{Realm, RealmId, RealmName, RealmScope, Tenant, TenantId};

/// A request that names `claim` for userinfo, with a value, and an essential
/// level for the identity token: each part is kept.
fn name_claim(claim: &str) -> crate::claims::request::ClaimsRequest {
    let asked = serde_json::json!({
        "userinfo": { claim: { "value": "x" } },
        "id_token": { "acr": { "essential": true, "values": ["2"] } },
    });
    crate::claims::request::read_claims_parameter(&asked.to_string()).expect("a request")
}

fn describe_realm(app: &App, name: &str) -> (Tenant, Realm, RealmScope) {
    let tenant = Tenant {
        id: TenantId::from_uuid(mint_id(app).expect("an identifier")),
        name: format!("Tenant of {name}"),
        created_at: app.now(),
    };
    let realm = Realm {
        id: RealmId::from_uuid(mint_id(app).expect("an identifier")),
        tenant: tenant.id,
        name: RealmName::parse(name).expect("a realm name"),
        enabled: true,
        created_at: app.now(),
    };
    let scope = RealmScope::bind(tenant.id, realm.id);
    (tenant, realm, scope)
}

/// Plays the tenancy contract on the storage `app` is wired on.
///
/// # Panics
///
/// Panics at the first answer that breaks the contract.
pub async fn check_tenancy_contract(app: &App) {
    let (realm, scope) = check_what_a_unit_of_work_keeps(app).await;
    check_that_a_realm_name_is_taken_once(app, &realm).await;
    check_that_a_unit_of_work_stays_in_its_scope(app, realm, scope).await;
}

async fn check_what_a_unit_of_work_keeps(app: &App) -> (Realm, RealmScope) {
    let storage = &app.storage;
    let (tenant, realm, scope) = describe_realm(app, "contract-one");

    // An abandoned unit of work leaves nothing.
    {
        let mut abandoned = storage.begin(scope).await.expect("a unit of work");
        abandoned.insert_tenant(&tenant).await.expect("a tenant");
        abandoned.insert_realm(&realm).await.expect("a realm");
    }
    assert_eq!(
        storage.locate_realm(&realm.name).await,
        Ok(None),
        "what an abandoned unit of work wrote is gone"
    );

    // A committed one is read back, equal to what was written.
    let mut work = storage.begin(scope).await.expect("a unit of work");
    work.insert_tenant(&tenant).await.expect("a tenant");
    work.insert_realm(&realm).await.expect("a realm");
    assert_eq!(
        work.read_realm().await,
        Ok(Some(realm.clone())),
        "a unit of work reads what it wrote"
    );
    work.commit().await.expect("a commit");

    let mut later = storage.begin(scope).await.expect("a unit of work");
    assert_eq!(later.read_realm().await, Ok(Some(realm.clone())));
    drop(later);

    let located = storage
        .locate_realm(&realm.name)
        .await
        .expect("the directory answers")
        .expect("the realm is listed");
    assert_eq!(
        (located.tenant, located.realm, located.enabled),
        (tenant.id, realm.id, true)
    );
    let nobody = RealmName::parse("contract-nobody").expect("a realm name");
    assert_eq!(storage.locate_realm(&nobody).await, Ok(None));

    // A realm is written once: its identifier is taken.
    let mut twice = storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        twice
            .insert_realm(&Realm {
                name: RealmName::parse("contract-twice").expect("a realm name"),
                ..realm.clone()
            })
            .await,
        Err(StorageError::Failed),
        "a realm whose identifier exists is refused"
    );
    drop(twice);
    (realm, scope)
}

async fn check_that_a_realm_name_is_taken_once(app: &App, realm: &Realm) {
    let storage = &app.storage;
    // A name designates one realm, across every tenant.
    let (other_tenant, mut same_name, other_scope) = describe_realm(app, "contract-two");
    same_name.name = realm.name.clone();
    let mut refused = storage.begin(other_scope).await.expect("a unit of work");
    refused
        .insert_tenant(&other_tenant)
        .await
        .expect("a tenant");
    assert_eq!(
        refused.insert_realm(&same_name).await,
        Err(StorageError::Taken("realm name"))
    );
    assert_eq!(
        refused.commit().await,
        Err(StorageError::Failed),
        "a unit of work that met a refusal commits nothing"
    );
    let mut again = storage.begin(other_scope).await.expect("a unit of work");
    assert_eq!(
        again.insert_tenant(&other_tenant).await,
        Ok(()),
        "the tenant written before the refusal was not kept"
    );
}

async fn check_that_a_unit_of_work_stays_in_its_scope(app: &App, realm: Realm, scope: RealmScope) {
    let storage = &app.storage;
    // A unit of work reads its own realm and no other.
    let (second_tenant, second_realm, second_scope) = describe_realm(app, "contract-two");
    let mut work = storage.begin(second_scope).await.expect("a unit of work");
    work.insert_tenant(&second_tenant).await.expect("a tenant");
    work.insert_realm(&second_realm).await.expect("a realm");
    work.commit().await.expect("a commit");
    let mut first = storage.begin(scope).await.expect("a unit of work");
    assert_eq!(first.read_realm().await, Ok(Some(realm)));
    drop(first);
    let mut second = storage.begin(second_scope).await.expect("a unit of work");
    assert_eq!(second.read_realm().await, Ok(Some(second_realm)));
    drop(second);

    // Nothing is written outside the scope a unit of work is bound to. Each
    // stray row differs from the scope by one key alone, where nothing else
    // would refuse it.
    let (fresh_tenant, fresh_realm, fresh_scope) = describe_realm(app, "contract-fresh");
    let (stray_tenant, stray_realm, _stray_scope) = describe_realm(app, "contract-stray");
    let mut fresh = storage.begin(fresh_scope).await.expect("a unit of work");
    assert_eq!(
        fresh.insert_tenant(&stray_tenant).await,
        Err(StorageError::Failed),
        "a tenant other than the one of the scope is refused"
    );
    assert_eq!(
        fresh.commit().await,
        Err(StorageError::Failed),
        "a refusal of the store ends the unit of work, as one of the database does"
    );
    let mut fresh = storage.begin(fresh_scope).await.expect("a unit of work");
    fresh.insert_tenant(&fresh_tenant).await.expect("a tenant");
    let other_realm_of_the_tenant = Realm {
        tenant: fresh_tenant.id,
        ..stray_realm
    };
    assert_eq!(
        fresh.insert_realm(&other_realm_of_the_tenant).await,
        Err(StorageError::Failed),
        "a realm other than the one of the scope is refused"
    );
    let the_realm_under_another_tenant = Realm {
        tenant: scope.tenant(),
        ..fresh_realm
    };
    assert_eq!(
        fresh.insert_realm(&the_realm_under_another_tenant).await,
        Err(StorageError::Failed),
        "the realm of the scope under another tenant is refused"
    );
}

/// Plays the audit contract on the storage `app` is wired on. The digester
/// of `app` must be the one the storage links its chains with.
///
/// The counts are taken from the chain as the realm left it: whatever its
/// creation recorded, the contract asks only for what follows.
///
/// # Panics
///
/// Panics at the first answer that breaks the contract.
pub async fn check_audit_contract(app: &App) {
    let (scope, created) = check_that_appends_are_kept_once_committed(app).await;
    check_that_the_chain_is_read_in_order(app, scope, created).await;
    check_that_a_snapshot_appends_nothing(app, scope, created).await;
    check_that_an_envelope_of_another_scope_is_refused(app, scope, created).await;
}

/// A canonical envelope for `tenant` and `realm`, as an adapter receives it.
fn write_envelope(app: &App, tenant: Uuid, realm: Uuid) -> Vec<u8> {
    use serde_json::json;

    canonicalize(&json!({
        "id": mint_id(app).expect("an identifier").to_string(),
        "tenant_id": tenant.to_string(),
        "realm_id": realm.to_string(),
        "kind": "realm.created",
        "ts": "2026-01-01T00:00:00Z",
        "payload": {},
    }))
    .expect("a canonical form")
}

async fn read_events_in_chain(app: &App, scope: RealmScope) -> i64 {
    match verify_chain(app, scope).await {
        Ok(ChainVerdict::Intact { events }) => events,
        other => panic!("the chain is intact: {other:?}"),
    }
}

async fn check_that_appends_are_kept_once_committed(app: &App) -> (RealmScope, i64) {
    use serde_json::json;

    use crate::audit::EventKind;
    use crate::audit::append::record_event;
    use crate::tenancy::realm::{NewRealm, provision_first_realm};

    let provisioned = provision_first_realm(
        app,
        NewRealm {
            tenant_name: "Audited",
            realm_name: "contract-audit",
        },
    )
    .await
    .expect("a realm");
    let scope = RealmScope::bind(provisioned.tenant.id, provisioned.realm.id);
    let created = read_events_in_chain(app, scope).await;

    for round in 0..3 {
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        record_event(
            app,
            work.as_mut(),
            EventKind::RealmCreated,
            json!({ "round": round }),
        )
        .await
        .expect("an event");
        work.commit().await.expect("a commit");
    }
    assert_eq!(read_events_in_chain(app, scope).await, created + 3);

    // An event recorded by an abandoned unit of work is not in the chain.
    {
        let mut abandoned = app.storage.begin(scope).await.expect("a unit of work");
        record_event(
            app,
            abandoned.as_mut(),
            EventKind::RealmCreated,
            json!({ "round": "lost" }),
        )
        .await
        .expect("an event");
    }
    assert_eq!(read_events_in_chain(app, scope).await, created + 3);
    (scope, created)
}

async fn check_that_the_chain_is_read_in_order(app: &App, scope: RealmScope, created: i64) {
    use crate::audit::GENESIS_HASH;
    use crate::audit::store::ChainedEvent;

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let whole = work.read_audit_events(0, 100).await.expect("a page");
    assert_eq!(whole[0].previous_hash, GENESIS_HASH);
    let first_two = work.read_audit_events(created, 2).await.expect("a page");
    let rest = work
        .read_audit_events(created + 2, 10)
        .await
        .expect("a page");
    let numbers =
        |page: &[ChainedEvent]| -> Vec<i64> { page.iter().map(|event| event.seq).collect() };
    assert_eq!(numbers(&first_two), [created + 1, created + 2]);
    assert_eq!(numbers(&rest), [created + 3]);
    assert_eq!(first_two[1].previous_hash, first_two[0].hash);
    assert_eq!(rest[0].previous_hash, first_two[1].hash);
    let head = work
        .read_audit_head()
        .await
        .expect("a head")
        .expect("a chain");
    assert_eq!((head.seq, &head.hash), (created + 3, &rest[0].hash));
}

async fn check_that_a_snapshot_appends_nothing(app: &App, scope: RealmScope, created: i64) {
    let mut snapshot = app.storage.begin_snapshot(scope).await.expect("a snapshot");
    let head = snapshot
        .read_audit_head()
        .await
        .expect("a head")
        .expect("a chain");
    assert_eq!(head.seq, created + 3, "a snapshot reads");

    let event = write_envelope(app, scope.tenant().as_uuid(), scope.realm().as_uuid());
    assert!(snapshot.append_audit_event(&event).await.is_err());
    assert_eq!(snapshot.commit().await, Err(StorageError::Failed));
    assert_eq!(read_events_in_chain(app, scope).await, created + 3);
}

async fn check_that_an_envelope_of_another_scope_is_refused(
    app: &App,
    scope: RealmScope,
    created: i64,
) {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let stranger = mint_id(app).expect("an identifier");

    let foreign = write_envelope(app, stranger, scope.realm().as_uuid());
    assert!(work.append_audit_event(&foreign).await.is_err());
    assert_eq!(
        work.commit().await,
        Err(StorageError::Failed),
        "the refusal ended the unit of work"
    );
    assert_eq!(read_events_in_chain(app, scope).await, created + 3);
}

/// Plays the key contract on the storage `app` is wired on.
///
/// # Panics
///
/// Panics at the first answer that breaks the contract.
#[expect(
    clippy::too_many_lines,
    reason = "one scenario, read from top to bottom"
)]
pub async fn check_keys_contract(app: &App) {
    use crate::keys::jwks::{open_signing_key, publish_key_set};
    use crate::keys::{KeyStatus, SIGNING_KEY_PURPOSE, SealedSigningKey};
    use crate::ports::crypto::{KeyAlgorithm, SealPlace, SignatureAlgorithm};
    use crate::tenancy::realm::{NewRealm, provision_first_realm};

    let provisioned = provision_first_realm(
        app,
        NewRealm {
            tenant_name: "Keyed",
            realm_name: "contract-keys",
        },
    )
    .await
    .expect("a realm");
    let scope = RealmScope::bind(provisioned.tenant.id, provisioned.realm.id);
    let (es256, rs256) = (SignatureAlgorithm::Es256, SignatureAlgorithm::Rs256);

    // A realm is born with its data key and an active key of ES256 and of RS256.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let data_key = work
        .read_data_key()
        .await
        .expect("a read")
        .expect("a data key");
    assert_eq!(data_key.generation, 1);
    // Born at one instant: their order says nothing of their algorithm.
    let mut keys = work.list_signing_keys().await.expect("the keys");
    keys.sort_by_key(|key| key.algorithm.name());
    let algorithms: Vec<KeyAlgorithm> = keys.iter().map(|key| key.algorithm).collect();
    assert_eq!(algorithms, [es256.into(), rs256.into()]);
    assert!(keys.iter().all(|key| key.status == KeyStatus::Active));
    assert_eq!(keys[0].public_jwk["kid"], keys[0].key_id.as_str());
    assert_eq!(work.count_signing_keys().await, Ok(2));
    assert_eq!(
        work.read_signing_key(&keys[1].key_id).await,
        Ok(Some(keys[1].clone()))
    );
    assert_eq!(work.read_signing_key("no-such-kid").await, Ok(None));

    // What is published is the public half, read without any private one:
    // the private halves are read by algorithm, of the active keys alone.
    let published = publish_key_set(app, scope).await.expect("a key set");
    assert_eq!(published.keys.len(), 2);
    for key in &keys {
        assert!(published.keys.contains(&key.public_jwk), "{}", key.key_id);
    }
    let sealed = work
        .read_active_keys(&[es256.into()])
        .await
        .expect("the key that signs");
    assert_eq!(sealed.len(), 1, "one key per algorithm asked");
    assert_eq!(sealed[0].key, keys[0]);
    let (key, _private_key) = open_signing_key(app, work.as_mut(), es256)
        .await
        .expect("the signing key");
    assert_eq!(key.key_id, keys[0].key_id);

    // The sealed key opens for its own row only.
    let elsewhere = SealPlace {
        tenant: scope.tenant().as_uuid(),
        realm: scope.realm().as_uuid(),
        purpose: SIGNING_KEY_PURPOSE,
        row: mint_id(app).expect("an identifier"),
    };
    assert!(
        app.sealer
            .open(&data_key, &elsewhere, &sealed[0].sealed_private_key)
            .is_err(),
        "a sealed key moved to another row does not open"
    );

    // A generation of the data key is written once, and so is a key.
    assert!(work.insert_data_key(&data_key).await.is_err());
    drop(work);
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert!(work.insert_signing_key(&sealed[0]).await.is_err());
    drop(work);

    // A newer generation is the one read, and the one the lock returns.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let newer = app
        .sealer
        .make_data_key(scope.tenant().as_uuid(), scope.realm().as_uuid(), 2)
        .expect("a data key");
    work.insert_data_key(&newer)
        .await
        .expect("a second generation");
    assert_eq!(work.read_data_key().await, Ok(Some(newer.clone())));
    // Those asked that the realm holds, one each.
    let mut held = work.read_data_keys(&[3, 2, 1, 2]).await.expect("a read");
    held.sort_by_key(|key| key.generation);
    assert_eq!(held, [data_key.clone(), newer.clone()]);
    assert_eq!(work.read_data_keys(&[3, 1_001]).await, Ok(Vec::new()));
    assert_eq!(work.lock_signing_keys().await, Ok(Some(newer)));
    drop(work);

    // One key of an algorithm is active at a time.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let second = SealedSigningKey {
        key: crate::keys::SigningKey {
            id: mint_id(app).expect("an identifier"),
            key_id: "second-es256".to_owned(),
            ..keys[0].clone()
        },
        sealed_private_key: sealed[0].sealed_private_key.clone(),
    };
    assert!(
        work.insert_signing_key(&second).await.is_err(),
        "a second active key of ES256 is refused"
    );
    drop(work);

    // A key is retired once, and removed only once retired.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.lock_signing_keys().await.expect("the keys taken");
    assert_eq!(
        work.delete_retired_key(key.id).await,
        Ok(false),
        "an active key stays"
    );
    assert_eq!(work.retire_signing_key(key.id).await, Ok(true));
    assert_eq!(work.retire_signing_key(key.id).await, Ok(false));
    work.insert_signing_key(&second)
        .await
        .expect("a new active key once the first is retired");
    let listed = work.list_signing_keys().await.expect("the keys");
    let status_of = |id| listed.iter().find(|key| key.id == id).map(|key| key.status);
    assert_eq!(status_of(key.id), Some(KeyStatus::Retired));
    assert_eq!(status_of(second.key.id), Some(KeyStatus::Active));
    let signing = work
        .read_active_keys(&[es256.into(), rs256.into()])
        .await
        .expect("the keys that sign");
    let mut signing: Vec<&str> = signing
        .iter()
        .map(|sealed| sealed.key.key_id.as_str())
        .collect();
    signing.sort_unstable();
    let mut expected = [second.key.key_id.as_str(), keys[1].key_id.as_str()];
    expected.sort_unstable();
    assert_eq!(signing, expected, "a retired key is never read to sign");
    assert_eq!(work.delete_retired_key(key.id).await, Ok(true));
    assert_eq!(work.delete_retired_key(key.id).await, Ok(false));
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let mut kept: Vec<String> = work
        .list_signing_keys()
        .await
        .expect("the keys")
        .into_iter()
        .map(|key| key.key_id)
        .collect();
    kept.sort_unstable();
    let mut expected = [keys[1].key_id.clone(), second.key.key_id.clone()];
    expected.sort_unstable();
    assert_eq!(
        kept, expected,
        "the removal was kept, and nothing else went"
    );
    drop(work);
    check_that_keys_are_bounded(app, scope, &second.key).await;
    check_that_a_key_of_a_head_is_none_of_a_token(app, scope, &second).await;
    check_that_no_more_keys_are_read_than_a_realm_holds(app, scope).await;
}

/// A node reads the data key of a realm for each value it seals or opens,
/// and its signing keys for each token: each is kept up to its bounds, and
/// refused one past them.
async fn check_that_keys_are_bounded(
    app: &App,
    scope: RealmScope,
    known: &crate::keys::SigningKey<crate::ports::crypto::KeyAlgorithm>,
) {
    use crate::keys::{SealedSigningKey, SigningKey};
    use crate::ports::crypto::{SignatureAlgorithm, WrappedDataKey};

    let refused = Err(StorageError::Failed);
    for (generation, bytes, kept) in [
        (1_000, 1_024, Ok(())),
        (1_001, 1_024, refused),
        (1_000, 1_025, refused),
    ] {
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        let key = WrappedDataKey {
            generation,
            wrapped: vec![7; bytes],
        };
        let answer = work.insert_data_key(&key).await;
        assert_eq!(answer, kept, "generation {generation}, of {bytes} bytes");
    }
    // Of two bytes a character: a bound is one of bytes.
    let fill = |bytes: usize| "\u{e9}".repeat(bytes / 2) + &"e".repeat(bytes % 2);
    // As jsonb writes it: a space after each colon and each comma, those of
    // a value apart.
    let around = r#"{"kid": "a:b,c", "x5c": ["", {"x": ""}]}"#.len();
    for (name, private, public, kept) in [
        (255, 16_384, 16_384, Ok(())),
        (256, 16_384, 16_384, refused),
        (255, 16_385, 16_384, refused),
        (255, 16_384, 16_385, refused),
    ] {
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        let filler = fill(public - around);
        let key = SealedSigningKey {
            key: SigningKey {
                id: mint_id(app).expect("an identifier"),
                key_id: fill(name),
                algorithm: SignatureAlgorithm::Es384.into(),
                public_jwk: serde_json::json!({ "kid": "a:b,c", "x5c": ["", { "x": filler }] }),
                ..known.clone()
            },
            sealed_private_key: vec![7; private],
        };
        let answer = work.insert_signing_key(&key).await;
        assert_eq!(
            answer, kept,
            "a name of {name} bytes, halves of {private} and {public}"
        );
    }
}

/// A key of a head is held, listed, read to sign, retired and removed as any
/// other, and no read of the keys of tokens answers it.
async fn check_that_a_key_of_a_head_is_none_of_a_token(
    app: &App,
    scope: RealmScope,
    known: &crate::keys::SealedSigningKey,
) {
    use crate::ports::crypto::{HeadAlgorithm, SignatureAlgorithm};

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let of_tokens = work.list_token_keys().await.expect("the keys of tokens");
    let kept = work.list_signing_keys().await.expect("the keys");
    let told = of_tokens.iter().map(|key| &key.key_id);
    assert!(told.eq(kept.iter().map(|key| &key.key_id)), "in one order");

    let (head, es256) = (HeadAlgorithm::MlDsa87.into(), SignatureAlgorithm::Es256);
    let mut sealed = known.clone();
    sealed.key.id = mint_id(app).expect("an identifier");
    "of-a-head".clone_into(&mut sealed.key.key_id);
    sealed.key.algorithm = head;
    assert_eq!(work.insert_signing_key(&sealed).await, Ok(()));
    assert_eq!(work.list_token_keys().await, Ok(of_tokens));
    let listed = work.list_signing_keys().await.expect("the keys");
    assert!(listed.contains(&sealed.key));
    assert_eq!(work.count_signing_keys().await, Ok(listed.len()));
    let read = work.read_signing_key("of-a-head").await;
    assert_eq!(read, Ok(Some(sealed.key.clone())));
    let both = work.read_active_keys(&[es256.into(), head]).await;
    assert_eq!(both.expect("the keys that sign").len(), 2);
    assert_eq!(work.retire_signing_key(sealed.key.id).await, Ok(true));
    assert_eq!(work.read_active_keys(&[head]).await, Ok(Vec::new()));
    assert_eq!(work.delete_retired_key(sealed.key.id).await, Ok(true));
    assert_eq!(work.list_signing_keys().await, Ok(kept));
}

/// As many keys as a realm may hold are read, and one more is a failure: of
/// that realm, and of no other.
async fn check_that_no_more_keys_are_read_than_a_realm_holds(app: &App, other: RealmScope) {
    use crate::keys::{KeyStatus, MAX_SIGNING_KEYS, SealedSigningKey};
    use crate::ports::crypto::HeadAlgorithm;
    use crate::tenancy::realm::{NewRealm, provision_first_realm};

    let provisioned = provision_first_realm(
        app,
        NewRealm {
            tenant_name: "Keyed",
            realm_name: "contract-many-keys",
        },
    )
    .await
    .expect("a realm");
    let scope = RealmScope::bind(provisioned.tenant.id, provisioned.realm.id);
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let born = work.list_signing_keys().await.expect("the keys");
    // Of heads, and ahead of the others: past the bound, they are read alone.
    for number in born.len()..=MAX_SIGNING_KEYS + born.len() {
        if number <= MAX_SIGNING_KEYS {
            let listed = work.list_signing_keys().await.expect("as many as it may");
            assert_eq!(listed.len(), number);
            let of_tokens = work.list_token_keys().await.expect("the keys of tokens");
            assert_eq!(of_tokens.len(), born.len());
        }
        let mut key = born[0].clone();
        key.id = Uuid::from_u128(number as u128);
        key.key_id = format!("retired-{number}");
        key.algorithm = HeadAlgorithm::MlDsa87.into();
        key.status = KeyStatus::Retired;
        let sealed_private_key = vec![7];
        work.insert_signing_key(&SealedSigningKey {
            key,
            sealed_private_key,
        })
        .await
        .expect("a retired key");
    }

    assert_eq!(work.list_signing_keys().await, Err(StorageError::Failed));
    assert_eq!(work.list_token_keys().await, Err(StorageError::Failed));
    assert_eq!(
        work.read_signing_key(&born[0].key_id).await,
        Ok(Some(born[0].clone())),
        "a key is still found by its name"
    );
    work.commit().await.expect("a commit");
    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    let listed = elsewhere.list_signing_keys().await;
    assert_eq!(
        listed.map(|keys| keys.len()),
        Ok(2),
        "another realm reads its own"
    );
}

/// Plays the clients contract on the storage `app` is wired on.
///
/// # Panics
///
/// Panics at the first answer that breaks the contract.
#[expect(
    clippy::too_many_lines,
    reason = "one scenario, read from top to bottom"
)]
pub async fn check_clients_contract(app: &App) {
    use crate::authz::capability::Capability;
    use crate::clients::store::CapabilityHolder;
    use crate::clients::store::ListDirection::{Ascending, Descending};
    use crate::clients::{AssertionAlgorithm, Client, ClientAuthMethod, KeptProof};
    use crate::oidc::response::ResponseType;
    use crate::ports::crypto::SignatureAlgorithm;
    use crate::tenancy::realm::{NewRealm, provision_first_realm};

    let mut scopes = Vec::new();
    for realm_name in ["contract-clients", "contract-clients-2"] {
        let provisioned = provision_first_realm(
            app,
            NewRealm {
                tenant_name: "Clients",
                realm_name,
            },
        )
        .await
        .expect("a realm");
        scopes.push(RealmScope::bind(
            provisioned.tenant.id,
            provisioned.realm.id,
        ));
    }
    let proof =
        |digest: Option<&[u8]>, sealed: Option<&[u8]>, jwks: Option<serde_json::Value>| KeptProof {
            secret_digest: digest.map(<[u8]>::to_vec),
            sealed_secret: sealed.map(<[u8]>::to_vec),
            jwks,
        };
    let digested = || proof(Some(&[7; 32]), None, None);
    let nothing = || proof(None, None, None);
    let client = Client {
        session_origins: None,
        id: mint_id(app).expect("an identifier"),
        client_id: "billing".to_owned(),
        name: "Billing".to_owned(),
        auth_method: ClientAuthMethod::ClientSecretBasic,
        auth_signing_alg: None,
        allows_client_credentials: true,
        allows_authorization_code: false,
        redirect_uris: Vec::new(),
        response_types: vec![ResponseType::Code],
        post_logout_redirect_uris: Vec::new(),
        frontchannel_logout_uri: None,
        backchannel_logout_uri: None,
        jwks_uri: None,
        request_uris: Vec::new(),
        initiate_login_uri: None,
        requires_consent: false,
        scopes: vec!["invoices:read".to_owned(), "invoices:write".to_owned()],
        capabilities: vec![
            crate::authz::capability::Capability::ClientRead,
            crate::authz::capability::Capability::AuditRead,
        ],
        id_token_signed_response_alg: None,
        request_object_signing_alg: None,
        require_signed_request_object: false,
        require_pkce: true,
        require_pushed_authorization_requests: false,
        enabled: true,
        self_registered: false,
        created_at: app.now(),
        sector_identifier_uri: None,
        subject_type: SubjectType::Public,
    };

    // A client is read back as it was written, by its identifier.
    let mut work = app.storage.begin(scopes[0]).await.expect("a unit of work");
    work.insert_client(&client, &digested())
        .await
        .expect("a client");
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(scopes[0]).await.expect("a unit of work");
    assert_eq!(work.read_client("billing").await, Ok(Some(client.clone())));
    assert_eq!(work.read_client("nobody").await, Ok(None));
    assert_eq!(
        work.read_client_for_update("billing").await,
        Ok(Some(client.clone())),
        "taken, it reads the same"
    );
    let bound = std::time::Duration::from_secs(1);
    assert_eq!(
        work.read_client_for_update_within("billing", bound).await,
        Ok(Some(client.clone())),
        "within a bound too"
    );
    assert_eq!(work.read_client_for_update("nobody").await, Ok(None));

    // An application without a secret is read back as it was written too.
    let application = Client {
        id: mint_id(app).expect("an identifier"),
        client_id: "webapp".to_owned(),
        auth_method: ClientAuthMethod::None,
        allows_client_credentials: false,
        allows_authorization_code: true,
        redirect_uris: vec!["https://app.example.org/callback".to_owned()],
        post_logout_redirect_uris: vec!["https://app.example.org/goodbye".to_owned()],
        frontchannel_logout_uri: Some("https://app.example.org/signed-out?from=idp".to_owned()),
        backchannel_logout_uri: Some("https://rp.saffui.github.io/backchannel?t=1".to_owned()),
        requires_consent: true,
        capabilities: Vec::new(),
        id_token_signed_response_alg: Some(crate::ports::crypto::SignatureAlgorithm::Ps256),
        self_registered: true,
        ..client.clone()
    };
    work.insert_client(&application, &nothing())
        .await
        .expect("an application");
    assert_eq!(
        work.read_client("webapp").await,
        Ok(Some(application.clone()))
    );
    assert_eq!(
        work.read_client_for_update("webapp").await,
        Ok(Some(application.clone()))
    );
    // What an application may be handed back is read back as it declared it:
    // each type, in its order.
    let declared = Client {
        id: mint_id(app).expect("an identifier"),
        client_id: "spa".to_owned(),
        response_types: ResponseType::ALL.into_iter().rev().collect(),
        self_registered: false,
        ..application.clone()
    };
    work.insert_client(&declared, &nothing())
        .await
        .expect("an application that declared what it is handed back");
    assert_eq!(work.read_client("spa").await, Ok(Some(declared)));

    // An identifier is taken once in its realm, and free in every other.
    let again = Client {
        id: mint_id(app).expect("an identifier"),
        ..client.clone()
    };
    assert_eq!(
        work.insert_client(&again, &digested()).await,
        Err(StorageError::Taken("client identifier"))
    );
    drop(work);
    let mut work = app.storage.begin(scopes[1]).await.expect("a unit of work");
    assert_eq!(work.read_client("billing").await, Ok(None));
    assert_eq!(work.read_client_for_update("billing").await, Ok(None));
    work.insert_client(&again, &digested())
        .await
        .expect("the same identifier in another realm");
    work.commit().await.expect("a commit");

    // A confidential application may be let off binding its codes to a
    // verifier, and is read back so, whoever made it. One that proves
    // nothing never is.
    let let_off = Client {
        id: mint_id(app).expect("an identifier"),
        client_id: "portal".to_owned(),
        auth_method: ClientAuthMethod::ClientSecretBasic,
        self_registered: false,
        require_pkce: false,
        require_pushed_authorization_requests: false,
        ..application.clone()
    };
    let mut work = app.storage.begin(scopes[0]).await.expect("a unit of work");
    let public = Client {
        auth_method: ClientAuthMethod::None,
        ..let_off.clone()
    };
    assert_eq!(
        work.insert_client(&public, &nothing()).await,
        Err(StorageError::Failed),
        "{public:?}"
    );
    drop(work);
    for let_off in [
        let_off.clone(),
        Client {
            self_registered: true,
            ..let_off.clone()
        },
    ] {
        let mut work = app.storage.begin(scopes[0]).await.expect("a unit of work");
        work.insert_client(&let_off, &digested())
            .await
            .expect("a confidential application let off");
        assert_eq!(
            work.read_client("portal").await,
            Ok(Some(let_off)),
            "a confidential application let off is read back as written"
        );
    }

    // A list runs by identifier, either way, cut by its window, and its
    // count is the size of the realm, not of the page.
    let mut work = app.storage.begin(scopes[0]).await.expect("a unit of work");
    for client_id in ["ledger", "audit-bot"] {
        let other = Client {
            id: mint_id(app).expect("an identifier"),
            client_id: client_id.to_owned(),
            ..client.clone()
        };
        work.insert_client(&other, &digested())
            .await
            .expect("a client");
    }
    let window = |first, max| crate::clients::store::ListWindow { first, max };
    let named = |clients: Vec<Client>| -> Vec<String> {
        clients.into_iter().map(|client| client.client_id).collect()
    };
    let by_identifier = crate::clients::store::ClientOrder::ClientId;
    assert_eq!(
        work.list_clients(window(0, 10), by_identifier(Ascending))
            .await
            .map(named),
        Ok(vec![
            "audit-bot".to_owned(),
            "billing".to_owned(),
            "ledger".to_owned()
        ])
    );
    assert_eq!(
        work.list_clients(window(1, 1), by_identifier(Ascending))
            .await
            .map(named),
        Ok(vec!["billing".to_owned()])
    );
    assert_eq!(
        work.list_clients(window(0, 10), by_identifier(Descending))
            .await
            .map(named),
        Ok(vec![
            "ledger".to_owned(),
            "billing".to_owned(),
            "audit-bot".to_owned()
        ])
    );
    assert_eq!(
        work.list_clients(window(2, 5), by_identifier(Descending))
            .await
            .map(named),
        Ok(vec!["audit-bot".to_owned()])
    );
    assert_eq!(work.count_clients().await, Ok(3));

    // What a client may do is replaced whole, for a client that acts as
    // itself only: an application holds no capability.
    let held = [
        Capability::KeyRead,
        Capability::KeyWrite,
        Capability::PasswordWrite,
    ];
    assert_eq!(
        work.write_client_capabilities("nobody", &held).await,
        Ok(false)
    );
    assert_eq!(
        work.write_client_capabilities("billing", &held).await,
        Ok(true)
    );
    assert_eq!(
        work.read_client("billing")
            .await
            .map(|client| client.map(|client| client.capabilities)),
        Ok(Some(held.to_vec()))
    );
    work.insert_client(&application, &nothing())
        .await
        .expect("an application");
    assert_eq!(work.disable_client("ledger").await, Ok(true));
    let holds = |client_id: &str, capabilities: &[Capability]| CapabilityHolder {
        client_id: client_id.to_owned(),
        capabilities: capabilities.to_vec(),
    };
    let first = holds("audit-bot", &client.capabilities);
    let named = vec![first, holds("billing", &held)];
    // None that is off, that holds nothing, or that is of another realm.
    assert_eq!(work.list_capability_holders().await, Ok(named));
    assert!(
        work.write_client_capabilities("webapp", &held)
            .await
            .is_err(),
        "an application is granted no capability"
    );
    drop(work);

    // A client that signs with a key, and one that signs with a sealed
    // secret, are read back as written, how they sign their requests
    // included, with what proves them read apart.
    let keyed = Client {
        id: mint_id(app).expect("an identifier"),
        client_id: "keyed".to_owned(),
        auth_method: ClientAuthMethod::PrivateKeyJwt,
        auth_signing_alg: AssertionAlgorithm::parse("ES256"),
        request_object_signing_alg: AssertionAlgorithm::parse("ES256"),
        require_signed_request_object: true,
        ..client.clone()
    };
    let keys = serde_json::json!({ "keys": [
        { "kty": "EC", "crv": "P-256", "x": "x", "y": "y", "alg": "ES256" },
    ] });
    let sealed = Client {
        id: mint_id(app).expect("an identifier"),
        client_id: "sealed".to_owned(),
        auth_method: ClientAuthMethod::ClientSecretJwt,
        auth_signing_alg: Some(AssertionAlgorithm::Hs256),
        request_object_signing_alg: Some(AssertionAlgorithm::Hs256),
        ..client.clone()
    };
    let mut work = app.storage.begin(scopes[0]).await.expect("a unit of work");
    work.insert_client(&keyed, &proof(None, None, Some(keys.clone())))
        .await
        .expect("a client with a key");
    work.insert_client(&sealed, &proof(None, Some(&[9; 48]), None))
        .await
        .expect("a client with a sealed secret");
    work.insert_client(&application, &nothing())
        .await
        .expect("an application");
    assert_eq!(work.read_client("keyed").await, Ok(Some(keyed.clone())));
    assert_eq!(work.read_client("sealed").await, Ok(Some(sealed.clone())));
    // Each signature this build reads is one a client may sign its requests in.
    for algorithm in SignatureAlgorithm::ALL
        .into_iter()
        .filter(|algorithm| app.signer.signs_in(*algorithm))
    {
        let signing = Client {
            id: mint_id(app).expect("an identifier"),
            client_id: format!("requests-{}", algorithm.name()),
            request_object_signing_alg: Some(AssertionAlgorithm::Signed(algorithm)),
            ..keyed.clone()
        };
        work.insert_client(&signing, &proof(None, None, Some(keys.clone())))
            .await
            .unwrap_or_else(|_| panic!("requests signed in {}", algorithm.name()));
        assert_eq!(
            work.read_client(&signing.client_id).await,
            Ok(Some(signing))
        );
    }
    assert_eq!(
        work.read_client_for_update("keyed").await,
        Ok(Some(keyed.clone()))
    );
    let read_proof = async |work: &mut Box<dyn crate::ports::storage::UnitOfWork>, client_id| {
        let (read, kept) = work
            .read_client_with_proof(client_id)
            .await
            .expect("a read")
            .expect("the client");
        assert_eq!(read.client_id, client_id);
        (kept.secret_digest, kept.sealed_secret, kept.jwks)
    };
    assert_eq!(
        read_proof(&mut work, "keyed").await,
        (None, None, Some(keys.clone()))
    );
    assert!(
        work.read_client_with_proof("nobody")
            .await
            .expect("a read")
            .is_none()
    );

    // A client that publishes its keys and its requests is read back as
    // written, with nothing kept that proves it; one that acts as itself is
    // granted no capability.
    let publishing = Client {
        id: mint_id(app).expect("an identifier"),
        client_id: "publishing".to_owned(),
        allows_client_credentials: false,
        allows_authorization_code: true,
        redirect_uris: vec!["https://app.example.org/callback".to_owned()],
        capabilities: Vec::new(),
        jwks_uri: Some("https://keys.example.org/jwks".to_owned()),
        request_uris: vec!["https://app.example.org/requests/one".to_owned()],
        ..keyed.clone()
    };
    let published_service = Client {
        id: mint_id(app).expect("an identifier"),
        client_id: "published-service".to_owned(),
        allows_client_credentials: true,
        allows_authorization_code: false,
        redirect_uris: Vec::new(),
        request_uris: Vec::new(),
        ..publishing.clone()
    };
    for published in [&publishing, &published_service] {
        work.insert_client(published, &nothing())
            .await
            .expect("a client that publishes");
        let client_id = published.client_id.as_str();
        assert_eq!(
            work.read_client(client_id).await,
            Ok(Some(published.clone()))
        );
        assert_eq!(
            work.read_client_for_update(client_id).await,
            Ok(Some(published.clone()))
        );
        assert_eq!(read_proof(&mut work, client_id).await, (None, None, None));
    }
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(scopes[0]).await.expect("a unit of work");
    assert!(
        work.write_client_capabilities("published-service", &[Capability::ClientRead])
            .await
            .is_err(),
        "whoever serves at its address would hold it"
    );
    drop(work);
    let mut work = app.storage.begin(scopes[0]).await.expect("a unit of work");

    // A secret is replaced in the one form its method keeps it in.
    assert_eq!(
        work.write_client_secret("billing", Some(&[8; 32]), None)
            .await,
        Ok(true)
    );
    assert_eq!(
        work.write_client_secret("sealed", None, Some(&[6; 48]))
            .await,
        Ok(true)
    );
    assert_eq!(
        work.write_client_secret("nobody", Some(&[8; 32]), None)
            .await,
        Ok(false)
    );
    assert_eq!(
        read_proof(&mut work, "billing").await,
        (Some(vec![8; 32]), None, None)
    );
    assert_eq!(
        read_proof(&mut work, "sealed").await,
        (None, Some(vec![6; 48]), None)
    );

    // A secret moves between the header and the form, and nowhere else.
    assert_eq!(
        work.write_client_auth_method("billing", ClientAuthMethod::ClientSecretPost)
            .await,
        Ok(true)
    );
    assert_eq!(
        work.read_client("billing")
            .await
            .map(|client| client.map(|client| client.auth_method)),
        Ok(Some(ClientAuthMethod::ClientSecretPost))
    );
    assert_eq!(
        read_proof(&mut work, "billing").await,
        (Some(vec![8; 32]), None, None),
        "with the same secret"
    );
    assert_eq!(
        work.write_client_auth_method("billing", ClientAuthMethod::ClientSecretBasic)
            .await,
        Ok(true)
    );
    assert_eq!(
        work.write_client_auth_method("nobody", ClientAuthMethod::ClientSecretPost)
            .await,
        Ok(false)
    );
    work.commit().await.expect("a commit");
    for (client_id, method) in [
        ("billing", ClientAuthMethod::None),
        ("billing", ClientAuthMethod::ClientSecretJwt),
        ("sealed", ClientAuthMethod::ClientSecretPost),
        ("webapp", ClientAuthMethod::ClientSecretBasic),
    ] {
        let mut work = app.storage.begin(scopes[0]).await.expect("a unit of work");
        assert!(
            work.write_client_auth_method(client_id, method)
                .await
                .is_err(),
            "{client_id} to {}",
            method.name()
        );
    }

    // A form the method does not keep is refused, as is a client written
    // with one, each in a unit of its own: a refusal ends its unit.
    let (digest, sealed_bytes) = (&[8_u8; 32][..], &[9_u8; 48][..]);
    for (client_id, written_digest, written_sealed) in [
        ("billing", None, Some(sealed_bytes)),
        ("billing", None, None),
        ("sealed", Some(digest), None),
        ("keyed", Some(digest), None),
        ("keyed", None, Some(sealed_bytes)),
        ("webapp", Some(digest), None),
    ] {
        let mut work = app.storage.begin(scopes[0]).await.expect("a unit of work");
        assert!(
            work.write_client_secret(client_id, written_digest, written_sealed)
                .await
                .is_err(),
            "{client_id}: {written_digest:?} {written_sealed:?}"
        );
    }
    let misfit = |changes: Client| Client {
        id: mint_id(app).expect("an identifier"),
        client_id: "misfit".to_owned(),
        ..changes
    };
    let large = serde_json::json!({ "keys": [{ "kty": "RSA", "n": "x".repeat(40 * 1024) }] });
    let starting = |uri: &str| Client {
        initiate_login_uri: Some(uri.to_owned()),
        ..application.clone()
    };
    for (refused, kept, why) in [
        (
            client.clone(),
            nothing(),
            "a secret presented and kept nowhere",
        ),
        (
            Client {
                auth_method: ClientAuthMethod::ClientSecretPost,
                ..client.clone()
            },
            proof(Some(&[7; 32]), Some(&[9; 48]), None),
            "a secret presented and sealed too",
        ),
        (
            sealed.clone(),
            proof(Some(&[7; 32]), Some(&[9; 48]), None),
            "a secret signed with and digested too",
        ),
        (keyed.clone(), nothing(), "a client of a key without keys"),
        (
            client.clone(),
            proof(Some(&[7; 32]), None, Some(keys.clone())),
            "keys for a client of a secret",
        ),
        (
            Client {
                allows_client_credentials: true,
                ..application.clone()
            },
            nothing(),
            "a public client acting as itself",
        ),
        (
            Client {
                auth_signing_alg: Some(AssertionAlgorithm::Hs256),
                ..keyed.clone()
            },
            proof(None, None, Some(keys.clone())),
            "a key that signs with a secret",
        ),
        (
            Client {
                auth_signing_alg: AssertionAlgorithm::parse("ES256"),
                ..sealed.clone()
            },
            proof(None, Some(&[9; 48]), None),
            "a secret that signs as a key",
        ),
        (
            Client {
                auth_signing_alg: Some(AssertionAlgorithm::Hs256),
                ..client.clone()
            },
            digested(),
            "an algorithm for a client that signs nothing",
        ),
        (
            Client {
                request_object_signing_alg: Some(AssertionAlgorithm::Hs256),
                ..keyed.clone()
            },
            proof(None, None, Some(keys.clone())),
            "a key that signs its requests with a secret",
        ),
        (
            Client {
                request_object_signing_alg: AssertionAlgorithm::parse("ES256"),
                ..sealed.clone()
            },
            proof(None, Some(&[9; 48]), None),
            "a secret that signs its requests as a key",
        ),
        (
            Client {
                request_object_signing_alg: Some(AssertionAlgorithm::Hs256),
                ..client.clone()
            },
            digested(),
            "requests signed by a client that signs nothing",
        ),
        (
            Client {
                request_object_signing_alg: None,
                ..keyed.clone()
            },
            proof(None, None, Some(keys.clone())),
            "requests required and read in no algorithm",
        ),
        (
            keyed.clone(),
            proof(None, None, Some(serde_json::json!([keys.clone()]))),
            "keys that are no object",
        ),
        (
            keyed.clone(),
            proof(None, None, Some(large)),
            "keys past the bound of the table",
        ),
        (
            publishing.clone(),
            proof(None, None, Some(keys.clone())),
            "keys given and published",
        ),
        (
            Client {
                capabilities: vec![Capability::ClientRead],
                ..published_service.clone()
            },
            nothing(),
            "keys published by a client of capabilities",
        ),
        (
            Client {
                jwks_uri: Some(format!("https://keys.example.org/{}", "k".repeat(2_000))),
                ..publishing.clone()
            },
            nothing(),
            "an address of keys past its bound",
        ),
        (
            Client {
                request_uris: vec!["https://app.example.org/r".to_owned(); 11],
                ..publishing.clone()
            },
            nothing(),
            "eleven addresses of requests",
        ),
        (
            Client {
                request_uris: vec![format!("https://app.example.org/{}", "r".repeat(489))],
                ..publishing.clone()
            },
            nothing(),
            "an address of requests past 512 bytes",
        ),
        (
            Client {
                request_object_signing_alg: None,
                require_signed_request_object: false,
                ..publishing.clone()
            },
            nothing(),
            "addresses of requests read in no algorithm",
        ),
        (
            starting("http://app.example.org/start"),
            nothing(),
            "a sign-in started over http",
        ),
        (
            starting("https://app.example.org/start#top"),
            nothing(),
            "a sign-in started at a fragment",
        ),
        (
            starting("https://app.example.org/a b"),
            nothing(),
            "a sign-in started at a space",
        ),
        (starting("https://"), nothing(), "a sign-in started nowhere"),
        (
            starting(&format!("https://app.example.org/{}", "s".repeat(1_977))),
            nothing(),
            "a sign-in started past its bound",
        ),
        (
            Client {
                initiate_login_uri: Some("https://app.example.org/start".to_owned()),
                ..client.clone()
            },
            digested(),
            "a sign-in started at a client that signs nobody in",
        ),
    ] {
        let mut work = app.storage.begin(scopes[0]).await.expect("a unit of work");
        assert_eq!(
            work.insert_client(&misfit(refused), &kept).await,
            Err(StorageError::Failed),
            "{why}"
        );
    }
    // The table holds the form of what a client that registered itself
    // publishes, and of where a sign-in starts: the rest was judged before.
    for (fits, kept, why) in [
        (
            Client {
                self_registered: true,
                require_signed_request_object: false,
                ..keyed.clone()
            },
            proof(None, None, Some(keys.clone())),
            "requests signed by a client that registered itself",
        ),
        (
            Client {
                self_registered: true,
                ..publishing.clone()
            },
            nothing(),
            "keys and requests a client that registered itself publishes",
        ),
        (
            starting("https://user:pass@app.example.org/start"),
            nothing(),
            "a sign-in started at an address that names a user",
        ),
        (
            starting(&format!("https://app.example.org/{}", "s".repeat(1_976))),
            nothing(),
            "a sign-in started at its bound",
        ),
    ] {
        let fits = misfit(fits);
        let mut work = app.storage.begin(scopes[0]).await.expect("a unit of work");
        assert_eq!(work.insert_client(&fits, &kept).await, Ok(()), "{why}");
        assert_eq!(work.read_client("misfit").await, Ok(Some(fits)), "{why}");
    }

    // An assertion is first once for its client, across units of work. One
    // of a client the realm does not have is kept too, until the purge.
    let kept_until = app.now() + time::Duration::minutes(5);
    let mut work = app.storage.begin(scopes[0]).await.expect("a unit of work");
    assert_eq!(
        work.record_client_assertion("billing", "a-1", kept_until)
            .await,
        Ok(true)
    );
    assert_eq!(
        work.record_client_assertion("billing", "a-1", kept_until)
            .await,
        Ok(false)
    );
    assert_eq!(
        work.record_client_assertion("sealed", "a-1", kept_until)
            .await,
        Ok(true),
        "one identifier for two clients is two assertions"
    );
    assert_eq!(
        work.record_client_assertion("nobody", "a-1", kept_until)
            .await,
        Ok(true)
    );
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(scopes[0]).await.expect("a unit of work");
    assert_eq!(
        work.record_client_assertion("billing", "a-1", kept_until)
            .await,
        Ok(false),
        "kept past the unit that wrote it"
    );
    drop(work);
    session_clients::check_session_clients_contract(app, [scopes[0], scopes[1]], &application)
        .await;
}

/// What every storage must answer of the people of a realm.
///
/// # Panics
///
/// Panics at the first answer the contract does not allow.
pub async fn check_persons_contract(app: &App) {
    use crate::clients::store::ListDirection::{Ascending, Descending};
    use crate::clients::store::ListWindow;
    use crate::directory::store::PersonOrder;
    use crate::testkit::fixtures::create_realm;

    let scope = create_realm(app, "contract-persons").await;
    let other = create_realm(app, "contract-persons-other").await;
    let now = app.now();
    let describe = |username: &str, email: Option<&str>| Person {
        id: mint_id(app).expect("an identifier"),
        username: username.to_owned(),
        email: email.map(str::to_owned),
        email_verified: false,
        display_name: Some("Ada".to_owned()),
        enabled: true,
        created_at: now,
    };

    // People: read back equal, by identifier and by name, in their realm only.
    let ada = describe("ada", Some("ada@example.org"));
    let bob = describe("bob", None);
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_person(&ada).await.expect("a person");
    work.insert_person(&bob)
        .await
        .expect("a person without an address");
    work.insert_person(&describe("carol", None))
        .await
        .expect("a second person without an address");
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.read_person(ada.id).await, Ok(Some(ada.clone())));
    assert_eq!(
        work.read_person_by_username("bob").await,
        Ok(Some(bob.clone()))
    );
    assert_eq!(work.read_person_by_username("nobody").await, Ok(None));
    assert_eq!(work.count_persons().await, Ok(3));
    let names = |listed: Vec<Person>| -> Vec<String> {
        listed.into_iter().map(|person| person.username).collect()
    };
    assert_eq!(
        work.list_persons(
            ListWindow { first: 1, max: 5 },
            PersonOrder::Username(Ascending)
        )
        .await
        .map(names),
        Ok(vec!["bob".to_owned(), "carol".to_owned()])
    );
    assert_eq!(
        work.list_persons(
            ListWindow { first: 0, max: 2 },
            PersonOrder::Username(Descending)
        )
        .await
        .map(names),
        Ok(vec!["carol".to_owned(), "bob".to_owned()]),
        "by name, the other way"
    );
    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(elsewhere.read_person(ada.id).await, Ok(None));
    elsewhere
        .insert_person(&describe("ada", Some("ada@example.org")))
        .await
        .expect("the same name and address, elsewhere");
    elsewhere.commit().await.expect("a commit");

    // A name and an address are each taken once per realm.
    assert_eq!(
        work.insert_person(&describe("ada", None)).await,
        Err(StorageError::Taken("username"))
    );
    drop(work);
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.insert_person(&describe("dave", Some("ada@example.org")))
            .await,
        Err(StorageError::Taken("email"))
    );
    drop(work);

    // A password is kept for its person, and read in its realm only.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.read_password(ada.id).await, Ok(None));
    work.insert_password(ada.id, "$first", now)
        .await
        .expect("a password");
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.read_password(ada.id).await,
        Ok(Some(crate::directory::store::StoredPassword {
            phc: "$first".to_owned(),
            changed_at: now,
        }))
    );
    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(elsewhere.read_password(ada.id).await, Ok(None));
    drop((work, elsewhere));
    check_that_an_account_closes_and_reopens(app, [scope, other], ada, bob).await;
}

/// In its realm alone, answering what it was.
async fn check_that_an_account_closes_and_reopens(
    app: &App,
    [scope, other]: [RealmScope; 2],
    ada: Person,
    bob: Person,
) {
    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    let reached = elsewhere.set_person_enabled(ada.id, false).await;
    assert_eq!(reached, Ok(None), "a person of another realm");
    elsewhere.commit().await.expect("a commit");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for (enabled, was) in [
        (true, true),
        (false, true),
        (false, false),
        (true, false),
        (false, true),
    ] {
        let answered = work.set_person_enabled(ada.id, enabled).await;
        assert_eq!(answered, Ok(Some(was)), "asked for {enabled}");
    }
    let nobody = work.set_person_enabled(Uuid::from_u128(9), false).await;
    assert_eq!(nobody, Ok(None));
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let closed = Person {
        enabled: false,
        ..ada
    };
    assert_eq!(work.read_person(ada.id).await, Ok(Some(closed)));
    assert_eq!(work.read_person(bob.id).await, Ok(Some(bob)), "left open");
}

/// What every storage must answer of sessions and of the counters of the brake.
///
/// # Panics
///
/// Panics at the first answer the contract does not allow.
#[expect(
    clippy::too_many_lines,
    reason = "one scenario, read from top to bottom"
)]
pub async fn check_sign_in_contract(app: &App) {
    use time::Duration;

    use crate::login::policy::{SecondFactorRule, SignInPolicy};
    use crate::login::session::{
        AuthenticationMethod, HeldFactors, ReadSession, Session, SessionKind, SessionState,
    };
    use crate::testkit::fixtures::{create_person, create_realm};

    let scope = create_realm(app, "contract-sign-in").await;
    let other = create_realm(app, "contract-sign-in-other").await;
    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let now = app.now();

    // A session is read back equal, in its realm only. An offline one has
    // no secret, and says what it is.
    let session = Session {
        id: mint_id(app).expect("an identifier"),
        person: ada.id,
        secret_digest: vec![3; 32],
        state: SessionState::Active,
        kind: SessionKind::Browser,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: now,
        expires_at: now + Duration::hours(1),
    };
    let offline = Session {
        id: mint_id(app).expect("an identifier"),
        secret_digest: Vec::new(),
        kind: SessionKind::Offline,
        ..session.clone()
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_session(&session).await.expect("a session");
    work.insert_session(&offline)
        .await
        .expect("an offline session");
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for kept in [&session, &offline] {
        assert_eq!(
            work.read_session(kept.id).await,
            Ok(Some(ReadSession {
                session: kept.clone(),
                held: HeldFactors {
                    password_since: Some(now),
                    ..HeldFactors::default()
                },
                policy: SignInPolicy::default(),
                links_since: None,
            }))
        );
    }
    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(elsewhere.read_session(session.id).await, Ok(None));

    // What the realm asks of every sign-in: nothing until it is written,
    // then what was written last, its bounds included, read with each
    // session of the realm and in no other realm.
    assert_eq!(work.read_sign_in_policy().await, Ok(None));
    let required = SignInPolicy {
        second_factor: SecondFactorRule::Required,
        max_authentication_age: Some(Duration::seconds(300)),
    };
    let longest = SignInPolicy {
        max_authentication_age: Some(Duration::seconds(43_200)),
        ..SignInPolicy::default()
    };
    for written in [required, longest, SignInPolicy::default(), required] {
        work.write_sign_in_policy(&written).await.expect("a policy");
        work.commit().await.expect("a commit");
        work = app.storage.begin(scope).await.expect("a unit of work");
        assert_eq!(work.read_sign_in_policy().await, Ok(Some(written)));
        let read = work.read_session(session.id).await.expect("a read");
        assert_eq!(read.map(|read| read.policy), Some(written));
    }
    assert_eq!(elsewhere.read_sign_in_policy().await, Ok(None));
    for outside in [299, 43_201] {
        let mut refused = app.storage.begin(scope).await.expect("a unit of work");
        let wanted = SignInPolicy {
            max_authentication_age: Some(Duration::seconds(outside)),
            ..required
        };
        assert!(
            refused.write_sign_in_policy(&wanted).await.is_err(),
            "{outside} seconds"
        );
    }
    assert_eq!(work.read_sign_in_policy().await, Ok(Some(required)));

    // The brake: counts add up per digest, and only from the window asked for.
    let (digest, another) = ([5_u8; 32], [6_u8; 32]);
    let earlier = now - Duration::minutes(10);
    work.record_login_failure(&digest, now)
        .await
        .expect("a failure");
    work.record_login_failure(&digest, now)
        .await
        .expect("a failure");
    work.record_login_failure(&digest, earlier)
        .await
        .expect("an older failure");
    work.record_login_failure(&another, now)
        .await
        .expect("a failure of another name");
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.count_login_failures(&digest, now).await, Ok(2));
    assert_eq!(work.count_login_failures(&digest, earlier).await, Ok(3));
    assert_eq!(work.count_login_failures(&[9; 32], earlier).await, Ok(0));
    assert_eq!(
        elsewhere.count_login_failures(&digest, earlier).await,
        Ok(0),
        "a counter is kept per realm"
    );

    // A counter is forgotten whole, and only that one.
    work.forget_login_failures(&digest)
        .await
        .expect("a forgotten counter");
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.count_login_failures(&digest, earlier).await, Ok(0));
    assert_eq!(work.count_login_failures(&another, earlier).await, Ok(1));

    // Counted under a bound, in its bucket: the window holds the buckets
    // since the instant asked for, and an attempt past the bound adds nothing.
    let bounded = [7_u8; 32];
    work.record_login_failure(&bounded, earlier)
        .await
        .expect("an older attempt");
    for counted in [true, true, false] {
        assert_eq!(
            work.record_attempt_within(&bounded, now, earlier, 3).await,
            Ok(counted),
            "the older bucket counts against the bound"
        );
    }
    assert_eq!(
        work.record_attempt_within(&bounded, now, now, 3).await,
        Ok(true),
        "a window that leaves the older bucket out"
    );
    assert_eq!(work.count_login_failures(&bounded, earlier).await, Ok(4));
    let full = [8_u8; 32];
    for _ in 0..2 {
        work.record_login_failure(&full, earlier)
            .await
            .expect("an older attempt");
    }
    assert_eq!(
        work.record_attempt_within(&full, now, earlier, 2).await,
        Ok(false),
        "a window an older bucket filled opens no new one"
    );
    assert_eq!(work.count_login_failures(&full, earlier).await, Ok(2));
}

/// What every storage must answer of the authorization code flow: requests
/// that wait, codes, and sessions that end.
///
/// # Panics
///
/// Panics at the first answer the contract does not allow.
pub async fn check_codes_contract(app: &App) {
    use time::Duration;

    use crate::login::session::{AuthenticationMethod, Session, SessionKind, SessionState};
    use crate::oidc::code::PendingAuthorization;
    use crate::oidc::response::{ResponseMode, ResponseType};
    use crate::testkit::fixtures::{create_person, create_realm};

    let scope = create_realm(app, "contract-codes").await;
    let other = create_realm(app, "contract-codes-other").await;
    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let now = app.now();

    // A session ends once, and is kept ended.
    let session = Session {
        id: mint_id(app).expect("an identifier"),
        person: ada.id,
        secret_digest: vec![3; 32],
        state: SessionState::Active,
        kind: SessionKind::Browser,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: now,
        expires_at: now + Duration::hours(1),
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_session(&session).await.expect("a session");
    assert_eq!(work.end_session(session.id).await, Ok(true));
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.end_session(session.id).await,
        Ok(false),
        "an ended session is not ended twice"
    );
    let ended = work
        .read_session(session.id)
        .await
        .expect("a read")
        .expect("the session is kept");
    assert_eq!(ended.session.state, SessionState::Ended);

    // A request is read until it expires, and taken once.
    let pending = PendingAuthorization {
        id: mint_id(app).expect("an identifier"),
        browser_digest: vec![4; 32],
        client_id: "webapp".to_owned(),
        redirect_uri: "https://app.example.org/cb".to_owned(),
        scopes: vec!["openid".to_owned()],
        state: Some("state".to_owned()),
        nonce: None,
        response_type: ResponseType::Code,
        response_mode: ResponseMode::Query,
        code_challenge: Some("challenge".to_owned()),
        expires_at: now + Duration::minutes(10),
        expected_subject: Some(ada.id),
        first_factor: None,
        key_proof: None,
        consent_prompted: true,
        consent_session: None,
        claims: Some(name_claim("locale")),
    };
    work.insert_pending_authorization(&pending)
        .await
        .expect("a pending request");
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.read_pending_authorization(pending.id, now).await,
        Ok(Some(pending.clone()))
    );
    let pending = check_that_a_first_factor_is_kept(app, work.as_mut(), pending, ada.id).await;
    let later = now + Duration::minutes(11);
    assert_eq!(
        work.read_pending_authorization(pending.id, later).await,
        Ok(None)
    );
    assert_eq!(
        work.take_pending_authorization(pending.id, later).await,
        Ok(None),
        "an expired request is not taken"
    );
    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(
        elsewhere.take_pending_authorization(pending.id, now).await,
        Ok(None)
    );
    assert_eq!(
        work.take_pending_authorization(pending.id, now).await,
        Ok(Some(pending.clone()))
    );
    assert_eq!(
        work.take_pending_authorization(pending.id, now).await,
        Ok(None)
    );

    work.commit().await.expect("a commit");
    check_that_each_answer_is_kept(app, scope, &pending).await;
    check_that_a_code_is_spent_once(app, scope, other, &session).await;
    check_that_a_pushed_request_is_taken_once(app, scope, other).await;
}

/// A pushed request is taken once, by its client, in its realm, while it has
/// not expired. A push removes the two oldest that expired in its realm.
async fn check_that_a_pushed_request_is_taken_once(
    app: &App,
    scope: RealmScope,
    other: RealmScope,
) {
    use time::Duration;

    use crate::oidc::code::{KeptRequest, PushedRequest};

    let now = app.now();
    let kept = KeptRequest::read_document(&serde_json::json!({ "state": "s" })).expect("kept");
    let push = |digest: u8, expires_at| PushedRequest {
        reference_digest: [digest; 32],
        client_id: "portal".to_owned(),
        client_row: Uuid::from_u128(7),
        kept: kept.clone(),
        signed_with: None,
        expires_at,
    };
    let long_ago = now - Duration::hours(1);
    for realm in [scope, other] {
        let mut work = app.storage.begin(realm).await.expect("a unit of work");
        for digest in 1..=5 {
            let expired = push(digest, now - Duration::minutes(i64::from(6 - digest)));
            work.insert_pushed_request(&expired, long_ago)
                .await
                .expect("a request");
        }
        work.commit().await.expect("a commit");
    }
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let live = push(9, now + Duration::microseconds(1));
    work.insert_pushed_request(&live, now)
        .await
        .expect("a request");
    assert_eq!(
        work.take_pushed_request(&[9; 32], "webapp", now).await,
        Ok(None)
    );
    assert_eq!(
        work.take_pushed_request(&[9; 32], "portal", now).await,
        Ok(Some(live))
    );
    assert_eq!(
        work.take_pushed_request(&[9; 32], "portal", now).await,
        Ok(None)
    );
    let at_its_end = push(8, now);
    work.insert_pushed_request(&at_its_end, long_ago)
        .await
        .expect("a request");
    assert_eq!(
        work.take_pushed_request(&[8; 32], "portal", now).await,
        Ok(None)
    );
    for (digest, kept) in [(1, false), (2, false), (3, true), (4, true), (5, true)] {
        let taken = work
            .take_pushed_request(&[digest; 32], "portal", long_ago)
            .await;
        assert_eq!(
            taken.expect("a take").is_some(),
            kept,
            "the oldest two went: {digest}"
        );
    }
    work.commit().await.expect("a commit");
    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    for digest in 1..=5 {
        let taken = elsewhere
            .take_pushed_request(&[digest; 32], "portal", long_ago)
            .await;
        assert!(
            taken.expect("a take").is_some(),
            "none of another realm: {digest}"
        );
    }
    elsewhere.commit().await.expect("a commit");
}

/// A request is read back with what it asks to be handed back and how:
/// each type, in the mode it goes in by default and in a form.
async fn check_that_each_answer_is_kept(
    app: &App,
    scope: RealmScope,
    like: &crate::oidc::code::PendingAuthorization,
) {
    use crate::oidc::code::PendingAuthorization;
    use crate::oidc::response::{ResponseMode, ResponseType, choose_response_mode};

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for response_type in ResponseType::ALL {
        let by_default = choose_response_mode(None, response_type, &[], &like.redirect_uri)
            .expect("a default mode");
        for response_mode in [by_default, ResponseMode::FormPost] {
            let pending = PendingAuthorization {
                id: mint_id(app).expect("an identifier"),
                nonce: Some("nonce".to_owned()),
                response_type,
                response_mode,
                code_challenge: response_type.issues_code().then(|| "challenge".to_owned()),
                ..like.clone()
            };
            work.insert_pending_authorization(&pending)
                .await
                .expect("a pending request");
            assert_eq!(
                work.read_pending_authorization(pending.id, app.now()).await,
                Ok(Some(pending)),
                "{response_type:?} {response_mode:?}"
            );
        }
    }
}

/// Who proved their password is written on a request that still waits,
/// and on no other. Returns the request as it now reads.
async fn check_that_a_first_factor_is_kept(
    app: &App,
    work: &mut dyn crate::ports::storage::UnitOfWork,
    pending: crate::oidc::code::PendingAuthorization,
    person: Uuid,
) -> crate::oidc::code::PendingAuthorization {
    let now = app.now();
    let set_at = now - time::Duration::hours(1);
    let password = crate::login::session::PasswordProof::of_password_set_at(set_at);
    let key_proof = crate::oidc::code::PendingKeyProof {
        state: vec![5; 12],
        options: serde_json::json!({ "challenge": "c" }),
    };
    assert_eq!(
        work.mark_first_factor(pending.id, person, password, None, pending.expires_at)
            .await,
        Ok(false)
    );
    let absent = mint_id(app).expect("an identifier");
    assert_eq!(
        work.mark_first_factor(absent, person, password, None, now)
            .await,
        Ok(false)
    );
    assert_eq!(
        work.mark_first_factor(pending.id, person, password, Some(&key_proof), now)
            .await,
        Ok(true)
    );
    let pending = crate::oidc::code::PendingAuthorization {
        first_factor: Some(crate::oidc::code::FirstFactor {
            person,
            password_changed_at: Some(set_at),
        }),
        key_proof: Some(key_proof),
        ..pending
    };
    assert_eq!(
        work.read_pending_authorization(pending.id, now).await,
        Ok(Some(pending.clone()))
    );
    pending
}

/// A code is spent once, and not after it expired. A spent code is kept, so
/// that an exchange that comes after can be told.
async fn check_that_a_code_is_spent_once(
    app: &App,
    scope: RealmScope,
    other: RealmScope,
    session: &crate::login::session::Session,
) {
    use time::Duration;

    use crate::oidc::code::AuthorizationCode;

    let now = app.now();
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let code = AuthorizationCode {
        code_digest: vec![8; 32],
        client_id: "webapp".to_owned(),
        person: session.person,
        session: session.id,
        redirect_uri: "https://app.example.org/cb".to_owned(),
        scopes: vec!["openid".to_owned()],
        nonce: Some("nonce".to_owned()),
        code_challenge: Some("challenge".to_owned()),
        authenticated_at: now,
        expires_at: now + Duration::minutes(1),
        claims: Some(name_claim("given_name")),
    };
    work.insert_authorization_code(&code).await.expect("a code");
    assert_eq!(
        work.spend_authorization_code(&code.code_digest, now + Duration::minutes(2))
            .await,
        Ok(None)
    );
    assert_eq!(
        work.mark_code_replayed(&code.code_digest, "webapp", now)
            .await,
        Ok(None),
        "a code not spent yet is not a replay"
    );
    assert_eq!(
        work.spend_authorization_code(&code.code_digest, now).await,
        Ok(Some(code.clone()))
    );
    assert_eq!(
        work.spend_authorization_code(&code.code_digest, now).await,
        Ok(None)
    );
    // A code of a client let off is bound to no challenge, and read back so.
    let unbound = AuthorizationCode {
        code_digest: vec![11; 32],
        code_challenge: None,
        ..code.clone()
    };
    work.insert_authorization_code(&unbound)
        .await
        .expect("a code bound to no challenge");
    assert_eq!(
        work.spend_authorization_code(&unbound.code_digest, now)
            .await,
        Ok(Some(unbound)),
        "a code bound to no challenge is spent as written"
    );
    work.commit().await.expect("a commit");
    check_what_a_replayed_code_finds(app, scope, other, &code, session).await;
}

/// A spent code tells what it obtained, to its own client, in its realm, and
/// once. Once marked as presented again, it binds nothing more.
async fn check_what_a_replayed_code_finds(
    app: &App,
    scope: RealmScope,
    other: RealmScope,
    code: &crate::oidc::code::AuthorizationCode,
    session: &crate::login::session::Session,
) {
    use crate::oidc::code::ReplayedCode;

    let now = app.now();
    let family = mint_id(app).expect("an identifier");
    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(
        elsewhere.bind_code_family(&code.code_digest, family).await,
        Ok(false)
    );
    assert_eq!(
        elsewhere
            .mark_code_replayed(&code.code_digest, "webapp", now)
            .await,
        Ok(None)
    );
    drop(elsewhere);

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.bind_code_family(&code.code_digest, family).await,
        Ok(true)
    );
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.mark_code_replayed(&code.code_digest, "another-client", now)
            .await,
        Ok(None)
    );
    assert_eq!(
        work.mark_code_replayed(&code.code_digest, "webapp", now)
            .await,
        Ok(Some(ReplayedCode {
            person: session.person,
            session: session.id,
            family: Some(family),
        }))
    );
    assert_eq!(
        work.bind_code_family(&code.code_digest, family).await,
        Ok(false),
        "a code presented again binds nothing more"
    );
    assert_eq!(
        work.mark_code_replayed(&code.code_digest, "webapp", now)
            .await,
        Ok(None),
        "a second replay finds nothing left to take back"
    );
    work.commit().await.expect("a commit");

    // Marked before its exchange finished, a code binds no family.
    let early = crate::oidc::code::AuthorizationCode {
        code_digest: vec![9; 32],
        ..code.clone()
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_authorization_code(&early)
        .await
        .expect("a code");
    assert_eq!(
        work.spend_authorization_code(&early.code_digest, now).await,
        Ok(Some(early.clone()))
    );
    assert_eq!(
        work.mark_code_replayed(&early.code_digest, "webapp", now)
            .await,
        Ok(Some(ReplayedCode {
            person: session.person,
            session: session.id,
            family: None,
        }))
    );
    assert_eq!(
        work.bind_code_family(&early.code_digest, family).await,
        Ok(false)
    );
}

/// What any storage owes to refresh tokens: a token is spent once, by the
/// client it was issued to, in its realm; a used token stays readable so
/// that a replay can be told; a family and a session are revoked whole.
///
/// # Panics
///
/// Panics when the storage breaks the contract.
#[expect(
    clippy::too_many_lines,
    reason = "one scenario, read from top to bottom"
)]
pub async fn check_refresh_contract(app: &App) {
    use time::Duration;

    use crate::login::session::{AuthenticationMethod, Session, SessionKind, SessionState};
    use crate::testkit::fixtures::{create_person, create_realm};
    use crate::tokens::store::{EndedFamily, RefreshToken};

    let scope = create_realm(app, "contract-refresh").await;
    let other = create_realm(app, "contract-refresh-other").await;
    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let now = app.now();
    let open = || Session {
        id: mint_id(app).expect("an identifier"),
        person: ada.id,
        secret_digest: vec![7; 32],
        state: SessionState::Active,
        kind: SessionKind::Browser,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: now,
        expires_at: now + Duration::hours(1),
    };
    let (first_session, second_session) = (open(), open());
    let offline_session = Session {
        secret_digest: Vec::new(),
        kind: SessionKind::Offline,
        ..open()
    };
    let mint = |digest: u8, family: Uuid, session: &Session, lifetime: Duration| RefreshToken {
        token_digest: vec![digest; 32],
        family,
        client_id: "webapp".to_owned(),
        person: ada.id,
        session: session.id,
        scopes: vec!["openid".to_owned(), "email".to_owned()],
        claims: None,
        issued_at: now,
        expires_at: now + lifetime,
    };
    let family = mint_id(app).expect("an identifier");
    let other_family = mint_id(app).expect("an identifier");
    let first = RefreshToken {
        claims: Some(name_claim("locale")),
        ..mint(1, family, &first_session, Duration::minutes(30))
    };
    let second = RefreshToken {
        issued_at: now + Duration::minutes(1),
        claims: Some(name_claim("locale")),
        ..mint(2, family, &first_session, Duration::minutes(30))
    };
    let stale = mint(3, other_family, &second_session, Duration::seconds(-1));
    let apart = mint(4, other_family, &second_session, Duration::minutes(30));
    let offline_family = mint_id(app).expect("an identifier");
    let held_offline = mint(8, offline_family, &offline_session, Duration::minutes(30));

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_session(&first_session)
        .await
        .expect("a session");
    work.insert_session(&second_session)
        .await
        .expect("a second session");
    work.insert_session(&offline_session)
        .await
        .expect("an offline session");
    for token in [&first, &second, &stale, &apart, &held_offline] {
        work.insert_refresh_token(token).await.expect("a token");
    }
    work.commit().await.expect("a commit");

    // Unknown in another realm: not read, not spent, not revoked.
    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(
        elsewhere.read_refresh_token(&first.token_digest).await,
        Ok(None)
    );
    assert_eq!(
        elsewhere
            .spend_refresh_token(&first.token_digest, "webapp", now)
            .await,
        Ok(None)
    );
    assert_eq!(elsewhere.revoke_refresh_family(family, now).await, Ok(None));
    assert_eq!(
        elsewhere
            .read_family_claims(family, first_session.id, "webapp")
            .await,
        Ok(None)
    );
    drop(elsewhere);

    // Read back equal and unused. Not spent by another client, nor once expired.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let stored = work
        .read_refresh_token(&first.token_digest)
        .await
        .expect("a read")
        .expect("the token");
    assert_eq!(stored.token, first);
    assert_eq!((stored.used_at, stored.revoked_at), (None, None));
    assert_eq!(
        work.read_family_claims(family, first_session.id, "webapp")
            .await,
        Ok(Some(name_claim("locale")))
    );
    for (named, session, client_id) in [
        (family, first_session.id, "portal"),
        (family, second_session.id, "webapp"),
        (other_family, second_session.id, "webapp"),
    ] {
        assert_eq!(
            work.read_family_claims(named, session, client_id).await,
            Ok(None),
            "a family is read in its session, for its client, and names what it kept"
        );
    }
    assert_eq!(
        work.spend_refresh_token(&first.token_digest, "another-client", now)
            .await,
        Ok(None)
    );
    assert_eq!(
        work.spend_refresh_token(&stale.token_digest, "webapp", now)
            .await,
        Ok(None)
    );

    // Spent once. The used token stays, and says when it was used.
    assert_eq!(
        work.spend_refresh_token(&first.token_digest, "webapp", now)
            .await,
        Ok(Some(first.clone()))
    );
    assert_eq!(
        work.spend_refresh_token(&first.token_digest, "webapp", now)
            .await,
        Ok(None)
    );
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let used = work
        .read_refresh_token(&first.token_digest)
        .await
        .expect("a read")
        .expect("the used token is kept");
    assert_eq!(used.used_at, Some(now));
    assert!(!used.is_live(now));

    // A family is refused as soon as one of its tokens is revoked, and said
    // so once. The browser session it lived in stands; an offline one is
    // ended for its family.
    assert_eq!(
        work.end_offline_session_of_family(family).await,
        Ok(None),
        "a family of a browser session leaves it standing"
    );
    assert_eq!(
        work.revoke_refresh_family(family, now).await,
        Ok(Some(EndedFamily {
            tokens: 2,
            last_issued_at: second.issued_at,
            last_used_at: Some(now),
        })),
        "how many, the latest issued and the latest used"
    );
    assert_eq!(
        work.revoke_refresh_family(family, now).await,
        Ok(None),
        "a family refused already is not revoked again"
    );
    assert_eq!(
        work.read_family_claims(family, first_session.id, "webapp")
            .await,
        Ok(None),
        "a revoked family names nothing, whichever of its tokens is read"
    );
    assert_eq!(
        work.end_offline_session_of_family(offline_family).await,
        Ok(Some(offline_session.id))
    );
    assert_eq!(
        work.end_offline_session_of_family(offline_family).await,
        Ok(None),
        "an offline session is ended once"
    );
    assert_eq!(
        work.revoke_refresh_family(offline_family, now).await,
        Ok(Some(EndedFamily {
            tokens: 1,
            last_issued_at: now,
            last_used_at: None,
        }))
    );
    for (session, state) in [
        (&first_session, SessionState::Active),
        (&offline_session, SessionState::Ended),
    ] {
        let read = work
            .read_session(session.id)
            .await
            .expect("a read")
            .expect("the session");
        assert_eq!(read.session.state, state, "{:?}", session.kind);
    }
    assert_eq!(
        work.spend_refresh_token(&second.token_digest, "webapp", now)
            .await,
        Ok(None)
    );
    let untouched = work
        .read_refresh_token(&apart.token_digest)
        .await
        .expect("a read")
        .expect("the token of the other family");
    assert!(untouched.is_live(now));

    // Written into a family once it was revoked, as a rotation in flight
    // does, a token is not spent and reads as revoked.
    let late = mint(6, family, &first_session, Duration::minutes(30));
    work.insert_refresh_token(&late).await.expect("a token");
    assert_eq!(
        work.spend_refresh_token(&late.token_digest, "webapp", now)
            .await,
        Ok(None)
    );
    let late = work
        .read_refresh_token(&late.token_digest)
        .await
        .expect("a read")
        .expect("the late token");
    assert_eq!(late.revoked_at, Some(now));
    assert!(!late.is_live(now));

    // A session takes its tokens with it, and only its own.
    assert_eq!(
        work.revoke_refresh_tokens_of_session(second_session.id, now)
            .await,
        Ok(2)
    );
    assert_eq!(
        work.spend_refresh_token(&apart.token_digest, "webapp", now)
            .await,
        Ok(None)
    );
    work.commit().await.expect("a commit");

    // Abandoned, a spend leaves the token as it was.
    let again = mint(
        5,
        mint_id(app).expect("an identifier"),
        &first_session,
        Duration::minutes(30),
    );
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_refresh_token(&again).await.expect("a token");
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.spend_refresh_token(&again.token_digest, "webapp", now)
            .await,
        Ok(Some(again.clone()))
    );
    drop(work);
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.spend_refresh_token(&again.token_digest, "webapp", now)
            .await,
        Ok(Some(again))
    );
    drop(work);
    check_that_the_oldest_offline_sessions_give_way(app).await;
    check_that_a_person_keeps_so_many_offline_sessions_in_all(app).await;
}

/// Past what a person keeps offline with one client, the oldest of their
/// offline sessions with it give way: none of another client, of a browser,
/// or that expired already, and none twice.
async fn check_that_the_oldest_offline_sessions_give_way(app: &App) {
    use time::Duration;

    use crate::login::session::{AuthenticationMethod, Session, SessionKind, SessionState};
    use crate::testkit::fixtures::{create_person, create_realm};
    use crate::tokens::store::RefreshToken;

    let scope = create_realm(app, "contract-offline-bound").await;
    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let now = app.now();
    let open = |kind: SessionKind, ends_in: Duration| Session {
        id: mint_id(app).expect("an identifier"),
        person: ada.id,
        secret_digest: match kind {
            SessionKind::Browser => vec![7; 32],
            SessionKind::Offline => Vec::new(),
        },
        state: SessionState::Active,
        kind,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: now,
        expires_at: now + ends_in,
    };
    let youngest = Session {
        id: Uuid::max(),
        ..open(SessionKind::Offline, Duration::days(1))
    };
    let held = [
        (open(SessionKind::Offline, Duration::days(1)), "webapp"),
        (open(SessionKind::Offline, Duration::days(2)), "webapp"),
        (open(SessionKind::Offline, Duration::days(3)), "webapp"),
        (open(SessionKind::Offline, Duration::minutes(-1)), "webapp"),
        (open(SessionKind::Browser, Duration::hours(1)), "webapp"),
        (open(SessionKind::Offline, Duration::hours(12)), "portal"),
        (youngest, "portal"),
    ];
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for (digest, (session, client_id)) in (1_u8..).zip(&held) {
        work.insert_session(session).await.expect("a session");
        work.insert_refresh_token(&RefreshToken {
            token_digest: vec![digest; 32],
            family: mint_id(app).expect("an identifier"),
            client_id: (*client_id).to_owned(),
            person: ada.id,
            session: session.id,
            scopes: vec!["openid".to_owned()],
            claims: None,
            issued_at: now,
            expires_at: session.expires_at,
        })
        .await
        .expect("a token");
    }
    work.commit().await.expect("a commit");

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.end_oldest_offline_sessions(ada.id, "webapp", 2, 4, now)
            .await,
        Ok(vec![held[0].0.id]),
        "the oldest of the three that stand gives way"
    );
    assert_eq!(
        work.end_oldest_offline_sessions(ada.id, "webapp", 2, 4, now)
            .await,
        Ok(Vec::new()),
        "two stand: none gives way"
    );
    for (rank, (session, _)) in held.iter().enumerate() {
        let read = work
            .read_session(session.id)
            .await
            .expect("a read")
            .expect("the session");
        let state = if rank == 0 {
            SessionState::Ended
        } else {
            SessionState::Active
        };
        assert_eq!(read.session.state, state, "session {rank}");
    }
    assert_eq!(
        work.end_oldest_offline_sessions(ada.id, "portal", 1, 4, now)
            .await,
        Ok(vec![held[5].0.id]),
        "the age chooses, not the identifier"
    );
    work.commit().await.expect("a commit");
}

/// Past what a person keeps offline in all, the oldest of theirs gives way,
/// whichever client holds it, and one no client holds a token in counts among
/// them. A client past its own bound ends one of its own instead. None of
/// another person, of a browser, ended or expired counts.
async fn check_that_a_person_keeps_so_many_offline_sessions_in_all(app: &App) {
    use time::Duration;

    use crate::login::session::{AuthenticationMethod, Session, SessionKind, SessionState};
    use crate::testkit::fixtures::{create_person, create_realm};
    use crate::tokens::store::RefreshToken;

    let scope = create_realm(app, "contract-offline-in-all").await;
    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let bob = create_person(app, scope, "bob", "correct horse battery").await;
    let now = app.now();
    let open = |id: u8, hours: i64| Session {
        id: Uuid::from_u128(id.into()),
        person: ada.id,
        secret_digest: Vec::new(),
        state: SessionState::Active,
        kind: SessionKind::Offline,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: now,
        expires_at: now + Duration::hours(hours),
    };
    let (mut ended, mut of_bob, mut browser) = (open(31, 99), open(32, 99), open(33, 99));
    ended.state = SessionState::Ended;
    of_bob.person = bob.id;
    (browser.kind, browser.secret_digest) = (SessionKind::Browser, vec![7; 32]);
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for session in [open(30, -1), ended, of_bob, browser] {
        work.insert_session(&session).await.expect("a session");
    }
    // Ten without a token, each just before one of `webapp`, which is
    // younger; the tokens written from the last session to the first.
    for pair in (1..=10_u8).rev() {
        let bare = open(2 * pair - 1, pair.into());
        let held = open(2 * pair, i64::from(pair) + 10);
        for session in [&bare, &held] {
            work.insert_session(session).await.expect("a session");
        }
        let token = RefreshToken {
            token_digest: vec![pair; 32],
            family: held.id,
            client_id: "webapp".to_owned(),
            person: ada.id,
            session: held.id,
            scopes: vec!["openid".to_owned()],
            claims: None,
            issued_at: now,
            expires_at: held.expires_at,
        };
        let written = work.insert_refresh_token(&token).await;
        written.expect("a token");
    }

    for (client_id, kept, ended, told) in [
        ("webapp", 19, vec![2], "a client past nine ends its own"),
        ("webapp", 19, vec![], "asked again, none gives way"),
        ("portal", 18, vec![1], "the oldest of all, of no client"),
    ] {
        let ended: Vec<Uuid> = ended.into_iter().map(Uuid::from_u128).collect();
        let past = work.end_oldest_offline_sessions(ada.id, client_id, 9, kept, now);
        assert_eq!(past.await, Ok(ended), "{told}");
    }
    work.commit().await.expect("a commit");
}

/// What any storage owes to the browsers people signed in from: one is read
/// back in its realm only and until it expires, lives longer when kept
/// again, never changes hands, and a person keeps the few that expire last.
///
/// # Panics
///
/// Panics when the storage breaks the contract.
pub async fn check_known_browsers_contract(app: &App) {
    use time::Duration;

    use crate::login::store::KnownBrowser;
    use crate::testkit::fixtures::{create_person, create_realm};

    let scope = create_realm(app, "contract-browsers").await;
    let other = create_realm(app, "contract-browsers-other").await;
    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let bob = create_person(app, scope, "bob", "correct horse battery").await;
    let now = app.now();
    let browser = |device: u128, person: Uuid, days: i64| KnownBrowser {
        device: Uuid::from_u128(device),
        person,
        expires_at: now + Duration::days(days),
    };

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.remember_browser(&browser(1, ada.id, 10), 2)
        .await
        .expect("a browser");
    work.commit().await.expect("a commit");
    let devices =
        |numbers: &[u128]| -> Vec<Uuid> { numbers.iter().copied().map(Uuid::from_u128).collect() };
    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(
        elsewhere.read_live_browsers(&devices(&[1]), now).await,
        Ok(Vec::new())
    );
    drop(elsewhere);

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.read_live_browsers(&devices(&[1, 9]), now).await,
        Ok(vec![browser(1, ada.id, 10)])
    );
    assert_eq!(
        work.read_live_browsers(&devices(&[1]), now + Duration::days(10))
            .await,
        Ok(Vec::new()),
        "a browser is believed until it expires, not at that instant"
    );
    // Kept again, it lives longer. Kept for someone else, it does not move.
    work.remember_browser(&browser(1, ada.id, 20), 2)
        .await
        .expect("a browser kept again");
    work.remember_browser(&browser(1, bob.id, 30), 2)
        .await
        .expect("a claim that changes nothing");
    assert_eq!(
        work.read_live_browsers(&devices(&[1]), now).await,
        Ok(vec![browser(1, ada.id, 20)])
    );
    // Of three browsers of ada, the one that expires first is forgotten.
    work.remember_browser(&browser(2, ada.id, 5), 2)
        .await
        .expect("a second browser");
    work.remember_browser(&browser(3, ada.id, 15), 2)
        .await
        .expect("a third browser");
    let mut live = work
        .read_live_browsers(&devices(&[3, 2, 1]), now)
        .await
        .expect("a read");
    live.sort_by_key(|browser| browser.device);
    assert_eq!(live, [browser(1, ada.id, 20), browser(3, ada.id, 15)]);
    work.commit().await.expect("a commit");
}

/// The secret a confirmation kept signs in: a step is accepted once, never
/// one at or before the last, and only against the secret it was judged with.
async fn check_that_a_step_is_accepted_once(
    work: &mut dyn crate::ports::storage::UnitOfWork,
    person: Uuid,
    judged: &[u8],
) {
    assert_eq!(
        work.accept_totp_step(person, &[1; 24], 12).await,
        Ok(false),
        "the secret was replaced since it was judged"
    );
    assert_eq!(
        work.accept_totp_step(person, judged, 10).await,
        Ok(false),
        "the step of the confirmation"
    );
    assert_eq!(work.accept_totp_step(person, judged, 9).await, Ok(false));
    assert_eq!(work.accept_totp_step(person, judged, 11).await, Ok(true));
    assert_eq!(
        work.accept_totp_step(person, judged, 11).await,
        Ok(false),
        "a step is accepted once"
    );
}

/// The codes of a person who typed one are forgotten only while they are
/// fewer than a bound.
async fn check_that_code_attempts_are_forgotten_below_a_bound(
    work: &mut dyn crate::ports::storage::UnitOfWork,
    person: Uuid,
    now: time::OffsetDateTime,
) {
    assert_eq!(work.count_code_attempt(person, now).await, Ok(2));
    work.clear_code_attempts_below(person, 2)
        .await
        .expect("an answer");
    assert_eq!(
        work.count_code_attempt(person, now).await,
        Ok(3),
        "two codes are not fewer than two: kept"
    );
    work.clear_code_attempts_below(person, 4)
        .await
        .expect("an answer");
    assert_eq!(
        work.count_code_attempt(person, now).await,
        Ok(1),
        "three codes are fewer than four: forgotten"
    );
}

/// Writes a session of `person` the password alone opened, and returns it.
async fn write_password_session(
    app: &App,
    work: &mut dyn crate::ports::storage::UnitOfWork,
    person: Uuid,
) -> Uuid {
    use time::Duration;

    use crate::login::session::{AuthenticationMethod, Session, SessionKind, SessionState};

    let now = app.now();
    let session = Session {
        id: mint_id(app).expect("an identifier"),
        person,
        secret_digest: vec![8; 32],
        state: SessionState::Active,
        kind: SessionKind::Browser,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: now,
        expires_at: now + Duration::hours(1),
    };
    work.insert_session(&session).await.expect("a session");
    session.id
}

/// Asks twice since when `person` holds each kind of second factor: alone,
/// and with a session of theirs written in `work` and read back. Both read
/// the date of their password too, which is none and left out here.
async fn ask_held_factors(
    app: &App,
    work: &mut dyn crate::ports::storage::UnitOfWork,
    person: Uuid,
) -> [crate::login::session::HeldFactors; 2] {
    let session = write_password_session(app, work, person).await;
    let read = work
        .read_session(session)
        .await
        .expect("a read")
        .expect("the session");
    let alone = work.read_held_factors(person).await.expect("an answer");
    let stored = work.read_password(person).await.expect("a read");
    let set_at = stored.map(|stored| stored.changed_at);
    [alone, read.held].map(|held| {
        assert_eq!(held.password_since, set_at, "when their password was set");
        crate::login::session::HeldFactors {
            password_since: None,
            ..held
        }
    })
}

/// What any storage owes to the authenticator of a person: a secret waits in
/// the session it was shown to, replaced there and nowhere else, and is
/// confirmed once, from that session while it is active and for its person
/// alone, dated after her last session; one that waits for a person who holds
/// an application is removed as it is confirmed. A time step is accepted once
/// and never one before it, the application is a second factor, and nothing
/// of it is reachable from another realm.
///
/// # Panics
///
/// Panics when the storage breaks the contract.
#[expect(
    clippy::too_many_lines,
    reason = "one scenario, read from top to bottom"
)]
pub async fn check_authenticators_contract(app: &App) {
    use crate::login::session::HeldFactors;
    use crate::login::store::{PendingTotp, TotpConfirmation, TotpStanding};
    use crate::testkit::fixtures::{create_person, create_realm};

    let scope = create_realm(app, "contract-authenticators").await;
    let other = create_realm(app, "contract-authenticators-other").await;
    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let bob = create_person(app, scope, "bob", "correct horse battery").await;
    let now = app.now();
    let offer = |session: Uuid, secret: u8| PendingTotp {
        session,
        person: ada.id,
        sealed_secret: vec![secret; 24],
        created_at: now,
    };
    let (nothing, confirmed, held) = (
        Ok(TotpConfirmation::NothingWaits),
        Ok(TotpConfirmation::Confirmed),
        Ok(TotpConfirmation::AlreadyEnrolled),
    );
    let standing = |enrolled, pending| Ok(TotpStanding { enrolled, pending });

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let first = write_password_session(app, work.as_mut(), ada.id).await;
    let second = write_password_session(app, work.as_mut(), ada.id).await;
    let third = write_password_session(app, work.as_mut(), ada.id).await;
    assert_eq!(work.read_totp(ada.id).await, Ok(None));
    assert_eq!(work.read_pending_totp(first).await, Ok(None));
    assert_eq!(work.confirm_totp(&offer(first, 1), 10, now).await, nothing);
    assert_eq!(work.accept_totp_step(ada.id, &[2; 24], 10).await, Ok(false));
    assert_eq!(work.delete_totp(ada.id).await, Ok(false));

    // Each session its own secret: a later start replaces its own alone.
    assert_eq!(work.write_pending_totp(&offer(first, 1)).await, Ok(true));
    assert_eq!(work.write_pending_totp(&offer(second, 3)).await, Ok(true));
    assert_eq!(
        work.write_pending_totp(&offer(first, 2)).await,
        Ok(true),
        "in place of the secret it was shown"
    );
    assert_eq!(
        work.read_pending_totp(first).await,
        Ok(Some(offer(first, 2)))
    );
    assert_eq!(
        work.read_pending_totp(second).await,
        Ok(Some(offer(second, 3))),
        "the secret of another session stays"
    );
    assert_eq!(
        work.delete_totp(ada.id).await,
        Ok(false),
        "a secret only shown is no application to remove"
    );
    assert_eq!(
        work.read_pending_totp(first).await,
        Ok(Some(offer(first, 2))),
        "it still waits"
    );
    let read = work.read_totp_standing(ada.id, first).await;
    assert_eq!(read, standing(false, true));
    let read = work.read_totp_standing(ada.id, third).await;
    assert_eq!(read, standing(false, false));
    assert_eq!(
        ask_held_factors(app, work.as_mut(), ada.id).await,
        [HeldFactors::default(); 2],
        "a secret nobody confirmed is no factor"
    );
    work.commit().await.expect("a commit");

    // Unknown from another realm.
    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(elsewhere.read_pending_totp(first).await, Ok(None));
    assert_eq!(
        elsewhere.confirm_totp(&offer(first, 2), 10, now).await,
        nothing
    );
    assert_eq!(elsewhere.read_totp(ada.id).await, Ok(None));
    let read = elsewhere.read_totp_standing(ada.id, first).await;
    assert_eq!(read, standing(false, false));
    assert_eq!(elsewhere.delete_totp(ada.id).await, Ok(false));
    drop(elsewhere);

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.confirm_totp(&offer(first, 1), 10, now).await,
        nothing,
        "a secret replaced since it was judged"
    );
    assert_eq!(
        work.confirm_totp(&offer(third, 2), 10, now).await,
        nothing,
        "from a session it was not shown to"
    );
    let of_bob = PendingTotp {
        person: bob.id,
        ..offer(first, 2)
    };
    assert_eq!(work.confirm_totp(&of_bob, 10, now).await, nothing);
    let stray = write_password_session(app, work.as_mut(), ada.id).await;
    let for_bob = PendingTotp {
        person: bob.id,
        ..offer(stray, 5)
    };
    assert_eq!(work.write_pending_totp(&for_bob).await, Ok(true));
    assert_eq!(
        work.confirm_totp(&for_bob, 10, now).await,
        nothing,
        "for the person of its session alone"
    );
    let ended = write_password_session(app, work.as_mut(), ada.id).await;
    assert_eq!(work.write_pending_totp(&offer(ended, 2)).await, Ok(true));
    assert_eq!(work.end_session(ended).await, Ok(true));
    assert_eq!(
        work.confirm_totp(&offer(ended, 2), 10, now).await,
        nothing,
        "from a session ended since it was shown the secret"
    );
    assert_eq!(
        work.confirm_totp(&offer(first, 2), 10, now).await,
        confirmed
    );
    assert_eq!(
        work.read_pending_totp(first).await,
        Ok(None),
        "it waits no more"
    );
    assert_eq!(
        work.confirm_totp(&offer(first, 2), 11, now).await,
        nothing,
        "of two confirmations, one finds it"
    );
    let kept = work
        .read_totp(ada.id)
        .await
        .expect("a read")
        .expect("the authenticator");
    // Her sessions were opened at the instant of the first code.
    let dated = Some(now + time::Duration::MICROSECOND);
    assert_eq!(
        (kept.sealed_secret, kept.confirmed_at, kept.last_step),
        (vec![2; 24], dated, Some(10)),
        "the secret judged, just after her last session, at the step of its first code"
    );
    check_that_a_step_is_accepted_once(work.as_mut(), ada.id, &[2; 24]).await;
    let read = work.read_totp_standing(ada.id, second).await;
    assert_eq!(read, standing(true, true), "confirmed by another session");
    let application = HeldFactors {
        application_since: dated,
        ..HeldFactors::default()
    };
    assert_eq!(
        ask_held_factors(app, work.as_mut(), ada.id).await,
        [application; 2]
    );

    // She holds one: no secret is kept for her, and one that waited goes.
    assert_eq!(work.write_pending_totp(&offer(third, 4)).await, Ok(false));
    assert_eq!(work.read_pending_totp(third).await, Ok(None));
    assert_eq!(work.confirm_totp(&offer(second, 3), 12, now).await, held);
    assert_eq!(
        work.read_pending_totp(second).await,
        Ok(None),
        "removed all the same"
    );
    let kept = work.read_totp(ada.id).await.expect("a read");
    assert_eq!(kept.map(|known| known.sealed_secret), Some(vec![2; 24]));
    work.commit().await.expect("a commit");

    // Removed, it is gone, and a new one can be offered.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.delete_totp(ada.id).await, Ok(true));
    assert_eq!(work.read_totp(ada.id).await, Ok(None));
    assert_eq!(work.write_pending_totp(&offer(third, 4)).await, Ok(true));
    work.commit().await.expect("a commit");

    // The codes a person typed are counted across units of work, and
    // forgotten all at once.
    for expected in 1..=3 {
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        assert_eq!(work.count_code_attempt(ada.id, now).await, Ok(expected));
        work.commit().await.expect("a commit");
    }
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.clear_code_attempts(ada.id).await.expect("forgotten");
    work.clear_code_attempts(ada.id)
        .await
        .expect("nothing to forget");
    assert_eq!(work.count_code_attempt(ada.id, now).await, Ok(1));
    work.commit().await.expect("a commit");

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    check_that_code_attempts_are_forgotten_below_a_bound(work.as_mut(), ada.id, now).await;
    work.commit().await.expect("a commit");
}

/// Keeps the pairs of `sessions` past the first `told`, as an ending does,
/// and answers how many.
async fn keep_pairs(
    work: &mut dyn crate::ports::storage::UnitOfWork,
    sessions: &[Uuid],
    told: u32,
    person: Uuid,
    ended: time::OffsetDateTime,
    until: time::OffsetDateTime,
) -> Result<u64, crate::ports::storage::StorageError> {
    let keeping = crate::login::store::Keeping {
        person,
        ended,
        until,
    };
    let listed = work.list_served_clients(sessions, 0, told, Some(keeping));
    listed.await.map(|listed| listed.kept)
}

/// What any storage owes to the clients a session served: a line written
/// once while the session is active and unexpired; read back in the order of
/// first service then of identifiers, a client gone or disabled left out,
/// the first ones and the count of all, in its realm only. Each says whether
/// it registered itself, and whether the consent of the person holds when it
/// asks for one. Many sessions are read at once, in the order asked.
///
/// # Panics
///
/// Panics when the storage breaks the contract.
#[expect(clippy::too_many_lines, reason = "one realm, read from top to bottom")]
pub async fn check_served_clients_contract(app: &App) {
    use time::Duration;

    use crate::clients::register::{ClientChecker, NewClient, check_new_client, register_client};
    use crate::login::session::{AuthenticationMethod, Session, SessionKind, SessionState};
    use crate::login::store::{
        DeferredPairs, EndingClients, ServedClient, ServedClients, ServedRecord,
    };
    use crate::ports::crypto::SignatureAlgorithm;
    use crate::testkit::contract::notices::NO_CLIENT_BOUND;
    use crate::testkit::fixtures::{create_person, create_realm};

    let scope = create_realm(app, "contract-served").await;
    let other = create_realm(app, "contract-served-other").await;
    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let callbacks = ["https://app.example.org/cb".to_owned()];
    let scopes = ["openid".to_owned()];
    let posted = "https://rp.saffui.github.io/backchannel?from=idp";
    let administrator = ClientChecker::Administrator(scope.tenant());
    let itself = ClientChecker::Registration(scope.realm());
    for (client_id, frontchannel, backchannel, algorithm, consent, checker) in [
        (
            "told",
            Some("https://app.example.org/out?from=idp"),
            Some(posted),
            Some(SignatureAlgorithm::Es256),
            false,
            administrator,
        ),
        ("silent", None, None, None, false, administrator),
        ("also", None, None, None, false, administrator),
        (
            "disabled",
            Some("https://app.example.org/disabled"),
            Some(posted),
            None,
            false,
            administrator,
        ),
        ("asking", None, Some(posted), None, true, administrator),
        ("itself", None, Some(posted), None, false, itself),
        ("itself-too", None, Some(posted), None, false, itself),
    ] {
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        let wanted = NewClient {
            client_id,
            name: client_id,
            scopes: &scopes,
            capabilities: &[],
            redirect_uris: &callbacks,
            post_logout_redirect_uris: &[],
            frontchannel_logout_uri: frontchannel,
            backchannel_logout_uri: backchannel,
            response_types: &[],
            public: true,
            requires_consent: consent,
            id_token_signed_response_alg: algorithm,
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
        let checked = check_new_client(app, checker, wanted).await;
        let registered = register_client(app, work.as_mut(), checked.expect("a client")).await;
        registered.expect("an application");
        work.commit().await.expect("a commit");
    }
    let now = app.now();
    let open = |state, expires_in| Session {
        id: mint_id(app).expect("an identifier"),
        person: ada.id,
        secret_digest: vec![4; 32],
        state,
        kind: SessionKind::Browser,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: now - Duration::hours(1),
        expires_at: now + expires_in,
    };
    let live = open(SessionState::Active, Duration::hours(1));
    let second = open(SessionState::Active, Duration::hours(1));
    let third = open(SessionState::Active, Duration::hours(1));
    let mut apart = [
        open(SessionState::Active, Duration::hours(1)),
        open(SessionState::Active, Duration::hours(1)),
    ];
    apart.sort_unstable_by_key(|session| session.id);
    let ended = open(SessionState::Ended, Duration::hours(1));
    let expired = open(SessionState::Active, Duration::seconds(0));
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for session in [
        &live, &second, &third, &apart[0], &apart[1], &ended, &expired,
    ] {
        work.insert_session(session).await.expect("a session");
    }
    work.commit().await.expect("a commit");

    // Written once while the session is live, served first at the instant of
    // the first write: the order of time goes against the order of names,
    // and two served at one instant are told apart by their names.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let later = now + Duration::seconds(5);
    for (client_id, at, recorded) in [
        ("told", now, ServedRecord::Written),
        ("told", later, ServedRecord::AlreadyWritten),
        ("silent", later, ServedRecord::Written),
        ("also", later, ServedRecord::Written),
        ("asking", later, ServedRecord::Written),
        ("itself", later, ServedRecord::Written),
        ("disabled", now, ServedRecord::Written),
        ("gone", now, ServedRecord::Written),
    ] {
        assert_eq!(
            work.record_served_client(live.id, client_id, at).await,
            Ok(recorded),
            "{client_id} at {at}"
        );
    }
    for (session, why) in [
        (ended.id, "an ended session"),
        (expired.id, "a session expired at that instant"),
        (Uuid::nil(), "no session"),
    ] {
        assert_eq!(
            work.record_served_client(session, "told", now).await,
            Ok(ServedRecord::SessionEnded),
            "{why}"
        );
    }
    assert_eq!(
        work.record_served_client(second.id, "told", now).await,
        Ok(ServedRecord::Written)
    );
    assert_eq!(work.disable_client("disabled").await, Ok(true));
    work.commit().await.expect("a commit");

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let told = ServedClient {
        client_id: "told".to_owned(),
        frontchannel_logout_uri: Some("https://app.example.org/out?from=idp".to_owned()),
        backchannel_logout_uri: Some(posted.to_owned()),
        id_token_signed_response_alg: Some(SignatureAlgorithm::Es256),
        self_registered: false,
        client_sid: None,
        subject_type: SubjectType::Public,
    };
    let unaddressed = |client_id: &str| ServedClient {
        client_id: client_id.to_owned(),
        frontchannel_logout_uri: None,
        backchannel_logout_uri: None,
        id_token_signed_response_alg: None,
        self_registered: false,
        client_sid: None,
        subject_type: SubjectType::Public,
    };
    let posted_to = |client_id: &str, self_registered| ServedClient {
        client_id: client_id.to_owned(),
        backchannel_logout_uri: Some(posted.to_owned()),
        self_registered,
        ..unaddressed(client_id)
    };
    let all = ServedClients {
        first: vec![
            told.clone(),
            unaddressed("also"),
            posted_to("asking", false),
            posted_to("itself", true),
            unaddressed("silent"),
        ],
        count: 5,
    };
    let to_tell = |at: usize| {
        vec![
            (at, told.clone()),
            (at, posted_to("asking", false)),
            (at, posted_to("itself", true)),
        ]
    };
    assert_eq!(
        work.list_served_clients(&[live.id], 10, 10, None).await,
        Ok(EndingClients {
            sessions: vec![all.clone()],
            to_tell: to_tell(0),
            addressed: 3,
            to_tell_count: 3,
            kept: 0,
        }),
        "a client gone or disabled is left out, the rest in the order served, \
         and told those an administrator made first, whatever their consent"
    );
    assert_eq!(
        work.list_served_clients(&[live.id], 1, 2, None).await,
        Ok(EndingClients {
            sessions: vec![ServedClients {
                first: vec![told.clone()],
                count: 5,
            }],
            to_tell: to_tell(0)[..2].to_vec(),
            addressed: 3,
            to_tell_count: 3,
            kept: 0,
        }),
        "the first ones, and the count of all"
    );
    assert_eq!(
        work.list_served_clients(&[live.id], 0, 0, None).await,
        Ok(EndingClients {
            sessions: vec![ServedClients {
                first: Vec::new(),
                count: 5,
            }],
            to_tell: Vec::new(),
            addressed: 3,
            to_tell_count: 3,
            kept: 0,
        })
    );
    assert_eq!(
        work.list_served_clients(&[ended.id, live.id, expired.id], 10, 10, None)
            .await,
        Ok(EndingClients {
            sessions: vec![
                ServedClients::default(),
                all.clone(),
                ServedClients::default()
            ],
            to_tell: to_tell(1),
            addressed: 3,
            to_tell_count: 3,
            kept: 0,
        }),
        "many at once, each in the place it was asked, those that served none too"
    );
    let of_other = ServedClients {
        first: vec![told.clone()],
        count: 1,
    };
    // Served at one instant by both: told in the order of their sessions.
    let (first, then) = if second.id < live.id { (0, 1) } else { (1, 0) };
    assert_eq!(
        work.list_served_clients(&[second.id, live.id], 10, 10, None)
            .await,
        Ok(EndingClients {
            sessions: vec![of_other, all.clone()],
            to_tell: vec![
                (first, told.clone()),
                (then, told.clone()),
                (1, posted_to("asking", false)),
                (1, posted_to("itself", true)),
            ],
            addressed: 4,
            to_tell_count: 4,
            kept: 0,
        }),
        "each counted apart, and all told in one order"
    );
    assert_eq!(
        work.list_served_clients(&[], 10, 10, None).await,
        Ok(EndingClients::default())
    );

    // Past the first told, every pair is kept, once; taken kept longest
    // first, given back by a unit that does not commit, and removed unsigned
    // once expired.
    let until = now + Duration::minutes(10);
    assert_eq!(
        keep_pairs(work.as_mut(), &[live.id], 1, ada.id, now, until).await,
        Ok(2)
    );
    assert_eq!(
        keep_pairs(work.as_mut(), &[live.id], 1, ada.id, now, until).await,
        Ok(0),
        "kept already"
    );
    work.commit().await.expect("a commit");
    let name_pairs = |taken: &DeferredPairs| -> Vec<(Uuid, String, Uuid)> {
        let pairs = taken.pairs.iter();
        pairs
            .map(|pair| (pair.session, pair.client.client_id.clone(), pair.person))
            .collect()
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let first = work
        .take_deferred_pairs(1, 1, &NO_CLIENT_BOUND, now)
        .await
        .expect("the pairs");
    assert_eq!(name_pairs(&first), [(live.id, "asking".to_owned(), ada.id)]);
    let then = work
        .take_deferred_pairs(10, 10, &NO_CLIENT_BOUND, now)
        .await
        .expect("the pairs");
    assert_eq!(
        name_pairs(&then),
        [(live.id, "itself".to_owned(), ada.id)],
        "taken once"
    );
    assert_eq!(then.pairs[0].client, posted_to("itself", true));
    assert_eq!((first.dropped, then.dropped), (0, 0));
    drop(work);
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let again = work
        .take_deferred_pairs(10, 10, &NO_CLIENT_BOUND, now)
        .await
        .expect("the pairs");
    assert_eq!(again.pairs.len(), 2, "given back");
    drop(work);
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let gone = work
        .take_deferred_pairs(10, 10, &NO_CLIENT_BOUND, until)
        .await
        .expect("the pairs");
    assert_eq!((gone.pairs.len(), gone.dropped), (0, 2), "expired");
    work.commit().await.expect("a commit");

    // One an administrator made is told first, served after though it was.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for (client_id, at) in [("itself", now - Duration::seconds(10)), ("told", now)] {
        assert_eq!(
            work.record_served_client(third.id, client_id, at).await,
            Ok(ServedRecord::Written)
        );
    }
    let listed = work.list_served_clients(&[third.id], 0, 10, None).await;
    let order: Vec<String> = listed
        .expect("a list")
        .to_tell
        .into_iter()
        .map(|(_, client)| client.client_id)
        .collect();
    assert_eq!(order, ["told", "itself"]);

    // Of two sessions, the first serves two clients that registered
    // themselves, the second one an administrator made, served last: the
    // first told of them all is it, then the first of the others.
    for (session, client_id, at) in [
        (apart[0].id, "itself", now),
        (apart[0].id, "itself-too", now),
        (apart[1].id, "told", later),
    ] {
        assert_eq!(
            work.record_served_client(session, client_id, at).await,
            Ok(ServedRecord::Written)
        );
    }
    let listed = work
        .list_served_clients(&[apart[0].id, apart[1].id], 0, 2, None)
        .await;
    let listed = listed.expect("a list");
    let told_first: Vec<(usize, &str)> = listed
        .to_tell
        .iter()
        .map(|(at, client)| (*at, client.client_id.as_str()))
        .collect();
    assert_eq!(
        told_first,
        [(1, "told"), (0, "itself")],
        "one order over all"
    );
    assert_eq!((listed.addressed, listed.to_tell_count), (3, 3));
    work.commit().await.expect("a commit");

    // Each of two sessions served one that registered itself and one an
    // administrator made: the pairs kept are taken in the order they would
    // have been told, those an administrator made first.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for (session, client_id) in [(apart[0].id, "told"), (apart[1].id, "itself")] {
        assert_eq!(
            work.record_served_client(session, client_id, later).await,
            Ok(ServedRecord::Written)
        );
    }
    let until = now + Duration::minutes(10);
    let sessions = [apart[0].id, apart[1].id];
    let kept = keep_pairs(work.as_mut(), &sessions, 0, ada.id, now, until);
    assert_eq!(kept.await, Ok(5));
    let taken = work
        .take_deferred_pairs(2, 2, &NO_CLIENT_BOUND, now)
        .await
        .expect("the pairs");
    let named: Vec<(Uuid, &str)> = taken
        .pairs
        .iter()
        .map(|pair| (pair.session, pair.client.client_id.as_str()))
        .collect();
    assert_eq!(
        named,
        [(apart[0].id, "told"), (apart[1].id, "told")],
        "those an administrator made first"
    );
    drop(work);

    // Of the pairs of sessions ended at two instants, those an administrator
    // made are taken first, then those that ended first.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let kept = keep_pairs(work.as_mut(), &[third.id], 0, ada.id, later, until).await;
    assert_eq!(kept, Ok(2));
    let kept = keep_pairs(work.as_mut(), &[live.id], 0, ada.id, now, until).await;
    assert_eq!(kept, Ok(3));
    let mut named: Vec<(Uuid, String)> = Vec::new();
    for most in [2, 10] {
        let taken = work
            .take_deferred_pairs(most, most, &NO_CLIENT_BOUND, now)
            .await
            .expect("the pairs");
        let pairs = taken.pairs.into_iter();
        named.extend(pairs.map(|pair| (pair.session, pair.client.client_id)));
        assert_eq!(
            named.len(),
            [2, 5][usize::from(most == 10)],
            "{most} at most"
        );
    }
    let named: Vec<(Uuid, &str)> = named
        .iter()
        .map(|(session, client_id)| (*session, client_id.as_str()))
        .collect();
    assert_eq!(
        named,
        [
            (live.id, "asking"),
            (live.id, "told"),
            (third.id, "told"),
            (live.id, "itself"),
            (third.id, "itself"),
        ],
        "those an administrator made, then those ended first"
    );

    // Kept again, then taken with a bound on clients that registered
    // themselves: those an administrator made are taken first, and as many
    // of the others as the bound says, ended first.
    let kept = keep_pairs(work.as_mut(), &[third.id], 0, ada.id, later, until).await;
    assert_eq!(kept, Ok(2));
    let kept = keep_pairs(work.as_mut(), &[live.id], 0, ada.id, now, until).await;
    assert_eq!(kept, Ok(3));
    let mut taken_by_bound: Vec<Vec<(Uuid, String)>> = Vec::new();
    for most_self_registered in [1, 0, 10] {
        let taken = work
            .take_deferred_pairs(10, most_self_registered, &NO_CLIENT_BOUND, now)
            .await
            .expect("the pairs");
        let pairs = taken.pairs.into_iter();
        taken_by_bound.push(
            pairs
                .map(|pair| (pair.session, pair.client.client_id))
                .collect(),
        );
    }
    let named = |session: Uuid, client_id: &str| (session, client_id.to_owned());
    assert_eq!(
        taken_by_bound,
        [
            vec![
                named(live.id, "asking"),
                named(live.id, "told"),
                named(third.id, "told"),
                named(live.id, "itself"),
            ],
            vec![],
            vec![named(third.id, "itself")],
        ],
        "of those that registered themselves, the bound"
    );
    drop(work);

    // Moved, after the session served it, to another host: it is not told,
    // and is counted; a session that served it after is told. A pair kept
    // before it moved is removed unsigned.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        keep_pairs(work.as_mut(), &[live.id], 0, ada.id, now, until).await,
        Ok(3)
    );
    work.insert_client_registration("itself", &[7; 32], now)
        .await
        .expect("a registration");
    let itself = work.read_client("itself").await.expect("a read");
    let itself = itself.expect("the client");
    let moved_at = Some(later + Duration::seconds(1));
    assert_eq!(
        work.write_client_metadata(&itself, None, moved_at).await,
        Ok(true)
    );
    let after = later + Duration::seconds(2);
    assert_eq!(
        work.record_served_client(second.id, "itself", after).await,
        Ok(ServedRecord::Written)
    );
    let listed = work
        .list_served_clients(&[live.id, second.id], 10, 10, None)
        .await;
    let listed = listed.expect("a list");
    assert_eq!(listed.addressed, 5);
    let told_itself: Vec<usize> = listed
        .to_tell
        .iter()
        .filter(|(_, client)| client.client_id == "itself")
        .map(|(at, _)| *at)
        .collect();
    assert_eq!(told_itself, [1], "of the session that served it after");
    assert_eq!(listed.to_tell.len(), 4);
    assert_eq!(
        work.record_served_client(live.id, "itself", after).await,
        Ok(ServedRecord::Written),
        "served again since it moved"
    );
    assert_eq!(
        work.record_served_client(live.id, "itself", after).await,
        Ok(ServedRecord::AlreadyWritten)
    );
    let listed = work
        .list_served_clients(&[live.id, second.id], 10, 10, None)
        .await;
    let told_itself: Vec<usize> = listed
        .expect("a list")
        .to_tell
        .iter()
        .filter(|(_, client)| client.client_id == "itself")
        .map(|(at, _)| *at)
        .collect();
    assert_eq!(told_itself, [0, 1], "each session that served it since");
    let taken = work
        .take_deferred_pairs(10, 10, &NO_CLIENT_BOUND, now)
        .await
        .expect("the pairs");
    let named: Vec<&str> = taken
        .pairs
        .iter()
        .map(|pair| pair.client.client_id.as_str())
        .collect();
    assert_eq!((named, taken.dropped), (vec!["asking", "told"], 1));
    drop(work);

    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(
        elsewhere.record_served_client(live.id, "told", now).await,
        Ok(ServedRecord::SessionEnded),
        "a session of another realm is no session here"
    );
    assert_eq!(
        elsewhere
            .list_served_clients(&[live.id], 10, 10, None)
            .await,
        Ok(EndingClients {
            sessions: vec![ServedClients::default()],
            ..EndingClients::default()
        })
    );
}

/// What any storage owes to a sign-in past the most sessions of a person:
/// of her active browser sessions not yet expired, but the one just opened,
/// those past the latest by the instant they were opened end, whatever the
/// order of their identifiers; an offline session, an expired one, one
/// ended already, and every session of another person stay as they were.
///
/// # Panics
///
/// Panics when the storage breaks the contract.
pub async fn check_browser_sessions_past_contract(app: &App) {
    use time::Duration;

    use crate::login::session::{AuthenticationMethod, Session, SessionKind, SessionState};
    use crate::testkit::fixtures::{create_person, create_realm};

    let scope = create_realm(app, "contract-sessions-past").await;
    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let bob = create_person(app, scope, "bob", "correct horse battery").await;
    let now = app.now();
    let open = |id: u128, person: Uuid, opened: i64, state, kind| Session {
        id: Uuid::from_u128(id),
        person,
        // An offline session has no cookie.
        secret_digest: if kind == SessionKind::Offline {
            Vec::new()
        } else {
            vec![4; 32]
        },
        state,
        kind,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: now - Duration::minutes(60 - opened),
        expires_at: now + Duration::hours(1),
    };
    let (active, ended, browser) = (
        SessionState::Active,
        SessionState::Ended,
        SessionKind::Browser,
    );
    // The order of the identifiers is not that of the instants they opened.
    let first = open(50, ada.id, 1, active, browser);
    let second = open(10, ada.id, 2, active, browser);
    let third = open(40, ada.id, 3, active, browser);
    let fourth = open(20, ada.id, 4, active, browser);
    let latest = open(30, ada.id, 5, active, browser);
    let offline = open(60, ada.id, 0, active, SessionKind::Offline);
    let mut expired = open(70, ada.id, 0, active, browser);
    expired.expires_at = now;
    let already = open(80, ada.id, 6, ended, browser);
    let others: Vec<Session> = (0..4)
        .map(|at| {
            open(
                90 + at,
                bob.id,
                i64::try_from(at).expect("a minute"),
                active,
                browser,
            )
        })
        .collect();
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for session in [
        &first, &second, &third, &fourth, &latest, &offline, &expired, &already,
    ]
    .into_iter()
    .chain(&others)
    {
        work.insert_session(session).await.expect("a session");
    }

    let mut past = work
        .end_browser_sessions_past(ada.id, latest.id, 3, now)
        .await
        .expect("the sessions past the most")
        .expect("an open account");
    past.sort_unstable();

    let mut oldest = vec![first.id, second.id];
    oldest.sort_unstable();
    assert_eq!(past, oldest, "the two that opened first, of hers alone");
    for (session, live) in [
        (&first, false),
        (&second, false),
        (&third, true),
        (&fourth, true),
        (&latest, true),
        (&offline, true),
    ]
    .into_iter()
    .chain(others.iter().map(|other| (other, true)))
    {
        let read = work.read_session(session.id).await.expect("a read");
        let state = read.map(|read| read.session.state);
        let wanted = if live { active } else { ended };
        assert_eq!(state, Some(wanted), "{}", session.id);
    }
    let again = work
        .end_browser_sessions_past(ada.id, latest.id, 3, now)
        .await;
    assert_eq!(again, Ok(Some(Vec::new())), "three kept: none more");

    let was = work.set_person_enabled(ada.id, false).await;
    assert_eq!(was, Ok(Some(true)));
    for person in [ada.id, Uuid::from_u128(9)] {
        let refused = work
            .end_browser_sessions_past(person, latest.id, 1, now)
            .await;
        assert_eq!(refused, Ok(None), "closed, or nobody");
    }
    for session in [&third, &fourth] {
        let read = work.read_session(session.id).await.expect("a read");
        let state = read.map(|read| read.session.state);
        assert_eq!(state, Some(active), "no sign-in follows: none ends");
    }
    drop(work);
}

/// What any storage owes to a browser session asked to end: the mark is
/// written once, of an active and unexpired browser session of the person,
/// asked by none or by a live session of hers not asked to end itself. From
/// then on the session reads as ended and serves no client; the end of its
/// row takes only a session marked and unexpired; a sign-in past the most
/// ends it and does not count it; the list leaves it out, names the first
/// clients by their identifier and stops counting where asked. A snapshot
/// writes no mark.
///
/// # Panics
///
/// Panics when the storage breaks the contract.
#[expect(
    clippy::too_many_lines,
    reason = "one scenario, read from top to bottom"
)]
pub async fn check_session_endings_contract(app: &App) {
    use time::Duration;

    use crate::login::session::{AuthenticationMethod, Session, SessionKind, SessionState};
    use crate::login::store::ServedRecord;
    use crate::ports::storage::UnitOfWork;
    use crate::testkit::fixtures::{
        Application, create_person, create_realm, register_application,
    };

    let scope = create_realm(app, "contract-session-endings").await;
    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let bob = create_person(app, scope, "bob", "correct horse battery").await;
    let now = app.now();
    let open = |id: u128, person: Uuid, opened: i64, kind| Session {
        id: Uuid::from_u128(id),
        person,
        secret_digest: if kind == SessionKind::Offline {
            Vec::new()
        } else {
            vec![5; 32]
        },
        state: SessionState::Active,
        kind,
        // By a factor none of them holds: neither a mark nor a list weighs it.
        methods: vec![
            AuthenticationMethod::Password,
            AuthenticationMethod::OneTimeCode,
        ],
        authenticated_at: now - Duration::minutes(60 - opened),
        expires_at: now + Duration::hours(1),
    };
    let browser = SessionKind::Browser;
    let (target, asker, spare) = (
        open(1, ada.id, 1, browser),
        open(2, ada.id, 2, browser),
        open(3, ada.id, 3, browser),
    );
    let offline = open(4, ada.id, 4, SessionKind::Offline);
    let mut ended = open(5, ada.id, 5, browser);
    ended.state = SessionState::Ended;
    let mut expired = open(6, ada.id, 6, browser);
    expired.expires_at = now;
    let mut short = open(7, ada.id, 7, browser);
    short.expires_at = now + Duration::minutes(1);
    let of_bob = open(8, bob.id, 8, browser);
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for session in [
        &target, &asker, &spare, &offline, &ended, &expired, &short, &of_bob,
    ] {
        work.insert_session(session).await.expect("a session");
    }
    work.commit().await.expect("a commit");

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let mark =
        async |work: &mut Box<dyn UnitOfWork>, session: &Session, asking: Option<&Session>| {
            work.mark_session_ending(ada.id, session.id, asking.map(|asking| asking.id), now)
                .await
                .expect("a mark")
        };
    for (session, why) in [
        (&of_bob, "of another person"),
        (&offline, "offline"),
        (&ended, "ended"),
        (&expired, "expired"),
    ] {
        assert!(
            !mark(&mut work, session, None).await,
            "a session {why} is not marked"
        );
    }
    let unknown = work
        .mark_session_ending(ada.id, Uuid::from_u128(99), None, now)
        .await;
    assert_eq!(unknown, Ok(false), "an unknown session is not marked");
    assert!(mark(&mut work, &target, Some(&asker)).await, "marked once");
    assert!(
        !mark(&mut work, &target, Some(&asker)).await,
        "and not twice"
    );
    for (asking, why) in [
        (&of_bob, "of another person"),
        (&target, "asked to end"),
        (&ended, "ended"),
        (&expired, "expired"),
    ] {
        assert!(
            !mark(&mut work, &spare, Some(asking)).await,
            "a session {why} asks nothing"
        );
    }
    assert!(
        mark(&mut work, &short, None).await,
        "asked by nobody, as an administrator"
    );
    work.commit().await.expect("a commit");

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let read = work.read_session(target.id).await.expect("a read");
    assert_eq!(
        read.map(|read| read.session.state),
        Some(SessionState::Ended)
    );
    let read = work.read_session(spare.id).await.expect("a read");
    assert_eq!(
        read.map(|read| read.session.state),
        Some(SessionState::Active),
        "a refused mark writes nothing"
    );
    let served = work
        .record_served_client(target.id, "contract-a", now)
        .await;
    assert_eq!(served, Ok(ServedRecord::SessionEnded));
    let none = work
        .end_marked_sessions(ada.id, &[spare.id, asker.id], now)
        .await;
    assert_eq!(none, Ok(Vec::new()), "a session not marked is not ended");
    let foreign = work.end_marked_sessions(bob.id, &[target.id], now).await;
    assert_eq!(foreign, Ok(Vec::new()), "nor that of another person");
    let later = work
        .end_marked_sessions(ada.id, &[short.id], now + Duration::minutes(2))
        .await;
    assert_eq!(
        later,
        Ok(Vec::new()),
        "a session expired since its mark is not ended"
    );
    let taken = work
        .end_marked_sessions(ada.id, &[target.id, short.id], now)
        .await;
    let mut both = vec![target.id, short.id];
    both.sort_unstable();
    assert_eq!(taken, Ok(both), "in the order of their identifiers");
    let again = work.end_marked_sessions(ada.id, &[target.id], now).await;
    assert_eq!(again, Ok(Vec::new()), "ended once");
    work.commit().await.expect("a commit");

    // A sign-in past the most ends the session asked to end and counts the others alone.
    let carol = create_person(app, scope, "carol", "correct horse battery").await;
    let (newest, middle, oldest) = (
        open(13, carol.id, 13, browser),
        open(12, carol.id, 12, browser),
        open(11, carol.id, 11, browser),
    );
    let marked_one = open(14, carol.id, 14, browser);
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for session in [&newest, &middle, &oldest, &marked_one] {
        work.insert_session(session).await.expect("a session");
    }
    let marked = work
        .mark_session_ending(carol.id, marked_one.id, None, now)
        .await;
    assert_eq!(marked, Ok(true));
    let mut past = work
        .end_browser_sessions_past(carol.id, Uuid::from_u128(15), 3, now)
        .await
        .expect("the sessions past the most")
        .expect("an open account");
    past.sort_unstable();
    let mut wanted = vec![marked_one.id, oldest.id];
    wanted.sort_unstable();
    assert_eq!(
        past, wanted,
        "two of the others kept, the one asked to end ended"
    );
    work.commit().await.expect("a commit");

    // The list, in a snapshot: neither a session asked to end nor one that is not live.
    let dan = create_person(app, scope, "dan", "correct horse battery").await;
    let (listed_first, listed_second) =
        (open(21, dan.id, 21, browser), open(22, dan.id, 20, browser));
    let hidden = open(23, dan.id, 22, browser);
    let offline = open(24, dan.id, 23, SessionKind::Offline);
    let mut expired = open(25, dan.id, 24, browser);
    expired.expires_at = now;
    let mut ended = open(26, dan.id, 25, browser);
    ended.state = SessionState::Ended;
    let served_first = [
        "contract-e",
        "contract-b",
        "contract-d",
        "contract-a",
        "contract-c",
    ];
    for client_id in served_first {
        let application = Application {
            client_id,
            redirect_uri: "https://app.example.org/cb",
            post_logout_redirect_uri: None,
            public: true,
            requires_consent: false,
        };
        register_application(app, scope, application).await;
    }
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for session in [
        &listed_first,
        &listed_second,
        &hidden,
        &offline,
        &expired,
        &ended,
    ] {
        work.insert_session(session).await.expect("a session");
    }
    for (minute, client_id) in (0..).zip(served_first) {
        let served = work
            .record_served_client(
                listed_first.id,
                client_id,
                now - Duration::minutes(10 - minute),
            )
            .await;
        assert_eq!(served, Ok(ServedRecord::Written));
    }
    for client_id in ["contract-d", "contract-c"] {
        let served = work
            .record_served_client(listed_second.id, client_id, now)
            .await;
        assert_eq!(served, Ok(ServedRecord::Written));
    }
    let marked = work.mark_session_ending(dan.id, hidden.id, None, now).await;
    assert_eq!(marked, Ok(true));
    work.commit().await.expect("a commit");
    let mut snapshot = app.storage.begin_snapshot(scope).await.expect("a snapshot");
    let listed = snapshot
        .list_live_browser_sessions(dan.id, now, 100, 3, 4)
        .await
        .expect("a list");
    let shown: Vec<(Uuid, Vec<String>, u32)> = listed
        .into_iter()
        .map(|session| (session.id, session.first_clients, session.clients_counted))
        .collect();
    let named = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
    assert_eq!(
        shown,
        vec![
            (
                listed_first.id,
                named(&["contract-a", "contract-b", "contract-c"]),
                4
            ),
            (listed_second.id, named(&["contract-c", "contract-d"]), 2),
        ],
        "opened last first, the first clients by their identifier, counted to four"
    );
    let latest = snapshot
        .list_live_browser_sessions(dan.id, now, 1, 0, 0)
        .await;
    let latest = latest.expect("a list");
    assert_eq!(
        latest
            .iter()
            .map(|session| (
                session.id,
                session.first_clients.len(),
                session.clients_counted
            ))
            .collect::<Vec<_>>(),
        vec![(listed_first.id, 0, 0)],
        "the one opened last, no client read"
    );
    let refused = snapshot
        .mark_session_ending(dan.id, listed_first.id, None, now)
        .await;
    assert_eq!(
        refused,
        Err(StorageError::Failed),
        "a snapshot writes no mark"
    );
}

/// Writes a token whose family was revoked a minute before `now`, then one
/// more into that family, as a rotation in flight does. Returns the digest of
/// the last: no later revocation counts it, nor writes it.
async fn write_late_token(
    work: &mut dyn crate::ports::storage::UnitOfWork,
    refused: crate::tokens::store::RefreshToken,
    now: time::OffsetDateTime,
) -> Vec<u8> {
    let late = crate::tokens::store::RefreshToken {
        token_digest: vec![99; 32],
        ..refused.clone()
    };
    let before = now - time::Duration::minutes(1);
    work.insert_refresh_token(&refused).await.expect("a token");
    let ended = work.revoke_refresh_family(refused.family, before).await;
    assert!(matches!(ended, Ok(Some(_))), "{ended:?}");
    work.insert_refresh_token(&late).await.expect("a token");
    late.token_digest
}

/// Checks that no revocation wrote the token of [`write_late_token`] since.
async fn check_that_a_late_token_is_left(
    work: &mut dyn crate::ports::storage::UnitOfWork,
    late: &[u8],
    now: time::OffsetDateTime,
) {
    let read = work.read_refresh_token(late).await.expect("a read");
    let revoked_at = read.and_then(|late| late.revoked_at);
    assert_eq!(revoked_at, Some(now - time::Duration::minutes(1)));
}

/// What any storage owes to the sessions of a person a factor ends: every
/// active one proven by exactly the methods named ends in one go, but the one
/// kept, and their refresh tokens with them; no other, nor any of another realm.
/// Each is told with its kind. The removal of a factor ends every one, the
/// one kept before and the offline ones included, told in the order of their
/// identifiers; and those one of the methods named proved at least. Neither
/// takes one past its end.
///
/// # Panics
///
/// Panics when the storage breaks the contract.
#[expect(
    clippy::too_many_lines,
    reason = "one scenario, read from top to bottom"
)]
pub async fn check_ended_sessions_contract(app: &App) {
    use time::Duration;

    use crate::login::session::{AuthenticationMethod, Session, SessionKind, SessionState};
    use crate::login::store::EndedOrHeld;
    use crate::testkit::fixtures::{create_person, create_realm};
    use crate::tokens::store::RefreshToken;

    let scope = create_realm(app, "contract-ended-sessions").await;
    let other = create_realm(app, "contract-ended-sessions-other").await;
    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let bob = create_person(app, scope, "bob", "correct horse battery").await;
    let now = app.now();
    let password = [AuthenticationMethod::Password];
    let no_possession = [password[0], AuthenticationMethod::Email];
    let open = |person: Uuid, methods: &[AuthenticationMethod]| Session {
        id: mint_id(app).expect("an identifier"),
        person,
        secret_digest: vec![9; 32],
        state: SessionState::Active,
        kind: SessionKind::Browser,
        methods: methods.to_vec(),
        authenticated_at: now,
        expires_at: now + Duration::hours(1),
    };
    // Many: no number stops the end. One lives offline, for a grant.
    let mut opened: Vec<Session> = (0..120).map(|_| open(ada.id, &password)).collect();
    opened[5].kind = SessionKind::Offline;
    opened[5].secret_digest = Vec::new();
    opened[6].methods = vec![AuthenticationMethod::Email];
    let kept = open(ada.id, &password);
    let proven = open(
        ada.id,
        &[
            AuthenticationMethod::Password,
            AuthenticationMethod::OneTimeCode,
        ],
    );
    let of_bob = open(bob.id, &password);
    let mut past = open(ada.id, &password);
    past.authenticated_at = now - Duration::hours(1);
    past.expires_at = now;
    let mint = |digest: u8, session: &Session| RefreshToken {
        token_digest: vec![digest; 32],
        family: mint_id(app).expect("an identifier"),
        client_id: "webapp".to_owned(),
        person: session.person,
        session: session.id,
        scopes: vec!["openid".to_owned()],
        claims: None,
        issued_at: now,
        expires_at: now + Duration::minutes(30),
    };
    let tokens = [
        mint(1, &opened[0]),
        mint(2, &opened[0]),
        mint(3, &opened[119]),
        mint(4, &kept),
        mint(5, &of_bob),
    ];

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for session in opened.iter().chain([&kept, &proven, &of_bob, &past]) {
        work.insert_session(session).await.expect("a session");
    }
    for token in &tokens {
        work.insert_refresh_token(token).await.expect("a token");
    }
    let late = write_late_token(work.as_mut(), mint(6, &opened[0]), now).await;
    work.commit().await.expect("a commit");

    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(
        elsewhere
            .end_sessions_proven_only_by(ada.id, &password, None, now)
            .await,
        Ok(EndedOrHeld::default())
    );
    assert_eq!(
        elsewhere
            .end_every_session_proven_only_by(ada.id, &password, now)
            .await,
        Ok(Vec::new())
    );
    let found = elsewhere.end_sessions_proven_with(ada.id, &proven.methods, now);
    assert_eq!(found.await, Ok(EndedOrHeld::default()));
    drop(elsewhere);

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let found = work
        .end_sessions_proven_only_by(ada.id, &no_possession, Some(kept.id), now)
        .await
        .expect("an end");
    assert!(found.held.is_empty(), "nothing else holds them");
    let mut ended = found.ended;
    ended.sort_unstable_by_key(|(session, _)| *session);
    let mut expected: Vec<(Uuid, SessionKind)> = opened
        .iter()
        .map(|session| (session.id, session.kind))
        .collect();
    expected.sort_unstable_by_key(|(session, _)| *session);
    assert_eq!(ended, expected, "each with its kind");
    let ended: Vec<Uuid> = ended.into_iter().map(|(session, _)| session).collect();
    assert_eq!(
        work.revoke_refresh_tokens_of_sessions(&ended, now).await,
        Ok(3),
        "the tokens of the ended sessions, not those of the kept one or of bob"
    );
    assert_eq!(
        work.revoke_refresh_tokens_of_sessions(&ended, now).await,
        Ok(0)
    );
    check_that_a_late_token_is_left(work.as_mut(), &late, now).await;
    assert_eq!(
        work.end_sessions_proven_only_by(ada.id, &password, Some(kept.id), now)
            .await,
        Ok(EndedOrHeld::default()),
        "an ended session is not ended twice"
    );
    for (session, state) in [
        (&opened[7], SessionState::Ended),
        (&kept, SessionState::Active),
        (&proven, SessionState::Active),
        (&of_bob, SessionState::Active),
        (&past, SessionState::Active),
    ] {
        let read = work.read_session(session.id).await.expect("a read");
        assert_eq!(read.map(|read| read.session.state), Some(state));
    }
    assert_eq!(
        work.end_sessions(ada.id, &[opened[7].id, proven.id, of_bob.id])
            .await,
        Ok(vec![proven.id]),
        "of those named, the active ones of ada alone"
    );
    assert_eq!(work.end_sessions(ada.id, &[proven.id]).await, Ok(vec![]));

    // Every one, the one kept before included and one offline, in the order
    // of their identifiers; none of bob, nor one proven otherwise.
    let mut later = [open(ada.id, &no_possession[1..]), open(ada.id, &password)];
    later[1].kind = SessionKind::Offline;
    later[1].secret_digest = Vec::new();
    let proven = open(ada.id, &proven.methods);
    for session in later.iter().chain([&proven]) {
        work.insert_session(session).await.expect("a session");
    }
    let mut every: Vec<(Uuid, SessionKind)> = later
        .iter()
        .chain([&kept])
        .map(|session| (session.id, session.kind))
        .collect();
    every.sort_unstable_by_key(|(session, _)| *session);
    assert_eq!(
        work.end_every_session_proven_only_by(ada.id, &no_possession, now)
            .await,
        Ok(every)
    );
    assert_eq!(
        work.end_every_session_proven_only_by(ada.id, &password, now)
            .await,
        Ok(Vec::new()),
        "an ended session is not ended twice"
    );
    for session in [&of_bob, &proven] {
        let read = work.read_session(session.id).await.expect("a read");
        assert_eq!(
            read.map(|read| read.session.state),
            Some(SessionState::Active)
        );
    }

    // Those one of the methods named proved: none when none is named.
    let mut by_key = open(ada.id, &[password[0], AuthenticationMethod::SecurityKey]);
    by_key.kind = SessionKind::Offline;
    by_key.secret_digest = Vec::new();
    let alone = open(ada.id, &password);
    let mut left = [
        open(bob.id, &proven.methods),
        open(ada.id, &proven.methods),
        open(ada.id, &password),
    ];
    for past in &mut left[1..] {
        past.authenticated_at = now - Duration::hours(1);
        past.expires_at = now;
    }
    for session in left.iter().chain([&by_key, &alone]) {
        work.insert_session(session).await.expect("a session");
    }
    let factors = [
        AuthenticationMethod::OneTimeCode,
        AuthenticationMethod::SecurityKey,
    ];
    let mut both = vec![(proven.id, proven.kind), (by_key.id, by_key.kind)];
    both.sort_unstable_by_key(|(session, _)| *session);
    for (methods, expected) in [
        (&factors[..0], Vec::new()),
        (&factors[..], both),
        (&factors[..], Vec::new()),
    ] {
        let found = work.end_sessions_proven_with(ada.id, methods, now).await;
        let mut found = found.expect("an end");
        found.ended.sort_unstable_by_key(|(session, _)| *session);
        assert_eq!(found.ended, expected, "{methods:?}");
        assert!(found.held.is_empty(), "nothing else holds them");
    }
    assert_eq!(
        work.end_every_session_proven_only_by(ada.id, &password, now)
            .await,
        Ok(vec![(alone.id, alone.kind)])
    );
    for session in &left {
        let read = work.read_session(session.id).await.expect("a read");
        let state = read.map(|read| read.session.state);
        assert_eq!(state, Some(SessionState::Active), "of bob, or past its end");
    }
    work.commit().await.expect("a commit");
}

async fn check_that_a_key_is_a_factor_of_its_person(
    app: &App,
    work: &mut dyn crate::ports::storage::UnitOfWork,
    holder: Uuid,
    oldest: time::OffsetDateTime,
    other: Uuid,
) {
    use crate::login::session::HeldFactors;

    let keys = HeldFactors {
        keys_since: Some(oldest),
        ..HeldFactors::default()
    };
    assert_eq!(ask_held_factors(app, work, holder).await, [keys; 2]);
    assert_eq!(
        ask_held_factors(app, work, other).await,
        [HeldFactors::default(); 2],
        "the keys of someone else are no factor"
    );
}

/// A factor is dated just after the last session of its person, whatever
/// proved it and whether it ended, when it is later than the setting up. No
/// session of someone else, nor of hers in another realm, moves it.
async fn check_that_a_factor_is_dated_after_every_session_of_its_person(
    app: &App,
    (scope, other): (crate::tenancy::RealmScope, crate::tenancy::RealmScope),
) {
    use time::Duration;

    use crate::login::session::AuthenticationMethod::{OneTimeCode, Password, SecurityKey};
    use crate::login::session::{Session, SessionKind, SessionState};
    use crate::login::store::{PendingTotp, TotpConfirmation};
    use crate::testkit::fixtures::create_person;

    let eve = create_person(app, scope, "eve", "correct horse battery").await;
    let mallory = create_person(app, scope, "mallory", "correct horse battery").await;
    let now = app.now();
    let open = |person: Uuid, minutes: i64, state, kind, methods: &[_]| Session {
        id: mint_id(app).expect("an identifier"),
        person,
        secret_digest: match kind {
            SessionKind::Browser => vec![8; 32],
            SessionKind::Offline => Vec::new(),
        },
        state,
        kind,
        methods: methods.to_vec(),
        authenticated_at: now + Duration::minutes(minutes),
        expires_at: now + Duration::hours(2),
    };
    let (active, browser) = (SessionState::Active, SessionKind::Browser);
    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    elsewhere.insert_person(&eve).await.expect("the same");
    let hers = open(eve.id, 60, active, browser, &[Password]);
    elsewhere.insert_session(&hers).await.expect("a session");
    elsewhere.commit().await.expect("a commit");

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let of_mallory = open(mallory.id, 60, active, browser, &[Password, SecurityKey]);
    work.insert_session(&of_mallory).await.expect("a session");
    let last = open(eve.id, 30, active, browser, &[Password]);
    let mut dated = vec![now];
    for (rank, session) in [
        None,
        Some(open(eve.id, -5, active, browser, &[Password, SecurityKey])),
        Some(open(eve.id, 0, active, browser, &[Password])),
        Some(open(
            eve.id,
            10,
            SessionState::Ended,
            browser,
            &[Password, OneTimeCode],
        )),
        Some(open(
            eve.id,
            20,
            active,
            SessionKind::Offline,
            &[Password, SecurityKey],
        )),
        Some(last.clone()),
    ]
    .into_iter()
    .enumerate()
    {
        if let Some(session) = session {
            work.insert_session(&session).await.expect("a session");
            dated.push(now.max(session.authenticated_at + Duration::MICROSECOND));
        }
        let key = crate::login::store::SecurityKey {
            credential_id: vec![40 + u8::try_from(rank).expect("a rank"); 16],
            person: eve.id,
            record: Vec::new(),
            created_at: now,
            last_used_at: None,
        };
        assert_eq!(work.insert_security_key(&key).await, Ok(true));
        let keys = work.list_security_keys(eve.id).await.expect("a list");
        let read: Vec<_> = keys.iter().map(|key| key.created_at).collect();
        assert_eq!(read, dated);
    }
    let shown = PendingTotp {
        session: last.id,
        person: eve.id,
        sealed_secret: vec![4; 24],
        created_at: now,
    };
    assert_eq!(work.write_pending_totp(&shown).await, Ok(true));
    let confirmed = work.confirm_totp(&shown, 10, now).await;
    assert_eq!(confirmed, Ok(TotpConfirmation::Confirmed));
    let held = work.read_held_factors(eve.id).await.expect("an answer");
    assert_eq!(
        (held.application_since, held.keys_since),
        (dated.last().copied(), Some(now))
    );
    work.commit().await.expect("a commit");
}

/// What any storage owes to the security keys of a person: a key is enrolled
/// once in a realm, dated after the last session of its person, and is a
/// second factor of hers only, a use is kept only against the record it was
/// judged with, an enrollment is the one of its session, taken once and not
/// after it expired, and nothing of it is reachable from another realm.
///
/// # Panics
///
/// Panics when the storage breaks the contract.
#[expect(
    clippy::too_many_lines,
    reason = "one scenario, read from top to bottom"
)]
pub async fn check_security_keys_contract(app: &App) {
    use time::Duration;

    use crate::login::store::SecurityKey;
    use crate::testkit::fixtures::{create_person, create_realm};

    let scope = create_realm(app, "contract-security-keys").await;
    let other = create_realm(app, "contract-security-keys-other").await;
    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let bob = create_person(app, scope, "bob", "correct horse battery").await;
    let now = app.now();
    let key = |name: u8, person: Uuid, minutes: i64| SecurityKey {
        credential_id: vec![name; 16],
        person,
        record: vec![name, 0],
        created_at: now + Duration::minutes(minutes),
        last_used_at: None,
    };

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.insert_security_key(&key(2, ada.id, 1)).await, Ok(true));
    assert_eq!(work.insert_security_key(&key(1, ada.id, 0)).await, Ok(true));
    assert_eq!(
        work.insert_security_key(&key(1, bob.id, 2)).await,
        Ok(false),
        "a credential is enrolled once in a realm"
    );
    assert_eq!(
        work.list_security_keys(ada.id).await,
        Ok(vec![key(1, ada.id, 0), key(2, ada.id, 1)]),
        "the oldest first"
    );
    assert_eq!(work.list_security_keys(bob.id).await, Ok(vec![]));
    check_that_a_key_is_a_factor_of_its_person(app, work.as_mut(), ada.id, now, bob.id).await;

    // A use is kept against the key as it was read, once.
    let moved = [1_u8, 1];
    let judged = key(1, ada.id, 0);
    let stale = SecurityKey {
        record: vec![1, 9],
        ..judged.clone()
    };
    let of_bob = SecurityKey {
        person: bob.id,
        ..judged.clone()
    };
    assert_eq!(
        work.record_key_use(&stale, Some(&moved), now).await,
        Ok(false)
    );
    assert_eq!(
        work.record_key_use(&of_bob, Some(&moved), now).await,
        Ok(false),
        "the key of someone else"
    );
    assert_eq!(
        work.record_key_use(&judged, Some(&moved), now).await,
        Ok(true)
    );
    assert_eq!(
        work.record_key_use(&judged, Some(&moved), now).await,
        Ok(false),
        "of two uses judged against one reading, one is kept"
    );
    let used = work.list_security_keys(ada.id).await.expect("a list");
    assert_eq!(
        (used[0].record.clone(), used[0].last_used_at),
        (moved.to_vec(), Some(now))
    );
    // A key that counts nothing keeps its record: the instant of its last
    // use still tells two uses apart.
    let later = now + Duration::minutes(1);
    let read_once = used[0].clone();
    assert_eq!(work.record_key_use(&read_once, None, later).await, Ok(true));
    assert_eq!(
        work.record_key_use(&read_once, None, later).await,
        Ok(false),
        "of two uses of a key that counts nothing, one is kept"
    );
    work.commit().await.expect("a commit");

    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(elsewhere.list_security_keys(ada.id).await, Ok(vec![]));
    let nothing = Ok(crate::login::session::HeldFactors::default());
    assert_eq!(elsewhere.read_held_factors(ada.id).await, nothing);
    assert_eq!(elsewhere.delete_security_keys(ada.id).await, Ok(0));
    drop(elsewhere);

    // An enrollment is the one of its session: replaced by a later start in
    // it alone, taken once, by that session for its person, and not after
    // it expired.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let first = write_password_session(app, work.as_mut(), ada.id).await;
    let second = write_password_session(app, work.as_mut(), ada.id).await;
    let soon = now + Duration::minutes(5);
    for (session, state) in [(first, b"first"), (second, b"other"), (first, b"later")] {
        work.write_key_enrollment(session, ada.id, state, soon)
            .await
            .expect("an enrollment");
    }
    assert_eq!(
        work.take_key_enrollment(first, ada.id, soon).await,
        Ok(None)
    );
    assert_eq!(
        work.take_key_enrollment(first, bob.id, now).await,
        Ok(None),
        "the person of the session alone"
    );
    assert_eq!(
        work.take_key_enrollment(first, ada.id, now).await,
        Ok(Some(b"later".to_vec()))
    );
    assert_eq!(work.take_key_enrollment(first, ada.id, now).await, Ok(None));
    assert_eq!(
        work.take_key_enrollment(second, ada.id, now).await,
        Ok(Some(b"other".to_vec())),
        "what another session started stays"
    );
    assert_eq!(work.delete_security_keys(ada.id).await, Ok(2));
    assert_eq!(work.list_security_keys(ada.id).await, Ok(vec![]));
    let held = work.read_held_factors(ada.id).await;
    assert!(held.is_ok_and(|held| !held.holds_any()));
    work.commit().await.expect("a commit");

    check_that_a_factor_is_dated_after_every_session_of_its_person(app, (scope, other)).await;
}

/// What any storage owes to roles and groups: a name is taken once per
/// realm or per client, they are listed by name byte for byte either way,
/// roles of one name by identifier, ascending, a deletion answers once, and
/// nothing of them is reachable from another realm.
///
/// # Panics
///
/// Panics when the storage breaks the contract.
#[expect(
    clippy::too_many_lines,
    reason = "one scenario, read from top to bottom"
)]
pub async fn check_roles_contract(app: &App) {
    use crate::authz::roles::{Group, Role};
    use crate::authz::store::{GroupOrder, RoleOrder};
    use crate::clients::store::ListDirection::{Ascending, Descending};
    use crate::clients::store::ListWindow;
    use crate::testkit::fixtures::{Application, create_realm, register_application};

    let scope = create_realm(app, "contract-roles").await;
    let other = create_realm(app, "contract-roles-other").await;
    let portal = Application {
        client_id: "portal",
        redirect_uri: "https://app.example.org/cb",
        post_logout_redirect_uri: None,
        public: true,
        requires_consent: false,
    };
    register_application(app, scope, portal).await;
    let now = app.now();
    let identify = || mint_id(app).expect("an identifier");
    let make_role = |name: &str, client_id: Option<&str>| Role {
        id: identify(),
        client_id: client_id.map(str::to_owned),
        name: name.to_owned(),
        description: Some("what it lets do".to_owned()),
        created_at: now,
    };
    // Upper case sorts before lower case, byte for byte.
    let (admin, portal_admin, viewer) = (
        make_role("admin", None),
        make_role("admin", Some("portal")),
        make_role("Viewer", None),
    );
    let make_group = |name: &str| Group {
        id: identify(),
        name: name.to_owned(),
        description: None,
        created_at: now,
    };
    let (audit, finance) = (make_group("audit"), make_group("finance"));

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for role in [&admin, &portal_admin, &viewer] {
        assert_eq!(work.insert_role(role).await, Ok(true));
    }
    for group in [&finance, &audit] {
        assert_eq!(work.insert_group(group).await, Ok(true));
    }
    assert_eq!(
        work.insert_role(&make_role("admin", Some("portal"))).await,
        Ok(false),
        "a name is taken once per client"
    );
    assert_eq!(
        work.insert_role(&make_role("admin", None)).await,
        Ok(false),
        "and once in the realm"
    );
    let twin = Group {
        id: identify(),
        ..finance.clone()
    };
    assert_eq!(work.insert_group(&twin).await, Ok(false));
    work.commit().await.expect("a commit");

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    // By name, byte for byte, then by identifier where names tie.
    let mut ordered = vec![viewer.clone(), admin.clone(), portal_admin.clone()];
    ordered.sort_by(|left, right| (&left.name, left.id).cmp(&(&right.name, right.id)));
    assert_eq!(ordered[0], viewer, "upper case comes first");
    let every = ListWindow { first: 0, max: 10 };
    assert_eq!(
        work.list_roles(every, RoleOrder::Name(Ascending)).await,
        Ok(ordered.clone())
    );
    assert_eq!(
        work.list_roles(ListWindow { first: 1, max: 1 }, RoleOrder::Name(Ascending))
            .await,
        Ok(vec![ordered[1].clone()])
    );
    // The other way by name, and the names that tie still by identifier, ascending.
    let backwards = vec![ordered[1].clone(), ordered[2].clone(), viewer.clone()];
    assert_eq!(
        work.list_roles(every, RoleOrder::Name(Descending)).await,
        Ok(backwards.clone())
    );
    assert_eq!(
        work.list_roles(ListWindow { first: 1, max: 1 }, RoleOrder::Name(Descending))
            .await,
        Ok(vec![backwards[1].clone()])
    );
    assert_eq!(work.count_roles().await, Ok(3));
    assert_eq!(
        work.read_role(portal_admin.id).await,
        Ok(Some(portal_admin.clone()))
    );
    assert_eq!(work.read_group(finance.id).await, Ok(Some(finance.clone())));
    let by_id = |mut roles: Vec<Role>| {
        roles.sort_by_key(|role| role.id);
        roles
    };
    assert_eq!(
        work.read_roles(&[admin.id, viewer.id, Uuid::from_u128(7)])
            .await
            .map(by_id),
        Ok(by_id(vec![admin.clone(), viewer.clone()])),
        "the roles named that the realm has, in one read"
    );
    assert_eq!(
        work.read_groups(&[finance.id, Uuid::from_u128(7)]).await,
        Ok(vec![finance.clone()])
    );
    assert_eq!(
        work.list_groups(every, GroupOrder::Name(Ascending)).await,
        Ok(vec![audit.clone(), finance.clone()])
    );
    assert_eq!(
        work.list_groups(every, GroupOrder::Name(Descending)).await,
        Ok(vec![finance.clone(), audit.clone()])
    );
    assert_eq!(
        work.list_groups(
            ListWindow { first: 1, max: 5 },
            GroupOrder::Name(Descending)
        )
        .await,
        Ok(vec![audit.clone()])
    );
    assert_eq!(work.count_groups().await, Ok(2));
    drop(work);

    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(elsewhere.read_role(admin.id).await, Ok(None));
    assert_eq!(elsewhere.read_group(finance.id).await, Ok(None));
    assert_eq!(elsewhere.read_roles(&[admin.id]).await, Ok(Vec::new()));
    assert_eq!(elsewhere.read_groups(&[finance.id]).await, Ok(Vec::new()));
    assert_eq!(elsewhere.count_roles().await, Ok(0));
    assert_eq!(elsewhere.count_groups().await, Ok(0));
    assert_eq!(elsewhere.delete_role(admin.id).await, Ok(false));
    assert_eq!(elsewhere.delete_group(finance.id).await, Ok(false));
    drop(elsewhere);

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.delete_role(admin.id).await, Ok(true));
    assert_eq!(work.delete_role(admin.id).await, Ok(false));
    assert_eq!(work.delete_group(finance.id).await, Ok(true));
    assert_eq!(work.delete_group(finance.id).await, Ok(false));
    assert_eq!(work.count_roles().await, Ok(2));
    work.commit().await.expect("a commit");
}

/// What any storage owes to grants and memberships: a grant replaces the one
/// its holder had, a role is held only while every grant on its way stands
/// and until the first of them ends, what is deleted takes its grants with
/// it, and nothing of it is reachable from another realm.
///
/// # Panics
///
/// Panics when the storage breaks the contract.
#[expect(
    clippy::too_many_lines,
    reason = "one scenario, read from top to bottom"
)]
pub async fn check_grants_contract(app: &App) {
    use time::Duration;

    use crate::authz::grants::{Grant, HeldRole, Membership, RoleGrant, RoleHolder};
    use crate::authz::roles::{Group, Role};
    use crate::testkit::fixtures::{
        Application, create_person, create_realm, register_application,
    };

    let scope = create_realm(app, "contract-grants").await;
    let other = create_realm(app, "contract-grants-other").await;
    let portal = Application {
        client_id: "portal",
        redirect_uri: "https://app.example.org/cb",
        post_logout_redirect_uri: None,
        public: true,
        requires_consent: false,
    };
    register_application(app, scope, portal).await;
    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let now = app.now();
    let identify = || mint_id(app).expect("an identifier");
    let make_role = |name: &str, client_id: Option<&str>| Role {
        id: identify(),
        client_id: client_id.map(str::to_owned),
        name: name.to_owned(),
        description: None,
        created_at: now,
    };
    let (admin, portal_admin, viewer) = (
        make_role("admin", None),
        make_role("admin", Some("portal")),
        make_role("Viewer", None),
    );
    let finance = Group {
        id: identify(),
        name: "finance".to_owned(),
        description: None,
        created_at: now,
    };
    let lasting = |until: Option<i64>| Grant {
        valid_from: now,
        valid_until: until.map(|hours| now + Duration::hours(hours)),
        granted_by: "operator".to_owned(),
        reason: Some("audit season".to_owned()),
        granted_at: now,
    };

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for role in [&admin, &portal_admin, &viewer] {
        assert_eq!(work.insert_role(role).await, Ok(true));
    }
    assert_eq!(work.insert_group(&finance).await, Ok(true));

    // Admin given to ada for good, then again for an hour: the second
    // replaces the first. Admin of the portal given to the group for three
    // hours, and ada a member for two. A viewer grant that starts later.
    let direct = |role: &Role, until: Option<i64>| RoleGrant {
        role: role.id,
        holder: RoleHolder::Person(ada.id),
        grant: lasting(until),
    };
    work.write_role_grant(&direct(&admin, None))
        .await
        .expect("a grant");
    work.write_role_grant(&direct(&admin, Some(1)))
        .await
        .expect("the grant again");
    let to_group = RoleGrant {
        role: portal_admin.id,
        holder: RoleHolder::Group(finance.id),
        grant: lasting(Some(3)),
    };
    work.write_role_grant(&to_group).await.expect("a grant");
    let membership = Membership {
        group: finance.id,
        person: ada.id,
        grant: lasting(Some(2)),
    };
    work.write_membership(&membership)
        .await
        .expect("a membership");
    let later = RoleGrant {
        grant: Grant {
            valid_from: now + Duration::minutes(30),
            ..lasting(None)
        },
        ..direct(&viewer, None)
    };
    work.write_role_grant(&later)
        .await
        .expect("a grant for later");
    work.commit().await.expect("a commit");

    let held = |role: &Role, through: Option<Uuid>, until: i64| HeldRole {
        role: role.id,
        client_id: role.client_id.clone(),
        name: role.name.clone(),
        through,
        until: Some(now + Duration::hours(until)),
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.list_held_roles(ada.id, now, 10).await,
        Ok(vec![
            held(&admin, None, 1),
            held(&portal_admin, Some(finance.id), 2)
        ]),
        "a way lasts until the first of its grants ends"
    );
    assert_eq!(
        work.list_held_roles(ada.id, now, 1)
            .await
            .map(|held| held.len()),
        Ok(1),
        "as many as asked, whichever ones"
    );
    assert_eq!(
        work.list_held_roles(ada.id, now + Duration::minutes(90), 10)
            .await,
        Ok(vec![
            HeldRole {
                until: None,
                ..held(&viewer, None, 0)
            },
            held(&portal_admin, Some(finance.id), 2),
        ]),
        "admin ended, the viewer grant started"
    );
    assert_eq!(
        work.list_held_roles(ada.id, now + Duration::hours(2), 10)
            .await,
        Ok(vec![HeldRole {
            until: None,
            ..held(&viewer, None, 0)
        }]),
        "the membership ended, and the end is not held"
    );
    drop(work);

    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(
        elsewhere.list_held_roles(ada.id, now, 10).await,
        Ok(Vec::new())
    );
    assert_eq!(
        elsewhere
            .delete_role_grant(admin.id, RoleHolder::Person(ada.id))
            .await,
        Ok(false)
    );
    assert_eq!(
        elsewhere.delete_membership(finance.id, ada.id).await,
        Ok(false)
    );
    drop(elsewhere);

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.delete_role_grant(viewer.id, RoleHolder::Person(ada.id))
            .await,
        Ok(true)
    );
    assert_eq!(
        work.delete_role_grant(viewer.id, RoleHolder::Person(ada.id))
            .await,
        Ok(false)
    );
    assert_eq!(work.delete_membership(finance.id, ada.id).await, Ok(true));
    assert_eq!(work.delete_membership(finance.id, ada.id).await, Ok(false));
    assert_eq!(
        work.list_held_roles(ada.id, now, 10).await,
        Ok(vec![held(&admin, None, 1)])
    );
    work.write_membership(&membership)
        .await
        .expect("a membership again");
    work.commit().await.expect("a commit");

    // A role deleted takes its grants; a group deleted, its members and grants.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.delete_role(admin.id).await, Ok(true));
    assert_eq!(work.delete_role(admin.id).await, Ok(false));
    assert_eq!(
        work.list_held_roles(ada.id, now, 10).await,
        Ok(vec![held(&portal_admin, Some(finance.id), 2)])
    );
    assert_eq!(work.delete_group(finance.id).await, Ok(true));
    assert_eq!(work.list_held_roles(ada.id, now, 10).await, Ok(Vec::new()));
    assert_eq!(
        work.delete_role_grant(portal_admin.id, RoleHolder::Group(finance.id))
            .await,
        Ok(false)
    );
    work.commit().await.expect("a commit");

    // The other ends a way may have: the grant to the group ends first, the
    // membership has no end, the grant has none. And a role held both ways,
    // the direct way first.
    let bob = create_person(app, scope, "bob", "correct horse battery").await;
    let (auditor, clerk, signer) = (
        make_role("auditor", None),
        make_role("clerk", None),
        make_role("signer", None),
    );
    let make_group = |name: &str| Group {
        id: identify(),
        name: name.to_owned(),
        description: None,
        created_at: now,
    };
    let (early, open_member, open_grant) = (
        make_group("early"),
        make_group("open-member"),
        make_group("open-grant"),
    );
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for role in [&auditor, &clerk, &signer] {
        assert_eq!(work.insert_role(role).await, Ok(true));
    }
    for group in [&early, &open_member, &open_grant] {
        assert_eq!(work.insert_group(group).await, Ok(true));
    }
    let given = |role: &Role, holder: RoleHolder, until: Option<i64>| RoleGrant {
        role: role.id,
        holder,
        grant: lasting(until),
    };
    for grant in [
        given(&auditor, RoleHolder::Person(bob.id), None),
        given(&auditor, RoleHolder::Group(early.id), Some(1)),
        given(&clerk, RoleHolder::Group(open_member.id), Some(3)),
        given(&signer, RoleHolder::Group(open_grant.id), None),
    ] {
        work.write_role_grant(&grant).await.expect("a grant");
    }
    for (group, until) in [
        (&early, Some(2)),
        (&open_member, None),
        (&open_grant, Some(2)),
    ] {
        let membership = Membership {
            group: group.id,
            person: bob.id,
            grant: lasting(until),
        };
        work.write_membership(&membership)
            .await
            .expect("a membership");
    }
    assert_eq!(
        work.list_held_roles(bob.id, now, 10).await,
        Ok(vec![
            HeldRole {
                until: None,
                ..held(&auditor, None, 0)
            },
            held(&auditor, Some(early.id), 1),
            held(&clerk, Some(open_member.id), 3),
            held(&signer, Some(open_grant.id), 2),
        ]),
        "each way ends with the first of its ends, and none is no end"
    );
    work.commit().await.expect("a commit");

    // Names made out of their order, and a way through a group to a name
    // before those given directly: the ways are in the order of the names.
    let cyd = create_person(app, scope, "cyd", "correct horse battery").await;
    let (zulu, mike, alpha) = (
        make_role("zulu", None),
        make_role("mike", None),
        make_role("alpha", None),
    );
    let crew = make_group("crew");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for role in [&zulu, &mike, &alpha] {
        assert_eq!(work.insert_role(role).await, Ok(true));
    }
    assert_eq!(work.insert_group(&crew).await, Ok(true));
    for grant in [
        given(&zulu, RoleHolder::Person(cyd.id), None),
        given(&mike, RoleHolder::Person(cyd.id), None),
        given(&alpha, RoleHolder::Group(crew.id), None),
    ] {
        work.write_role_grant(&grant).await.expect("a grant");
    }
    let membership = Membership {
        group: crew.id,
        person: cyd.id,
        grant: lasting(None),
    };
    work.write_membership(&membership)
        .await
        .expect("a membership");
    let for_good = |role: &Role, through: Option<Uuid>| HeldRole {
        until: None,
        ..held(role, through, 0)
    };
    assert_eq!(
        work.list_held_roles(cyd.id, now, 10).await,
        Ok(vec![
            for_good(&alpha, Some(crew.id)),
            for_good(&mike, None),
            for_good(&zulu, None),
        ]),
        "byte for byte by name, whichever way and whenever made"
    );
    work.commit().await.expect("a commit");
}

/// What any storage owes to the schema of relations and to the relations
/// kept: a schema replaces the one before, and its kinds theirs, a relation
/// is kept once and read back only for its object and relation, in the order
/// of its subjects, and nothing of it is reachable from another realm. A
/// relation the product did not keep goes with the first schema that would
/// admit it, and a form another version wrote is compiled again.
///
/// # Panics
///
/// Panics when the storage breaks the contract.
#[expect(
    clippy::too_many_lines,
    reason = "one scenario, read from top to bottom"
)]
pub async fn check_relations_contract(app: &App) {
    use serde_json::json;

    use crate::authz::relations::schema::AllowedSubject;
    use crate::authz::relations::{
        AdmittedRelation, ObjectRef, RelationAdmission, RelationTuple, StoredSchema, SubjectRef,
    };
    use crate::clients::store::ListWindow;
    use crate::testkit::fixtures::create_realm;

    let scope = create_realm(app, "contract-relations").await;
    let other = create_realm(app, "contract-relations-other").await;
    for client_id in ["portal", "billing"] {
        let application = crate::testkit::fixtures::Application {
            client_id,
            redirect_uri: "https://app.example.org/cb",
            post_logout_redirect_uri: None,
            public: true,
            requires_consent: false,
        };
        crate::testkit::fixtures::register_application(app, scope, application).await;
    }
    let every = ListWindow { first: 0, max: 10 };
    let now = app.now();
    let object = |text: &str| {
        let (object_type, object_id) = text.split_once(':').expect("type:id");
        ObjectRef {
            object_type: object_type.to_owned(),
            object_id: object_id.to_owned(),
        }
    };
    let relate = |object_text: &str, relation: &str, subject_text: &str, member: Option<&str>| {
        RelationTuple {
            object: object(object_text),
            relation: relation.to_owned(),
            subject: SubjectRef {
                object: object(subject_text),
                member: member.map(str::to_owned),
            },
        }
    };
    let schema = |source: &str| StoredSchema {
        source: source.to_owned(),
        compiled: json!({ "version": 1, "types": {} }),
        written_at: now,
    };
    let kind = |relation: &str, subject_type: &str, member: Option<&str>| AdmittedRelation {
        object_type: "document".to_owned(),
        relation: relation.to_owned(),
        subject: AllowedSubject {
            object_type: subject_type.to_owned(),
            member: member.map(str::to_owned),
        },
    };

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.read_relation_schema().await, Ok(None));
    assert_eq!(
        work.read_guarded_schema("document", "portal").await,
        Ok(None)
    );
    let first = [kind("owner", "user", None), kind("reader", "user", None)];
    work.write_relation_schema(&schema("definition first {}"), &first)
        .await
        .expect("a schema");
    let second = [
        kind("owner", "user", None),
        kind("owner", "team", Some("member")),
    ];
    work.write_relation_schema(&schema("definition second {}"), &second)
        .await
        .expect("a schema in place of the first");
    let owner = relate("document:q3", "owner", "user:ada", None);
    let team = relate("document:q3", "owner", "team:core", Some("member"));
    let reader = relate("document:q3", "reader", "user:bob", None);
    assert_eq!(work.insert_relation(&owner, now).await, Ok(true));
    assert_eq!(work.insert_relation(&owner, now).await, Ok(false));
    assert_eq!(work.insert_relation(&team, now).await, Ok(true));
    assert_eq!(work.insert_relation(&reader, now).await, Ok(true));
    work.commit().await.expect("a commit");

    // The kinds follow the schema in place: those of the first went with it.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.admit_relation(&reader).await,
        Ok(RelationAdmission::Refused),
        "a kind the schema no longer admits, kept or not"
    );
    assert_eq!(
        work.admit_relation(&team).await,
        Ok(RelationAdmission::Kept)
    );
    // Each one column away from a kind the schema admits: the member, the
    // type of the subject, the type of the object.
    for tuple in [
        relate("document:q3", "owner", "team:core", None),
        relate("document:q3", "owner", "user:ada", Some("member")),
        relate("folder:q3", "owner", "user:ada", None),
    ] {
        assert_eq!(
            work.admit_relation(&tuple).await,
            Ok(RelationAdmission::Refused),
            "{tuple:?}"
        );
    }
    assert_eq!(
        work.admit_relation(&relate("document:q4", "owner", "user:ada", None))
            .await,
        Ok(RelationAdmission::Taken)
    );
    drop(work);
    // A unit of work that only reads answers what it reads, and cannot hold
    // the definitions.
    let mut snapshot = app.storage.begin_snapshot(scope).await.expect("a snapshot");
    assert_eq!(
        snapshot.admit_relation(&reader).await,
        Ok(RelationAdmission::Refused)
    );
    assert_eq!(
        snapshot.admit_relation(&team).await,
        Ok(RelationAdmission::Kept)
    );
    assert_eq!(
        snapshot
            .admit_relation(&relate("document:q4", "owner", "user:ada", None))
            .await,
        Err(StorageError::Failed)
    );
    drop(snapshot);
    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(
        elsewhere.admit_relation(&owner).await,
        Ok(RelationAdmission::Refused),
        "nor the kinds of another realm"
    );
    drop(elsewhere);

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.read_relation_schema()
            .await
            .map(|stored| stored.map(|stored| stored.source)),
        Ok(Some("definition second {}".to_owned()))
    );
    assert_eq!(
        work.list_relation_subjects(&object("document:q3"), "owner", every)
            .await,
        Ok(vec![team.subject.clone(), owner.subject.clone()]),
        "by type, then identifier, then member, byte for byte"
    );
    assert_eq!(
        work.list_relation_subjects(
            &object("document:q3"),
            "owner",
            ListWindow { first: 0, max: 1 }
        )
        .await,
        Ok(vec![team.subject.clone()])
    );
    assert_eq!(
        work.list_relation_subjects(
            &object("document:q3"),
            "owner",
            ListWindow { first: 1, max: 5 }
        )
        .await,
        Ok(vec![owner.subject.clone()]),
        "the window starts past what it skips"
    );
    assert_eq!(
        work.count_relation_subjects(&object("document:q3"), "owner")
            .await,
        Ok(2)
    );
    assert_eq!(
        work.count_relation_subjects(&object("document:q3"), "editor")
            .await,
        Ok(0)
    );
    assert_eq!(
        work.list_relation_subjects(&object("document:q4"), "owner", every)
            .await,
        Ok(Vec::new())
    );
    // The total is that of the object asked of, not of every object of its type.
    assert_eq!(
        work.insert_relation(&relate("document:q4", "owner", "user:eve", None), now)
            .await,
        Ok(true)
    );
    assert_eq!(
        work.count_relation_subjects(&object("document:q4"), "owner")
            .await,
        Ok(1)
    );
    assert_eq!(
        work.count_relation_subjects(&object("document:q3"), "owner")
            .await,
        Ok(2)
    );
    drop(work);

    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(elsewhere.read_relation_schema().await, Ok(None));
    assert_eq!(
        elsewhere
            .list_relation_subjects(&object("document:q3"), "owner", every)
            .await,
        Ok(Vec::new())
    );
    assert_eq!(
        elsewhere
            .count_relation_subjects(&object("document:q3"), "owner")
            .await,
        Ok(0)
    );
    assert_eq!(elsewhere.delete_relation(&owner).await, Ok(false));
    drop(elsewhere);

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.delete_relation(&owner).await, Ok(true));
    assert_eq!(work.delete_relation(&owner).await, Ok(false));
    // What a schema admits stays; what none of it names goes, here the reader bob.
    let admitted = |object_type: &str, relation: &str, subject_type: &str, member: Option<&str>| {
        crate::authz::relations::AdmittedRelation {
            object_type: object_type.to_owned(),
            relation: relation.to_owned(),
            subject: crate::authz::relations::schema::AllowedSubject {
                object_type: subject_type.to_owned(),
                member: member.map(str::to_owned),
            },
        }
    };
    assert_eq!(
        work.delete_relations_not_admitted(&[
            admitted("document", "owner", "user", None),
            admitted("document", "owner", "team", Some("member")),
        ])
        .await,
        Ok(1)
    );
    assert_eq!(
        work.list_relation_subjects(&object("document:q3"), "reader", every)
            .await,
        Ok(Vec::new())
    );
    assert_eq!(
        work.list_relation_subjects(&object("document:q3"), "owner", every)
            .await,
        Ok(vec![team.subject.clone()])
    );
    work.commit().await.expect("a commit");

    // Only the kinds withdrawn go: the owners that are users, not the
    // members of a team, nor the readers.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for tuple in [&owner, &reader] {
        assert_eq!(work.insert_relation(tuple, now).await, Ok(true));
    }
    work.commit().await.expect("a commit");
    let users_reading = [admitted("document", "reader", "user", None)];
    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(
        elsewhere.delete_relations_of_kinds(&users_reading).await,
        Ok(0)
    );
    elsewhere.commit().await.expect("a commit");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.delete_relations_of_kinds(&[admitted("document", "owner", "user", None)])
            .await,
        Ok(1)
    );
    assert_eq!(
        work.list_relation_subjects(&object("document:q3"), "owner", every)
            .await,
        Ok(vec![team.subject.clone()])
    );
    assert_eq!(
        work.list_relation_subjects(&object("document:q3"), "reader", every)
            .await,
        Ok(vec![reader.subject.clone()]),
        "nor what another realm withdrew"
    );
    // Two kinds of one type at once, one of them the members of a team.
    assert_eq!(
        work.delete_relations_of_kinds(&[
            admitted("document", "owner", "team", Some("member")),
            admitted("document", "reader", "user", None),
        ])
        .await,
        Ok(2)
    );
    for relation in ["owner", "reader"] {
        assert_eq!(
            work.list_relation_subjects(&object("document:q3"), relation, every)
                .await,
            Ok(Vec::new())
        );
    }
    work.commit().await.expect("a commit");

    // A guard is kept once, read for its type and client only, and listed.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.insert_relation_guard("document", "portal", now).await,
        Ok(true)
    );
    assert_eq!(
        work.insert_relation_guard("document", "billing", now).await,
        Ok(true)
    );
    assert_eq!(
        work.insert_relation_guard("document", "portal", now).await,
        Ok(false)
    );
    assert_eq!(
        work.read_guarded_schema("document", "portal")
            .await
            .map(|found| found.map(|found| found.guarded)),
        Ok(Some(true))
    );
    assert_eq!(
        work.read_guarded_schema("folder", "portal")
            .await
            .map(|found| found.map(|found| found.guarded)),
        Ok(Some(false))
    );
    assert_eq!(
        work.read_guarded_schema("document", "portal")
            .await
            .map(|found| found.map(|found| found.compiled)),
        Ok(Some(json!({ "version": 1, "types": {} }))),
        "the compiled form, as it was written"
    );
    assert_eq!(
        work.list_relation_guards("document", every).await,
        Ok(vec!["billing".to_owned(), "portal".to_owned()])
    );
    assert_eq!(
        work.list_relation_guards("document", ListWindow { first: 1, max: 1 })
            .await,
        Ok(vec!["portal".to_owned()])
    );
    assert_eq!(work.count_relation_guards("document").await, Ok(2));
    assert_eq!(work.count_relation_guards("folder").await, Ok(0));
    work.commit().await.expect("a commit");
    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(
        elsewhere.read_guarded_schema("document", "portal").await,
        Ok(None)
    );
    assert_eq!(elsewhere.count_relation_guards("document").await, Ok(0));
    assert_eq!(
        elsewhere.delete_relation_guard("document", "portal").await,
        Ok(false)
    );
    drop(elsewhere);
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.delete_relation_guard("document", "portal").await,
        Ok(true)
    );
    assert_eq!(
        work.delete_relation_guard("document", "portal").await,
        Ok(false)
    );
    work.commit().await.expect("a commit");

    check_that_a_schema_sweeps_what_the_product_did_not_keep(app).await;
    check_that_a_form_another_version_wrote_is_compiled_again(app).await;
}

/// A compiled form another version wrote, which this one does not read: its
/// source is compiled again, and serves, where the schema is read and where
/// a question is decided.
async fn check_that_a_form_another_version_wrote_is_compiled_again(app: &App) {
    use serde_json::{Map, json};

    use crate::authz::capability::Capability;
    use crate::authz::decide::{DecisionRequest, decide};
    use crate::authz::relations::schema::compile_schema;
    use crate::authz::relations::{
        ObjectRef, RelationTuple, StoredSchema, SubjectRef, list_admitted_relations,
        read_relation_schema,
    };
    use crate::testkit::fixtures::{create_administrator, create_realm, create_service_client};

    let realm = "contract-older-form";
    let scope = create_realm(app, realm).await;
    let secret = create_service_client(app, scope, "billing", &[]).await;
    let subject_token =
        create_administrator(app, realm, scope, "auditor", &[Capability::AuditRead]).await;
    let source = "definition client {}\ndefinition document {\n  relation reader: client\n}";
    let older = StoredSchema {
        source: source.to_owned(),
        compiled: json!({ "version": 0 }),
        written_at: app.now(),
    };
    let admitted = list_admitted_relations(&compile_schema(source).expect("a schema"));
    let object = |object_type: &str, object_id: &str| ObjectRef {
        object_type: object_type.to_owned(),
        object_id: object_id.to_owned(),
    };
    let reader = RelationTuple {
        object: object("document", "q3"),
        relation: "reader".to_owned(),
        subject: SubjectRef {
            object: object("client", "auditor"),
            member: None,
        },
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.write_relation_schema(&older, &admitted)
        .await
        .expect("a form of another version");
    work.insert_relation_guard("document", "billing", app.now())
        .await
        .expect("a guard");
    assert_eq!(work.insert_relation(&reader, app.now()).await, Ok(true));
    work.commit().await.expect("a commit");

    let read = read_relation_schema(app, scope)
        .await
        .expect("the schema")
        .and_then(|stored| stored.open());
    assert_eq!(
        read.map(|schema| schema.types.into_keys().collect::<Vec<_>>()),
        Some(vec!["client".to_owned(), "document".to_owned()]),
        "the schema is read from its source"
    );
    let attributes = Map::new();
    let asked = decide(
        app,
        realm,
        Some("billing"),
        Some(secret),
        DecisionRequest {
            subject_token: Some(&subject_token),
            action: "reader",
            resource_type: "document",
            resource_id: Some("q3"),
            attributes: &attributes,
        },
    )
    .await;
    assert_eq!(
        asked
            .map(|decision| (decision.decision, decision.reason))
            .map_err(|failure| failure.error),
        Ok(("permit", "relation".to_owned())),
        "the question is decided by the source compiled again"
    );
}

/// A relation kept by hand before any schema, then one of a kind a later
/// schema admits anew: each goes with the schema that would admit it, and
/// what the product kept stays.
async fn check_that_a_schema_sweeps_what_the_product_did_not_keep(app: &App) {
    use crate::authz::admin::authorize_admin_call;
    use crate::authz::capability::Capability;
    use crate::authz::relations::{
        ObjectRef, RelationTuple, SubjectRef, write_relation, write_relation_schema,
    };
    use crate::testkit::fixtures::{create_administrator, create_realm};

    let scope = create_realm(app, "contract-sweep").await;
    let token = create_administrator(
        app,
        "contract-sweep",
        scope,
        "operator",
        &[Capability::PolicyWrite],
    )
    .await;
    let caller = authorize_admin_call(app, "contract-sweep", Some(&token), Capability::PolicyWrite)
        .await
        .expect("an operator");
    let document = ObjectRef {
        object_type: "document".to_owned(),
        object_id: "q1".to_owned(),
    };
    let relate = |relation: &str, user: &str| RelationTuple {
        object: document.clone(),
        relation: relation.to_owned(),
        subject: SubjectRef {
            object: ObjectRef {
                object_type: "user".to_owned(),
                object_id: user.to_owned(),
            },
            member: None,
        },
    };
    let keep_by_hand = |tuple: RelationTuple| async move {
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        assert_eq!(work.insert_relation(&tuple, app.now()).await, Ok(true));
        work.commit().await.expect("a commit");
    };
    let read = |relation: &'static str| {
        let document = document.clone();
        async move {
            let mut work = app.storage.begin(scope).await.expect("a unit of work");
            let every = crate::clients::store::ListWindow { first: 0, max: 10 };
            work.list_relation_subjects(&document, relation, every)
                .await
                .expect("the subjects")
                .into_iter()
                .map(|subject| subject.object.object_id)
                .collect::<Vec<_>>()
        }
    };
    let readers = "definition user {}\ndefinition document {\n  relation reader: user\n}";
    let owners = "definition user {}\ndefinition document {\n  relation owner: user\n  relation reader: user\n}";

    keep_by_hand(relate("reader", "mallory")).await;
    let written = write_relation_schema(app, &caller, readers).await;
    assert_eq!(written.map(|(_, removed)| removed), Ok(1));
    assert_eq!(read("reader").await, Vec::<String>::new());

    write_relation(app, &caller, &relate("reader", "ada"))
        .await
        .expect("a relation the schema admits");
    keep_by_hand(relate("owner", "mallory")).await;
    let written = write_relation_schema(app, &caller, owners).await;
    assert_eq!(written.map(|(_, removed)| removed), Ok(1));
    assert_eq!(read("owner").await, Vec::<String>::new());
    assert_eq!(read("reader").await, ["ada"]);
}

/// What any storage owes to policies: a name is taken once per client, they
/// are listed by name for their client, and for an action on a type of
/// resource, a deletion answers once, and nothing of them is reachable from
/// another realm.
///
/// # Panics
///
/// Panics when the storage breaks the contract.
#[expect(
    clippy::too_many_lines,
    reason = "one scenario, read from top to bottom"
)]
pub async fn check_policies_contract(app: &App) {
    use serde_json::json;

    use crate::authz::policy::{Combine, Effect, Policy};
    use crate::testkit::fixtures::{Application, create_realm, register_application};

    let scope = create_realm(app, "contract-policies").await;
    let other = create_realm(app, "contract-policies-other").await;
    for client_id in ["billing", "portal"] {
        let application = Application {
            client_id,
            redirect_uri: "https://app.example.org/cb",
            post_logout_redirect_uri: None,
            public: true,
            requires_consent: false,
        };
        register_application(app, scope, application).await;
    }
    let now = app.now();
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let make_policy = |name: &str, client_id: &str, action: &str| Policy {
        id: mint_id(app).expect("an identifier"),
        client_id: client_id.to_owned(),
        name: name.to_owned(),
        resource_type: "invoice".to_owned(),
        action: action.to_owned(),
        effect: Effect::Deny,
        combine: Combine::Any,
        conditions: json!([{ "role": Uuid::from_u128(1) }]),
        created_at: now,
    };
    let (zeta, alpha, read, portal) = (
        make_policy("zeta", "billing", "approve"),
        make_policy("alpha", "billing", "approve"),
        make_policy("readers", "billing", "read"),
        make_policy("alpha", "portal", "approve"),
    );
    for policy in [&zeta, &alpha, &read, &portal] {
        assert_eq!(work.insert_policy(policy).await, Ok(true));
    }
    work.commit().await.expect("a commit");

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.insert_policy(&make_policy("alpha", "billing", "read"))
            .await,
        Ok(false),
        "a name is taken once per client"
    );
    drop(work);
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.list_policies("billing").await,
        Ok(vec![alpha.clone(), read.clone(), zeta.clone()])
    );
    assert_eq!(work.count_policies("billing", 10).await, Ok(3));
    assert_eq!(
        work.count_policies("billing", 2).await,
        Ok(2),
        "counted to the bound and no further"
    );
    assert_eq!(
        work.list_applicable_policies("billing", "invoice", "approve")
            .await,
        Ok(vec![alpha.clone(), zeta.clone()])
    );
    assert_eq!(
        work.list_applicable_policies("billing", "receipt", "approve")
            .await,
        Ok(Vec::new())
    );
    assert_eq!(work.delete_policy("portal", alpha.id).await, Ok(false));
    assert_eq!(work.delete_policy("billing", alpha.id).await, Ok(true));
    assert_eq!(work.list_policies("portal").await, Ok(vec![portal.clone()]));
    work.commit().await.expect("a commit");

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let types =
        |names: &[&str]| -> Vec<String> { names.iter().map(|name| (*name).to_owned()).collect() };
    assert_eq!(
        work.has_policy_for_types(&types(&["receipt", "invoice"]))
            .await,
        Ok(true)
    );
    assert_eq!(
        work.has_policy_for_types(&types(&["receipt"])).await,
        Ok(false)
    );
    assert_eq!(
        work.has_policy_for_types(&types(&["invoic"])).await,
        Ok(false)
    );
    assert_eq!(work.has_policy_for_types(&[]).await, Ok(false));
    let mut many: Vec<String> = (0..300).map(|kind| format!("kind{kind}")).collect();
    assert_eq!(work.has_policy_for_types(&many).await, Ok(false));
    many.push("invoice".to_owned());
    assert_eq!(work.has_policy_for_types(&many).await, Ok(true));
    assert_eq!(
        work.is_named_by_policy("role", Uuid::from_u128(1)).await,
        Ok(true)
    );
    assert_eq!(
        work.is_named_by_policy("group", Uuid::from_u128(1)).await,
        Ok(false)
    );
    let grouped = Policy {
        conditions: json!([{ "group": Uuid::from_u128(9) }]),
        ..make_policy("by-group", "portal", "approve")
    };
    assert_eq!(work.insert_policy(&grouped).await, Ok(true));
    assert_eq!(
        work.is_named_by_policy("group", Uuid::from_u128(9)).await,
        Ok(true)
    );
    assert_eq!(
        work.is_named_by_policy("role", Uuid::from_u128(2)).await,
        Ok(false)
    );
    drop(work);

    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(elsewhere.list_policies("billing").await, Ok(Vec::new()));
    assert_eq!(elsewhere.count_policies("billing", 10).await, Ok(0));
    assert_eq!(elsewhere.delete_policy("billing", zeta.id).await, Ok(false));
    assert_eq!(
        elsewhere.has_policy_for_types(&types(&["invoice"])).await,
        Ok(false)
    );
    assert_eq!(
        elsewhere
            .is_named_by_policy("role", Uuid::from_u128(1))
            .await,
        Ok(false)
    );
}

/// What any storage owes to the groups of a person: those they are a member
/// of at an instant, by identifier, and no other.
///
/// # Panics
///
/// Panics when the storage breaks the contract.
pub async fn check_member_groups_contract(app: &App) {
    use time::Duration;

    use crate::authz::grants::{Grant, Membership};
    use crate::authz::roles::Group;
    use crate::testkit::fixtures::{create_person, create_realm};

    let scope = create_realm(app, "contract-member-groups").await;
    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let bob = create_person(app, scope, "bob", "correct horse battery").await;
    let now = app.now();
    let make_group = |name: &str| Group {
        id: mint_id(app).expect("an identifier"),
        name: name.to_owned(),
        description: None,
        created_at: now,
    };
    let (night, day, later) = (make_group("night"), make_group("day"), make_group("later"));
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for (group, from, until) in [(&night, 0, Some(1)), (&day, 0, None), (&later, 2, None)] {
        assert_eq!(work.insert_group(group).await, Ok(true));
        work.write_membership(&Membership {
            group: group.id,
            person: ada.id,
            grant: Grant {
                valid_from: now + Duration::hours(from),
                valid_until: until.map(|hours| now + Duration::hours(hours)),
                granted_by: "operator".to_owned(),
                reason: None,
                granted_at: now,
            },
        })
        .await
        .expect("a membership");
    }
    let mut both = vec![night.id, day.id];
    both.sort();
    assert_eq!(
        work.list_member_groups(ada.id, now, 1).await,
        Ok(vec![both[0]]),
        "the first, `most` at most"
    );
    assert_eq!(work.list_member_groups(ada.id, now, 10).await, Ok(both));
    assert_eq!(
        work.list_member_groups(ada.id, now + Duration::hours(1), 10)
            .await,
        Ok(vec![day.id]),
        "a membership ends at its end"
    );
    let mut from_two = vec![day.id, later.id];
    from_two.sort();
    assert_eq!(
        work.list_member_groups(ada.id, now + Duration::hours(2), 10)
            .await,
        Ok(from_two),
        "and starts at its start"
    );
    assert_eq!(
        work.list_member_groups(bob.id, now, 10).await,
        Ok(Vec::new())
    );
    work.commit().await.expect("a commit");
}

/// What any storage owes to consents: kept by person and client, widened in
/// place, in one realm, read with the flag of their client; a request waits
/// for one consent at most; the tokens of a client for a person are revoked
/// together.
///
/// # Panics
///
/// Panics at the first answer that breaks the contract.
#[expect(
    clippy::too_many_lines,
    reason = "one contract, read from top to bottom"
)]
pub async fn check_consents_contract(app: &App) {
    use time::Duration;

    use crate::clients::store::ListWindow;
    use crate::consent::{Allowance, Consent, ConsentTerms, ListedConsent};
    use crate::testkit::fixtures::{
        Application, create_person, create_realm, register_application,
    };

    let scope = create_realm(app, "contract-consents").await;
    let other = create_realm(app, "contract-consents-other").await;
    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let bob = create_person(app, scope, "bob", "correct horse battery").await;
    for (client_id, requires_consent) in [("webapp", true), ("portal", true), ("plain", false)] {
        let application = Application {
            client_id,
            redirect_uri: "https://app.example.org/cb",
            post_logout_redirect_uri: None,
            public: true,
            requires_consent,
        };
        register_application(app, scope, application).await;
    }
    let now = app.now();
    let names =
        |named: &[&str]| -> Vec<String> { named.iter().map(|&name| name.to_owned()).collect() };
    let allow = |person: Uuid, client_id: &str, scopes: &[&str]| Consent {
        person,
        client_id: client_id.to_owned(),
        scopes: names(scopes),
        claims: Vec::new(),
        granted_at: now,
    };
    // The name of a client the fixture registers is its identifier.
    let listed = |consent: &Consent| ListedConsent {
        consent: consent.clone(),
        client_name: consent.client_id.clone(),
    };

    let terms = |requires_consent: bool, allowed: Option<(&[&str], &[&str])>| ConsentTerms {
        requires_consent,
        allowed: allowed.map(|(scopes, claims)| Allowance {
            scopes: names(scopes),
            claims: names(claims),
        }),
        // The scopes the fixture gives every application.
        client_scopes: names(&["openid", "profile", "email", "roles", "offline_access"]),
    };

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.read_consent(ada.id, "webapp").await, Ok(None));
    assert_eq!(work.hold_consent(ada.id, "webapp").await, Ok(None));
    assert_eq!(
        work.read_consent_terms(ada.id, "webapp").await,
        Ok(Some(terms(true, None))),
        "the flag of the client, and nothing allowed yet"
    );
    assert_eq!(
        work.read_consent_terms(ada.id, "plain").await,
        Ok(Some(terms(false, None)))
    );
    assert_eq!(
        work.read_consent_terms(ada.id, "nobody").await,
        Ok(None),
        "no such client"
    );
    assert_eq!(
        work.add_consent(&Consent {
            claims: names(&["given_name"]),
            ..allow(ada.id, "webapp", &["openid", "email"])
        })
        .await,
        Ok(Allowance {
            scopes: names(&["openid", "email"]),
            claims: names(&["given_name"]),
        }),
        "what the write left"
    );
    let later = now + Duration::minutes(1);
    assert_eq!(
        work.add_consent(&Consent {
            granted_at: later,
            claims: names(&["locale", "given_name"]),
            ..allow(ada.id, "webapp", &["profile", "openid"])
        })
        .await,
        Ok(Allowance {
            scopes: names(&["openid", "email", "profile"]),
            claims: names(&["given_name", "locale"]),
        }),
        "what was allowed before, and the new after it"
    );
    let wider = Consent {
        granted_at: later,
        claims: names(&["given_name", "locale"]),
        ..allow(ada.id, "webapp", &["openid", "email", "profile"])
    };
    assert_eq!(
        work.read_consent(ada.id, "webapp").await,
        Ok(Some(wider.clone())),
        "widened in place: what was allowed keeps its place, the new comes after"
    );
    let held = Allowance {
        scopes: wider.scopes.clone(),
        claims: wider.claims.clone(),
    };
    assert_eq!(work.hold_consent(ada.id, "webapp").await, Ok(Some(held)));
    assert_eq!(
        work.read_consent_terms(ada.id, "webapp").await,
        Ok(Some(terms(
            true,
            Some((&["openid", "email", "profile"], &["given_name", "locale"]))
        )))
    );
    assert_eq!(
        work.read_consent_terms(bob.id, "webapp").await,
        Ok(Some(terms(true, None))),
        "what another person allowed is not read"
    );
    let portal = allow(ada.id, "portal", &["openid"]);
    work.add_consent(&portal).await.expect("a second consent");
    work.add_consent(&allow(bob.id, "webapp", &["openid"]))
        .await
        .expect("a consent of bob");
    let window = |first, max| ListWindow { first, max };
    assert_eq!(
        work.list_consents(ada.id, window(0, 10)).await,
        Ok(vec![listed(&portal), listed(&wider)]),
        "by client, with its name, and only those of the person"
    );
    assert_eq!(
        work.list_consents(ada.id, window(0, 1)).await,
        Ok(vec![listed(&portal)]),
        "as many as the window holds"
    );
    assert_eq!(
        work.list_consents(ada.id, window(1, 5)).await,
        Ok(vec![listed(&wider)]),
        "past what the window skips"
    );
    assert_eq!(work.count_consents(ada.id).await, Ok(2));
    assert_eq!(work.count_consents(bob.id).await, Ok(1));
    work.commit().await.expect("a commit");

    let mut snapshot = app.storage.begin_snapshot(scope).await.expect("a snapshot");
    let held = snapshot.hold_consent(ada.id, "webapp").await;
    assert!(held.is_err(), "a snapshot holds nothing");

    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(elsewhere.read_consent(ada.id, "webapp").await, Ok(None));
    assert_eq!(elsewhere.hold_consent(ada.id, "webapp").await, Ok(None));
    assert_eq!(
        elsewhere.read_consent_terms(ada.id, "webapp").await,
        Ok(None)
    );
    assert_eq!(
        elsewhere.list_consents(ada.id, window(0, 10)).await,
        Ok(Vec::new())
    );
    assert_eq!(elsewhere.count_consents(ada.id).await, Ok(0));
    assert_eq!(elsewhere.delete_consent(ada.id, "webapp").await, Ok(false));
    drop(elsewhere);

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.delete_consent(ada.id, "webapp").await, Ok(true));
    assert_eq!(work.delete_consent(ada.id, "webapp").await, Ok(false));
    assert_eq!(
        work.list_consents(ada.id, window(0, 10)).await,
        Ok(vec![listed(&portal)])
    );
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.add_consent(&allow(ada.id, "webapp", &["profile"]))
            .await,
        Ok(Allowance {
            scopes: names(&["profile"]),
            claims: Vec::new(),
        }),
        "a withdrawal before the write leaves nothing to add to"
    );
    drop(work);

    check_that_a_request_waits_for_one_consent(app, scope).await;
    check_that_a_client_loses_its_tokens_of_a_person(app, scope, ada.id, bob.id).await;
}

/// A request waits for the consent of one session, written once, and is
/// taken with it.
async fn check_that_a_request_waits_for_one_consent(app: &App, scope: RealmScope) {
    use time::Duration;

    use crate::oidc::code::PendingAuthorization;
    use crate::oidc::response::{ResponseMode, ResponseType};

    let now = app.now();
    let pending = PendingAuthorization {
        id: mint_id(app).expect("an identifier"),
        browser_digest: vec![4; 32],
        client_id: "webapp".to_owned(),
        redirect_uri: "https://app.example.org/cb".to_owned(),
        scopes: vec!["openid".to_owned()],
        state: None,
        nonce: Some("nonce".to_owned()),
        response_type: ResponseType::IdTokenToken,
        response_mode: ResponseMode::FormPost,
        code_challenge: None,
        expires_at: now + Duration::minutes(10),
        expected_subject: None,
        first_factor: None,
        key_proof: None,
        consent_prompted: false,
        consent_session: None,
        claims: None,
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_pending_authorization(&pending)
        .await
        .expect("a pending request");
    let (session, other_session) = (
        mint_id(app).expect("an identifier"),
        mint_id(app).expect("an identifier"),
    );
    assert_eq!(
        work.mark_consent_owed(pending.id, session, pending.expires_at)
            .await,
        Ok(false),
        "not once expired"
    );
    assert_eq!(
        work.mark_consent_owed(pending.id, session, now).await,
        Ok(true)
    );
    assert_eq!(
        work.mark_consent_owed(pending.id, other_session, now).await,
        Ok(false),
        "not twice"
    );
    let waiting = PendingAuthorization {
        consent_session: Some(session),
        ..pending
    };
    assert_eq!(
        work.read_pending_authorization(waiting.id, now).await,
        Ok(Some(waiting.clone()))
    );
    assert_eq!(
        work.take_pending_authorization(waiting.id, now).await,
        Ok(Some(waiting))
    );
    work.commit().await.expect("a commit");
}

/// The live tokens of one client for one person go together, in every
/// session of theirs and no other; each family is counted once, and named
/// within the bound. The offline sessions they lived in end with them.
#[expect(
    clippy::too_many_lines,
    reason = "one contract, read from top to bottom"
)]
async fn check_that_a_client_loses_its_tokens_of_a_person(
    app: &App,
    scope: RealmScope,
    ada: Uuid,
    bob: Uuid,
) {
    use time::Duration;

    use crate::login::session::{AuthenticationMethod, Session, SessionKind, SessionState};
    use crate::tokens::store::{RefreshToken, RevokedFamilies};

    let now = app.now();
    let open = |person: Uuid| Session {
        id: mint_id(app).expect("an identifier"),
        person,
        secret_digest: vec![7; 32],
        state: SessionState::Active,
        kind: SessionKind::Browser,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: now,
        expires_at: now + Duration::hours(1),
    };
    let offline = |person: Uuid| Session {
        secret_digest: Vec::new(),
        kind: SessionKind::Offline,
        ..open(person)
    };
    let sessions = [open(ada), open(ada), open(bob), offline(ada), offline(ada)];
    let mint = |digest: u8, family: Uuid, client_id: &str, session: &Session| RefreshToken {
        token_digest: vec![digest; 32],
        family,
        client_id: client_id.to_owned(),
        person: session.person,
        session: session.id,
        scopes: vec!["openid".to_owned()],
        claims: None,
        issued_at: now,
        expires_at: now + Duration::minutes(30),
    };
    let families: Vec<Uuid> = (0..7)
        .map(|_| mint_id(app).expect("an identifier"))
        .collect();
    let first = mint(1, families[0], "webapp", &sessions[0]);
    let rotated = RefreshToken {
        issued_at: now + Duration::minutes(1),
        ..mint(2, families[0], "webapp", &sessions[0])
    };
    let elsewhere = mint(3, families[1], "webapp", &sessions[1]);
    let of_portal = mint(4, families[2], "portal", &sessions[0]);
    let of_bob = mint(5, families[3], "webapp", &sessions[2]);
    let told_before = mint(6, families[4], "webapp", &sessions[1]);
    let held_offline = mint(8, families[5], "webapp", &sessions[3]);
    let offline_of_portal = mint(9, families[6], "portal", &sessions[4]);

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for session in &sessions {
        work.insert_session(session).await.expect("a session");
    }
    for token in [
        &first,
        &elsewhere,
        &of_portal,
        &of_bob,
        &told_before,
        &held_offline,
        &offline_of_portal,
    ] {
        work.insert_refresh_token(token).await.expect("a token");
    }
    work.spend_refresh_token(&first.token_digest, "webapp", now)
        .await
        .expect("a spending")
        .expect("the first token");
    work.insert_refresh_token(&rotated)
        .await
        .expect("a rotation");
    // A family revoked already, and a token written into it after, as a
    // rotation in flight does.
    work.revoke_refresh_family(families[4], now)
        .await
        .expect("a revocation");
    let late = mint(7, families[4], "webapp", &sessions[1]);
    work.insert_refresh_token(&late)
        .await
        .expect("a late token");

    assert_eq!(
        work.revoke_refresh_families_of_client(ada, "webapp", now, 1)
            .await,
        Ok(RevokedFamilies {
            families: 3,
            tokens: 4,
            named: vec![families[0].min(families[1]).min(families[5])],
            offline_sessions: vec![sessions[3].id],
        }),
        "in each session of the person; the tokens the families still held are counted, the \
         family revoked before is left as it was, its late token too; the first family by \
         identifier is named, and no more; the offline session of the client ends, not the \
         one of another"
    );
    assert_eq!(
        work.revoke_refresh_families_of_client(ada, "webapp", now, 1)
            .await,
        Ok(RevokedFamilies {
            families: 0,
            tokens: 0,
            named: Vec::new(),
            offline_sessions: Vec::new(),
        }),
        "what is revoked is not revoked again"
    );
    for (token, live) in [
        (&first, false),
        (&rotated, false),
        (&elsewhere, false),
        (&late, false),
        (&held_offline, false),
        (&of_portal, true),
        (&of_bob, true),
        (&offline_of_portal, true),
    ] {
        let stored = work
            .read_refresh_token(&token.token_digest)
            .await
            .expect("a read")
            .expect("the token");
        assert_eq!(
            stored.revoked_at.is_none(),
            live,
            "token {}",
            token.token_digest[0]
        );
    }
    for (session, state) in [
        (&sessions[0], SessionState::Active),
        (&sessions[3], SessionState::Ended),
        (&sessions[4], SessionState::Active),
    ] {
        let read = work
            .read_session(session.id)
            .await
            .expect("a read")
            .expect("the session");
        assert_eq!(read.session.state, state, "{:?}", session.kind);
    }
    work.commit().await.expect("a commit");
}

/// What any storage owes to the mappers of a client and to the attributes of
/// a person: kept, read back in the byte order of their names, the largest
/// document the rules admit kept as it was written, and nothing reached
/// outside the realm.
///
/// # Panics
///
/// Panics when the storage breaks the contract.
#[expect(
    clippy::too_many_lines,
    reason = "one contract, read from top to bottom"
)]
pub async fn check_claims_contract(app: &App) {
    use serde_json::{Map, json};

    use crate::claims::rules::{MAX_DOCUMENT_BYTES, check_attributes};
    use crate::claims::{ClaimTarget, LockedClient, Mapper, MapperKind, PersonProperty};
    use crate::testkit::fixtures::{
        Application, create_person, create_realm, fill_attributes, register_application,
    };

    let scope = create_realm(app, "contract-claims").await;
    let other = create_realm(app, "contract-claims-other").await;
    for (realm, client_id) in [(scope, "portal"), (scope, "billing"), (other, "portal")] {
        let application = Application {
            client_id,
            redirect_uri: "https://app.example.org/cb",
            post_logout_redirect_uri: None,
            public: true,
            requires_consent: false,
        };
        register_application(app, realm, application).await;
    }
    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let now = app.now();
    let make = |name: &str, client_id: &str, kind: MapperKind| Mapper {
        id: mint_id(app).expect("an identifier"),
        client_id: client_id.to_owned(),
        name: name.to_owned(),
        claim: (!matches!(kind, MapperKind::Audience { .. })).then(|| "a_claim".to_owned()),
        kind,
        targets: vec![ClaimTarget::AccessToken, ClaimTarget::Userinfo],
        scope: Some("billing".to_owned()),
        created_at: now,
    };
    let audience = make(
        "Zeta",
        "portal",
        MapperKind::Audience {
            audience: "https://api.example.org".to_owned(),
        },
    );
    let property = make(
        "alpha",
        "portal",
        MapperKind::Property {
            property: PersonProperty::EmailVerified,
        },
    );
    let of_billing = make("alpha", "billing", MapperKind::FullName);

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let locked = LockedClient {
        scopes: ["openid", "profile", "email", "roles", "offline_access"]
            .map(str::to_owned)
            .to_vec(),
        capabilities: Vec::new(),
    };
    assert_eq!(work.lock_client("portal").await, Ok(Some(locked)));
    assert_eq!(work.lock_client("nobody").await, Ok(None));
    // Written out of the order they are read back in.
    for mapper in [&property, &of_billing, &audience] {
        assert_eq!(work.insert_mapper(mapper).await, Ok(true));
    }
    assert_eq!(
        work.insert_mapper(&Mapper {
            id: mint_id(app).expect("an identifier"),
            ..audience.clone()
        })
        .await,
        Ok(false),
        "a name is taken once per client"
    );
    assert_eq!(
        work.list_mappers("portal").await,
        Ok(vec![audience.clone(), property.clone()]),
        "in the byte order of their names"
    );
    assert_eq!(work.delete_mapper("billing", property.id).await, Ok(false));
    assert_eq!(work.delete_mapper("portal", property.id).await, Ok(true));
    assert_eq!(
        work.list_mappers("portal").await,
        Ok(vec![audience.clone()])
    );

    assert_eq!(
        work.read_person_attributes(ada.id).await,
        Ok(Some(Map::new())),
        "a person starts with no attribute"
    );
    let attributes =
        json!({ "department": ["research"], "given_name": "Ada", "contractor": false });
    let attributes = attributes.as_object().expect("an object");
    assert_eq!(
        work.lock_person_attributes(ada.id).await,
        Ok(Some(Map::new()))
    );
    assert_eq!(
        work.write_person_attributes(ada.id, attributes).await,
        Ok(())
    );
    assert_eq!(
        work.read_person_attributes(ada.id).await,
        Ok(Some(attributes.clone()))
    );
    let nobody = mint_id(app).expect("an identifier");
    assert_eq!(work.read_person_attributes(nobody).await, Ok(None));
    assert_eq!(work.lock_person_attributes(nobody).await, Ok(None));
    work.commit().await.expect("a commit");

    // Measured once, by the rules: the store keeps what they admit.
    let largest = fill_attributes(MAX_DOCUMENT_BYTES);
    assert_eq!(check_attributes(&largest), Ok(()));
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.write_person_attributes(ada.id, &largest).await,
        Ok(()),
        "the largest document the rules admit"
    );
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.read_person_attributes(ada.id).await, Ok(Some(largest)));
    drop(work);

    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(elsewhere.list_mappers("portal").await, Ok(Vec::new()));
    assert_eq!(
        elsewhere.delete_mapper("portal", audience.id).await,
        Ok(false)
    );
    assert_eq!(elsewhere.lock_client("billing").await, Ok(None));
    assert_eq!(elsewhere.read_person_attributes(ada.id).await, Ok(None));
    assert_eq!(elsewhere.lock_person_attributes(ada.id).await, Ok(None));
}

/// Plays the contract of registration through the protocol: the settings
/// of a realm, its initial access tokens, the token of each registration,
/// what a registered client rewrites of itself, and its end. A token is
/// spent once, a registration is replaced or ended only by whoever presents
/// the token kept, and nothing reaches another realm.
///
/// # Panics
///
/// Panics at the first answer that breaks the contract.
#[expect(
    clippy::too_many_lines,
    reason = "one scenario, read from top to bottom"
)]
pub async fn check_registration_contract(app: &App) {
    use serde_json::json;
    use time::Duration;

    use crate::clients::registration::InitialAccessToken;
    use crate::clients::store::ListDirection::{Ascending, Descending};
    use crate::clients::store::{InitialTokenOrder, ListWindow, RegistrationCounts};
    use crate::clients::{AssertionAlgorithm, Client, ClientAuthMethod, ClientStanding, KeptProof};
    use crate::ports::crypto::SignatureAlgorithm;
    use crate::testkit::fixtures::{Application, create_realm, register_application};

    let scope = create_realm(app, "contract-registration").await;
    let other = create_realm(app, "contract-registration-2").await;
    let portal = Application {
        client_id: "portal",
        redirect_uri: "https://app.example.org/cb",
        post_logout_redirect_uri: None,
        public: false,
        requires_consent: true,
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.read_realm_settings().await, Ok(None));
    assert_eq!(work.read_realm_settings_for_update().await, Ok(None));
    work.commit().await.expect("a commit");
    register_application(app, scope, portal).await;
    let now = app.now();

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.read_realm_settings().await, Ok(Some(json!({}))));
    assert_eq!(work.lock_realm_settings().await, Ok(json!({})));
    let opened = json!({ "registration": "open" });
    let by_token = json!({ "registration": "initial_token", "max_redirect_uris": 2 });
    work.write_realm_settings(&opened).await.expect("settings");
    work.write_realm_settings(&by_token)
        .await
        .expect("settings again");
    assert_eq!(work.read_realm_settings().await, Ok(Some(by_token.clone())));
    assert_eq!(
        work.read_realm_settings_for_update().await,
        Ok(Some(by_token.clone()))
    );
    work.commit().await.expect("a commit");

    // Initial access tokens: listed newest first without their digests,
    // spent one use at a time until none is left or they expire, and
    // counted while they have a use left and have not expired.
    let older = InitialAccessToken {
        id: mint_id(app).expect("an identifier"),
        uses_left: 2,
        expires_at: now + Duration::hours(1),
        created_at: now,
        created_by: "operator".to_owned(),
    };
    let newer = InitialAccessToken {
        id: mint_id(app).expect("an identifier"),
        uses_left: 1,
        created_at: now + Duration::seconds(1),
        ..older.clone()
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_initial_access_token(&older, &[4; 32])
        .await
        .expect("a token");
    work.insert_initial_access_token(&newer, &[5; 32])
        .await
        .expect("another token");
    let window = |first, max| ListWindow { first, max };
    let newest_first = InitialTokenOrder::CreatedAt(Descending);
    assert_eq!(
        work.list_initial_access_tokens(window(0, 10), newest_first)
            .await,
        Ok(vec![newer.clone(), older.clone()])
    );
    assert_eq!(
        work.list_initial_access_tokens(window(1, 1), newest_first)
            .await,
        Ok(vec![older.clone()])
    );
    assert_eq!(work.count_live_initial_access_tokens(now).await, Ok(2));
    assert_eq!(
        work.count_live_initial_access_tokens(now + Duration::hours(1))
            .await,
        Ok(0),
        "expired at its instant"
    );
    for _ in 0..2 {
        assert_eq!(
            work.spend_initial_access_token(&[4; 32], now).await,
            Ok(Some(older.id))
        );
    }
    assert_eq!(
        work.spend_initial_access_token(&[4; 32], now).await,
        Ok(None),
        "two uses, and no third"
    );
    assert_eq!(
        work.count_live_initial_access_tokens(now).await,
        Ok(1),
        "a spent token is not live"
    );
    assert_eq!(
        work.spend_initial_access_token(&[5; 32], now + Duration::hours(1))
            .await,
        Ok(None),
        "expired at its instant"
    );
    assert_eq!(
        work.spend_initial_access_token(&[6; 32], now).await,
        Ok(None)
    );
    assert_eq!(
        work.find_live_initial_access_token(&[5; 32], now).await,
        Ok(Some(newer.id)),
        "found, and not spent"
    );
    assert_eq!(
        work.find_live_initial_access_token(&[5; 32], now + Duration::hours(1))
            .await,
        Ok(None),
        "expired at its instant"
    );
    assert_eq!(
        work.find_live_initial_access_token(&[4; 32], now).await,
        Ok(None),
        "no use left"
    );
    assert_eq!(
        work.spend_initial_access_token(&[5; 32], now).await,
        Ok(Some(newer.id)),
        "its use was still there"
    );
    assert_eq!(
        work.list_initial_access_tokens(window(1, 1), newest_first)
            .await
            .map(|listed| listed
                .iter()
                .map(|token| token.uses_left)
                .collect::<Vec<_>>()),
        Ok(vec![0]),
        "a spent token stays until it is removed"
    );
    assert_eq!(
        work.count_initial_access_tokens().await,
        Ok(2),
        "spent tokens are counted, as they are listed"
    );
    assert_eq!(work.delete_initial_access_token(older.id).await, Ok(true));
    assert_eq!(work.delete_initial_access_token(older.id).await, Ok(false));
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let twin = InitialAccessToken {
        id: mint_id(app).expect("an identifier"),
        ..newer.clone()
    };
    assert!(
        work.insert_initial_access_token(&twin, &[5; 32])
            .await
            .is_err(),
        "a digest is kept once in its realm"
    );
    drop(work);

    // Either way by the instant they were made, and tokens made at one
    // instant by identifier, ascending, whichever way the instant runs.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let at_once = InitialAccessToken {
        id: mint_id(app).expect("an identifier"),
        ..newer.clone()
    };
    let earliest = InitialAccessToken {
        id: mint_id(app).expect("an identifier"),
        created_at: now - Duration::hours(1),
        ..newer.clone()
    };
    for (token, digest) in [(&at_once, [20; 32]), (&earliest, [21; 32])] {
        work.insert_initial_access_token(token, &digest)
            .await
            .expect("a token");
    }
    let tied = if newer.id < at_once.id {
        [newer.id, at_once.id]
    } else {
        [at_once.id, newer.id]
    };
    let identified = |listed: Vec<InitialAccessToken>| -> Vec<uuid::Uuid> {
        listed.iter().map(|token| token.id).collect()
    };
    let by_instant = InitialTokenOrder::CreatedAt;
    assert_eq!(
        work.list_initial_access_tokens(window(0, 10), by_instant(Ascending))
            .await
            .map(identified),
        Ok(vec![earliest.id, tied[0], tied[1]])
    );
    assert_eq!(
        work.list_initial_access_tokens(window(0, 10), by_instant(Descending))
            .await
            .map(identified),
        Ok(vec![tied[0], tied[1], earliest.id])
    );
    assert_eq!(
        work.list_initial_access_tokens(window(1, 1), by_instant(Descending))
            .await
            .map(identified),
        Ok(vec![tied[1]])
    );
    assert_eq!(work.count_initial_access_tokens().await, Ok(3));

    // Those a client made that still let another register, the oldest first:
    // `newer` is spent.
    let of_portal = InitialAccessToken {
        id: mint_id(app).expect("an identifier"),
        created_by: "portal".to_owned(),
        ..newer.clone()
    };
    work.insert_initial_access_token(&of_portal, &[22; 32])
        .await
        .expect("a token of another client");
    for (created_by, at, live) in [
        ("operator", now, vec![earliest.id, at_once.id]),
        ("portal", now, vec![of_portal.id]),
        ("operator", now + Duration::hours(1), Vec::new()),
    ] {
        assert_eq!(
            work.list_live_initial_access_tokens_of(created_by, at)
                .await,
            Ok(live)
        );
    }
    work.commit().await.expect("a commit");

    // Two clients that registered themselves, the second two days ago, and
    // their registrations. A client an administrator made, `portal`, is
    // given none.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let kept = work
        .read_client("portal")
        .await
        .expect("a read")
        .expect("portal");
    let registered = Client {
        id: mint_id(app).expect("an identifier"),
        client_id: "registered".to_owned(),
        auth_method: ClientAuthMethod::None,
        self_registered: true,
        ..kept.clone()
    };
    let older = Client {
        id: mint_id(app).expect("an identifier"),
        client_id: "older".to_owned(),
        ..registered.clone()
    };
    let nothing = || KeptProof {
        secret_digest: None,
        sealed_secret: None,
        jwks: None,
    };
    work.insert_client(&registered, &nothing())
        .await
        .expect("a registered client");
    work.insert_client(&older, &nothing())
        .await
        .expect("an older registered client");
    work.insert_client_registration("registered", &[6; 32], now)
        .await
        .expect("a registration");
    work.insert_client_registration("older", &[9; 32], now - Duration::days(2))
        .await
        .expect("an older registration");
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert!(
        work.insert_client_registration("portal", &[12; 32], now)
            .await
            .is_err(),
        "a client an administrator made registered nothing"
    );
    drop(work);
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.matches_registration_token("registered", &[6; 32])
            .await,
        Ok(true)
    );
    assert_eq!(
        work.matches_registration_token("registered", &[7; 32])
            .await,
        Ok(false)
    );
    assert_eq!(
        work.matches_registration_token("nobody", &[6; 32]).await,
        Ok(false)
    );
    assert_eq!(
        work.rotate_registration_token("registered", &[7; 32], &[8; 32])
            .await,
        Ok(false),
        "a token that is not the one kept replaces nothing"
    );
    assert_eq!(
        work.rotate_registration_token("registered", &[6; 32], &[8; 32])
            .await,
        Ok(true)
    );
    assert_eq!(
        work.rotate_registration_token("registered", &[6; 32], &[10; 32])
            .await,
        Ok(false),
        "the token presented once is spent"
    );
    assert_eq!(
        work.count_registrations(now - Duration::days(1)).await,
        Ok(RegistrationCounts {
            registered: 2,
            since: 1
        }),
        "the registrations of the last day"
    );
    assert_eq!(
        work.count_registrations(now)
            .await
            .map(|counts| counts.since),
        Ok(1),
        "one made at the very instant counts"
    );
    for (client_id, standing) in [
        (
            "registered",
            Some(ClientStanding {
                enabled: true,
                self_registered: true,
                subject_type: SubjectType::Public,
            }),
        ),
        (
            "portal",
            Some(ClientStanding {
                enabled: true,
                self_registered: false,
                subject_type: SubjectType::Public,
            }),
        ),
        ("nobody", None),
    ] {
        assert_eq!(
            work.read_client_standing(client_id).await,
            Ok(standing),
            "{client_id}"
        );
    }
    assert_eq!(
        work.read_client_for_share("registered").await,
        Ok(Some(registered.clone()))
    );
    assert_eq!(work.read_client_for_share("nobody").await, Ok(None));
    work.commit().await.expect("a commit");

    // What a registered client rewrites of itself, and nothing else: whether
    // it is enabled is not written, whatever the client says, and a client
    // an administrator made is written by no registration.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let rewritten = Client {
        name: "Renamed".to_owned(),
        scopes: vec!["openid".to_owned()],
        redirect_uris: vec!["https://app.example.org/other".to_owned()],
        post_logout_redirect_uris: vec!["https://app.example.org/bye".to_owned()],
        frontchannel_logout_uri: Some("https://app.example.org/signed-out".to_owned()),
        backchannel_logout_uri: Some("https://rp.saffui.github.io/moved".to_owned()),
        id_token_signed_response_alg: Some(SignatureAlgorithm::Rs256),
        initiate_login_uri: Some("https://app.example.org/start".to_owned()),
        enabled: false,
        requires_consent: false,
        ..registered.clone()
    };
    assert_eq!(
        work.write_client_metadata(&rewritten, None, None).await,
        Ok(true)
    );
    let nobody = Client {
        client_id: "nobody".to_owned(),
        ..rewritten.clone()
    };
    assert_eq!(
        work.write_client_metadata(&nobody, None, None).await,
        Ok(false)
    );
    let not_registered = Client {
        client_id: "portal".to_owned(),
        ..rewritten.clone()
    };
    assert_eq!(
        work.write_client_metadata(&not_registered, None, None)
            .await,
        Ok(false),
        "made by an administrator"
    );
    assert_eq!(
        work.read_client("registered").await,
        Ok(Some(Client {
            enabled: true,
            requires_consent: true,
            ..rewritten.clone()
        }))
    );
    assert_eq!(work.read_client("portal").await, Ok(Some(kept.clone())));
    work.commit().await.expect("a commit");
    let unbound = Client {
        require_pkce: false,
        require_pushed_authorization_requests: false,
        ..registered.clone()
    };
    for (written, keys, why) in [
        (
            &registered,
            Some(json!({ "keys": [] })),
            "a public client holds no keys",
        ),
        (&unbound, None, "nor is let off its verifier"),
    ] {
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        let written = work
            .write_client_metadata(written, keys.as_ref(), None)
            .await;
        assert!(written.is_err(), "{why}");
    }

    // Ended with the token kept, once: the registration stays, without a
    // token, still counted, and its client is written no more.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.end_client_registration("registered", &[6; 32], now)
            .await,
        Ok(false)
    );
    assert_eq!(
        work.end_client_registration("registered", &[8; 32], now)
            .await,
        Ok(true)
    );
    assert_eq!(
        work.end_client_registration("registered", &[8; 32], now)
            .await,
        Ok(false)
    );
    assert_eq!(
        work.matches_registration_token("registered", &[8; 32])
            .await,
        Ok(false)
    );
    assert_eq!(
        work.rotate_registration_token("registered", &[8; 32], &[11; 32])
            .await,
        Ok(false)
    );
    assert_eq!(
        work.write_client_metadata(&rewritten, None, None).await,
        Ok(false),
        "its registration ended"
    );
    assert_eq!(
        work.end_client_registration_as_administrator("registered", now)
            .await,
        Ok(false),
        "ended once"
    );
    assert_eq!(
        work.end_client_registration_as_administrator("older", now)
            .await,
        Ok(true)
    );
    for registered_none in ["portal", "nobody"] {
        assert_eq!(
            work.end_client_registration_as_administrator(registered_none, now)
                .await,
            Ok(false),
            "{registered_none}"
        );
    }
    assert_eq!(
        work.count_registrations(now)
            .await
            .map(|counts| counts.registered),
        Ok(2),
        "ended, both still count"
    );

    // Disabled by one statement.
    assert_eq!(work.disable_client("registered").await, Ok(true));
    assert_eq!(work.disable_client("registered").await, Ok(false));
    assert_eq!(work.disable_client("nobody").await, Ok(false));
    assert_eq!(
        work.read_client("registered")
            .await
            .map(|client| client.map(|client| client.enabled)),
        Ok(Some(false))
    );
    assert_eq!(
        work.read_client_standing("registered").await,
        Ok(Some(ClientStanding {
            enabled: false,
            self_registered: true,
            subject_type: SubjectType::Public,
        }))
    );
    work.commit().await.expect("a commit");

    // Nothing of it reaches another realm.
    let mut work = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(work.read_realm_settings().await, Ok(None));
    assert_eq!(
        work.list_initial_access_tokens(window(0, 10), newest_first)
            .await,
        Ok(Vec::new())
    );
    assert_eq!(work.count_initial_access_tokens().await, Ok(0));
    assert_eq!(work.count_live_initial_access_tokens(now).await, Ok(0));
    assert_eq!(
        work.list_live_initial_access_tokens_of("operator", now)
            .await,
        Ok(Vec::new())
    );
    assert_eq!(
        work.spend_initial_access_token(&[5; 32], now).await,
        Ok(None)
    );
    assert_eq!(
        work.count_registrations(now - Duration::days(7)).await,
        Ok(RegistrationCounts {
            registered: 0,
            since: 0
        })
    );
    assert_eq!(work.read_client_standing("registered").await, Ok(None));
    assert_eq!(
        work.find_live_initial_access_token(&[5; 32], now).await,
        Ok(None)
    );
    assert_eq!(work.disable_client("portal").await, Ok(false));
    assert_eq!(
        work.end_client_registration_as_administrator("portal", now)
            .await,
        Ok(false)
    );
    drop(work);

    // A client of a key rewrites where it publishes and whether its codes
    // are bound, then leaves them out: each is read back as written.
    let publishing = Client {
        id: mint_id(app).expect("an identifier"),
        client_id: "publishing".to_owned(),
        auth_method: ClientAuthMethod::PrivateKeyJwt,
        auth_signing_alg: AssertionAlgorithm::parse("RS256"),
        jwks_uri: Some("https://keys.saffui.github.io/jwks".to_owned()),
        request_uris: vec!["https://requests.saffui.github.io/r".to_owned()],
        request_object_signing_alg: AssertionAlgorithm::parse("RS256"),
        require_pkce: false,
        require_pushed_authorization_requests: false,
        ..registered.clone()
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_client(&publishing, &nothing())
        .await
        .expect("a client of a key");
    work.insert_client_registration("publishing", &[13; 32], now)
        .await
        .expect("a registration");
    work.commit().await.expect("a commit");
    let moved = Client {
        jwks_uri: Some("https://keys.saffui.github.io/moved".to_owned()),
        request_uris: vec!["https://requests.saffui.github.io/moved".to_owned()],
        request_object_signing_alg: AssertionAlgorithm::parse("PS256"),
        require_pkce: true,
        require_pushed_authorization_requests: false,
        ..publishing.clone()
    };
    let left_out = Client {
        jwks_uri: None,
        request_uris: Vec::new(),
        request_object_signing_alg: None,
        require_pkce: false,
        require_pushed_authorization_requests: false,
        ..publishing.clone()
    };
    let keys = json!({ "keys": [{ "kty": "OKP", "crv": "Ed25519", "x": "AA" }] });
    for (written, keys) in [(&moved, None), (&left_out, Some(&keys))] {
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        assert_eq!(
            work.write_client_metadata(written, keys, None).await,
            Ok(true)
        );
        assert_eq!(
            work.read_client("publishing").await,
            Ok(Some(written.clone()))
        );
        work.commit().await.expect("a commit");
    }
}

/// Plays the contract of the end of every grant a client holds: the offline
/// sessions it holds a live token in end, for whoever they are, then each
/// of its families is revoked as one family is, and no other client's.
///
/// # Panics
///
/// Panics at the first answer that breaks the contract.
#[expect(
    clippy::too_many_lines,
    reason = "one scenario, read from top to bottom"
)]
pub async fn check_client_grants_contract(app: &App) {
    use time::Duration;

    use crate::login::session::{AuthenticationMethod, Session, SessionKind, SessionState};
    use crate::testkit::fixtures::{create_person, create_realm};
    use crate::tokens::store::RefreshToken;

    let scope = create_realm(app, "contract-client-grants").await;
    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let bob = create_person(app, scope, "bob", "correct horse battery").await;
    let now = app.now();
    let open = |person: Uuid, kind: SessionKind| Session {
        id: mint_id(app).expect("an identifier"),
        person,
        secret_digest: match kind {
            SessionKind::Browser => vec![7; 32],
            SessionKind::Offline => Vec::new(),
        },
        state: SessionState::Active,
        kind,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: now,
        expires_at: now + Duration::hours(1),
    };
    let ada_browser = open(ada.id, SessionKind::Browser);
    let ada_offline = open(ada.id, SessionKind::Offline);
    let bob_offline = open(bob.id, SessionKind::Offline);
    let mint = |digest: u8, client_id: &str, family: Uuid, session: &Session| RefreshToken {
        token_digest: vec![digest; 32],
        family,
        client_id: client_id.to_owned(),
        person: session.person,
        session: session.id,
        scopes: vec!["openid".to_owned()],
        claims: None,
        issued_at: now + Duration::seconds(i64::from(digest)),
        expires_at: now + Duration::minutes(30),
    };
    let (ada_family, ada_offline_family, bob_family, kept_family) = (
        mint_id(app).expect("an identifier"),
        mint_id(app).expect("an identifier"),
        mint_id(app).expect("an identifier"),
        mint_id(app).expect("an identifier"),
    );
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_session(&ada_browser).await.expect("a session");
    work.insert_session(&ada_offline).await.expect("a session");
    work.insert_session(&bob_offline).await.expect("a session");
    for token in [
        mint(1, "registered", ada_family, &ada_browser),
        mint(2, "registered", ada_family, &ada_browser),
        mint(3, "registered", bob_family, &bob_offline),
        mint(4, "webapp", kept_family, &ada_browser),
        mint(5, "registered", ada_offline_family, &ada_offline),
    ] {
        work.insert_refresh_token(&token).await.expect("a token");
    }
    let refused = mint(6, "registered", Uuid::from_u128(6), &ada_browser);
    let late = write_late_token(work.as_mut(), refused, now).await;
    work.commit().await.expect("a commit");

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let revoked = work
        .revoke_every_refresh_family_of_client("registered", now, 1)
        .await
        .expect("a revocation");
    assert_eq!(revoked.families, 3, "of each person");
    assert_eq!(revoked.tokens, 4);
    assert_eq!(
        revoked.named.len(),
        1,
        "named up to the bound, counted past it"
    );
    assert_eq!(revoked.offline_sessions, 2, "counted past the bound");
    assert_eq!(
        revoked.named_offline_sessions,
        [ada_offline.id.min(bob_offline.id)],
        "the first by identifier, named up to the bound"
    );
    for (digest, revoked) in [(1, true), (2, true), (3, true), (4, false), (5, true)] {
        let read = work
            .read_refresh_token(&[digest; 32])
            .await
            .expect("a read")
            .expect("the token");
        assert_eq!(read.revoked_at.is_some(), revoked, "token {digest}");
    }
    check_that_a_late_token_is_left(work.as_mut(), &late, now).await;
    let again = work
        .revoke_every_refresh_family_of_client("registered", now, 1)
        .await
        .expect("a revocation");
    assert_eq!(
        (again.families, again.tokens, again.offline_sessions),
        (0, 0, 0),
        "nothing is ended twice"
    );
    let state_of = async |work: &mut Box<dyn crate::ports::storage::UnitOfWork>, id| {
        work.read_session(id)
            .await
            .map(|read| read.map(|read| read.session.state))
    };
    assert_eq!(
        state_of(&mut work, bob_offline.id).await,
        Ok(Some(SessionState::Ended)),
        "an offline session it held ends"
    );
    assert_eq!(
        state_of(&mut work, ada_browser.id).await,
        Ok(Some(SessionState::Active)),
        "a browser session stands"
    );
}
