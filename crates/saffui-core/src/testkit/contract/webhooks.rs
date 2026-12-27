use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::outbox::Passage;
use crate::app::App;
use crate::events::webhooks::{DeliveryState, ListedWebhook, MOST_WEBHOOKS, NewWebhook, Webhook};
use crate::ids::mint_id;
use crate::ports::storage::StorageError;
use crate::tenancy::RealmScope;
use crate::testkit::fixtures::create_realm;

/// A webhook of `host`, as it is written.
fn describe(app: &App, host: &'static str) -> NewWebhook<'static> {
    NewWebhook {
        id: mint_id(app).expect("an identifier"),
        host,
        sealed_target: b"sealed",
        kinds: &["person.created", "realm.created"],
        audience: None,
        created_by: "operator",
    }
}

/// What a list reads of a webhook that was written.
fn show(webhook: &NewWebhook<'_>, created_at: OffsetDateTime) -> Webhook {
    Webhook {
        id: webhook.id,
        host: webhook.host.to_owned(),
        kinds: webhook.kinds.iter().map(|&kind| kind.to_owned()).collect(),
        audience: webhook.audience.map(str::to_owned),
        created_by: webhook.created_by.to_owned(),
        created_at,
        delivery: DeliveryState::default(),
        progress: None,
    }
}

/// The webhooks of a list, their progress apart.
fn read_webhooks(listed: Vec<ListedWebhook>) -> Vec<Webhook> {
    listed.into_iter().map(|listed| listed.webhook).collect()
}

/// Writes webhooks in one unit of work, and returns what a list reads of them.
async fn write(app: &App, scope: RealmScope, webhooks: &[&NewWebhook<'_>]) -> Vec<Webhook> {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let mut written = Vec::new();
    for webhook in webhooks {
        let created_at = work.insert_webhook(webhook).await.expect("a write");
        written.push(show(webhook, created_at.expect("a place")));
        work.start_webhook_delivery(webhook.id)
            .await
            .expect("a delivery");
    }
    work.commit().await.expect("a commit");
    written
}

async fn list(app: &App, scope: RealmScope) -> Vec<Webhook> {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    read_webhooks(work.list_webhooks().await.expect("a list"))
}

async fn count(app: &App, scope: RealmScope) -> u64 {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.count_webhooks().await.expect("a count")
}

async fn read_host(app: &App, scope: RealmScope, webhook: Uuid) -> Option<String> {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.read_webhook_host(webhook).await.expect("a read")
}

async fn delete(
    app: &App,
    scope: RealmScope,
    webhook: Uuid,
) -> Result<Option<String>, StorageError> {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let deleted = work.delete_webhook(webhook).await;
    if deleted.is_ok() {
        work.commit().await.expect("a commit");
    }
    deleted
}

/// What every storage must answer of the webhooks of a realm. No realm holds
/// one yet, and `passage` moves what the storage wrote back in time.
///
/// # Panics
///
/// Panics at the first answer the contract does not allow.
pub async fn check_webhooks_contract(app: &App, passage: &dyn Passage) {
    check_that_a_webhook_is_there_once_committed(app).await;
    check_that_a_list_runs_the_oldest_first(app, passage).await;
    check_that_a_realm_has_twenty_places(app).await;
    check_that_a_webhook_stays_in_its_realm(app).await;
    check_that_a_row_is_kept_to_its_bounds(app).await;
    check_that_a_row_past_its_bounds_is_refused(app).await;
    check_that_a_host_is_written_as_one(app).await;
    check_that_an_audience_is_printable_and_bounded(app).await;
}

async fn check_that_a_webhook_is_there_once_committed(app: &App) {
    let scope = create_realm(app, "contract-webhooks").await;
    let webhook = describe(app, "hooks.saffui.github.io");
    {
        let mut abandoned = app.storage.begin(scope).await.expect("a unit of work");
        abandoned.insert_webhook(&webhook).await.expect("a webhook");
        assert_eq!(abandoned.count_webhooks().await, Ok(1), "its own write");
    }
    assert_eq!(
        count(app, scope).await,
        0,
        "what was abandoned is not there"
    );

    let written = write(app, scope, &[&webhook]).await;

    assert_eq!(count(app, scope).await, 1);
    assert_eq!(list(app, scope).await, written);
    let mut snapshot = app.storage.begin_snapshot(scope).await.expect("a snapshot");
    let listed = snapshot.list_webhooks().await.map(read_webhooks);
    assert_eq!(listed, Ok(written));
    assert_eq!(snapshot.count_webhooks().await, Ok(1));
    let host = snapshot.read_webhook_host(webhook.id).await;
    assert_eq!(host, Ok(Some("hooks.saffui.github.io".to_owned())));
    assert!(snapshot.delete_webhook(webhook.id).await.is_err());
    let mut snapshot = app.storage.begin_snapshot(scope).await.expect("a snapshot");
    let other = describe(app, "other.saffui.github.io");
    assert!(snapshot.insert_webhook(&other).await.is_err());
    drop(snapshot);

    assert_eq!(
        delete(app, scope, webhook.id).await,
        Ok(Some("hooks.saffui.github.io".to_owned()))
    );
    assert_eq!(read_host(app, scope, webhook.id).await, None);
    assert_eq!(delete(app, scope, webhook.id).await, Ok(None), "once");
    assert_eq!(delete(app, scope, Uuid::nil()).await, Ok(None));
    assert_eq!(count(app, scope).await, 0);
}

async fn check_that_a_list_runs_the_oldest_first(app: &App, passage: &dyn Passage) {
    let scope = create_realm(app, "contract-webhooks-lists").await;
    // Two written at one instant, then two later: each after one of a higher
    // identifier, against the order of a tie.
    let mut ids = [(); 4].map(|()| mint_id(app).expect("an identifier"));
    ids.sort_unstable_by_key(|id| std::cmp::Reverse(*id));
    let [first, second, third, last] = ids.map(|id| NewWebhook {
        id,
        ..describe(app, "hooks.saffui.github.io")
    });
    write(app, scope, &[&first, &second]).await;
    passage.let_pass(Duration::SECOND).await;
    write(app, scope, &[&third, &last]).await;

    let listed = list(app, scope).await;

    let listed: Vec<Uuid> = listed.iter().map(|webhook| webhook.id).collect();
    assert_eq!(
        listed,
        [second.id, first.id, last.id, third.id],
        "rows of one instant run by their identifier"
    );
    assert_eq!(count(app, scope).await, 4);
}

async fn check_that_a_realm_has_twenty_places(app: &App) {
    let scope = create_realm(app, "contract-webhooks-places").await;
    let other = create_realm(app, "contract-webhooks-elsewhere").await;
    let blank = || describe(app, "hooks.saffui.github.io");
    let mut written = Vec::new();
    for _ in 0..MOST_WEBHOOKS {
        let webhook = blank();
        write(app, scope, &[&webhook]).await;
        written.push(webhook.id);
    }

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.insert_webhook(&blank()).await, Ok(None));
    assert_eq!(work.count_webhooks().await, Ok(MOST_WEBHOOKS));
    work.commit().await.expect("a unit that goes on");
    assert_eq!(count(app, scope).await, MOST_WEBHOOKS);
    write(app, other, &[&blank()]).await;

    // One that goes gives its place, to one alone.
    let closed = delete(app, scope, written[6]).await;
    assert_eq!(closed, Ok(Some("hooks.saffui.github.io".to_owned())));
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let webhook = blank();
    let given = work.insert_webhook(&webhook).await;
    assert!(matches!(given, Ok(Some(_))), "{given:?}");
    assert_eq!(work.insert_webhook(&blank()).await, Ok(None));
    work.start_webhook_delivery(webhook.id)
        .await
        .expect("a delivery");
    work.commit().await.expect("a commit");
    assert_eq!(count(app, scope).await, MOST_WEBHOOKS);
}

async fn check_that_a_webhook_stays_in_its_realm(app: &App) {
    let scope = create_realm(app, "contract-webhooks-one").await;
    let other = create_realm(app, "contract-webhooks-two").await;
    let webhook = describe(app, "hooks.saffui.github.io");
    let written = write(app, scope, &[&webhook]).await;

    assert_eq!(count(app, other).await, 0);
    assert_eq!(list(app, other).await, Vec::new());
    assert_eq!(read_host(app, other, webhook.id).await, None);
    assert_eq!(delete(app, other, webhook.id).await, Ok(None));
    assert_eq!(list(app, scope).await, written, "it is there as it was");
    // An identifier is one of its realm.
    let mut twin = describe(app, "twin.saffui.github.io");
    twin.id = webhook.id;
    write(app, other, &[&twin]).await;
    let host = read_host(app, scope, webhook.id).await;
    assert_eq!(host.as_deref(), Some("hooks.saffui.github.io"));
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert!(
        work.insert_webhook(&twin).await.is_err(),
        "once in its realm"
    );
    drop(work);
    assert_eq!(
        delete(app, scope, webhook.id).await,
        Ok(Some("hooks.saffui.github.io".to_owned()))
    );
    assert_eq!(count(app, other).await, 1, "the other is there still");
}

/// 128 kinds of 64 bytes are the 8 192 a row holds: this one is of 65, whose
/// first 64 are 63 characters.
const LONG_KIND: &str = "kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk\u{e9}k";

async fn check_that_a_row_is_kept_to_its_bounds(app: &App) {
    let scope = create_realm(app, "contract-webhooks-kept").await;
    let blank = || describe(app, "hooks.saffui.github.io");
    let (host, sealed, name) = ("h".repeat(270), vec![7; 4096], "c".repeat(64));
    let audience = "!~".repeat(256);
    let (one_long, every_byte) = ([LONG_KIND], vec![&LONG_KIND[..64]; 128]);
    let kept = [
        NewWebhook {
            host: &host,
            sealed_target: &sealed,
            kinds: &every_byte,
            audience: Some(&audience),
            created_by: &name,
            ..blank()
        },
        NewWebhook {
            kinds: &one_long,
            audience: Some("a"),
            ..blank()
        },
        NewWebhook {
            host: "[2a00:1450::1]:65535",
            ..blank()
        },
        NewWebhook {
            host: "az-09.saffui.github.io",
            ..blank()
        },
        NewWebhook {
            host: "h",
            sealed_target: &[],
            kinds: &["k"],
            created_by: "c",
            ..blank()
        },
    ];

    let written = write(app, scope, &kept.each_ref()).await;

    assert_eq!(written.len(), 5);
    let mut listed = list(app, scope).await;
    listed.sort_by_key(|webhook| webhook.id);
    let mut expected = written;
    expected.sort_by_key(|webhook| webhook.id);
    assert_eq!(listed, expected, "read back as it was written");
}

async fn refuse(app: &App, scope: RealmScope, webhook: &NewWebhook<'_>, rule: &str) {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let refused = work.insert_webhook(webhook).await;
    assert_eq!(refused, Err(StorageError::Failed), "{rule}");
    assert!(work.commit().await.is_err(), "{rule}: the unit is over");
}

/// Whoever reads a host shows it: it holds what a name, an address and a port
/// are written with, and nothing that ends a line or changes how one is read.
async fn check_that_a_host_is_written_as_one(app: &App) {
    let scope = create_realm(app, "contract-webhooks-hosts").await;
    let long = "h".repeat(271);
    for host in [
        "",
        &long,
        "Hooks",
        "h h",
        "h_1",
        "h/in",
        "ada@h",
        "h%41",
        "h\\",
        "h\n",
        "\nh",
        "h\r\nforged",
        "\u{1b}[31m",
        "caf\u{e9}",
        "h\u{202e}",
    ] {
        let webhook = NewWebhook {
            host,
            ..describe(app, "")
        };
        refuse(app, scope, &webhook, host).await;
    }
    assert_eq!(count(app, scope).await, 0);
}

/// An audience is one text that a token names, whole: nothing of it is escaped
/// or trimmed.
async fn check_that_an_audience_is_printable_and_bounded(app: &App) {
    let scope = create_realm(app, "contract-webhooks-audiences").await;
    let long = "a".repeat(513);
    for audience in ["", &long, " ", "a b", "a\n", "\ta", "caf\u{e9}", "a\u{7f}"] {
        let webhook = NewWebhook {
            audience: Some(audience),
            ..describe(app, "hooks.saffui.github.io")
        };
        refuse(app, scope, &webhook, audience).await;
    }
    assert_eq!(count(app, scope).await, 0);
}

async fn check_that_a_row_past_its_bounds_is_refused(app: &App) {
    let scope = create_realm(app, "contract-webhooks-refused").await;
    let blank = || describe(app, "hooks.saffui.github.io");
    let (sealed, name) = (vec![7; 4097], "c".repeat(65));
    let kinds = vec!["a.b"; 129];
    let mut a_byte_more = vec![&LONG_KIND[..64]; 127];
    a_byte_more.push(LONG_KIND);
    for (rule, webhook) in [
        (
            "a long target",
            NewWebhook {
                sealed_target: &sealed,
                ..blank()
            },
        ),
        (
            "no kind",
            NewWebhook {
                kinds: &[],
                ..blank()
            },
        ),
        (
            "many kinds",
            NewWebhook {
                kinds: &kinds,
                ..blank()
            },
        ),
        (
            "an empty kind",
            NewWebhook {
                kinds: &["a.b", ""],
                ..blank()
            },
        ),
        (
            "a byte of kinds too many",
            NewWebhook {
                kinds: &a_byte_more,
                ..blank()
            },
        ),
        (
            "nobody",
            NewWebhook {
                created_by: "",
                ..blank()
            },
        ),
        (
            "a long name",
            NewWebhook {
                created_by: &name,
                ..blank()
            },
        ),
        (
            "no name of a client",
            NewWebhook {
                created_by: "a b",
                ..blank()
            },
        ),
    ] {
        refuse(app, scope, &webhook, rule).await;
    }
    assert_eq!(count(app, scope).await, 0);
}
