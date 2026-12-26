//! What a page of an audit chain holds, whatever store it is read from.

use serde_json::json;

use crate::app::App;
use crate::audit::EventKind;
use crate::audit::append::record_event;
use crate::audit::store::ChainedEvent;
use crate::chronicle::page::{EventPage, PageBounds, read_event_page};
use crate::error::{ErrorCode, Failure};
use crate::tenancy::RealmScope;
use crate::testkit::fixtures::create_realm;

/// A page bounded in number alone.
fn count_to(most: u32, first: u32) -> PageBounds {
    PageBounds {
        most,
        most_bytes: usize::MAX,
        first,
    }
}

/// A page bounded in bytes alone.
fn weigh_to(most_bytes: usize) -> PageBounds {
    PageBounds {
        most: 500,
        most_bytes,
        first: 1,
    }
}

async fn read_page(
    app: &App,
    scope: RealmScope,
    after: i64,
    bounds: PageBounds,
) -> Result<EventPage, Failure> {
    let mut work = app.storage.begin_snapshot(scope).await.expect("a snapshot");
    read_event_page(work.as_mut(), after, bounds).await
}

/// Reads a chain by pages of every bound, and returns the realm it is of.
///
/// # Panics
///
/// Panics at the first answer that breaks the contract.
pub async fn check_event_pages_contract(app: &App) -> RealmScope {
    let scope = create_realm(app, "contract-pages").await;
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for filler in [10, 20, 5_000, 30, 40, 50, 60] {
        let payload = json!({ "filler": "x".repeat(filler) });
        record_event(app, work.as_mut(), EventKind::RealmCreated, payload)
            .await
            .expect("an event");
    }
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let whole = work.read_audit_events(0, 500).await.expect("the chain");
    // The realm and its two keys, then the seven above.
    assert_eq!(whole.len(), 10);
    drop(work);

    // Each page starts where the one before ended, whatever its reads ask for.
    for (most, first) in [(1, 1), (3, 1), (3, 2), (4, 8), (10, 1), (500, 1)] {
        let mut walked: Vec<ChainedEvent> = Vec::new();
        // At worst an event a page, then an empty one: a page that does not go
        // forward fails the walk rather than holding it.
        for _ in 0..=whole.len() {
            let after = walked.last().map_or(0, |event| event.seq);
            let page = read_page(app, scope, after, count_to(most, first)).await;
            let page = page.expect("a page");
            assert!(u32::try_from(page.events.len()).is_ok_and(|held| held <= most));
            walked.extend(page.events);
            if !page.more {
                break;
            }
        }
        assert_eq!(walked, whole, "{most} at most, {first} at first");
    }
    for after in [10, 11, i64::MAX] {
        let page = read_page(app, scope, after, count_to(3, 1)).await;
        let nothing = EventPage {
            events: Vec::new(),
            more: false,
        };
        assert_eq!(page, Ok(nothing), "nothing follows {after}");
    }

    let two = whole[0].envelope.len() + whole[1].envelope.len();
    for (after, bounds, held) in [
        (0, weigh_to(two), &whole[..2]),
        (0, weigh_to(two - 1), &whole[..1]),
        // The large one is left to the next page, which it is alone in.
        (3, weigh_to(2_000), &whole[3..5]),
        (5, weigh_to(2_000), &whole[5..6]),
        // One at least, whatever is asked.
        (0, weigh_to(0), &whole[..1]),
        (0, count_to(0, 0), &whole[..1]),
    ] {
        let page = read_page(app, scope, after, bounds).await.expect("a page");
        assert_eq!(page.events, held, "after {after}, {bounds:?}");
        assert!(page.more, "a bound ended it: after {after}, {bounds:?}");
    }
    scope
}

/// Reads the chain of `scope` once a hand in its store made the envelope at
/// `rank` something else than text: refused, and never shown as another.
///
/// # Panics
///
/// Panics at the first answer that breaks the contract.
pub async fn check_that_an_envelope_that_is_not_text_is_refused(
    app: &App,
    scope: RealmScope,
    rank: i64,
) {
    for after in [0, rank - 1] {
        let refused = read_page(app, scope, after, count_to(500, 8)).await;
        let failure = refused.expect_err("an envelope that is not text");
        assert_eq!(failure.code, ErrorCode::AuditChainBroken);
        let (told, realm) = (failure.detail.unwrap_or_default(), scope.realm().as_uuid());
        assert!(told.contains(&realm.to_string()), "{told}");
    }
    let past = read_page(app, scope, rank, count_to(1, 1)).await;
    assert_eq!(past.expect("a page").events[0].seq, rank + 1);
}
