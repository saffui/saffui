//! The events of the chain, by pages bounded in number and in bytes.

use super::refuse_broken_chain;
use crate::app::App;
use crate::audit::store::ChainedEvent;
use crate::clients::store::ListWindow;
use crate::error::{ErrorCode, Failure};
use crate::ports::storage::UnitOfWork;
use crate::tenancy::RealmScope;

/// Events asked of the database at once, at most. A page is cut after its
/// events were read, so one read may bring more bytes than a page holds.
const MOST_AT_ONCE: u32 = 32;

/// Envelopes the administration plane answers at once, in bytes, and the
/// events of its first read: eight of the largest schemas fill a page.
const MOST_BYTES_ANSWERED: usize = 1024 * 1024;
const FIRST_READ: u32 = 8;

/// How much of the chain one page holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageBounds {
    pub most: u32,
    pub most_bytes: usize,
    /// Events of the first read. Each read after it asks for twice as many,
    /// 32 at most.
    pub first: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventPage {
    pub events: Vec<ChainedEvent>,
    /// Whether a bound ended the page, and not the end of the chain.
    pub more: bool,
}

/// The events after `after`, by rank: `most` of them and `most_bytes` of
/// envelopes at most, one event at least when one is left.
///
/// # Errors
///
/// Returns [`ErrorCode::AuditChainBroken`] for an envelope that is not text:
/// saffui writes none, and it is never shown as another. Returns the storage
/// failure.
pub async fn read_event_page(
    work: &mut dyn UnitOfWork,
    after: i64,
    bounds: PageBounds,
) -> Result<EventPage, Failure> {
    let mut events: Vec<ChainedEvent> = Vec::new();
    let (mut after, mut bytes) = (after, 0);
    let mut left = bounds.most.max(1);
    let mut at_once = bounds.first.clamp(1, MOST_AT_ONCE);
    while left > 0 {
        let asked = at_once.min(left);
        let left_when_full = left - asked;
        for event in work.read_audit_events(after, asked).await? {
            bytes += event.envelope.len();
            if !events.is_empty() && bytes > bounds.most_bytes {
                return Ok(EventPage { events, more: true });
            }
            if std::str::from_utf8(&event.envelope).is_err() {
                let found = format!("the event at {} is not text", event.seq);
                return Err(refuse_broken_chain(work.scope(), &found));
            }
            after = event.seq;
            left -= 1;
            events.push(event);
        }
        // Fewer than asked: the chain ends there.
        if left > left_when_full {
            return Ok(EventPage {
                events,
                more: false,
            });
        }
        at_once = (at_once * 2).min(MOST_AT_ONCE);
    }
    Ok(EventPage { events, more: true })
}

/// The events of the chain of `scope` after the rank `after`, from the first
/// when it is left out: `max` of them at most, bounded as a list is, but
/// never under one. An empty answer says that nothing follows that rank.
///
/// # Errors
///
/// Returns [`ErrorCode::RequestInvalid`] for a rank under zero, or as
/// [`read_event_page`].
pub async fn list_events(
    app: &App,
    scope: RealmScope,
    after: Option<i64>,
    max: Option<u32>,
) -> Result<Vec<ChainedEvent>, Failure> {
    let after = after.unwrap_or(0);
    if after < 0 {
        return Err(Failure::new(ErrorCode::RequestInvalid));
    }
    let bounds = PageBounds {
        most: max
            .unwrap_or(ListWindow::DEFAULT_MAX)
            .min(ListWindow::MAX_CEILING),
        most_bytes: MOST_BYTES_ANSWERED,
        first: FIRST_READ,
    };
    let mut work = app.storage.begin_snapshot(scope).await?;
    let page = read_event_page(work.as_mut(), after, bounds).await?;
    // No connection waits for the answer to be written.
    work.abandon().await;
    Ok(page.events)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::list_events;
    use crate::audit::EventKind;
    use crate::audit::append::record_event;
    use crate::error::ErrorCode;
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::create_realm;
    use crate::testkit::memory::MemoryStorage;

    #[test]
    fn a_page_is_read_a_few_events_at_first_and_32_at_once_at_most() {
        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
        for _ in 0..500 {
            let recorded = record_event(&app, work.as_mut(), EventKind::RealmCreated, json!({}));
            complete(recorded).expect("an event");
        }
        complete(work.commit()).expect("a commit");

        for (max, asked) in [
            (100, vec![8, 16, 32, 32, 12]),
            (500, [&[8, 16][..], &[32; 14], &[28]].concat()),
        ] {
            let before = storage.list_event_reads().len();
            let page = complete(list_events(&app, scope, None, Some(max)));
            assert_eq!(page.expect("a page").len(), max as usize);
            assert_eq!(storage.list_event_reads()[before..], asked);
        }
    }

    #[test]
    fn the_plane_answers_a_mebibyte_of_the_chain_at_most_and_none_from_under_its_first_rank() {
        let (app, _storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
        for _ in 0..12 {
            let payload = json!({ "source": "x".repeat(128 * 1024) });
            let kind = EventKind::RelationSchemaWritten;
            complete(record_event(&app, work.as_mut(), kind, payload)).expect("an event");
        }
        complete(work.commit()).expect("a commit");

        let page = complete(list_events(&app, scope, Some(3), Some(500))).expect("a page");
        let ranks: Vec<i64> = page.iter().map(|event| event.seq).collect();
        assert_eq!(ranks, [4, 5, 6, 7, 8, 9, 10], "eight would hold more");

        let refused = complete(list_events(&app, scope, Some(-1), None));
        assert_eq!(
            refused.map_err(|failure| failure.code),
            Err(ErrorCode::RequestInvalid)
        );
    }
}
