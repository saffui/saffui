//! How quickly the clients an administrator made answered their last notice,
//! on a node. One sender of the node takes only the notices of those clients,
//! those that answered in time first, then those it never heard: the notices
//! of clients that do not answer keep the other senders, and never that one
//! for longer than a call each. A client that registered itself is never
//! kept here: it would only have to answer by turns to hold that sender.
//!
//! It is the memory of one node, and no promise: a client is quick on a node
//! once a call of it was answered within [`SLOW_CALL`], until one is not.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use uuid::Uuid;

use super::NoticeClient;

/// A client is slow on a node once a call of it took that long, or was not
/// answered, until one is answered sooner.
pub const SLOW_CALL: Duration = Duration::from_secs(1);

/// The most clients a node keeps the pace of: past it, the realm that holds
/// the most forgets the one it heard of longest ago. The clients of one realm
/// push those of another out only once it holds as many: a forgotten client
/// is called again as one never heard, once. A claim of the quick lane names
/// those that are quick, or all of them.
const MOST_KEPT: usize = 1_000;

/// The pace of each client a node posted to, the latest heard of last.
#[derive(Default)]
pub struct NoticePaces(Mutex<Kept>);

#[derive(Default)]
struct Kept {
    /// Whether it is quick, and when it was heard of, by a count of calls.
    clients: HashMap<NoticeClient, (bool, u64)>,
    heard: u64,
}

impl NoticePaces {
    /// Says how long a call of a client took, and whether it was answered.
    pub fn record_call(&self, client: NoticeClient, answered: bool, took: Duration) {
        let quick = answered && took < SLOW_CALL;
        let mut kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        kept.heard += 1;
        let heard = kept.heard;
        if kept.clients.len() >= MOST_KEPT && !kept.clients.contains_key(&client) {
            let mut held: HashMap<Uuid, usize> = HashMap::new();
            for known in kept.clients.keys() {
                *held.entry(known.realm).or_default() += 1;
            }
            let fullest = held
                .into_iter()
                .max_by_key(|(realm, count)| (*count, *realm))
                .map(|(realm, _)| realm);
            let oldest = kept
                .clients
                .iter()
                .filter(|(known, _)| Some(known.realm) == fullest)
                .min_by_key(|(_, (_, heard))| *heard)
                .map(|(oldest, _)| oldest.clone());
            if let Some(oldest) = oldest {
                kept.clients.remove(&oldest);
            }
        }
        kept.clients.insert(client, (quick, heard));
    }

    /// Every client kept, quick or not.
    #[must_use]
    pub fn list_known(&self) -> Vec<NoticeClient> {
        let kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        kept.clients.keys().cloned().collect()
    }

    /// The clients whose last call was answered in time.
    #[must_use]
    pub fn list_quick(&self) -> Vec<NoticeClient> {
        let kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let quick = kept.clients.iter().filter(|(_, (quick, _))| *quick);
        quick.map(|(client, _)| client.clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use uuid::Uuid;

    use super::NoticePaces;
    use crate::events::backchannel::NoticeClient;

    fn client(number: u128) -> NoticeClient {
        NoticeClient {
            realm: Uuid::from_u128(1),
            client_id: format!("client-{number}"),
        }
    }

    #[test]
    fn a_client_is_quick_once_a_call_was_answered_within_a_second_and_until_one_is_not() {
        let paces = NoticePaces::default();
        assert!(paces.list_quick().is_empty(), "nothing is known of it");
        for (millis, answered, quick) in [
            (999, true, true),
            (1_000, true, false),
            (10, true, true),
            (10, false, false),
            (10, true, true),
            (4_000, false, false),
        ] {
            paces.record_call(client(1), answered, Duration::from_millis(millis));
            assert_eq!(
                paces.list_quick() == [client(1)],
                quick,
                "{millis} {answered}"
            );
        }
    }

    #[test]
    fn a_node_keeps_the_pace_of_a_thousand_clients_and_forgets_the_one_heard_of_longest_ago() {
        let paces = NoticePaces::default();
        let quick = Duration::from_millis(10);
        // A thousand, as written: the bound is not read from the code.
        for number in 0..1_000 {
            paces.record_call(client(number), true, quick);
        }
        paces.record_call(client(0), true, quick);
        assert_eq!(paces.list_quick().len(), 1_000);

        paces.record_call(client(1_000), true, quick);

        let kept = paces.list_quick();
        assert_eq!(kept.len(), 1_000);
        assert!(kept.contains(&client(0)), "heard of again");
        assert!(!kept.contains(&client(1)), "heard of longest ago");
        assert!(kept.contains(&client(1_000)));
    }

    #[test]
    fn a_thousand_clients_of_a_realm_heard_since_leave_a_quick_client_of_another_realm_quick() {
        let paces = NoticePaces::default();
        let quick = Duration::from_millis(10);
        let other = NoticeClient {
            realm: Uuid::from_u128(2),
            client_id: "partner".to_owned(),
        };
        paces.record_call(other.clone(), true, quick);

        for number in 0..1_000 {
            paces.record_call(client(number), true, quick);
        }

        assert!(paces.list_quick().contains(&other));
    }
}
