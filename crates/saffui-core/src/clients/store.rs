use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use super::registration::InitialAccessToken;
use super::{Client, ClientAuthMethod, ClientStanding, KeptProof};
use crate::authz::capability::Capability;
use crate::oidc::session_management::SessionClient;
use crate::ports::storage::StorageError;

/// A window on a list: where it starts and how many rows it holds at most.
/// A window read from a request comes from [`ListWindow::bound`] alone, which
/// holds the ceilings; a reader of the core bounds its own by `bound_by_core`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListWindow {
    pub first: u32,
    pub max: u32,
}

impl ListWindow {
    pub const DEFAULT_MAX: u32 = 100;
    pub const MAX_CEILING: u32 = 500;
    pub const FIRST_CEILING: u32 = 100_000;

    /// Bounds what a caller asked for. A page larger than the ceiling is
    /// lowered to it, as the window answered says. An offset past its
    /// ceiling has no answer: `None`.
    #[must_use]
    pub fn bound(first: Option<u32>, max: Option<u32>) -> Option<Self> {
        let first = first.unwrap_or(0);
        if first > Self::FIRST_CEILING {
            return None;
        }
        Some(Self {
            first,
            max: max.unwrap_or(Self::DEFAULT_MAX).min(Self::MAX_CEILING),
        })
    }

    /// The first `max` rows of a list, as a reader of the core bounds them
    /// itself, past the ceiling of a page if it must: never for a request.
    #[must_use]
    pub(crate) const fn bound_by_core(max: u32) -> Self {
        Self { first: 0, max }
    }

    /// Whether the window holds no row: a page of it is read by no statement.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.max == 0
    }
}

/// Which way a list runs. Rows that tie on what it runs by are ordered by
/// their identifier, ascending, whichever way it runs: the order is total,
/// so a window neither repeats a row nor skips one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListDirection {
    Ascending,
    Descending,
}

/// How a list of clients runs: unasked, by identifier, ascending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientOrder {
    ClientId(ListDirection),
}

impl Default for ClientOrder {
    fn default() -> Self {
        Self::ClientId(ListDirection::Ascending)
    }
}

/// How a list of initial access tokens runs: unasked, the newest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitialTokenOrder {
    CreatedAt(ListDirection),
}

impl Default for InitialTokenOrder {
    fn default() -> Self {
        Self::CreatedAt(ListDirection::Descending)
    }
}

#[async_trait]
pub trait ClientStore {
    /// Fails with `Taken("client identifier")` when the realm has a client
    /// of that identifier already, and fails for a proof that does not fit
    /// the method of the client, as the table refuses it.
    async fn insert_client(
        &mut self,
        client: &Client,
        proof: &KeptProof,
    ) -> Result<(), StorageError>;

    /// A client, without what proves it.
    async fn read_client(&mut self, client_id: &str) -> Result<Option<Client>, StorageError>;

    /// As `read_client`, by one statement, and the row stays taken until the
    /// commit: another writer of the client waits, then reads what was kept.
    async fn read_client_for_update(
        &mut self,
        client_id: &str,
    ) -> Result<Option<Client>, StorageError>;

    /// As `read_client_for_update`, the whole wait for the row within
    /// `bound`, whether one holds it or many share it one after the other.
    async fn read_client_for_update_within(
        &mut self,
        client_id: &str,
        bound: Duration,
    ) -> Result<Option<Client>, StorageError>;

    /// As `read_client`, and the row stays shared until the commit: a
    /// writer of the client waits, and one that writes it meanwhile is
    /// waited for, then read as it wrote it.
    async fn read_client_for_share(
        &mut self,
        client_id: &str,
    ) -> Result<Option<Client>, StorageError>;

    /// Whether a client is enabled and whether it registered itself, and
    /// nothing else of it.
    async fn read_client_standing(
        &mut self,
        client_id: &str,
    ) -> Result<Option<ClientStanding>, StorageError>;

    /// A client and what proves it, read by one statement: to identify it,
    /// and for nothing else.
    async fn read_client_with_proof(
        &mut self,
        client_id: &str,
    ) -> Result<Option<(Client, KeptProof)>, StorageError>;

    /// The clients of the realm in the order asked for, within the window.
    async fn list_clients(
        &mut self,
        window: ListWindow,
        order: ClientOrder,
    ) -> Result<Vec<Client>, StorageError>;

    /// How many clients the realm has. Asked for, never computed by default.
    async fn count_clients(&mut self) -> Result<u64, StorageError>;
    /// Counts at most `limit` rows of the scoped realm.
    async fn count_clients_at_most(&mut self, limit: u32) -> Result<u64, StorageError>;

    /// At most `most` clients of the realm the session frame answers for,
    /// disabled ones among them, in the order of their identifiers.
    async fn read_session_clients(&mut self, most: u32)
    -> Result<Vec<SessionClient>, StorageError>;

    /// Replaces what a client may do on the administration plane. Answers
    /// whether the realm has that client.
    async fn write_client_capabilities(
        &mut self,
        client_id: &str,
        capabilities: &[Capability],
    ) -> Result<bool, StorageError>;

    /// Replaces the secret of a client, in the one form its method keeps it
    /// in: a digest, or sealed. A form the method does not keep fails, as
    /// the table refuses it. Answers whether the realm has that client.
    async fn write_client_secret(
        &mut self,
        client_id: &str,
        secret_digest: Option<&[u8]>,
        sealed_secret: Option<&[u8]>,
    ) -> Result<bool, StorageError>;

    /// Changes how a client presents its secret, between the Basic scheme
    /// and the form, and nothing else: any other change fails, as the table
    /// refuses it. Answers whether the realm has that client.
    async fn write_client_auth_method(
        &mut self,
        client_id: &str,
        method: ClientAuthMethod,
    ) -> Result<bool, StorageError>;

    /// Rewrites what a client that registered itself says of itself, while
    /// its registration lasts: its name, scopes, addresses, the algorithms of
    /// its identity tokens and of its assertions, and its keys; and when it
    /// moved its back-channel address to another host, the instant it did.
    /// Nothing else of the client is written, whether it is enabled least of
    /// all, and no other client. Answers whether it did.
    async fn write_client_metadata(
        &mut self,
        client: &Client,
        jwks: Option<&serde_json::Value>,
        moved_at: Option<OffsetDateTime>,
    ) -> Result<bool, StorageError>;

    /// Disables a client, by one statement that reads nothing first.
    /// Answers whether it was enabled.
    async fn disable_client(&mut self, client_id: &str) -> Result<bool, StorageError>;

    /// Every client of the realm that is on and holds a capability, in the
    /// order of their identifiers.
    async fn list_capability_holders(&mut self) -> Result<Vec<CapabilityHolder>, StorageError>;

    /// What there is to judge of a client before it comes back: whether it has
    /// been off for `least`, by the clock of the storage, and the keys it had.
    async fn read_client_closing(
        &mut self,
        client_id: &str,
        least: Duration,
    ) -> Result<Option<ClientClosing>, StorageError>;

    /// Turns a client that is off on again, proved by `proof` alone, by one
    /// statement; the keys it had are kept as replaced. Fails for one turned
    /// off too lately, one that registered itself or publishes its keys, and
    /// for a proof or a key it had, as the table refuses them. Answers
    /// whether the realm has that client.
    async fn enable_client(
        &mut self,
        client_id: &str,
        proof: &KeptProof,
    ) -> Result<bool, StorageError>;

    /// Keeps the identifier of an assertion of a client until `kept_until`.
    /// Answers whether it was the first time: of two uses of one assertion,
    /// exactly one is first.
    async fn record_client_assertion(
        &mut self,
        client_id: &str,
        token_id: &str,
        kept_until: OffsetDateTime,
    ) -> Result<bool, StorageError>;
}

/// A client that is on, and what it may do on the administration plane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityHolder {
    pub client_id: String,
    pub capabilities: Vec<Capability>,
}

/// What the storage tells of the closing of a client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientClosing {
    /// Whether it has been off for as long as was asked.
    pub is_over: bool,
    /// The public keys that proved it until it was turned off.
    pub jwks: Option<Value>,
    /// The number of each key that proved it before those.
    pub replaced_keys: Vec<String>,
}

/// What registration through the protocol keeps (RFC 7591 and 7592): the
/// initial access tokens of the realm, and the token that manages each
/// registered client, both by their digest.
#[async_trait]
pub trait RegistrationStore {
    async fn insert_initial_access_token(
        &mut self,
        token: &InitialAccessToken,
        token_digest: &[u8],
    ) -> Result<(), StorageError>;

    /// How many tokens of the realm have a use left and have not expired at
    /// `now`. They stay taken until the commit: while one lives, of two
    /// administrators who make one each, the second counts the token of the
    /// first.
    async fn count_live_initial_access_tokens(
        &mut self,
        now: OffsetDateTime,
    ) -> Result<u64, StorageError>;

    /// The initial access tokens of the realm in the order asked for, within
    /// the window, without their digests.
    async fn list_initial_access_tokens(
        &mut self,
        window: ListWindow,
        order: InitialTokenOrder,
    ) -> Result<Vec<InitialAccessToken>, StorageError>;

    /// How many initial access tokens the realm has, spent and expired ones
    /// included. Nothing is taken.
    async fn count_initial_access_tokens(&mut self) -> Result<u64, StorageError>;

    /// The tokens the client `created_by` made that have a use left and have
    /// not expired at `now`, the oldest first. Nothing is taken.
    async fn list_live_initial_access_tokens_of(
        &mut self,
        created_by: &str,
        now: OffsetDateTime,
    ) -> Result<Vec<Uuid>, StorageError>;

    /// Spends one use of the token of that digest, if it has one left and
    /// has not expired at `now`, in one statement: of two uses of its last
    /// use, one spends it. Returns the identifier of the token it spent.
    async fn spend_initial_access_token(
        &mut self,
        token_digest: &[u8],
        now: OffsetDateTime,
    ) -> Result<Option<Uuid>, StorageError>;

    /// The token of that digest, if it has a use left and has not expired
    /// at `now`. Nothing is spent.
    async fn find_live_initial_access_token(
        &mut self,
        token_digest: &[u8],
        now: OffsetDateTime,
    ) -> Result<Option<Uuid>, StorageError>;

    /// Removes an initial access token. Answers whether there was one.
    async fn delete_initial_access_token(&mut self, token_id: Uuid) -> Result<bool, StorageError>;

    /// Keeps the digest of the token that manages a registered client.
    async fn insert_client_registration(
        &mut self,
        client_id: &str,
        token_digest: &[u8],
        registered_at: OffsetDateTime,
    ) -> Result<(), StorageError>;

    /// Whether `presented_digest` is the digest kept for the registration
    /// of the client. Nothing is spent.
    async fn matches_registration_token(
        &mut self,
        client_id: &str,
        presented_digest: &[u8],
    ) -> Result<bool, StorageError>;

    /// Replaces the token of a registration by the next, when the one
    /// presented is the one kept, in one statement: of two requests that
    /// present it, one replaces it. Answers whether it did.
    async fn rotate_registration_token(
        &mut self,
        client_id: &str,
        presented_digest: &[u8],
        next_digest: &[u8],
    ) -> Result<bool, StorageError>;

    /// Ends the registration of a client at `now` when the token presented
    /// is the one kept, and takes its token away, in one statement: the
    /// registration stays, ended. Answers whether it did.
    async fn end_client_registration(
        &mut self,
        client_id: &str,
        presented_digest: &[u8],
        now: OffsetDateTime,
    ) -> Result<bool, StorageError>;

    /// As [`Self::end_client_registration`], for an administrator, who
    /// presents no token. Answers whether a registration of the client
    /// lasted until then.
    async fn end_client_registration_as_administrator(
        &mut self,
        client_id: &str,
        now: OffsetDateTime,
    ) -> Result<bool, StorageError>;

    /// How many clients of the realm a registration made, and how many of
    /// them registered at or after `since`, in one read.
    async fn count_registrations(
        &mut self,
        since: OffsetDateTime,
    ) -> Result<RegistrationCounts, StorageError>;

    /// Registration counts and the bounded total of all clients in one read.
    async fn count_clients_for_registration(
        &mut self,
        since: OffsetDateTime,
        client_limit: u32,
    ) -> Result<(RegistrationCounts, u64), StorageError>;
}

/// The registrations of a realm, as its bounds count them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistrationCounts {
    /// Every client a registration made, those whose registration ended
    /// included, until retention removes them.
    pub registered: u64,
    /// Those that registered at or after the instant asked for.
    pub since: u64,
}

#[cfg(test)]
mod tests {
    use super::{ClientOrder, InitialTokenOrder, ListDirection, ListWindow};

    #[test]
    fn a_window_defaults_to_100_rows_and_is_lowered_to_500() {
        assert_eq!(
            ListWindow::bound(None, None),
            Some(ListWindow { first: 0, max: 100 })
        );
        assert_eq!(
            ListWindow::bound(Some(40), Some(500)),
            Some(ListWindow {
                first: 40,
                max: 500
            })
        );
        assert_eq!(
            ListWindow::bound(None, Some(501)),
            Some(ListWindow { first: 0, max: 500 })
        );
        assert_eq!(
            ListWindow::bound(None, Some(0)),
            Some(ListWindow { first: 0, max: 0 }),
            "no row, for a count alone"
        );
    }

    #[test]
    fn clients_run_by_identifier_and_initial_tokens_newest_first_unless_asked_otherwise() {
        assert_eq!(
            ClientOrder::default(),
            ClientOrder::ClientId(ListDirection::Ascending)
        );
        assert_eq!(
            InitialTokenOrder::default(),
            InitialTokenOrder::CreatedAt(ListDirection::Descending)
        );
    }

    #[test]
    fn an_offset_past_100000_has_no_answer() {
        assert!(ListWindow::bound(Some(100_000), None).is_some());
        assert_eq!(ListWindow::bound(Some(100_001), None), None);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one row of each list, then each list read once"
    )]
    fn a_window_of_no_row_reads_no_page_of_any_list_and_counts_it_when_asked() {
        use crate::authz::capability::Capability;
        use crate::authz::relations::{
            ObjectRef, RelationTuple, SubjectRef, list_relation_guards, list_relation_subjects,
        };
        use crate::authz::roles::{Group, Role, list_groups, list_roles};
        use crate::authz::store::{GroupOrder, RoleOrder};
        use crate::clients::manage::list_clients;
        use crate::clients::registration::{InitialAccessToken, list_initial_access_tokens};
        use crate::consent::Consent;
        use crate::consent::manage::list_person_consents;
        use crate::directory::list::list_persons;
        use crate::directory::store::PersonOrder;
        use crate::ids::mint_id;
        use crate::oidc::scenario::Scenario;
        use crate::testkit::drive::complete;

        let scenario = Scenario::start();
        let operator = scenario.name_operator(&[Capability::RealmWrite]);
        let (app, scope, now, ada) = (
            &scenario.app,
            scenario.scope,
            scenario.app.now(),
            scenario.find_ada(),
        );
        let object = |object_type: &str, object_id: &str| ObjectRef {
            object_type: object_type.to_owned(),
            object_id: object_id.to_owned(),
        };
        complete(async {
            let mut work = app.storage.begin(scope).await.expect("a unit of work");
            let identify = || mint_id(app).expect("an identifier");
            let role = Role {
                id: identify(),
                client_id: None,
                name: "admin".to_owned(),
                description: None,
                created_at: now,
            };
            let group = Group {
                id: identify(),
                name: "finance".to_owned(),
                description: None,
                created_at: now,
            };
            let token = InitialAccessToken {
                id: identify(),
                uses_left: 1,
                expires_at: now,
                created_at: now,
                created_by: "operator".to_owned(),
            };
            let consent = Consent {
                person: ada,
                client_id: "webapp".to_owned(),
                scopes: vec!["openid".to_owned()],
                claims: Vec::new(),
                granted_at: now,
            };
            let reader = RelationTuple {
                object: object("document", "q3"),
                relation: "reader".to_owned(),
                subject: SubjectRef {
                    object: object("user", "ada"),
                    member: None,
                },
            };
            assert_eq!(work.insert_role(&role).await, Ok(true));
            assert_eq!(work.insert_group(&group).await, Ok(true));
            work.insert_initial_access_token(&token, &[1; 32])
                .await
                .expect("a token");
            work.add_consent(&consent).await.expect("a consent");
            assert_eq!(
                work.insert_relation_guard("document", "webapp", now).await,
                Ok(true)
            );
            assert_eq!(work.insert_relation(&reader, now).await, Ok(true));
            work.commit().await.expect("a commit");
        });
        let none = ListWindow::bound(None, Some(0)).expect("a window of no row");
        let pages = scenario.storage.count_page_reads();

        let totals = complete(async {
            let read = |listed: usize, total| {
                assert_eq!(listed, 0, "no row");
                total
            };
            [
                list_clients(app, scope, none, ClientOrder::default(), true)
                    .await
                    .map(|(listed, total)| read(listed.len(), total)),
                list_persons(app, scope, none, PersonOrder::default(), true)
                    .await
                    .map(|(listed, total)| read(listed.len(), total)),
                list_roles(app, scope, none, RoleOrder::default(), true)
                    .await
                    .map(|(listed, total)| read(listed.len(), total)),
                list_groups(app, scope, none, GroupOrder::default(), true)
                    .await
                    .map(|(listed, total)| read(listed.len(), total)),
                list_initial_access_tokens(
                    app,
                    &operator,
                    none,
                    InitialTokenOrder::default(),
                    true,
                )
                .await
                .map(|(listed, total)| read(listed.len(), total)),
                list_person_consents(app, &operator, ada, none, true)
                    .await
                    .map(|(listed, total)| read(listed.len(), total)),
                list_relation_guards(app, scope, "document", none, true)
                    .await
                    .map(|(listed, total)| read(listed.len(), total)),
                list_relation_subjects(app, scope, &object("document", "q3"), "reader", none, true)
                    .await
                    .map(|(listed, total)| read(listed.len(), total)),
            ]
        });

        // Clients: `webapp`, `billing` and `operator`.
        let counted = [3, 1, 1, 1, 1, 1, 1, 1].map(|total| Ok(Some(total)));
        assert_eq!(totals, counted, "each total, read alone");
        assert_eq!(scenario.storage.count_page_reads(), pages, "and no page");
        let uncounted = complete(list_roles(app, scope, none, RoleOrder::default(), false));
        assert_eq!(
            uncounted.map(|(_, total)| total),
            Ok(None),
            "nothing is read for nothing asked"
        );
        let one = ListWindow { first: 0, max: 1 };
        complete(list_roles(app, scope, one, RoleOrder::default(), false)).expect("a page");
        assert_eq!(
            scenario.storage.count_page_reads(),
            pages + 1,
            "a window of a row reads its page"
        );
    }
}
