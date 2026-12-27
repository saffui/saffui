//! What the authorization code flow keeps between its steps.

use std::collections::BTreeMap;
use std::fmt;

use async_trait::async_trait;
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use super::response::{ResponseMode, ResponseType};
use crate::claims::request::ClaimsRequest;
use crate::clients::AssertionAlgorithm;
use crate::directory::Person;
use crate::events::OutboxMessage;
use crate::login::session::PasswordProof;
use crate::ports::storage::StorageError;

/// An authorization request that waits for its person to sign in, or to
/// allow the client.
#[derive(Clone, Debug, PartialEq)]
pub struct PendingAuthorization {
    pub id: Uuid,
    /// The digest of the secret given to the browser that started the
    /// request: nobody else can finish it.
    pub browser_digest: Vec<u8>,
    pub client_id: String,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    /// What the request asks to be handed back, and how.
    pub response_type: ResponseType,
    pub response_mode: ResponseMode,
    /// The challenge of the verifier the code will be spent with. None for
    /// a request that asks for no code, or whose client was let off and
    /// sent none.
    pub code_challenge: Option<String>,
    pub expires_at: OffsetDateTime,
    /// The subject an identity token hint named, as its client knows the
    /// person: anyone else who signs in for this request gets no code.
    pub expected_subject: Option<Uuid>,
    /// The person who proved their password for this request and owes a
    /// second factor. Nobody yet, when the request is made.
    pub first_factor: Option<FirstFactor>,
    /// The proof by a security key that person may give next, when they
    /// hold one.
    pub key_proof: Option<PendingKeyProof>,
    /// The client asked the person to consent again (`prompt=consent`).
    pub consent_prompted: bool,
    /// The session whose person the request waits for to consent. Nobody
    /// yet, when no consent was found owed.
    pub consent_session: Option<Uuid>,
    /// The claims the request named one by one, when it named any.
    pub claims: Option<ClaimsRequest>,
}

/// Who proved their password for a pending request, and which password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirstFactor {
    pub person: Uuid,
    /// When that password had been set. None: a node of a version before
    /// wrote the request, and the password is asked again.
    pub password_changed_at: Option<OffsetDateTime>,
}

/// A proof by a security key that was started and waits for its answer.
#[derive(Clone, Debug, PartialEq)]
pub struct PendingKeyProof {
    /// What finishes the ceremony. Only the adapter reads it.
    pub state: Vec<u8>,
    /// What the page hands to the browser, kept to show the page again.
    pub options: serde_json::Value,
}

/// A code, as it is kept: by its digest, with everything the exchange must
/// find unchanged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizationCode {
    pub code_digest: Vec<u8>,
    pub client_id: String,
    pub person: Uuid,
    pub session: Uuid,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub nonce: Option<String>,
    /// The challenge of the verifier it is spent with. None for a code of a
    /// client let off that sent none: it is spent with no verifier.
    pub code_challenge: Option<String>,
    pub authenticated_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    /// The claims the request named one by one, when it named any.
    pub claims: Option<ClaimsRequest>,
}

/// What an exchange of a code that was already spent finds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayedCode {
    pub person: Uuid,
    pub session: Uuid,
    /// The refresh tokens the first exchange started. `None` while it has
    /// not finished: it then finds the code replayed and issues nothing.
    pub family: Option<Uuid>,
}

/// The names a pushed request is kept under: those a request object
/// carries, its hint read down to the subject it names.
pub const KEPT_NAMES: [&str; 12] = [
    "response_type",
    "redirect_uri",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "response_mode",
    "prompt",
    "max_age",
    "claims",
    "expected_subject",
];

/// A pushed request as it was judged: one string under each name of
/// [`KEPT_NAMES`] it holds, and nothing else.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct KeptRequest(BTreeMap<&'static str, String>);

impl KeptRequest {
    /// Keeps `value` under `name`, which is one of [`KEPT_NAMES`].
    pub(crate) fn keep(&mut self, name: &'static str, value: String) {
        self.0.insert(name, value);
    }

    #[must_use]
    pub fn read(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }

    /// The object of strings the request is kept as.
    #[must_use]
    pub fn write_document(&self) -> Value {
        Value::Object(
            self.0
                .iter()
                .map(|(name, value)| ((*name).to_owned(), Value::String(value.clone())))
                .collect(),
        )
    }

    /// Reads a request as [`Self::write_document`] wrote it: nothing when a
    /// name is not one it writes or a member is not a string. A node never
    /// serves a request it does not read whole.
    #[must_use]
    pub fn read_document(document: &Value) -> Option<Self> {
        let mut kept = Self::default();
        for (name, value) in document.as_object()? {
            let name = KEPT_NAMES.into_iter().find(|known| known == name)?;
            kept.keep(name, value.as_str()?.to_owned());
        }
        Some(kept)
    }
}

// Written by hand: a kept request names who the client expects, and may say
// what it asks of them.
impl fmt::Debug for KeptRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_set().entries(self.0.keys()).finish()
    }
}

/// A request a client pushed (RFC 9126), kept by the digest of its reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushedRequest {
    pub reference_digest: [u8; 32],
    pub client_id: String,
    /// The row of the client that pushed it: a client made again under the
    /// same identifier is another one.
    pub client_row: Uuid,
    /// The request as judged when pushed, in the words the judgment reads.
    pub kept: KeptRequest,
    /// The algorithm of the request object it came in, checked when pushed.
    pub signed_with: Option<AssertionAlgorithm>,
    pub expires_at: OffsetDateTime,
}

/// The counters a link to sign in is weighed against, and the start of the
/// day both cover.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkCounters {
    /// Of the links asked for one typed address.
    pub address: Vec<u8>,
    /// Of the links mailed to anybody of the realm.
    pub realm: Vec<u8>,
    pub window_start: OffsetDateTime,
}

/// Where a pending request stands with its link to sign in, in one read.
#[derive(Clone, Debug, PartialEq)]
pub struct LinkStanding {
    pub pending: PendingAuthorization,
    /// The last link kept for it, spent or not.
    pub link: Option<LastLink>,
    /// Since when a mailed link signs in to the realm. None: it does not.
    pub open_since: Option<OffsetDateTime>,
    /// What each counter holds in its day, nothing when none was named.
    pub asked_for_address: u32,
    pub mailed_in_realm: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LastLink {
    pub spent: bool,
    pub sends: u32,
    pub sent_at: OffsetDateTime,
}

/// A link to keep with its request, and what it may be kept under.
#[derive(Clone, Debug)]
pub struct NewLink {
    pub request: Uuid,
    /// None for an address that is nobody's: its link is kept all the same,
    /// and nothing is mailed.
    pub person: Option<Uuid>,
    pub link_digest: Vec<u8>,
    pub address_digest: Vec<u8>,
    pub sent_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    /// The link before it, if any, was sent by then, one of fewer than that.
    pub last_sent_by: OffsetDateTime,
    pub most_sends: u32,
    pub mail: OutboxMessage,
    /// The counter of the realm, the bucket the link counts in, the start of
    /// its day, and how many links that day may hold.
    pub counter: Vec<u8>,
    pub bucket_start: OffsetDateTime,
    pub window_start: OffsetDateTime,
    pub most_mailed: u32,
}

/// What became of a link that was to be kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeptLink {
    /// Kept, and mailed when it is for somebody. The day of the realm has
    /// room for that many more.
    Kept { budget_left: u32 },
    /// Its request was taken, went further or expired.
    Gone,
    /// The realm was mailed as many links in its day as it may be.
    BudgetSpent,
    /// The link before it was spent, was sent too shortly before, or was the
    /// last its request may be sent.
    TooSoon,
}

/// What a link that was just spent had been kept with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpentLink {
    pub address_digest: Vec<u8>,
    pub sent_at: OffsetDateTime,
    /// Its person as they stand now. None for nobody, or somebody gone.
    pub person: Option<Person>,
}

#[async_trait]
pub trait CodeStore {
    /// Reads, without a lock, a request unexpired at `now` with its link and
    /// what `counters` hold.
    async fn read_link_standing(
        &mut self,
        id: Uuid,
        now: OffsetDateTime,
        counters: Option<&LinkCounters>,
    ) -> Result<Option<LinkStanding>, StorageError>;

    /// Keeps a link with its request, in place of the one before, counts it
    /// for the realm and writes its mail in the outbox, in one statement
    /// judged on the rows as it locks them: the request, the counter, then
    /// the link. For an address that is nobody's, no mail is written and the
    /// count grows by nothing. Any answer but [`KeptLink::Kept`] is to be
    /// dropped with its unit of work.
    async fn keep_sign_in_link(&mut self, link: &NewLink) -> Result<KeptLink, StorageError>;

    /// Spends the link of a request that has `digest` and is unexpired at
    /// `now`, in one statement: of two at once, one gets it. The row stays,
    /// so that its request is sent no other.
    async fn spend_sign_in_link(
        &mut self,
        request: Uuid,
        digest: &[u8],
        now: OffsetDateTime,
    ) -> Result<Option<SpentLink>, StorageError>;

    async fn insert_pending_authorization(
        &mut self,
        pending: &PendingAuthorization,
    ) -> Result<(), StorageError>;

    /// A pending request that has not expired at `now`.
    async fn read_pending_authorization(
        &mut self,
        id: Uuid,
        now: OffsetDateTime,
    ) -> Result<Option<PendingAuthorization>, StorageError>;

    /// Writes on a pending request who proved their password for it, which
    /// password, and the proof by a security key they may give next. Answers
    /// whether the request was still waiting at `now`.
    async fn mark_first_factor(
        &mut self,
        id: Uuid,
        person: Uuid,
        password: PasswordProof,
        key_proof: Option<&PendingKeyProof>,
        now: OffsetDateTime,
    ) -> Result<bool, StorageError>;

    /// Writes on a pending request the session whose person it now waits for
    /// to consent. Once: answers whether the request was still waiting at
    /// `now` and waited for no session yet.
    async fn mark_consent_owed(
        &mut self,
        id: Uuid,
        session: Uuid,
        now: OffsetDateTime,
    ) -> Result<bool, StorageError>;

    /// Takes a pending request: returns it and removes it, in one operation.
    /// Of two submissions of one page, exactly one gets it. A request that
    /// expired at `now` is not returned.
    async fn take_pending_authorization(
        &mut self,
        id: Uuid,
        now: OffsetDateTime,
    ) -> Result<Option<PendingAuthorization>, StorageError>;

    async fn insert_authorization_code(
        &mut self,
        code: &AuthorizationCode,
    ) -> Result<(), StorageError>;

    /// Spends a code: marks it spent and returns it, in one operation. Of
    /// two exchanges of one code, exactly one gets it. A code that is spent,
    /// or that expired at `now`, is not returned. A spent code is kept, so
    /// that an exchange that comes after can be told.
    async fn spend_authorization_code(
        &mut self,
        code_digest: &[u8],
        now: OffsetDateTime,
    ) -> Result<Option<AuthorizationCode>, StorageError>;

    /// Ties a spent code to the refresh tokens its exchange started. Returns
    /// `false` when the code was presented again meanwhile: the exchange
    /// must then issue nothing.
    async fn bind_code_family(
        &mut self,
        code_digest: &[u8],
        family: Uuid,
    ) -> Result<bool, StorageError>;

    /// Marks a spent code of `client_id` as presented again, and says what
    /// its exchange obtained, once: the replay that marks it takes that back,
    /// and nothing is bound to it after. A code that is unknown, not spent,
    /// of another client, or marked already is left as it was and not returned.
    async fn mark_code_replayed(
        &mut self,
        code_digest: &[u8],
        client_id: &str,
        now: OffsetDateTime,
    ) -> Result<Option<ReplayedCode>, StorageError>;

    /// Keeps `pushed`. The same operation first removes at most two requests
    /// of its realm expired at `now`, passing over those another unit of
    /// work holds: it waits for none.
    async fn insert_pushed_request(
        &mut self,
        pushed: &PushedRequest,
        now: OffsetDateTime,
    ) -> Result<(), StorageError>;

    /// Takes the request pushed under `reference_digest` by `client_id`
    /// while it lives at `now`: returns it and removes it, in one operation.
    /// Of two presentations of one reference, exactly one gets it.
    async fn take_pushed_request(
        &mut self,
        reference_digest: &[u8; 32],
        client_id: &str,
        now: OffsetDateTime,
    ) -> Result<Option<PushedRequest>, StorageError>;
}
