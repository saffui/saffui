use std::collections::HashMap;
use std::sync::atomic::Ordering;

use async_trait::async_trait;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::outbox::read_clock;
use super::{
    KeptCode, KeptPair, KeptRecoveryCodes, KeptResetLink, KeptSignInLink, MemoryUnitOfWork,
    ServedLine, lock, orient_ordering,
};
use crate::claims::store::ClaimStore;
use crate::clients::store::ListWindow;
use crate::clients::subject::SubjectType;
use crate::directory::Person;
use crate::directory::email::{EmailChallenge, EmailProof};
use crate::directory::store::{
    LinkRecipient, PersonOrder, PersonStore, PersonToTell, StoredPassword,
};
use crate::events::store::OutboxStore;
use crate::login::policy::{SignInPolicy, check_sign_in_policy};
use crate::login::session::{
    AuthenticationMethod, HeldFactors, PasswordProof, ReadSession, Session, SessionKind,
    SessionState, compute_oldest_live_opening,
};
use crate::login::store::{
    AuthenticatorStore, ClientAllowances, DeferredPair, DeferredPairs, EndedOrHeld, EndingClients,
    Keeping, KnownBrowser, KnownBrowserStore, LiveBrowserSession, NewResetLink, PendingTotp,
    RecoveryCodes, ResetKept, ResetRecipient, SecurityKey, SecurityKeyStore, ServedClient,
    ServedClients, ServedRecord, SessionStore, ThrottleStore, TotpAuthenticator, TotpConfirmation,
    TotpStanding,
};
use crate::oidc::code::{
    AuthorizationCode, CodeStore, FirstFactor, KeptLink, LastLink, LinkCounters, LinkStanding,
    NewLink, PendingAuthorization, PendingKeyProof, PushedRequest, ReplayedCode, SpentLink,
};
use crate::ports::storage::{StorageError, StorageUnavailable};
use crate::tenancy::store::RealmStore;

impl MemoryUnitOfWork {
    /// Gives `person` the key a test armed for her lock, committed as
    /// another request would, and seen by this unit from then on.
    fn give_key_at_lock(&mut self, person: Uuid) {
        let realm = self.scope.realm();
        let armed = lock(&self.key_at_lock).take_if(|armed| *armed == (realm, person));
        if armed.is_none() {
            return;
        }
        let key = SecurityKey {
            credential_id: b"meanwhile".to_vec(),
            person,
            record: Vec::new(),
            created_at: read_clock(&self.clock),
            last_used_at: None,
        };
        let mut committed = lock(&self.shared);
        let keys = committed.security_keys.entry(realm.as_uuid());
        keys.or_default().push(key.clone());
        drop(committed);
        let keys = self.working.security_keys.entry(realm.as_uuid());
        keys.or_default().push(key);
    }

    /// Waits while a test holds the ends of sessions, then fails as it armed.
    async fn wait_for_the_sessions(&mut self) -> Result<(), StorageError> {
        super::HeldReads::wait_while(&self.held_reads, |reads| reads.marked_endings).await;
        let failure = {
            let mut failures = lock(&self.marked_ending_failures);
            (!failures.is_empty()).then(|| failures.remove(0))
        };
        match failure {
            Some(reason) => self.record_refusal(Err(StorageError::Unavailable(reason))),
            None => Ok(()),
        }
    }

    /// Ends the active sessions that are `wanted`, but those another request
    /// holds: said held, the browser ones are asked to end.
    fn end_or_ask_to_end(&mut self, wanted: impl Fn(&Session) -> bool) -> EndedOrHeld {
        let realm = self.scope.realm().as_uuid();
        let held = lock(&self.held_reads).sessions.clone();
        let mut found = EndedOrHeld::default();
        let sessions = self.working.sessions.entry(realm).or_default();
        for session in sessions
            .iter_mut()
            .filter(|session| session.state == SessionState::Active && wanted(session))
        {
            if !held.contains(&session.id) {
                session.state = SessionState::Ended;
                found.ended.push((session.id, session.kind));
                continue;
            }
            found.held.push((session.id, session.kind));
            if session.kind == SessionKind::Browser {
                let marks = &mut self.working.session_endings;
                marks.entry(realm).or_default().insert(session.id);
            }
        }
        found
    }

    fn persons_of_the_realm(&self) -> &[Person] {
        self.working
            .persons
            .get(&self.scope.realm().as_uuid())
            .map_or(&[], Vec::as_slice)
    }

    fn keep_person(&mut self, person: &Person) -> Result<(), StorageError> {
        self.refuse_in_snapshot()?;
        let known = self.persons_of_the_realm();
        if known.iter().any(|other| other.username == person.username) {
            return Err(StorageError::Taken("username"));
        }
        if person.email.is_some() && known.iter().any(|other| other.email == person.email) {
            return Err(StorageError::Taken("email"));
        }
        self.working
            .persons
            .entry(self.scope.realm().as_uuid())
            .or_default()
            .push(person.clone());
        Ok(())
    }

    /// As the probe of the statements that read a session: the defaults
    /// when the realm has no row.
    fn read_policy_of_the_realm(&self) -> SignInPolicy {
        let realm = self.scope.realm().as_uuid();
        let policy = self.working.sign_in_policies.get(&realm);
        policy.copied().unwrap_or_default()
    }

    fn read_opening_of_the_realm(&self) -> Option<OffsetDateTime> {
        let realm = self.scope.realm().as_uuid();
        self.working.sign_in_links_since.get(&realm).copied()
    }

    fn read_factors_held(&self, person: Uuid) -> HeldFactors {
        let realm = self.scope.realm().as_uuid();
        let application = self.working.totp.get(&(realm, person));
        let keys = self.working.security_keys.get(&realm).into_iter().flatten();
        let hers = keys.filter(|key| key.person == person);
        let recovery = self.working.recovery_codes.get(&(realm, person));
        // Only a person of this realm: the scope binds the password too.
        let mut known = self.persons_of_the_realm().iter();
        let password = known
            .any(|known| known.id == person)
            .then(|| self.working.passwords.get(&person));
        HeldFactors {
            application_since: application.and_then(|known| known.confirmed_at),
            keys_since: hers.map(|key| key.created_at).min(),
            recovery_since: recovery.map(|set| set.held_since),
            password_since: password.flatten().map(|stored| stored.changed_at),
        }
    }

    /// A person who may be mailed a link to set the password they have.
    fn find_who_may_reset(&self, person: Uuid) -> Option<(Person, &StoredPassword)> {
        let mut persons = self.persons_of_the_realm().iter();
        let person = persons
            .find(|known| known.id == person)
            .filter(|known| known.enabled && known.email_verified)?;
        let stored = self.working.passwords.get(&person.id)?;
        Some((person.clone(), stored))
    }

    /// Whose password the link of that digest sets at `now`, while it lives.
    fn find_whose_password_a_link_sets(
        &self,
        token_digest: &[u8],
        now: OffsetDateTime,
    ) -> Option<Person> {
        let key = (self.scope.realm().as_uuid(), token_digest.to_vec());
        let link = self.working.reset_links.get(&key)?;
        let (person, stored) = self.find_who_may_reset(link.person)?;
        let lives = link.expires_at > now && link.password_changed_at == stored.changed_at;
        lives.then_some(person)
    }

    /// The date of a factor `person` sets up at `now`: past every session of
    /// hers the realm keeps, whatever its state.
    fn date_factor(&self, person: Uuid, now: OffsetDateTime) -> OffsetDateTime {
        let sessions = self.working.sessions.get(&self.scope.realm().as_uuid());
        let hers = sessions.into_iter().flatten();
        let last = hers
            .filter(|session| session.person == person)
            .map(|session| session.authenticated_at + Duration::MICROSECOND)
            .max();
        last.map_or(now, |last| last.max(now))
    }

    /// As the foreign key does: a secret shown, or a code sent, waits in a
    /// session of the realm.
    fn refuse_stray_session(&self, session: Uuid) -> Result<(), StorageError> {
        self.refuse_in_snapshot()?;
        let known = self.working.sessions.get(&self.scope.realm().as_uuid());
        known
            .is_some_and(|sessions| sessions.iter().any(|known| known.id == session))
            .then_some(())
            .ok_or(StorageError::Failed)
    }

    /// As the `EXISTS` of the statements of a challenge: `session` is active
    /// and unexpired at `now`, and of `person`.
    fn is_session_active(&self, session: Uuid, person: Uuid, now: OffsetDateTime) -> bool {
        let known = self.working.sessions.get(&self.scope.realm().as_uuid());
        known.is_some_and(|sessions| {
            sessions.iter().any(|known| {
                known.id == session
                    && known.person == person
                    && known.state == SessionState::Active
                    && known.expires_at > now
            })
        })
    }

    /// Whether `session` of the realm is asked to end.
    fn is_marked(&self, session: Uuid) -> bool {
        let realm = self.scope.realm().as_uuid();
        let marks = self.working.session_endings.get(&realm);
        marks.is_some_and(|marks| marks.contains(&session))
    }

    /// Whether `session` of the realm is a session of `person`, active,
    /// unexpired at `now` and not asked to end.
    fn is_session_markable(&self, session: Uuid, person: Uuid, now: OffsetDateTime) -> bool {
        self.is_session_active(session, person, now) && !self.is_marked(session)
    }

    fn keep_password(
        &mut self,
        person: Uuid,
        phc: &str,
        changed_at: OffsetDateTime,
    ) -> Result<(), StorageError> {
        self.refuse_in_snapshot()?;
        let known = self
            .persons_of_the_realm()
            .iter()
            .any(|other| other.id == person);
        // A row of the person, as the foreign key and the primary key demand.
        if !known || self.working.passwords.contains_key(&person) {
            return Err(StorageError::Failed);
        }
        let phc = phc.to_owned();
        let stored = StoredPassword { phc, changed_at };
        self.working.passwords.insert(person, stored);
        Ok(())
    }

    /// Puts another password in place of the one `person` has, if any, dated
    /// past it, every session of theirs and every link to sign in sent to them.
    fn put_password(&mut self, person: Uuid, phc: &str, now: OffsetDateTime) -> OffsetDateTime {
        let stored = self.working.passwords.get(&person);
        let links = self.working.sign_in_links.values();
        let sent = links.filter(|link| link.person == Some(person));
        let before = sent.map(|link| link.sent_at);
        let last = before.chain(stored.map(|stored| stored.changed_at)).max();
        let last = last.map_or(now, |last| last + Duration::MICROSECOND);
        let changed_at = last.max(self.date_factor(person, now));
        let phc = phc.to_owned();
        let stored = StoredPassword { phc, changed_at };
        self.working.passwords.insert(person, stored);
        changed_at
    }
}

#[async_trait]
impl PersonStore for MemoryUnitOfWork {
    async fn insert_person(&mut self, person: &Person) -> Result<(), StorageError> {
        let outcome = self.keep_person(person);
        self.record_refusal(outcome)
    }

    async fn read_person(&mut self, id: Uuid) -> Result<Option<Person>, StorageError> {
        Ok(self
            .persons_of_the_realm()
            .iter()
            .find(|person| person.id == id)
            .cloned())
    }

    async fn read_link_recipient(&mut self, address: &str) -> Result<LinkRecipient, StorageError> {
        lock(&self.reads.link_steps).push("recipient");
        let mut persons = self.persons_of_the_realm().iter();
        let person = persons
            .find(|person| person.email.as_deref() == Some(address))
            .cloned();
        let locales = self
            .read_mail_locales(person.as_ref().map_or(Uuid::nil(), |person| person.id))
            .await?;
        let realm = self.scope.realm().as_uuid();
        Ok(LinkRecipient {
            person,
            locales,
            data_key: self.working.find_latest_data_key(realm),
        })
    }

    async fn read_reset_recipient(&mut self, address: &str) -> Result<LinkRecipient, StorageError> {
        self.read_link_recipient(address).await
    }

    async fn read_person_to_tell(&mut self, person: Uuid) -> Result<PersonToTell, StorageError> {
        let known = self.read_person(person).await?;
        let known = known.ok_or(StorageError::Failed)?;
        let realm = self.read_realm().await?.ok_or(StorageError::Failed)?;
        Ok(PersonToTell {
            address: known.email,
            verified: known.email_verified,
            enabled: known.enabled,
            locales: self.read_mail_locales(person).await?,
            realm: realm.name.to_string(),
            data_key: self.working.find_latest_data_key(realm.id.as_uuid()),
        })
    }

    async fn read_person_by_username(
        &mut self,
        username: &str,
    ) -> Result<Option<Person>, StorageError> {
        Ok(self
            .persons_of_the_realm()
            .iter()
            .find(|person| person.username == username)
            .cloned())
    }

    async fn set_person_enabled(
        &mut self,
        person: Uuid,
        enabled: bool,
    ) -> Result<Option<bool>, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let persons = self.working.persons.get_mut(&self.scope.realm().as_uuid());
        let known = persons
            .into_iter()
            .flatten()
            .find(|known| known.id == person);
        Ok(known.map(|known| std::mem::replace(&mut known.enabled, enabled)))
    }

    async fn list_persons(
        &mut self,
        window: ListWindow,
        order: PersonOrder,
    ) -> Result<Vec<Person>, StorageError> {
        self.reads.pages.fetch_add(1, Ordering::Relaxed);
        let mut persons = self.persons_of_the_realm().to_vec();
        let PersonOrder::Username(direction) = order;
        persons
            .sort_by(|left, right| orient_ordering(left.username.cmp(&right.username), direction));
        Ok(persons
            .into_iter()
            .skip(usize::try_from(window.first).unwrap_or(usize::MAX))
            .take(usize::try_from(window.max).unwrap_or(usize::MAX))
            .collect())
    }

    async fn count_persons_at_most(&mut self, limit: u32) -> Result<u64, StorageError> {
        Ok(self.count_persons().await?.min(u64::from(limit)))
    }

    async fn count_persons(&mut self) -> Result<u64, StorageError> {
        u64::try_from(self.persons_of_the_realm().len()).map_err(|_| StorageError::Failed)
    }

    async fn insert_password(
        &mut self,
        person: Uuid,
        phc: &str,
        changed_at: OffsetDateTime,
    ) -> Result<(), StorageError> {
        let outcome = self.keep_password(person, phc, changed_at);
        self.record_refusal(outcome)
    }

    async fn write_password(
        &mut self,
        person: Uuid,
        phc: &str,
        now: OffsetDateTime,
    ) -> Result<OffsetDateTime, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        // As the foreign key demands.
        let known = self.read_person(person).await?;
        known.ok_or(StorageError::Failed)?;
        Ok(self.put_password(person, phc, now))
    }

    async fn read_password(
        &mut self,
        person: Uuid,
    ) -> Result<Option<StoredPassword>, StorageError> {
        // Only a person of this realm: the scope binds the password too.
        let known = self
            .persons_of_the_realm()
            .iter()
            .any(|other| other.id == person);
        Ok(known
            .then(|| self.working.passwords.get(&person).cloned())
            .flatten())
    }

    async fn replace_email_challenge(
        &mut self,
        challenge: &EmailChallenge,
        sent_until: OffsetDateTime,
    ) -> Result<bool, StorageError> {
        let outcome = self.refuse_stray_session(challenge.session);
        self.record_refusal(outcome)?;
        let place = (self.scope.realm().as_uuid(), challenge.session);
        let held = self.working.email_challenges.get(&place);
        if held.is_some_and(|(known, _)| {
            known.sent_at > sent_until || known.person != challenge.person
        }) {
            return Ok(false);
        }
        self.working
            .email_challenges
            .insert(place, (challenge.clone(), 0));
        Ok(true)
    }

    async fn count_email_attempt(
        &mut self,
        session: Uuid,
        person: Uuid,
        now: OffsetDateTime,
        most: u32,
    ) -> Result<Option<EmailProof>, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let active = self.is_session_active(session, person, now);
        let place = (self.scope.realm().as_uuid(), session);
        let alive = self
            .working
            .email_challenges
            .get_mut(&place)
            .filter(|(known, attempts)| {
                active && known.person == person && known.expires_at > now && *attempts < most
            });
        Ok(alive.map(|(known, attempts)| {
            *attempts += 1;
            EmailProof {
                address_digest: known.address_digest.clone(),
                code_digest: known.code_digest.clone(),
                attempts: *attempts,
            }
        }))
    }

    async fn read_email_code_instant(
        &mut self,
        session: Uuid,
    ) -> Result<Option<OffsetDateTime>, StorageError> {
        let place = (self.scope.realm().as_uuid(), session);
        let held = self.working.email_challenges.get(&place);
        Ok(held.map(|(known, _)| known.sent_at))
    }

    async fn spend_email_challenge(
        &mut self,
        session: Uuid,
        person: Uuid,
        code_digest: &[u8],
        now: OffsetDateTime,
    ) -> Result<bool, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let active = self.is_session_active(session, person, now);
        let place = (self.scope.realm().as_uuid(), session);
        let challenges = &mut self.working.email_challenges;
        let judged = challenges.get(&place).is_some_and(|(known, _)| {
            active
                && known.person == person
                && known.code_digest == code_digest
                && known.expires_at > now
        });
        if judged {
            challenges.remove(&place);
        }
        Ok(judged)
    }

    async fn mark_email_verified(
        &mut self,
        person: Uuid,
        address: &str,
    ) -> Result<bool, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let persons = self.working.persons.get_mut(&self.scope.realm().as_uuid());
        let unverified = persons.into_iter().flatten().find(|known| {
            known.id == person
                && known.email.as_deref() == Some(address)
                && !known.email_verified
                && known.enabled
        });
        Ok(unverified
            .map(|known| known.email_verified = true)
            .is_some())
    }
}

#[async_trait]
impl SessionStore for MemoryUnitOfWork {
    async fn insert_session(&mut self, session: &Session) -> Result<(), StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        self.working
            .sessions
            .entry(self.scope.realm().as_uuid())
            .or_default()
            .push(session.clone());
        Ok(())
    }

    async fn read_session(&mut self, id: Uuid) -> Result<Option<ReadSession>, StorageError> {
        self.reads.sessions.fetch_add(1, Ordering::Relaxed);
        let session = self
            .working
            .sessions
            .get(&self.scope.realm().as_uuid())
            .and_then(|sessions| sessions.iter().find(|session| session.id == id))
            .cloned()
            .map(|mut session| {
                if self.is_marked(session.id) {
                    session.state = SessionState::Ended;
                }
                session
            });
        let policy = self.read_policy_of_the_realm();
        Ok(session.map(|session| ReadSession {
            held: self.read_factors_held(session.person),
            session,
            policy,
            links_since: self.read_opening_of_the_realm(),
        }))
    }

    async fn read_session_seen_by(
        &mut self,
        id: Uuid,
        client_id: &str,
    ) -> Result<Option<(ReadSession, Option<Uuid>)>, StorageError> {
        let realm = self.scope.realm().as_uuid();
        let key = (realm, id, client_id.to_owned());
        let given = self.working.client_sids.get(&key).copied();
        Ok(self.read_session(id).await?.map(|read| (read, given)))
    }

    async fn find_session_of_client_sid(
        &mut self,
        client_id: &str,
        sid: Uuid,
    ) -> Result<Option<ReadSession>, StorageError> {
        let realm = self.scope.realm().as_uuid();
        let given = self
            .working
            .client_sids
            .iter()
            .find(|((of, _, client), kept)| *of == realm && client == client_id && **kept == sid)
            .map(|((_, session, _), _)| *session);
        let offline =
            || {
                let kept =
                    self.working.sessions.get(&realm)?.iter().find(|session| {
                        session.id == sid && session.kind == SessionKind::Offline
                    })?;
                self.working
                    .refresh_tokens
                    .get(&realm)?
                    .iter()
                    .any(|stored| {
                        stored.token.session == kept.id && stored.token.client_id == client_id
                    })
                    .then_some(kept.id)
            };
        if let Some(session) = given.or_else(offline) {
            return self.read_session(session).await;
        }
        self.reads.sessions.fetch_add(1, Ordering::Relaxed);
        Ok(None)
    }

    async fn read_sign_in_policy(&mut self) -> Result<Option<SignInPolicy>, StorageError> {
        let realm = self.scope.realm().as_uuid();
        Ok(self.working.sign_in_policies.get(&realm).copied())
    }

    async fn write_sign_in_policy(&mut self, policy: &SignInPolicy) -> Result<(), StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        // As the rule of the table: the bound within its range, or none.
        let outcome = check_sign_in_policy(policy).map_err(|_| StorageError::Failed);
        self.record_refusal(outcome)?;
        let realm = self.scope.realm().as_uuid();
        self.working.sign_in_policies.insert(realm, *policy);
        Ok(())
    }

    async fn read_sign_in_links_since(&mut self) -> Result<Option<OffsetDateTime>, StorageError> {
        Ok(self.read_opening_of_the_realm())
    }

    async fn lock_sign_in_policy(&mut self) -> Result<(), StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let realm = self.scope.realm().as_uuid();
        self.working.sign_in_policies.entry(realm).or_default();
        Ok(())
    }

    async fn write_sign_in_links_since(
        &mut self,
        opened_at: Option<OffsetDateTime>,
    ) -> Result<(), StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let realm = self.scope.realm().as_uuid();
        let Some(opened_at) = opened_at else {
            self.working.sign_in_links_since.remove(&realm);
            return Ok(());
        };
        let sessions = self.working.sessions.get(&realm).into_iter().flatten();
        let links = self.working.sign_in_links.iter();
        let last = sessions
            .map(|session| session.authenticated_at)
            .chain(
                links
                    .filter(|((of, _), _)| *of == realm)
                    .map(|(_, link)| link.sent_at),
            )
            .max();
        let opened_at = last.map_or(opened_at, |last| {
            opened_at.max(last + Duration::microseconds(1))
        });
        let since = self.working.sign_in_links_since.entry(realm);
        since.or_insert(opened_at);
        Ok(())
    }

    async fn end_session(&mut self, id: Uuid) -> Result<bool, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let Some(active) = self
            .working
            .sessions
            .get_mut(&self.scope.realm().as_uuid())
            .and_then(|sessions| {
                sessions
                    .iter_mut()
                    .find(|session| session.id == id && session.state == SessionState::Active)
            })
        else {
            return Ok(false);
        };
        active.state = SessionState::Ended;
        Ok(true)
    }

    async fn end_sessions_proven_only_by(
        &mut self,
        person: Uuid,
        methods: &[AuthenticationMethod],
        kept: Option<Uuid>,
        now: OffsetDateTime,
    ) -> Result<EndedOrHeld, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        Ok(self.end_or_ask_to_end(|session| {
            session.person == person
                && session.methods.iter().all(|by| methods.contains(by))
                && Some(session.id) != kept
                && session.expires_at > now
        }))
    }

    async fn end_sessions(
        &mut self,
        person: Uuid,
        sessions: &[Uuid],
    ) -> Result<Vec<Uuid>, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        self.wait_for_the_sessions().await?;
        let mut ended = Vec::new();
        if let Some(kept) = self.working.sessions.get_mut(&self.scope.realm().as_uuid()) {
            for session in kept.iter_mut().filter(|session| {
                sessions.contains(&session.id)
                    && session.person == person
                    && session.state == SessionState::Active
            }) {
                session.state = SessionState::Ended;
                ended.push(session.id);
            }
        }
        Ok(ended)
    }

    async fn end_sessions_proven_with(
        &mut self,
        person: Uuid,
        methods: &[AuthenticationMethod],
        now: OffsetDateTime,
    ) -> Result<EndedOrHeld, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        Ok(self.end_or_ask_to_end(|session| {
            session.person == person
                && session.expires_at > now
                && session.methods.iter().any(|by| methods.contains(by))
        }))
    }

    async fn end_every_session_proven_only_by(
        &mut self,
        person: Uuid,
        methods: &[AuthenticationMethod],
        now: OffsetDateTime,
    ) -> Result<Vec<(Uuid, SessionKind)>, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let mut ended = Vec::new();
        if let Some(sessions) = self.working.sessions.get_mut(&self.scope.realm().as_uuid()) {
            for session in sessions.iter_mut().filter(|session| {
                session.person == person
                    && session.state == SessionState::Active
                    && session.methods.iter().all(|by| methods.contains(by))
                    && session.expires_at > now
            }) {
                session.state = SessionState::Ended;
                ended.push((session.id, session.kind));
            }
        }
        ended.sort_unstable_by_key(|(session, _)| *session);
        Ok(ended)
    }

    async fn lock_person_sessions(&mut self, _person: Uuid) -> Result<(), StorageError> {
        // One unit of work at a time: nobody else holds her.
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)
    }

    async fn record_served_client(
        &mut self,
        session: Uuid,
        client_id: &str,
        now: OffsetDateTime,
    ) -> Result<ServedRecord, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let realm = self.scope.realm().as_uuid();
        let live = self.working.sessions.get(&realm).is_some_and(|sessions| {
            sessions.iter().any(|known| {
                known.id == session && known.state == SessionState::Active && known.expires_at > now
            })
        });
        if !live || self.is_marked(session) {
            return Ok(ServedRecord::SessionEnded);
        }
        let moved = self
            .working
            .backchannel_moves
            .get(&(realm, client_id.to_owned()))
            .copied();
        let lines = self.working.served_clients.entry(realm).or_default();
        let kept = lines
            .iter_mut()
            .find(|line| line.session == session && line.client_id == client_id);
        if let Some(line) = kept {
            // As the statement: served again since the client moved, the
            // line takes the instant of this service.
            if moved.is_some_and(|moved| line.first_served_at < moved) {
                line.first_served_at = now;
                return Ok(ServedRecord::Written);
            }
            return Ok(ServedRecord::AlreadyWritten);
        }
        lines.push(ServedLine {
            session,
            client_id: client_id.to_owned(),
            first_served_at: now,
        });
        Ok(ServedRecord::Written)
    }

    async fn record_served_client_and_sid(
        &mut self,
        session: Uuid,
        client_id: &str,
        drawn: Uuid,
        watched_at: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<(ServedRecord, Option<Uuid>, bool), StorageError> {
        let record = self.record_served_client(session, client_id, now).await?;
        let realm = self.scope.realm().as_uuid();
        let named = self
            .working
            .clients
            .get(&realm)
            .and_then(|clients| clients.iter().find(|client| client.client_id == client_id));
        let watched = named.is_some_and(|client| {
            client.enabled
                && client.session_origins.is_some()
                && watched_at.is_some_and(|uri| client.redirect_uris.iter().any(|kept| kept == uri))
        });
        let pairwise =
            named.is_some_and(|client| matches!(client.subject_type, SubjectType::Pairwise(_)));
        if record == ServedRecord::SessionEnded || !pairwise {
            return Ok((record, None, watched));
        }
        // As the unique rule of the schema: one identifier for each client.
        let taken = self
            .working
            .client_sids
            .iter()
            .any(|((of, _, client), sid)| *of == realm && client == client_id && *sid == drawn);
        let key = (realm, session, client_id.to_owned());
        let given = match self.working.client_sids.get(&key) {
            Some(_) if self.working.client_sids_seen_late => None,
            Some(kept) => Some(*kept),
            None if taken => None,
            None => {
                self.working.client_sids.insert(key, drawn);
                Some(drawn)
            }
        };
        Ok((record, given, watched))
    }

    async fn read_client_sid(
        &mut self,
        session: Uuid,
        client_id: &str,
    ) -> Result<Option<Uuid>, StorageError> {
        self.reads.client_sids.fetch_add(1, Ordering::Relaxed);
        let realm = self.scope.realm().as_uuid();
        Ok(self
            .working
            .client_sids
            .get(&(realm, session, client_id.to_owned()))
            .copied())
    }

    async fn list_served_clients(
        &mut self,
        sessions: &[Uuid],
        named: u32,
        told: u32,
        keeping: Option<Keeping>,
    ) -> Result<EndingClients, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let ranked = self.rank_served(sessions)?;
        let mut listed = EndingClients::default();
        for served in ranked.sessions {
            let count = u64::try_from(served.len()).map_err(|_| StorageError::Failed)?;
            let first = served
                .into_iter()
                .take(usize::try_from(named).unwrap_or(usize::MAX))
                .collect();
            listed.sessions.push(ServedClients { first, count });
        }
        listed.addressed = ranked.addressed;
        listed.to_tell_count =
            u64::try_from(ranked.to_tell.len()).map_err(|_| StorageError::Failed)?;
        let told = usize::try_from(told).unwrap_or(usize::MAX);
        let mut to_tell = ranked.to_tell;
        let past = to_tell.split_off(told.min(to_tell.len()));
        listed.to_tell = to_tell;
        // As the statement: the others are kept by the same reading.
        if let Some(keeping) = keeping {
            let realm = self.scope.realm().as_uuid();
            let kept = self.working.deferred_pairs.entry(realm).or_default();
            for (at, client) in past {
                let session = sessions[at];
                if kept
                    .iter()
                    .any(|pair| pair.session == session && pair.client_id == client.client_id)
                {
                    continue;
                }
                kept.push(KeptPair {
                    session,
                    client_id: client.client_id,
                    person: keeping.person,
                    self_registered: client.self_registered,
                    ended: keeping.ended,
                    until: keeping.until,
                });
                listed.kept += 1;
            }
        }
        Ok(listed)
    }

    async fn take_deferred_pairs(
        &mut self,
        most: u32,
        most_self_registered: u32,
        allowed: &ClientAllowances,
        now: OffsetDateTime,
    ) -> Result<DeferredPairs, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let realm = self.scope.realm().as_uuid();
        let clients = self
            .working
            .clients
            .get(&realm)
            .cloned()
            .unwrap_or_default();
        let host_moves = self.working.backchannel_moves.clone();
        // As the statement: still to be told, by its client as it is now.
        let find_told = |pair: &KeptPair| {
            let client = clients.iter().find(|client| {
                client.client_id == pair.client_id
                    && client.enabled
                    && client.backchannel_logout_uri.is_some()
            })?;
            let moved_at = host_moves.get(&(realm, pair.client_id.clone()));
            let moved = client.self_registered && moved_at.is_some_and(|at| *at > pair.ended);
            (!moved).then(|| client.clone())
        };
        let kept = self.working.deferred_pairs.entry(realm).or_default();
        // Those that expire first, a thousand at most.
        kept.sort_by_key(|pair| (pair.until, pair.session, pair.client_id.clone()));
        let expired = kept
            .iter()
            .take(MOST_EXPIRED_PAIRS)
            .take_while(|pair| pair.until <= now)
            .count();
        kept.drain(..expired);
        let mut dropped = u64::try_from(expired).map_err(|_| StorageError::Failed)?;
        kept.sort_by(|one, other| {
            (one.self_registered, one.ended, one.session, &one.client_id).cmp(&(
                other.self_registered,
                other.ended,
                other.session,
                &other.client_id,
            ))
        });
        // As the statement: the first `most` of each kind of the clients not
        // passed over are read, none of the second without a share, ranked
        // among those of their client.
        let allowance = |pair: &KeptPair| {
            let named = allowed.named.iter().find(|(id, _)| *id == pair.client_id);
            let kind = [allowed.admin_made, allowed.self_registered];
            named.map_or(kind[usize::from(pair.self_registered)], |(_, most)| *most)
        };
        let passed = |pair: &KeptPair| {
            let mut named = allowed.named.iter();
            named.any(|(id, most)| *id == pair.client_id && *most == 0)
        };
        let most = usize::try_from(most).unwrap_or(usize::MAX);
        let readable = [most, if most_self_registered > 0 { most } else { 0 }];
        let (mut read, mut ranks) = ([0_usize; 2], HashMap::<String, u32>::new());
        let (mut taken, mut left, mut self_registered) = (Vec::new(), Vec::new(), 0);
        let mut cut_short = false;
        for pair in kept.drain(..) {
            let kind = usize::from(pair.self_registered);
            if pair.until <= now || passed(&pair) || read[kind] >= readable[kind] {
                left.push(pair);
                continue;
            }
            read[kind] += 1;
            let rank = ranks.entry(pair.client_id.clone()).or_default();
            *rank += 1;
            let shared = !pair.self_registered || self_registered < most_self_registered;
            if *rank > allowance(&pair) {
                cut_short = true;
                left.push(pair);
            } else if taken.len() < most && shared {
                self_registered += u32::from(pair.self_registered);
                taken.push(pair);
            } else {
                left.push(pair);
            }
        }
        *kept = left;
        let cut_short = cut_short && !taken.is_empty();
        let mut pairs = Vec::new();
        let sids = &self.working.client_sids;
        let given = |session, client_id: &str| sids.get(&(realm, session, client_id.to_owned()));
        for pair in taken {
            let Some(client) = find_told(&pair) else {
                dropped += 1;
                continue;
            };
            pairs.push(DeferredPair {
                session: pair.session,
                person: pair.person,
                client: ServedClient {
                    client_sid: given(pair.session, &client.client_id).copied(),
                    client_id: client.client_id,
                    frontchannel_logout_uri: client.frontchannel_logout_uri,
                    backchannel_logout_uri: client.backchannel_logout_uri,
                    id_token_signed_response_alg: client.id_token_signed_response_alg,
                    self_registered: client.self_registered,
                    subject_type: client.subject_type,
                },
            });
        }
        Ok(DeferredPairs {
            pairs,
            dropped,
            cut_short,
        })
    }

    async fn end_browser_sessions_past(
        &mut self,
        person: Uuid,
        opened: Uuid,
        kept: u32,
        now: OffsetDateTime,
    ) -> Result<Option<Vec<Uuid>>, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        self.give_key_at_lock(person);
        let mut persons = self.persons_of_the_realm().iter();
        if !persons.any(|known| known.id == person && known.enabled) {
            return Ok(None);
        }
        let realm = self.scope.realm().as_uuid();
        let marks = self.working.session_endings.get(&realm).cloned();
        let is_marked = |session: &Session| marks.as_ref().is_some_and(|m| m.contains(&session.id));
        let opened_after = compute_oldest_live_opening(now);
        let Some(sessions) = self.working.sessions.get_mut(&realm) else {
            return Ok(Some(Vec::new()));
        };
        let (mut asked, mut open): (Vec<&mut Session>, Vec<&mut Session>) = sessions
            .iter_mut()
            .filter(|session| {
                session.person == person
                    && session.state == SessionState::Active
                    && session.kind == SessionKind::Browser
                    && session.authenticated_at > opened_after
                    && session.expires_at > now
                    && session.id != opened
            })
            .partition(|session| is_marked(session));
        open.sort_by_key(|session| std::cmp::Reverse((session.authenticated_at, session.id)));
        let others = usize::try_from(kept.saturating_sub(1)).unwrap_or(usize::MAX);
        asked.extend(open.into_iter().skip(others));
        let mut ended = Vec::new();
        for session in asked {
            session.state = SessionState::Ended;
            ended.push(session.id);
        }
        Ok(Some(ended))
    }

    async fn mark_session_ending(
        &mut self,
        person: Uuid,
        session: Uuid,
        asking: Option<Uuid>,
        now: OffsetDateTime,
    ) -> Result<bool, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let realm = self.scope.realm().as_uuid();
        let browser = self.working.sessions.get(&realm).is_some_and(|sessions| {
            sessions
                .iter()
                .any(|known| known.id == session && known.kind == SessionKind::Browser)
        });
        let asked_by_live =
            asking.is_none_or(|asking| self.is_session_markable(asking, person, now));
        if !browser || !self.is_session_markable(session, person, now) || !asked_by_live {
            return Ok(false);
        }
        let marks = self.working.session_endings.entry(realm).or_default();
        Ok(marks.insert(session))
    }

    async fn end_marked_sessions(
        &mut self,
        person: Uuid,
        sessions: &[Uuid],
        now: OffsetDateTime,
    ) -> Result<Vec<Uuid>, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        self.wait_for_the_sessions().await?;
        let realm = self.scope.realm().as_uuid();
        let marks = self
            .working
            .session_endings
            .get(&realm)
            .cloned()
            .unwrap_or_default();
        let mut ended = Vec::new();
        if let Some(kept) = self.working.sessions.get_mut(&realm) {
            for session in kept.iter_mut().filter(|session| {
                sessions.contains(&session.id)
                    && session.person == person
                    && marks.contains(&session.id)
                    && session.state == SessionState::Active
                    && session.expires_at > now
            }) {
                session.state = SessionState::Ended;
                ended.push(session.id);
            }
        }
        ended.sort_unstable();
        Ok(ended)
    }

    async fn list_live_browser_sessions(
        &mut self,
        person: Uuid,
        now: OffsetDateTime,
        most: u32,
        first: u32,
        counted_to: u32,
    ) -> Result<Vec<LiveBrowserSession>, StorageError> {
        self.reads.sessions.fetch_add(1, Ordering::Relaxed);
        let realm = self.scope.realm().as_uuid();
        let opened_after = compute_oldest_live_opening(now);
        let mut live: Vec<&Session> = self
            .working
            .sessions
            .get(&realm)
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .filter(|session| {
                session.person == person
                    && session.state == SessionState::Active
                    && session.kind == SessionKind::Browser
                    && session.authenticated_at > opened_after
                    && session.expires_at > now
                    && !self.is_marked(session.id)
            })
            .collect();
        live.sort_by_key(|session| std::cmp::Reverse((session.authenticated_at, session.id)));
        let lines = self.working.served_clients.get(&realm);
        Ok(live
            .into_iter()
            .take(usize::try_from(most).unwrap_or(usize::MAX))
            .map(|session| {
                let mut served: Vec<&str> = lines
                    .into_iter()
                    .flatten()
                    .filter(|line| line.session == session.id)
                    .map(|line| line.client_id.as_str())
                    .collect();
                served.sort_unstable();
                let counted = served
                    .len()
                    .min(usize::try_from(counted_to).unwrap_or(usize::MAX));
                served.truncate(usize::try_from(first).unwrap_or(usize::MAX));
                LiveBrowserSession {
                    id: session.id,
                    methods: session.methods.clone(),
                    authenticated_at: session.authenticated_at,
                    expires_at: session.expires_at,
                    first_clients: served.into_iter().map(str::to_owned).collect(),
                    clients_counted: u32::try_from(counted).unwrap_or(u32::MAX),
                }
            })
            .collect())
    }
}

/// How many expired pairs a unit removes at once, as the statement does.
const MOST_EXPIRED_PAIRS: usize = 1_000;

/// The clients `sessions` served, ranked as the statement ranks them.
struct Ranked {
    /// Of each session, in the order they were first served.
    sessions: Vec<Vec<ServedClient>>,
    /// Those to tell, of every session, in the order they are told.
    to_tell: Vec<(usize, ServedClient)>,
    addressed: u64,
}

impl MemoryUnitOfWork {
    fn rank_served(&self, sessions: &[Uuid]) -> Result<Ranked, StorageError> {
        let realm = self.scope.realm().as_uuid();
        let clients = self
            .working
            .clients
            .get(&realm)
            .map_or(&[][..], Vec::as_slice);
        let moved = |client_id: &str| {
            let key = (realm, client_id.to_owned());
            self.working.backchannel_moves.get(&key).copied()
        };
        let client_sids = &self.working.client_sids;
        let mut ranked = Ranked {
            sessions: Vec::new(),
            to_tell: Vec::new(),
            addressed: 0,
        };
        // Of every session: the client, when it was first served, whether it
        // is to be told, and the place of its session.
        let mut all: Vec<(OffsetDateTime, ServedClient, bool, usize)> = Vec::new();
        for (at, session) in sessions.iter().enumerate() {
            let mut served: Vec<(OffsetDateTime, ServedClient, bool, usize)> = self
                .working
                .served_clients
                .get(&realm)
                .into_iter()
                .flatten()
                .filter(|line| line.session == *session)
                .filter_map(|line| {
                    clients
                        .iter()
                        .find(|client| client.client_id == line.client_id && client.enabled)
                        .map(|client| {
                            let served = ServedClient {
                                client_id: client.client_id.clone(),
                                frontchannel_logout_uri: client.frontchannel_logout_uri.clone(),
                                backchannel_logout_uri: client.backchannel_logout_uri.clone(),
                                id_token_signed_response_alg: client.id_token_signed_response_alg,
                                self_registered: client.self_registered,
                                subject_type: client.subject_type.clone(),
                                client_sid: client_sids
                                    .get(&(realm, *session, client.client_id.clone()))
                                    .copied(),
                            };
                            let silenced = client.self_registered
                                && moved(&client.client_id)
                                    .is_some_and(|moved| moved > line.first_served_at);
                            let to_tell = client.backchannel_logout_uri.is_some() && !silenced;
                            (line.first_served_at, served, to_tell, at)
                        })
                })
                .collect();
            served.sort_by(|one, other| {
                (one.0, &one.1.client_id).cmp(&(other.0, &other.1.client_id))
            });
            ranked.sessions.push(
                served
                    .iter()
                    .map(|(_, client, _, _)| client.clone())
                    .collect(),
            );
            all.extend(served);
        }
        let addressed = all
            .iter()
            .filter(|(_, client, _, _)| client.backchannel_logout_uri.is_some())
            .count();
        ranked.addressed = u64::try_from(addressed).map_err(|_| StorageError::Failed)?;
        let mut to_tell: Vec<_> = all
            .into_iter()
            .filter(|(_, _, to_tell, _)| *to_tell)
            .collect();
        to_tell.sort_by(|one, other| {
            let key = |told: &(OffsetDateTime, ServedClient, bool, usize)| {
                (
                    told.1.self_registered,
                    told.0,
                    told.1.client_id.clone(),
                    sessions[told.3],
                )
            };
            key(one).cmp(&key(other))
        });
        ranked.to_tell = to_tell
            .into_iter()
            .map(|(_, client, _, at)| (at, client))
            .collect();
        Ok(ranked)
    }
}

#[async_trait]
impl ThrottleStore for MemoryUnitOfWork {
    async fn count_login_failures(
        &mut self,
        identifier_digest: &[u8],
        since: OffsetDateTime,
    ) -> Result<u32, StorageError> {
        let realm = self.scope.realm().as_uuid();
        Ok(self
            .working
            .login_failures
            .iter()
            .filter(|((owner, digest, bucket), _)| {
                *owner == realm && digest.as_slice() == identifier_digest && *bucket >= since
            })
            .map(|(_, failures)| *failures)
            .sum())
    }

    async fn record_login_failure(
        &mut self,
        identifier_digest: &[u8],
        bucket_start: OffsetDateTime,
    ) -> Result<(), StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let key = (
            self.scope.realm().as_uuid(),
            identifier_digest.to_vec(),
            bucket_start,
        );
        *self.working.login_failures.entry(key).or_default() += 1;
        Ok(())
    }

    async fn record_attempt_within(
        &mut self,
        identifier_digest: &[u8],
        bucket_start: OffsetDateTime,
        since: OffsetDateTime,
        most: u32,
    ) -> Result<bool, StorageError> {
        self.reads.attempts.fetch_add(1, Ordering::Relaxed);
        lock(&self.reads.link_steps).push("count");
        // One unit of work at a time: the count and the bucket it adds to
        // are one operation here.
        if self.count_login_failures(identifier_digest, since).await? >= most {
            return Ok(false);
        }
        self.record_login_failure(identifier_digest, bucket_start)
            .await?;
        Ok(true)
    }

    async fn forget_login_failures(
        &mut self,
        identifier_digest: &[u8],
    ) -> Result<(), StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let realm = self.scope.realm().as_uuid();
        self.working.login_failures.retain(|(owner, digest, _), _| {
            *owner != realm || digest.as_slice() != identifier_digest
        });
        Ok(())
    }
}

#[async_trait]
impl CodeStore for MemoryUnitOfWork {
    async fn read_link_standing(
        &mut self,
        id: Uuid,
        now: OffsetDateTime,
        counters: Option<&LinkCounters>,
    ) -> Result<Option<LinkStanding>, StorageError> {
        lock(&self.reads.link_steps).push("standing");
        let Some(pending) = self.read_pending_authorization(id, now).await? else {
            return Ok(None);
        };
        let (mut asked_for_address, mut mailed_in_realm) = (0, 0);
        if let Some(counters) = counters {
            let since = counters.window_start;
            asked_for_address = self.count_login_failures(&counters.address, since).await?;
            mailed_in_realm = self.count_login_failures(&counters.realm, since).await?;
        }
        let key = (self.scope.realm().as_uuid(), id);
        let link = self.working.sign_in_links.get(&key).map(|kept| LastLink {
            spent: kept.link_digest.is_none(),
            sends: kept.sends,
            sent_at: kept.sent_at,
        });
        Ok(Some(LinkStanding {
            pending,
            link,
            open_since: self.read_opening_of_the_realm(),
            asked_for_address,
            mailed_in_realm,
        }))
    }

    async fn keep_sign_in_link(&mut self, link: &NewLink) -> Result<KeptLink, StorageError> {
        lock(&self.reads.link_steps).push("keep");
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let realm = self.scope.realm().as_uuid();
        let mut waiting = self.working.pending_authorizations.get(&realm).into_iter();
        if !waiting.any(|pending| {
            pending.iter().any(|request| {
                request.id == link.request
                    && request.expires_at > link.sent_at
                    && request.first_factor.is_none()
                    && request.consent_session.is_none()
            })
        }) {
            return Ok(KeptLink::Gone);
        }
        let mailed = self
            .count_login_failures(&link.counter, link.window_start)
            .await?;
        if mailed >= link.most_mailed {
            return Ok(KeptLink::BudgetSpent);
        }
        let counted = u32::from(link.person.is_some());
        let bucket = (realm, link.counter.clone(), link.bucket_start);
        *self.working.login_failures.entry(bucket).or_default() += counted;
        let key = (realm, link.request);
        let last = self.working.sign_in_links.get(&key);
        if last.is_some_and(|last| {
            last.link_digest.is_none()
                || last.sent_at > link.last_sent_by
                || last.sends >= link.most_sends
        }) {
            return Ok(KeptLink::TooSoon);
        }
        let kept = KeptSignInLink {
            person: link.person,
            link_digest: Some(link.link_digest.clone()),
            address_digest: link.address_digest.clone(),
            sends: last.map_or(1, |last| last.sends + 1),
            sent_at: link.sent_at,
            expires_at: link.expires_at,
        };
        self.working.sign_in_links.insert(key, kept);
        if link.person.is_some() {
            self.insert_outbox_message(&link.mail).await?;
        }
        Ok(KeptLink::Kept {
            budget_left: link.most_mailed - mailed - counted,
        })
    }

    async fn spend_sign_in_link(
        &mut self,
        request: Uuid,
        digest: &[u8],
        now: OffsetDateTime,
    ) -> Result<Option<SpentLink>, StorageError> {
        lock(&self.reads.link_steps).push("spend");
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let key = (self.scope.realm().as_uuid(), request);
        let live =
            self.working.sign_in_links.get_mut(&key).filter(|kept| {
                kept.link_digest.as_deref() == Some(digest) && kept.expires_at > now
            });
        let Some(kept) = live else {
            return Ok(None);
        };
        kept.link_digest = None;
        let kept = kept.clone();
        let mut persons = self.persons_of_the_realm().iter();
        Ok(Some(SpentLink {
            address_digest: kept.address_digest,
            sent_at: kept.sent_at,
            person: persons.find(|known| Some(known.id) == kept.person).cloned(),
        }))
    }

    async fn insert_pending_authorization(
        &mut self,
        pending: &PendingAuthorization,
    ) -> Result<(), StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        self.working
            .pending_authorizations
            .entry(self.scope.realm().as_uuid())
            .or_default()
            .push(pending.clone());
        Ok(())
    }

    async fn read_pending_authorization(
        &mut self,
        id: Uuid,
        now: OffsetDateTime,
    ) -> Result<Option<PendingAuthorization>, StorageError> {
        self.reads
            .pending_authorizations
            .fetch_add(1, Ordering::Relaxed);
        Ok(self
            .working
            .pending_authorizations
            .get(&self.scope.realm().as_uuid())
            .and_then(|pending| {
                pending
                    .iter()
                    .find(|request| request.id == id && request.expires_at > now)
            })
            .cloned())
    }

    async fn mark_first_factor(
        &mut self,
        id: Uuid,
        person: Uuid,
        password: PasswordProof,
        key_proof: Option<&PendingKeyProof>,
        now: OffsetDateTime,
    ) -> Result<bool, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let waiting = self
            .working
            .pending_authorizations
            .get_mut(&self.scope.realm().as_uuid())
            .and_then(|pending| {
                pending
                    .iter_mut()
                    .find(|request| request.id == id && request.expires_at > now)
            });
        Ok(waiting.is_some_and(|request| {
            request.first_factor = Some(FirstFactor {
                person,
                password_changed_at: Some(password.set_at()),
            });
            request.key_proof = key_proof.cloned();
            true
        }))
    }

    async fn mark_consent_owed(
        &mut self,
        id: Uuid,
        session: Uuid,
        now: OffsetDateTime,
    ) -> Result<bool, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let waiting = self
            .working
            .pending_authorizations
            .get_mut(&self.scope.realm().as_uuid())
            .and_then(|pending| {
                pending.iter_mut().find(|request| {
                    request.id == id
                        && request.expires_at > now
                        && request.consent_session.is_none()
                })
            });
        Ok(waiting.is_some_and(|request| {
            request.consent_session = Some(session);
            true
        }))
    }

    async fn take_pending_authorization(
        &mut self,
        id: Uuid,
        now: OffsetDateTime,
    ) -> Result<Option<PendingAuthorization>, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let Some(pending) = self
            .working
            .pending_authorizations
            .get_mut(&self.scope.realm().as_uuid())
        else {
            return Ok(None);
        };
        // As the statement does: an expired request is neither returned nor removed.
        let Some(position) = pending
            .iter()
            .position(|request| request.id == id && request.expires_at > now)
        else {
            return Ok(None);
        };
        let taken = pending.remove(position);
        // As the key of the table does: the link goes with its request.
        let key = (self.scope.realm().as_uuid(), id);
        self.working.sign_in_links.remove(&key);
        Ok(Some(taken))
    }

    async fn insert_authorization_code(
        &mut self,
        code: &AuthorizationCode,
    ) -> Result<(), StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        self.working
            .authorization_codes
            .entry(self.scope.realm().as_uuid())
            .or_default()
            .push(KeptCode {
                code: code.clone(),
                spent_at: None,
                family: None,
                replayed_at: None,
            });
        Ok(())
    }

    async fn spend_authorization_code(
        &mut self,
        code_digest: &[u8],
        now: OffsetDateTime,
    ) -> Result<Option<AuthorizationCode>, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let Some(kept) = self.find_code(code_digest) else {
            return Ok(None);
        };
        if kept.spent_at.is_some() || kept.code.expires_at <= now {
            return Ok(None);
        }
        kept.spent_at = Some(now);
        Ok(Some(kept.code.clone()))
    }

    async fn bind_code_family(
        &mut self,
        code_digest: &[u8],
        family: Uuid,
    ) -> Result<bool, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let Some(kept) = self.find_code(code_digest) else {
            return Ok(false);
        };
        if kept.spent_at.is_none() || kept.replayed_at.is_some() {
            return Ok(false);
        }
        kept.family = Some(family);
        Ok(true)
    }

    async fn mark_code_replayed(
        &mut self,
        code_digest: &[u8],
        client_id: &str,
        now: OffsetDateTime,
    ) -> Result<Option<ReplayedCode>, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let Some(kept) = self.find_code(code_digest) else {
            return Ok(None);
        };
        if kept.spent_at.is_none() || kept.replayed_at.is_some() || kept.code.client_id != client_id
        {
            return Ok(None);
        }
        kept.replayed_at = Some(now);
        Ok(Some(ReplayedCode {
            person: kept.code.person,
            session: kept.code.session,
            family: kept.family,
        }))
    }

    async fn insert_pushed_request(
        &mut self,
        pushed: &PushedRequest,
        now: OffsetDateTime,
    ) -> Result<(), StorageError> {
        self.reads.pushed_inserts.fetch_add(1, Ordering::Relaxed);
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let kept = self
            .working
            .pushed_requests
            .entry(self.scope.realm().as_uuid())
            .or_default();
        // As the statement: the two that expired first, of this realm alone.
        for _ in 0..2 {
            let oldest = kept
                .iter()
                .enumerate()
                .filter(|(_, request)| request.expires_at < now)
                .min_by_key(|(_, request)| request.expires_at)
                .map(|(at, _)| at);
            if let Some(at) = oldest {
                kept.remove(at);
            }
        }
        kept.push(pushed.clone());
        Ok(())
    }

    async fn take_pushed_request(
        &mut self,
        reference_digest: &[u8; 32],
        client_id: &str,
        now: OffsetDateTime,
    ) -> Result<Option<PushedRequest>, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let Some(kept) = self
            .working
            .pushed_requests
            .get_mut(&self.scope.realm().as_uuid())
        else {
            return Ok(None);
        };
        let found = kept.iter().position(|request| {
            request.reference_digest == *reference_digest
                && request.client_id == client_id
                && request.expires_at > now
        });
        Ok(found.map(|at| kept.remove(at)))
    }
}

impl MemoryUnitOfWork {
    fn find_code(&mut self, code_digest: &[u8]) -> Option<&mut KeptCode> {
        self.working
            .authorization_codes
            .get_mut(&self.scope.realm().as_uuid())?
            .iter_mut()
            .find(|kept| kept.code.code_digest == code_digest)
    }
}

#[async_trait]
impl KnownBrowserStore for MemoryUnitOfWork {
    async fn remember_browser(
        &mut self,
        browser: &KnownBrowser,
        keep: u32,
    ) -> Result<(), StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let kept = self
            .working
            .known_browsers
            .entry(self.scope.realm().as_uuid())
            .or_default();
        match kept.iter_mut().find(|known| known.device == browser.device) {
            Some(known) if known.person == browser.person => known.expires_at = browser.expires_at,
            Some(_) => {}
            None => kept.push(browser.clone()),
        }
        let mut of_the_person: Vec<(OffsetDateTime, Uuid)> = kept
            .iter()
            .filter(|known| known.person == browser.person)
            .map(|known| (known.expires_at, known.device))
            .collect();
        // The order of the statement on Postgres: latest expiry first, then the device.
        of_the_person.sort_by(|left, right| right.0.cmp(&left.0).then(left.1.cmp(&right.1)));
        let limit = usize::try_from(keep).unwrap_or(usize::MAX);
        let forgotten: Vec<Uuid> = of_the_person
            .into_iter()
            .skip(limit)
            .map(|(_, device)| device)
            .collect();
        kept.retain(|known| !forgotten.contains(&known.device));
        Ok(())
    }

    async fn read_live_browsers(
        &mut self,
        devices: &[Uuid],
        now: OffsetDateTime,
    ) -> Result<Vec<KnownBrowser>, StorageError> {
        Ok(self
            .working
            .known_browsers
            .get(&self.scope.realm().as_uuid())
            .map(|kept| {
                kept.iter()
                    .filter(|known| devices.contains(&known.device) && known.expires_at > now)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default())
    }
}

fn count_codes(set: &KeptRecoveryCodes) -> u32 {
    u32::try_from(set.digests.len()).unwrap_or(u32::MAX)
}

#[async_trait]
impl AuthenticatorStore for MemoryUnitOfWork {
    async fn write_pending_totp(&mut self, pending: &PendingTotp) -> Result<bool, StorageError> {
        let outcome = self.refuse_stray_session(pending.session);
        self.record_refusal(outcome)?;
        let realm = self.scope.realm().as_uuid();
        if self
            .working
            .totp
            .get(&(realm, pending.person))
            .is_some_and(|known| known.confirmed_at.is_some())
        {
            return Ok(false);
        }
        let place = (realm, pending.session);
        let waiting = self.working.totp_enrollments.get(&place);
        if waiting.is_some_and(|known| known.person != pending.person) {
            return Ok(false);
        }
        self.working.totp_enrollments.insert(place, pending.clone());
        Ok(true)
    }

    async fn read_pending_totp(
        &mut self,
        session: Uuid,
    ) -> Result<Option<PendingTotp>, StorageError> {
        let place = (self.scope.realm().as_uuid(), session);
        Ok(self.working.totp_enrollments.get(&place).cloned())
    }

    async fn confirm_totp(
        &mut self,
        judged: &PendingTotp,
        step: i64,
        now: OffsetDateTime,
    ) -> Result<TotpConfirmation, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let realm = self.scope.realm().as_uuid();
        let place = (realm, judged.session);
        let active = self.working.sessions.get(&realm).is_some_and(|sessions| {
            sessions.iter().any(|session| {
                session.id == judged.session
                    && session.person == judged.person
                    && session.state == SessionState::Active
            })
        });
        let waiting = self.working.totp_enrollments.get(&place).filter(|known| {
            active && known.person == judged.person && known.sealed_secret == judged.sealed_secret
        });
        let Some(taken) = waiting.cloned() else {
            return Ok(TotpConfirmation::NothingWaits);
        };
        self.working.totp_enrollments.remove(&place);
        let held = (realm, taken.person);
        if self.working.totp.contains_key(&held) {
            return Ok(TotpConfirmation::AlreadyEnrolled);
        }
        let confirmed = TotpAuthenticator {
            person: taken.person,
            sealed_secret: taken.sealed_secret,
            confirmed_at: Some(self.date_factor(taken.person, now)),
            last_step: Some(step),
            created_at: taken.created_at,
        };
        self.working.totp.insert(held, confirmed);
        Ok(TotpConfirmation::Confirmed)
    }

    async fn read_totp_standing(
        &mut self,
        person: Uuid,
        session: Uuid,
    ) -> Result<TotpStanding, StorageError> {
        let realm = self.scope.realm().as_uuid();
        let held = self.working.totp.get(&(realm, person));
        let waiting = self.working.totp_enrollments.get(&(realm, session));
        Ok(TotpStanding {
            enrolled: held.is_some_and(|known| known.confirmed_at.is_some()),
            pending: waiting.is_some(),
        })
    }

    async fn read_totp(&mut self, person: Uuid) -> Result<Option<TotpAuthenticator>, StorageError> {
        Ok(self
            .working
            .totp
            .get(&(self.scope.realm().as_uuid(), person))
            .cloned())
    }

    async fn accept_totp_step(
        &mut self,
        person: Uuid,
        judged: &[u8],
        step: i64,
    ) -> Result<bool, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let Some(known) = self
            .working
            .totp
            .get_mut(&(self.scope.realm().as_uuid(), person))
        else {
            return Ok(false);
        };
        if known.sealed_secret != judged
            || known.confirmed_at.is_none()
            || known.last_step.is_some_and(|last| last >= step)
        {
            return Ok(false);
        }
        known.last_step = Some(step);
        Ok(true)
    }

    async fn delete_totp(&mut self, person: Uuid) -> Result<bool, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        Ok(self
            .working
            .totp
            .remove(&(self.scope.realm().as_uuid(), person))
            .is_some())
    }

    async fn count_code_attempt(
        &mut self,
        person: Uuid,
        _now: OffsetDateTime,
    ) -> Result<u32, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let attempts = self
            .working
            .code_attempts
            .entry((self.scope.realm().as_uuid(), person))
            .or_insert(0);
        *attempts = attempts.saturating_add(1);
        Ok(*attempts)
    }

    async fn clear_code_attempts(&mut self, person: Uuid) -> Result<(), StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        self.working
            .code_attempts
            .remove(&(self.scope.realm().as_uuid(), person));
        Ok(())
    }

    async fn clear_code_attempts_below(
        &mut self,
        person: Uuid,
        bound: u32,
    ) -> Result<(), StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let key = (self.scope.realm().as_uuid(), person);
        if self
            .working
            .code_attempts
            .get(&key)
            .is_some_and(|attempts| *attempts < bound)
        {
            self.working.code_attempts.remove(&key);
        }
        Ok(())
    }

    async fn read_held_factors(&mut self, person: Uuid) -> Result<HeldFactors, StorageError> {
        Ok(self.read_factors_held(person))
    }

    async fn read_recovery_codes(
        &mut self,
        person: Uuid,
    ) -> Result<Option<RecoveryCodes>, StorageError> {
        let place = (self.scope.realm().as_uuid(), person);
        let held = self.working.recovery_codes.get(&place);
        Ok(held.map(|set| RecoveryCodes {
            left: count_codes(set),
            drawn_at: set.drawn_at,
        }))
    }

    async fn replace_recovery_codes(
        &mut self,
        person: Uuid,
        digests: &[Vec<u8>],
        now: OffsetDateTime,
    ) -> Result<(), StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        // Postgres keeps no nanosecond.
        let nanoseconds = now.nanosecond() / 1_000 * 1_000;
        let drawn_at = now
            .replace_nanosecond(nanoseconds)
            .map_err(|_| StorageError::Failed)?;
        let held_since = self.date_factor(person, drawn_at);
        let place = (self.scope.realm().as_uuid(), person);
        let digests = digests.to_vec();
        let kept = self.working.recovery_codes.entry(place);
        kept.and_modify(|set| {
            set.drawn_at = drawn_at;
            set.digests.clone_from(&digests);
        })
        .or_insert(KeptRecoveryCodes {
            held_since,
            drawn_at,
            digests,
        });
        Ok(())
    }

    async fn spend_recovery_code(
        &mut self,
        person: Uuid,
        digest: &[u8],
    ) -> Result<bool, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let place = (self.scope.realm().as_uuid(), person);
        let Some(set) = self.working.recovery_codes.get_mut(&place) else {
            return Ok(false);
        };
        let left = set.digests.len();
        set.digests.retain(|kept| kept != digest);
        Ok(set.digests.len() < left)
    }

    async fn delete_recovery_codes(&mut self, person: Uuid) -> Result<Option<u32>, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let place = (self.scope.realm().as_uuid(), person);
        let removed = self.working.recovery_codes.remove(&place);
        Ok(removed.as_ref().map(count_codes))
    }

    async fn keep_reset_link(&mut self, link: &NewResetLink) -> Result<ResetKept, StorageError> {
        let mail = String::from_utf8_lossy(&link.mail.sealed_content);
        let sealed = mail.contains("/password/reset#").then_some("keep");
        lock(&self.reads.link_steps).extend(sealed);
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let person = self.find_who_may_reset(link.person);
        let address = Some(link.address.as_str());
        let Some((person, password)) =
            person.filter(|(person, _)| person.email.as_deref() == address)
        else {
            return Ok(ResetKept::NobodyMailed);
        };
        let (person, password_changed_at) = (person.id, password.changed_at);
        if self.working.reset_links_busy {
            return Err(StorageUnavailable::TimedOut.into());
        }
        let mailed = self.count_login_failures(&link.counter, link.window_start);
        let mailed = mailed.await?;
        if mailed >= link.most_mailed {
            return Ok(ResetKept::BudgetSpent);
        }
        self.record_login_failure(&link.counter, link.bucket_start)
            .await?;
        let key = (self.scope.realm().as_uuid(), link.token_digest.clone());
        let kept = KeptResetLink {
            person,
            password_changed_at,
            expires_at: link.expires_at,
        };
        self.working.reset_links.insert(key, kept);
        self.insert_outbox_message(&link.mail).await?;
        Ok(ResetKept::Mailed)
    }

    async fn read_reset_link(
        &mut self,
        token_digest: &[u8],
        now: OffsetDateTime,
    ) -> Result<Option<ResetRecipient>, StorageError> {
        let Some(person) = self.find_whose_password_a_link_sets(token_digest, now) else {
            return Ok(None);
        };
        let realm = self.scope.realm().as_uuid();
        Ok(Some(ResetRecipient {
            person: person.id,
            address: Zeroizing::new(person.email.unwrap_or_default()),
            locales: self.read_mail_locales(person.id).await?,
            data_key: self.working.find_latest_data_key(realm),
        }))
    }

    async fn replace_password(
        &mut self,
        token_digest: &[u8],
        person: Uuid,
        phc: &str,
        now: OffsetDateTime,
    ) -> Result<Option<OffsetDateTime>, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let whose = self.find_whose_password_a_link_sets(token_digest, now);
        if whose.is_none_or(|whose| whose.id != person) {
            return Ok(None);
        }
        Ok(Some(self.put_password(person, phc, now)))
    }
}

#[async_trait]
impl SecurityKeyStore for MemoryUnitOfWork {
    async fn insert_security_key(&mut self, key: &SecurityKey) -> Result<bool, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let created_at = self.date_factor(key.person, key.created_at);
        let keys = self
            .working
            .security_keys
            .entry(self.scope.realm().as_uuid())
            .or_default();
        if keys
            .iter()
            .any(|known| known.credential_id == key.credential_id)
        {
            return Ok(false);
        }
        keys.push(SecurityKey {
            created_at,
            ..key.clone()
        });
        Ok(true)
    }

    async fn list_security_keys(&mut self, person: Uuid) -> Result<Vec<SecurityKey>, StorageError> {
        let mut held: Vec<SecurityKey> = self
            .working
            .security_keys
            .get(&self.scope.realm().as_uuid())
            .into_iter()
            .flatten()
            .filter(|key| key.person == person)
            .cloned()
            .collect();
        held.sort_by(|left, right| {
            (left.created_at, &left.credential_id).cmp(&(right.created_at, &right.credential_id))
        });
        Ok(held)
    }

    async fn record_key_use(
        &mut self,
        judged: &SecurityKey,
        record: Option<&[u8]>,
        now: OffsetDateTime,
    ) -> Result<bool, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let Some(key) = self
            .working
            .security_keys
            .get_mut(&self.scope.realm().as_uuid())
            .and_then(|keys| {
                keys.iter_mut().find(|key| {
                    key.person == judged.person
                        && key.credential_id == judged.credential_id
                        && key.record == judged.record
                        && key.last_used_at == judged.last_used_at
                })
            })
        else {
            return Ok(false);
        };
        key.record = record.unwrap_or(&judged.record).to_vec();
        key.last_used_at = Some(now);
        Ok(true)
    }

    async fn delete_security_keys(&mut self, person: Uuid) -> Result<u64, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let Some(keys) = self
            .working
            .security_keys
            .get_mut(&self.scope.realm().as_uuid())
        else {
            return Ok(0);
        };
        let before = keys.len();
        keys.retain(|key| key.person != person);
        Ok(u64::try_from(before - keys.len()).unwrap_or(u64::MAX))
    }

    async fn write_key_enrollment(
        &mut self,
        session: Uuid,
        person: Uuid,
        state: &[u8],
        expires_at: OffsetDateTime,
    ) -> Result<(), StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let place = (self.scope.realm().as_uuid(), session);
        let started = self.working.key_enrollments.get(&place);
        if started.is_some_and(|(known, _, _)| *known != person) {
            return Ok(());
        }
        self.working
            .key_enrollments
            .insert(place, (person, state.to_vec(), expires_at));
        Ok(())
    }

    async fn take_key_enrollment(
        &mut self,
        session: Uuid,
        person: Uuid,
        now: OffsetDateTime,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let place = (self.scope.realm().as_uuid(), session);
        // As the statement does: an expired enrollment is neither returned nor removed.
        if self
            .working
            .key_enrollments
            .get(&place)
            .is_none_or(|(known, _, expires_at)| *known != person || *expires_at <= now)
        {
            return Ok(None);
        }
        Ok(self
            .working
            .key_enrollments
            .remove(&place)
            .map(|(_, state, _)| state))
    }
}
