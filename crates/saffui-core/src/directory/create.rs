//! What an administrator does with the people of a realm.

use serde_json::json;

use super::{Person, check_password_bounds, normalize_email, normalize_username};
use crate::app::App;
use crate::audit::EventKind;
use crate::audit::append::record_event;
use crate::authz::admin::{AdminCaller, commit_admin_change};
use crate::authz::roles::describe_actor;
use crate::clients::is_unshowable;
use crate::error::{ErrorCode, Failure};
use crate::ids::mint_id;
use crate::ports::crypto::PasswordHashingFailure;
use crate::ports::storage::StorageError;
use crate::secret::Secret;
use crate::tenancy::RealmScope;
use crate::tenancy::settings::{admit_person, read_stored_settings};

pub struct NewPerson<'a> {
    pub username: &'a str,
    pub email: Option<&'a str>,
    pub display_name: Option<&'a str>,
    pub password: Option<Secret>,
    /// The administrator who asks, when one does.
    pub created_by: Option<&'a AdminCaller>,
}

pub(crate) fn translate_hashing_failure(failure: PasswordHashingFailure) -> Failure {
    match failure {
        PasswordHashingFailure::Busy => Failure::new(ErrorCode::HashingBusy),
        PasswordHashingFailure::Failed => Failure::new(ErrorCode::CryptoUnavailable),
    }
}

/// Creates a person, with a first password when one is given.
///
/// The password is hashed before the unit of work that writes opens: a
/// transaction is never held across work that is slow on purpose.
///
/// # Errors
///
/// Returns the code of what is refused, [`ErrorCode::UsernameTaken`] or
/// [`ErrorCode::EmailTaken`], [`ErrorCode::RealmQuotaReached`] or
/// [`ErrorCode::RealmSettingsUnreadable`], [`ErrorCode::HashingBusy`] when
/// too many passwords are being hashed, or the storage failure.
pub async fn create_person(
    app: &App,
    scope: RealmScope,
    wanted: NewPerson<'_>,
) -> Result<Person, Failure> {
    let username = normalize_username(wanted.username)?;
    let email = wanted.email.map(normalize_email).transpose()?;
    let display_name = wanted
        .display_name
        .map(str::trim)
        .filter(|name| !name.is_empty());
    if display_name
        .is_some_and(|name| name.chars().count() > 120 || name.chars().any(is_unshowable))
    {
        return Err(Failure::new(ErrorCode::DisplayNameInvalid));
    }
    let hash = match wanted.password {
        Some(password) => {
            check_password_bounds(password.expose())?;
            // Taken first: busy hashers refuse before the database is asked.
            let share = app
                .hashing_shares
                .take(scope.realm(), None)
                .ok_or_else(|| Failure::new(ErrorCode::HashingBusy))?;
            {
                let mut work = app.storage.begin(scope).await?;
                let settings =
                    read_stored_settings(scope, work.read_realm_settings().await?.as_ref())?;
                admit_person(work.as_mut(), &settings).await?;
                // Ended, not dropped: its connection is back before the hash,
                // and the creation does not open a second one meanwhile.
                work.abandon().await;
            }
            Some(
                app.hasher
                    .hash_password(password, Box::new(share))
                    .await
                    .map_err(translate_hashing_failure)?,
            )
        }
        None => None,
    };

    let person = Person {
        id: mint_id(app)?,
        username,
        email,
        email_verified: false,
        display_name: display_name.map(str::to_owned),
        enabled: true,
        created_at: app.now(),
    };
    let mut work = app.storage.begin(scope).await?;
    let settings = read_stored_settings(scope, Some(&work.lock_realm_settings().await?))?;
    admit_person(work.as_mut(), &settings).await?;
    work.insert_person(&person)
        .await
        .map_err(|error| match error {
            StorageError::Taken("username") => Failure::new(ErrorCode::UsernameTaken),
            StorageError::Taken("email") => Failure::new(ErrorCode::EmailTaken),
            other => other.into(),
        })?;
    if let Some(hash) = hash {
        work.insert_password(person.id, &hash, person.created_at)
            .await?;
    }
    // The identifier, not the name or the address: an audit chain is kept
    // long after a person asks to be forgotten.
    let mut created = json!({ "person_id": person.id.to_string() });
    if let Some(caller) = wanted.created_by {
        created["actor"] = describe_actor(caller);
    }
    record_event(app, work.as_mut(), EventKind::PersonCreated, created).await?;
    match wanted.created_by {
        Some(caller) => commit_admin_change(work, caller).await?,
        None => work.commit().await?,
    }
    Ok(person)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::future::Future;
    use std::pin::pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Waker};

    use async_trait::async_trait;
    use serde_json::json;

    use super::{NewPerson, create_person};
    use crate::authz::capability::Capability;
    use crate::error::ErrorCode;
    use crate::oidc::scenario::Scenario;
    use crate::ports::crypto::{HashingGuard, PasswordHasher, PasswordHashingFailure};
    use crate::secret::Secret;
    use crate::testkit::crypto::{HoldingHasher, InstantHasher};
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::create_realm;
    use crate::testkit::memory::MemoryStorage;

    /// Hashes as [`InstantHasher`] does, and counts the passwords it hashed.
    #[derive(Default)]
    pub(crate) struct CountingHasher(pub(crate) AtomicUsize);

    #[async_trait]
    impl PasswordHasher for CountingHasher {
        async fn hash_password(
            &self,
            password: Secret,
            guard: HashingGuard,
        ) -> Result<String, PasswordHashingFailure> {
            self.0.fetch_add(1, Ordering::SeqCst);
            InstantHasher.hash_password(password, guard).await
        }

        async fn verify_password(
            &self,
            password: Secret,
            stored: String,
            guard: HashingGuard,
        ) -> Result<bool, PasswordHashingFailure> {
            InstantHasher.verify_password(password, stored, guard).await
        }
    }

    fn ask<'a>(username: &'a str, email: Option<&'a str>, password: &[u8]) -> NewPerson<'a> {
        NewPerson {
            username,
            email,
            display_name: None,
            password: Some(Secret::new(password.to_vec())),
            created_by: None,
        }
    }

    #[test]
    fn a_person_is_kept_as_typed_once_normalized_and_recorded_by_identifier_alone() {
        let scenario = Scenario::start();
        let caller = scenario.name_operator(&[Capability::UserWrite]);
        let wanted = NewPerson {
            created_by: Some(&caller),
            display_name: Some("  Ada Lovelace "),
            ..ask(
                " Lovelace ",
                Some("Lovelace@Example.ORG"),
                b"correct horse battery",
            )
        };

        let person =
            complete(create_person(&scenario.app, scenario.scope, wanted)).expect("a person");

        assert_eq!(person.username, "lovelace");
        assert_eq!(person.email.as_deref(), Some("lovelace@example.org"));
        assert_eq!(person.display_name.as_deref(), Some("Ada Lovelace"));
        assert!(person.enabled && !person.email_verified);
        let created = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
            .last()
            .cloned()
            .expect("an event");
        assert_eq!(created["kind"], "person.created");
        assert_eq!(created["payload"]["person_id"], person.id.to_string());
        assert_eq!(created["payload"]["actor"]["client_id"], "operator");
        let told = created.to_string();
        // Not a letter of these is a hexadecimal digit: no identifier holds them.
        assert!(
            !told.to_lowercase().contains("lovelace"),
            "a chain is kept long after a person asks to be forgotten: {told}"
        );
    }

    #[test]
    fn a_name_or_an_address_taken_a_name_that_cannot_be_shown_and_a_password_out_of_bounds_are_refused()
     {
        let (app, _storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let create = |wanted: NewPerson<'_>| {
            complete(create_person(&app, scope, wanted))
                .map(|_| ())
                .map_err(|failure| failure.code)
        };
        assert_eq!(
            create(ask("ada", Some("ada@example.org"), b"12345678")),
            Ok(())
        );

        assert_eq!(
            create(ask("ADA", None, b"12345678")),
            Err(ErrorCode::UsernameTaken)
        );
        assert_eq!(
            create(ask("bob", Some("ADA@example.org"), b"12345678")),
            Err(ErrorCode::EmailTaken)
        );
        assert_eq!(
            create(ask("bob", None, b"1234567")),
            Err(ErrorCode::PasswordUnacceptable)
        );
        assert_eq!(
            create(ask("bob", None, &[b'a'; 1025])),
            Err(ErrorCode::PasswordUnacceptable)
        );
        assert_eq!(
            create(ask("bob smith", None, b"12345678")),
            Err(ErrorCode::UsernameInvalid)
        );
        assert_eq!(
            create(ask("bob", Some("bob"), b"12345678")),
            Err(ErrorCode::EmailInvalid)
        );
        for name in ["Bob\u{202e}evil", "Bob\u{200b}", "Bob\nSmith"] {
            let wanted = NewPerson {
                display_name: Some(name),
                ..ask("bob", None, b"12345678")
            };
            assert_eq!(
                create(wanted),
                Err(ErrorCode::DisplayNameInvalid),
                "{name:?}"
            );
        }
        assert_eq!(create(ask("bob", None, b"12345678")), Ok(()));
    }

    #[test]
    fn a_creation_given_up_while_the_password_is_hashed_keeps_the_share_of_its_realm() {
        let (mut app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let hasher = Arc::new(HoldingHasher::default());
        app.hasher = hasher.clone();
        hasher.hold_next();

        // Polled once, to the hasher, then dropped: a caller that hangs up.
        {
            let mut given_up = pin!(create_person(&app, scope, ask("ada", None, b"12345678")));
            let polled = given_up
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()));
            assert!(polled.is_pending(), "the password is being hashed");
        }
        // Four hashers: a realm holds two, the one given up and this one.
        let held = app
            .hashing_shares
            .take(scope.realm(), None)
            .expect("a share");
        let create = || {
            complete(create_person(&app, scope, ask("ada", None, b"12345678")))
                .map(|_| ())
                .map_err(|failure| failure.code)
        };

        let begun = storage.count_units_of_work();
        assert_eq!(
            create(),
            Err(ErrorCode::HashingBusy),
            "the share went with the work"
        );
        assert_eq!(storage.count_units_of_work(), begun, "nor a unit of work");
        hasher.finish_held();
        assert_eq!(create(), Ok(()), "the hash done, the realm is served");
        drop(held);
    }

    #[test]
    fn a_full_realm_or_settings_it_cannot_use_refuse_a_password_before_it_is_hashed() {
        let (mut app, _storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let hasher = Arc::new(CountingHasher::default());
        app.hasher = hasher.clone();
        let write = |settings: serde_json::Value| {
            let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
            complete(work.write_realm_settings(&settings)).expect("settings");
            complete(work.commit()).expect("a commit");
        };
        let create = |wanted: NewPerson<'_>| {
            complete(create_person(&app, scope, wanted))
                .map(|_| ())
                .map_err(|failure| failure.code)
        };
        write(json!({ "max_persons": 1 }));
        let first = NewPerson {
            password: None,
            ..ask("ada", None, b"12345678")
        };
        assert_eq!(create(first), Ok(()));

        assert_eq!(
            create(ask("bob", None, b"12345678")),
            Err(ErrorCode::RealmQuotaReached)
        );
        write(json!({ "max_persons": "many" }));
        assert_eq!(
            create(ask("bob", None, b"12345678")),
            Err(ErrorCode::RealmSettingsUnreadable)
        );
        assert_eq!(
            hasher.0.load(Ordering::SeqCst),
            0,
            "nothing refused is hashed"
        );
    }
}
