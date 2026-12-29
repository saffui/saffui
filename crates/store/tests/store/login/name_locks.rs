//! The two counters that lock a name are taken in one order by whoever takes
//! both, the day before the window: none waits for one that waits for it.

use std::sync::Arc;
use std::time::Duration;

use pgcore::APP_ROLE;
use pgcore::pool::PoolSettings;
use pgcore::testkit::TestDatabase;
use saffui_core::app::App;
use saffui_core::authz::admin::authorize_admin_call;
use saffui_core::authz::capability::Capability;
use saffui_core::error::ErrorCode;
use saffui_core::login::flow::sign_in_with_password;
use saffui_core::login::throttle::{start_bucket, start_long_bucket};
use saffui_core::login::unlock::unlock_person;
use saffui_core::secret::Secret;
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::clock::FixedClock;
use saffui_core::testkit::fixtures::{create_administrator, create_person, create_realm};
use time::OffsetDateTime;

use crate::support::locks::{ON_A_ROW, wait_for_waiter};
use crate::support::{self, connect};

/// Holds the row of the day until `writer` waits for it, checks that the one
/// of the window is free then, and returns what `writer` answers once it may.
async fn check_that_the_day_comes_first(
    app: &App,
    database: &TestDatabase,
    scope: RealmScope,
    writer: impl Future<Output = Result<(), ErrorCode>> + Send + 'static,
) -> Result<(), ErrorCode> {
    let observer = connect(database, APP_ROLE).await;
    let holder = connect(database, APP_ROLE).await;
    holder
        .batch_execute(&format!(
            "BEGIN; SELECT set_config('saffui.tenant', '{}', true), \
             set_config('saffui.realm', '{}', true)",
            scope.tenant().as_uuid(),
            scope.realm().as_uuid()
        ))
        .await
        .expect("a scoped transaction");
    let take = async |bucket: OffsetDateTime| {
        holder
            .query(
                "SELECT 1 FROM login_failures WHERE bucket_start = $1 FOR UPDATE NOWAIT",
                &[&bucket],
            )
            .await
            .map(|rows| rows.len())
            .map_err(|refused| refused.code().cloned())
    };
    let (day, window) = (start_long_bucket(app.now()), start_bucket(app.now()));
    assert_eq!(take(day).await, Ok(1), "one row of the day");
    let writer = tokio::spawn(writer);
    assert!(
        wait_for_waiter(&observer, ON_A_ROW, &writer).await,
        "the writer waits for the day"
    );
    assert_eq!(take(window).await, Ok(1), "and has not taken the window");
    holder.batch_execute("ROLLBACK").await.expect("a rollback");
    writer.await.expect("an answer")
}

#[tokio::test]
async fn a_failure_and_an_unlock_of_one_name_take_its_day_before_its_window() {
    let (mut app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let clock = FixedClock::default();
    // Past the hour: the day and the window start at two instants, which
    // tell their rows apart.
    clock.advance(Duration::from_mins(10));
    app.clock = Arc::new(clock);
    let scope = create_realm(&app, "acme").await;
    create_person(&app, scope, "ada", "correct horse battery").await;
    let guess = |app: App| async move {
        let password = Secret::new(b"a guess".to_vec());
        sign_in_with_password(&app, scope, "ada", password, None, &[])
            .await
            .map(|_| ())
            .map_err(|failure| failure.code)
    };
    let writes = Capability::UserWrite;
    let token = create_administrator(&app, "acme", scope, "operator", &[writes]).await;
    let caller = authorize_admin_call(&app, "acme", Some(&token), writes).await;
    let caller = caller.expect("an administrator");
    let unlock = |app: App| async move {
        unlock_person(&app, &caller, "ada")
            .await
            .map_err(|failure| failure.code)
    };
    let refused = Err(ErrorCode::SignInFailed);
    assert_eq!(guess(app.clone()).await, refused, "a row for each counter");

    let failed = check_that_the_day_comes_first(&app, &database, scope, guess(app.clone())).await;
    let unlocked =
        check_that_the_day_comes_first(&app, &database, scope, unlock(app.clone())).await;

    assert_eq!(failed, refused);
    assert_eq!(unlocked, Ok(()));
}
