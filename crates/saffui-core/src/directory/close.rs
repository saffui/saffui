//! Closing the account of a person, and reopening it: an administrator says
//! whether they may sign in, and ends every session they had.

use serde_json::json;
use uuid::Uuid;

use crate::app::App;
use crate::audit::EventKind;
use crate::audit::append::record_event;
use crate::authz::admin::{AdminCaller, commit_admin_change};
use crate::authz::roles::describe_actor;
use crate::error::{ErrorCode, Failure};
use crate::login::enroll::{Reach, close_sessions_of_factor_change, settle_ended_sessions};
use crate::login::session::AuthenticationMethod;
use crate::oidc::discovery::name_issuer;

/// Closes the account of a person for an administrator, and ends every
/// session of theirs, offline ones included. One another request holds is
/// passed over and named, and ends once the account is closed. An account
/// closed already is closed again: what remained ends, and the event says who
/// asked, and that it was not open. What the commit leaves is settled after it:
/// a caller that may drop the call runs it as a task.
///
/// # Errors
///
/// Returns [`ErrorCode::PersonNotFound`], or the storage failure, which
/// closes nothing.
pub async fn disable_person(app: &App, caller: &AdminCaller, person: Uuid) -> Result<(), Failure> {
    let mut work = app.storage.begin(caller.scope).await?;
    // First, holding nothing, as the order of the locks has it.
    work.take_offline_grant_turn(person).await?;
    let Some(was_open) = work.set_person_enabled(person, false).await? else {
        return Err(Failure::new(ErrorCode::PersonNotFound));
    };
    let issuer = name_issuer(&app.settings, &caller.realm);
    let reach = Reach::ProvenWith(&AuthenticationMethod::ALL);
    let closed =
        close_sessions_of_factor_change(app, work.as_mut(), &issuer, person, reach).await?;
    let mut told = closed.describe_ends(person);
    told["actor"] = describe_actor(caller);
    told["was_open"] = json!(was_open);
    record_event(app, work.as_mut(), EventKind::PersonDisabled, told).await?;
    commit_admin_change(work, caller).await?;
    settle_ended_sessions(app, caller.scope, person, &closed).await;
    Ok(())
}

/// Reopens the account of a person for an administrator, once every session
/// left is ended: one another request holds is waited for. Of an account that
/// is open, nothing is written. The caller runs it as [`disable_person`].
///
/// # Errors
///
/// Returns [`ErrorCode::PersonNotFound`], or the storage failure, busy past
/// the wait for a session, which leaves the account closed.
pub async fn enable_person(app: &App, caller: &AdminCaller, person: Uuid) -> Result<(), Failure> {
    let mut work = app.storage.begin(caller.scope).await?;
    match work.set_person_enabled(person, true).await? {
        None => return Err(Failure::new(ErrorCode::PersonNotFound)),
        Some(true) => {
            work.abandon().await;
            return Ok(());
        }
        Some(false) => {}
    }
    let issuer = name_issuer(&app.settings, &caller.realm);
    let closed =
        close_sessions_of_factor_change(app, work.as_mut(), &issuer, person, Reach::Every).await?;
    let mut told = closed.describe_ends(person);
    told["actor"] = describe_actor(caller);
    record_event(app, work.as_mut(), EventKind::PersonEnabled, told).await?;
    commit_admin_change(work, caller).await?;
    settle_ended_sessions(app, caller.scope, person, &closed).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use uuid::Uuid;

    use super::{disable_person, enable_person};
    use crate::authz::admin::AdminCaller;
    use crate::authz::capability::Capability;
    use crate::error::ErrorCode;
    use crate::login::enroll::tests::{answers, is_revoked, read_last_event, use_session};
    use crate::oidc::scenario::Scenario;
    use crate::ports::storage::StorageUnavailable::Unreachable;
    use crate::testkit::drive::complete;

    fn disable(scenario: &Scenario, caller: &AdminCaller, person: Uuid) -> Result<(), ErrorCode> {
        let closed = disable_person(&scenario.app, caller, person);
        complete(closed).map_err(|failure| failure.code)
    }

    fn enable(scenario: &Scenario, caller: &AdminCaller, person: Uuid) -> Result<(), ErrorCode> {
        let reopened = enable_person(&scenario.app, caller, person);
        complete(reopened).map_err(|failure| failure.code)
    }

    /// What the last event of `kind` says, whole.
    fn read_told(scenario: &Scenario, kind: &str) -> Value {
        read_last_event(scenario, kind)["payload"].clone()
    }

    fn describe(by: &str, person: Uuid, ended: &[Uuid], held: &[Uuid], notices: usize) -> Value {
        json!({
            "actor": { "client_id": by },
            "person_id": person,
            "ended_session_ids": ended,
            "sessions_ended": ended.len(),
            "sessions_held": held.len(),
            "held_session_ids": held,
            "backchannel_notices_queued": notices,
            "backchannel_clients_untold": 0,
            "backchannel_notices_deferred": 0,
        })
    }

    /// Browser or offline, each ends but the one whose end fails, which a
    /// second request ends, written in the name of whoever asked for it.
    #[test]
    fn closing_an_account_ends_every_session_and_a_second_request_what_remained() {
        let scenario = Scenario::start();
        scenario.register_posted("posted", "https://rp.saffui.github.io/backchannel", None);
        let mut used = use_session(&scenario, scenario.sign_in("openid").ticket);
        scenario.grant_in_session("posted", "openid", None, &used.ticket);
        let held = use_session(&scenario, scenario.sign_in("openid").ticket);
        let ada = scenario.find_ada();
        let first = scenario.name_administrator("first", &[Capability::UserWrite]);
        let second = scenario.name_administrator("second", &[Capability::UserWrite]);
        assert!(answers(&scenario, &mut used));
        scenario.storage.hold_session(held.offline);
        scenario.storage.fail_marked_endings(&[Unreachable]);

        assert_eq!(disable(&scenario, &first, ada), Ok(()));

        let mut ended = [used.ticket.session, used.offline, held.ticket.session];
        ended.sort_unstable();
        let mut expected = describe("first", ada, &ended, &[held.offline], 1);
        expected["was_open"] = json!(true);
        assert_eq!(read_told(&scenario, "person.disabled"), expected);
        assert_eq!(scenario.read_notices().len(), 1, "their client is told");
        assert!(!answers(&scenario, &mut used));
        let tokens = [&used.refresh_token, &held.refresh_token];
        assert_eq!(tokens.map(|token| is_revoked(&scenario, token)), [true; 2]);
        let active = scenario.storage.count_active_sessions(ada);
        assert_eq!(active, 1, "the one whose end failed");

        assert_eq!(disable(&scenario, &second, ada), Ok(()));

        let mut expected = describe("second", ada, &[], &[held.offline], 0);
        expected["was_open"] = json!(false);
        assert_eq!(read_told(&scenario, "person.disabled"), expected);
        assert_eq!(scenario.storage.count_active_sessions(ada), 0);
    }

    /// The end of a session held as the account closed failed: active still,
    /// it would answer again were it left as the account reopens.
    #[test]
    fn reopening_an_account_ends_what_remained_and_lets_the_password_sign_in() {
        let scenario = Scenario::start();
        let mut kept = use_session(&scenario, scenario.sign_in("openid").ticket);
        let ada = scenario.find_ada();
        let caller = scenario.name_operator(&[Capability::UserWrite]);
        scenario.storage.hold_session(kept.offline);
        scenario.storage.fail_marked_endings(&[Unreachable]);
        assert_eq!(disable(&scenario, &caller, ada), Ok(()));
        assert_eq!(scenario.storage.count_active_sessions(ada), 1);

        assert_eq!(enable(&scenario, &caller, ada), Ok(()));

        let expected = describe("operator", ada, &[kept.offline], &[], 0);
        assert_eq!(read_told(&scenario, "person.enabled"), expected);
        assert_eq!(scenario.storage.count_active_sessions(ada), 0);
        assert!(!answers(&scenario, &mut kept));
        let mut after = use_session(&scenario, scenario.sign_in("openid").ticket);
        let written = scenario.read_event_kinds();
        assert_eq!(enable(&scenario, &caller, ada), Ok(()), "open already");
        let nobody = Uuid::from_u128(9);
        for refused in [disable, enable].map(|ask| ask(&scenario, &caller, nobody)) {
            assert_eq!(refused, Err(ErrorCode::PersonNotFound));
        }
        assert_eq!(scenario.read_event_kinds(), written, "nothing is written");
        assert!(answers(&scenario, &mut after));
    }

    /// A browser session left on a closed account ends as it reopens: the client
    /// it served is told at its address, and the tokens it gave are revoked.
    #[test]
    fn reopening_an_account_tells_the_clients_of_what_remained_and_revokes_its_tokens() {
        let scenario = Scenario::start();
        scenario.register_posted("posted", "https://rp.saffui.github.io/backchannel", None);
        let left = use_session(&scenario, scenario.sign_in("openid").ticket);
        let posted = scenario.grant_in_session("posted", "openid", None, &left.ticket);
        let ada = scenario.find_ada();
        let caller = scenario.name_operator(&[Capability::UserWrite]);
        scenario.storage.touch_state(|state| {
            let mut persons = state.persons.values_mut().flatten();
            let known = persons.find(|known| known.id == ada);
            known.expect("ada").enabled = false;
        });

        assert_eq!(enable(&scenario, &caller, ada), Ok(()));

        let mut ended = [left.ticket.session, left.offline];
        ended.sort_unstable();
        let expected = describe("operator", ada, &ended, &[], 1);
        assert_eq!(read_told(&scenario, "person.enabled"), expected);
        assert_eq!(scenario.read_notices().len(), 1, "their client is told");
        let of_posted = posted.refresh_token.expect("a refresh token");
        let tokens = [&left.refresh_token, &of_posted];
        assert_eq!(tokens.map(|token| is_revoked(&scenario, token)), [true; 2]);
    }
}
