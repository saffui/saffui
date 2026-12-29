//! Whether a realm takes links to sign in, and since when. Closed, it
//! silences every session a link alone opened; opened again, it brings none
//! of them back.

use serde_json::json;

use crate::app::App;
use crate::audit::EventKind;
use crate::audit::append::record_event;
use crate::authz::admin::{AdminCaller, commit_admin_change};
use crate::authz::roles::describe_actor;
use crate::error::Failure;

/// Tells whether the realm of the caller is open to sign-in by link.
///
/// # Errors
///
/// Returns the storage failure.
pub async fn read_sign_in_link(app: &App, caller: &AdminCaller) -> Result<bool, Failure> {
    let mut work = app.storage.begin(caller.scope).await?;
    Ok(work.read_sign_in_links_since().await?.is_some())
}

/// Opens the realm of the caller to sign-in by link, or closes it. Opening
/// one already open changes nothing of what answers there.
///
/// The row of the sign-in policy is held until the commit, the head of the
/// chain taken last: of two changes at once, the second waits for the first
/// whole.
///
/// # Errors
///
/// Returns the storage failure.
pub async fn change_sign_in_link(
    app: &App,
    caller: &AdminCaller,
    open: bool,
) -> Result<(), Failure> {
    let mut work = app.storage.begin(caller.scope).await?;
    work.lock_sign_in_policy().await?;
    // Read once the row is held: a session may open while another holds it.
    let opened_at = open.then(|| app.now());
    work.write_sign_in_links_since(opened_at).await?;
    let told = json!({
        "part": "sign_in_link",
        "actor": describe_actor(caller),
        "open": open,
    });
    record_event(app, work.as_mut(), EventKind::RealmSettingsChanged, told).await?;
    commit_admin_change(work, caller).await?;
    Ok(())
}
