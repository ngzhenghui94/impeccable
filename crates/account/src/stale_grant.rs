//! Whether `login` should sign in again because the service now offers a scope this sign-in lacks.
use crate::{config::Account, http::Client, oauth, store::State};
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(2);

/// The scopes a sign-in asks for beyond the base ones, each only while the service
/// lists it (`oauth::scopes`).
const OPTIONAL: [&str; 2] = [oauth::TASTE_READ_SCOPE, oauth::WORLDS_SCOPE];

fn offered(m: &oauth::Metadata, scope: &str) -> bool {
    match scope {
        oauth::TASTE_READ_SCOPE => m.taste,
        oauth::WORLDS_SCOPE => m.worlds,
        other => m.mcp.contains(&other),
    }
}

fn holds(state: &State, scope: &str) -> bool {
    match scope {
        oauth::TASTE_READ_SCOPE => state.taste,
        _ => state.scopes.iter().any(|s| s == scope),
    }
}

/// Whether a fresh sign-in would add a scope this one lacks and the service now offers:
/// then `login` signs in again rather than saying it already is.
/// Every scope `oauth::scopes` can ask for is checked, against one metadata read.
pub(crate) fn fresh_sign_in_adds(account: &Account, state: &State) -> bool {
    // The MCP scopes (`impeccable mcp`, REN-2053) too, where the service offers them.
    let missing: Vec<&str> = OPTIONAL
        .into_iter()
        .chain(oauth::MCP_SCOPES)
        .filter(|scope| !holds(state, scope))
        .collect();
    if missing.is_empty() {
        return false;
    }
    let account = account.clone();
    crate::session::read_within(DEADLINE, move || {
        oauth::metadata(&Client::with_deadline(&account, DEADLINE), &account)
            .is_ok_and(|m| missing.iter().any(|scope| offered(&m, scope)))
    })
    .unwrap_or(false)
}
