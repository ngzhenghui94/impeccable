//! Feature scopes compose and stay attached to the original grant.
mod support;
use impeccable_account::{config::Account, login, session::Session};
use std::time::Duration;
use support::fake::{browser, Fake};

/// The scopes a sign-in asks for when the service offers `taste:read` (bit 1) and
/// `worlds:read` (bit 2).
fn offer(fake: &Fake, mask: u32) -> Vec<&'static str> {
    let mut k = fake.knobs.lock().unwrap();
    k.taste = mask & 1 != 0;
    k.worlds = mask & 2 != 0;
    let mut expected = vec!["account:read", "rules:read"];
    for (offered, scope) in [(k.taste, "taste:read"), (k.worlds, "worlds:read")] {
        if offered {
            expected.push(scope);
        }
    }
    expected
}

#[test]
fn every_offered_scope_combination_survives_refresh() {
    for mask in 0..4 {
        let fake = Fake::start();
        let expected = offer(&fake, mask);
        let env = fake.env(&format!("combined-scopes-{mask}"));
        login(&env, &mut |u| browser(u), Duration::from_secs(10)).unwrap();
        assert_eq!(fake.record.lock().unwrap().scopes, [expected.join(" ")]);
        let account = Account::from_env(&env).unwrap();
        let mut session = Session::load(&account).unwrap();
        assert_eq!(session.state.scopes, expected);
        session.refresh().unwrap();
        assert_eq!(session.state.scopes, expected);
    }
}

#[test]
fn omitted_scope_keeps_login_grants_and_refresh_features() {
    for mask in 0..4 {
        let fake = Fake::start();
        fake.knobs.lock().unwrap().omit_token_scope = true;
        let expected = offer(&fake, mask);
        let env = fake.env(&format!("omitted-scopes-{mask}"));
        login(&env, &mut |u| browser(u), Duration::from_secs(10)).unwrap();
        let account = Account::from_env(&env).unwrap();
        let mut session = Session::load(&account).unwrap();
        assert_eq!(session.state.scopes, expected);
        // Metadata changes must not enlarge an existing grant on refresh.
        offer(&fake, 3);
        session.refresh().unwrap();
        assert_eq!(session.state.scopes, expected);
    }
}

#[test]
fn sign_in_asks_for_worlds_read_only_where_it_is_offered() {
    // Catches: `impeccable world` 403ing for every fresh sign-in because login
    // never asked for the scope the seed route checks.
    for offered in [false, true] {
        let fake = Fake::start();
        fake.knobs.lock().unwrap().worlds = offered;
        let env = fake.env(&format!("worlds-scope-{offered}"));
        login(&env, &mut |u| browser(u), Duration::from_secs(10)).unwrap();
        let asked = fake.record.lock().unwrap().scopes.join(" ");
        assert_eq!(asked.split(' ').any(|s| s == "worlds:read"), offered, "{asked}");
    }
}
