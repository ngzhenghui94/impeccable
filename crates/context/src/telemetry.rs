//! Leftover opt-out check for signed-in account uploads.
//!
//! The anonymous usage telemetry (the choice ping, its headers and the
//! `telemetry` verb) is gone. `opt_out_reason` stays only because
//! `crates/account` still calls it; delete this module with those callers.

use crate::jsp;
use crate::util::{safe_read, Env};
use serde_json::Value;

/// An opt-out variable is set when it is non-empty and not `0` or `false`
/// (any case): `DO_NOT_TRACK=1` opts out, `DO_NOT_TRACK=0` does not.
fn env_opts_out(v: Option<&String>) -> bool {
    v.map(|v| v.trim()).is_some_and(|v| !v.is_empty() && v != "0" && !v.eq_ignore_ascii_case("false"))
}

/// The user-level config, `~/.impeccable/config.json`.
fn user_config_path(env: &Env) -> String {
    jsp::join(&[&crate::util::homedir(env), ".impeccable", "config.json"])
}

fn config_says_off(path: &str) -> bool {
    safe_read(path).and_then(|t| serde_json::from_str::<Value>(&t).ok()).and_then(|v| v.get("telemetry").and_then(Value::as_bool)) == Some(false)
}

/// Why telemetry is off, or `None` when it is on: `DO_NOT_TRACK` or
/// `IMPECCABLE_NO_TELEMETRY` (`env_opts_out`), `"telemetry": false` in the
/// user config, or in the project's `.impeccable/config.json` /
/// `config.local.json` (a project may opt everyone out; nothing opts back in
/// over an off anywhere).
pub fn opt_out_reason(env: &Env, cwd: &str) -> Option<String> {
    for var in ["DO_NOT_TRACK", "IMPECCABLE_NO_TELEMETRY"] {
        if env_opts_out(env.get(var)) {
            return Some(format!("{} is set", var));
        }
    }
    let user = user_config_path(env);
    if config_says_off(&user) {
        return Some(format!("\"telemetry\": false in {}", impeccable_common::jsp::to_posix(&user)));
    }
    // The project config is read where `context` reads its defaults: the
    // working directory, the resolved project root, then the repo root.
    let project = crate::context::resolve_project(cwd, &crate::target_args::TargetOptions::default(), env);
    let mut roots: Vec<String> = Vec::new();
    for r in [cwd, project.project_root.as_str(), project.repo_root.as_str()] {
        if r.is_empty() {
            continue;
        }
        let a = jsp::resolve(r, &[]);
        if !roots.contains(&a) {
            roots.push(a);
        }
    }
    for root in &roots {
        for name in ["config.local.json", "config.json"] {
            let p = jsp::join(&[root, ".impeccable", name]);
            if config_says_off(&p) {
                // Shown with forward slashes on every platform, like every
                // path the engine prints.
                let shown = jsp::relative(cwd, cwd, &p);
                return Some(format!("\"telemetry\": false in {}", impeccable_common::jsp::to_posix(if shown.is_empty() { &p } else { &shown })));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> String {
        let dir = std::env::temp_dir().join(format!("impeccable-telemetry-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.to_string_lossy().into_owned()
    }

    fn env(pairs: &[(&str, &str)]) -> Env {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn opt_outs_follow_the_env_convention_and_both_configs() {
        let cwd = temp_dir("optout");
        let home = format!("{}/home", cwd);
        let base = |extra: &[(&str, &str)]| {
            let mut e = env(&[("HOME", home.as_str()), ("USERPROFILE", home.as_str())]);
            for (k, v) in extra {
                e.insert(k.to_string(), v.to_string());
            }
            e
        };
        assert_eq!(opt_out_reason(&base(&[]), &cwd), None);
        for v in ["1", "true", "yes", "anything"] {
            assert!(opt_out_reason(&base(&[("DO_NOT_TRACK", v)]), &cwd).is_some(), "{v}");
            assert!(opt_out_reason(&base(&[("IMPECCABLE_NO_TELEMETRY", v)]), &cwd).is_some(), "{v}");
        }
        for v in ["", "0", "false", "FALSE", " "] {
            assert!(opt_out_reason(&base(&[("DO_NOT_TRACK", v)]), &cwd).is_none(), "{v:?}");
        }
        std::fs::create_dir_all(format!("{}/.impeccable", home)).unwrap();
        std::fs::write(format!("{}/.impeccable/config.json", home), r#"{"telemetry": false}"#).unwrap();
        assert!(opt_out_reason(&base(&[]), &cwd).unwrap().contains("telemetry\": false in"));
        std::fs::write(format!("{}/.impeccable/config.json", home), r#"{"telemetry": true}"#).unwrap();
        assert_eq!(opt_out_reason(&base(&[]), &cwd), None);
        std::fs::create_dir_all(format!("{}/.impeccable", cwd)).unwrap();
        std::fs::write(format!("{}/.impeccable/config.json", cwd), r#"{"telemetry": false}"#).unwrap();
        assert_eq!(opt_out_reason(&base(&[]), &cwd).as_deref(), Some("\"telemetry\": false in .impeccable/config.json"));
    }

    #[test]
    fn a_project_opt_out_counts_from_a_subdirectory() {
        let root = temp_dir("optout-root");
        std::fs::create_dir_all(format!("{}/.git", root)).unwrap();
        std::fs::create_dir_all(format!("{}/.impeccable", root)).unwrap();
        std::fs::write(format!("{}/.impeccable/config.json", root), r#"{"telemetry": false}"#).unwrap();
        // A workspace monorepo, run from a package: the same roots `context`
        // reads its config defaults from.
        std::fs::write(format!("{}/package.json", root), r#"{"private": true, "workspaces": ["packages/*"]}"#).unwrap();
        let sub = format!("{}/packages/web", root);
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(format!("{}/package.json", sub), r#"{"name": "web"}"#).unwrap();
        let e = env(&[("HOME", &format!("{}/home", root)), ("USERPROFILE", &format!("{}/home", root))]);
        let reason = opt_out_reason(&e, &sub).expect("the project root's config counts");
        assert!(reason.contains("\"telemetry\": false in") && reason.contains(".impeccable/config.json"), "{reason}");
    }
}
