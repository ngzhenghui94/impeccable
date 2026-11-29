use crate::font_render;
use crate::VERSION;
use impeccable_common::Io;

/// Build-time composition of native scan hooks.
pub type InstalledPack =
    impeccable_core::rule_pack::RulePackSet<dyn impeccable_html::StaticRulePack>;

/// Route a CLI invocation using this build's hooks. Callers own stream flushing
/// and process exit; registry registration is process-wide and idempotent.
pub fn run(args: &[String], io: &mut Io, pack: InstalledPack) -> i32 {
    pack.install();
    let html = impeccable_html::StaticHtmlEngine {
        static_rule_pack: pack.static_rule_pack,
    };
    let engines = impeccable_detect::Engines {
        html: &html,
        url: Some(url_engine()),
    };
    // cli/bin/cli.js dispatch: help / version / detect / ignores / skills verbs
    let Some(verb) = args.first().map(String::as_str) else {
        io.out(impeccable_detect::ROOT_USAGE);
        return 0;
    };
    let rest = &args[1..];
    // Chrome starts the binary as the Impeccable extension's native-messaging host, its origin first (REN-2053).
    if impeccable_mcp::browser::is_extension_origin(verb) {
        return impeccable_mcp::native_host(args, io);
    }
    if verb == "context" {
        if let Err(message) = impeccable_context::taste::explicit_focus(rest) {
            io.err(&format!("{message}\n"));
            return 1;
        }
    }
    // A small allowlist excludes every hook and internal verb. All I/O beyond
    // the cheap gates belongs to a detached process.
    if matches!(
        verb,
        "context"
            | "detect"
            | "doctor"
            | "whoami"
            | "agents"
            | "skills"
            | "install"
            | "update"
            | "check"
    ) {
        let focus = if verb == "context" {
            impeccable_context::taste::request_focus(rest, io)
        } else if verb == "detect" {
            let target = rest.iter().find(|a| !a.starts_with('-'));
            let args = target.map(|t| vec!["--target".into(), t.clone()]).unwrap_or_default();
            impeccable_context::taste::request_focus(&args, io)
        } else { None };
        if let Some(repo) = impeccable_account::repo::github_repository(&io.cwd.to_string_lossy()) {
            io.env.insert("IMPECCABLE_TASTE_REPOSITORY".into(), repo);
        } else {
            io.env.remove("IMPECCABLE_TASTE_REPOSITORY");
        }
        schedule_taste(io, focus);
        if verb == "context" {
            crate::switch_sync::schedule(io);
        }
    }
    match verb {
        "--help" | "-h" => {
            io.out(impeccable_detect::ROOT_USAGE);
            0
        }
        "--version" | "-v" => {
            // The installed skill's version, the number `npx impeccable update` moves;
            // the npm shim answers --version itself, so this reaches direct runs only.
            let cwd = io.cwd.to_string_lossy().into_owned();
            let version = impeccable_context::context_cli::installed_skill_version(&io.env, &cwd)
                .unwrap_or_else(|| format!("{VERSION}+engine"));
            io.out(&format!("{version}\n"));
            0
        }
        // Launcher handshake: a cheap discriminator so the launchers can tell
        // this engine apart from the retired 3.x npm CLI (which answers any
        // unknown verb with `Unknown command`, exit 1) before exec'ing a
        // candidate found on PATH or in the unversioned user cache. Kept out
        // of --help on purpose; not part of the user-facing contract.
        "engine-probe" => {
            io.out(&format!("impeccable-engine {VERSION}\n"));
            0
        }
        "motion-capture" => impeccable_browser::motion::run(rest, io),
        "detect" => impeccable_detect::cli::run_detect_with_pack(rest, io, &engines, pack.rule_pack),
        "foundations" => crate::foundations::run(rest, io, &engines, pack.rule_pack),
        "ignores" | "ignore" => impeccable_detect::run_ignores(rest, io),
        // Account sign-in. These never dispatch to the Pro engine.
        "login" => {
            let code = impeccable_account::run_login(rest, io);
            // Help exits 0 too; only a finished sign-in earns the follow-ups.
            let help = rest.iter().any(|a| a == "--help" || a == "-h");
            if code == 0 && !help {
                crate::loop_install::after_login(io);
                sign_in_summary(io);
            }
            code
        }
        "logout" => impeccable_account::run_logout(rest, io),
        "whoami" => impeccable_account::run_whoami(rest, io),
        "status" => {
            // What the Impeccable block holds in each agent's rule file (REN-2056), read here.
            impeccable_account::setup_status::run_with(rest, io, &|io| {
                format!("Impeccable lines in your agents' rule files:\n{}", crate::agent_block::listing(io))
            })
        }
        "taste" => impeccable_account::taste::run(rest, io),
        "taste-refresh" => impeccable_account::taste::run_refresh(rest, io),
        "world" => impeccable_account::world::run(rest, io),
        // Background Pro renewal (pro dispatch spawns it). Not in --help.
        "pro-refresh" => impeccable_account::pro::run_refresh(rest, io),
        "skills" => {
            let code = impeccable_skills::run(rest, io);
            // The launcher finds the newest engine itself, so only install registers it, never update.
            if code == 0 && rest.first().map(String::as_str) == Some("install") {
                register_browser_host(&rest[1..], io);
            }
            code
        }
        "loop" => crate::loop_install::run(rest, io),
        "switches" => crate::agent_block::run(rest, io),
        "switches-refresh" => crate::switch_sync::run_refresh(rest, io),
        "walkthrough" => crate::walkthrough::run(rest, io),
        // The one MCP server an agent runs, over stdio (REN-2053). Never schedules a report: it serves for the agent's whole session.
        "mcp" => impeccable_mcp::run(rest, io),
        // `running` lists the agent sessions running now (REN-2124), beside the engine's own protocol verbs.
        "agents" => match rest.split_first() {
            Some((sub, more)) if sub == "running" => impeccable_mcp::presence::run(more, io),
            _ => impeccable_agents::run(rest, io),
        },
        "install" => {
            let code = impeccable_skills::run(args, io);
            // Install ends by offering the sign-in, or naming it when an agent ran it (`crate::install_sign_in`).
            if code == 0 {
                register_browser_host(rest, io);
                crate::install_sign_in::after_install(rest, io);
            }
            code
        }
        "help" | "link" | "update" | "check" => impeccable_skills::run(args, io),
        // skill scripts
        "context" => {
            let code = impeccable_hook::run_context(rest, io);
            // init's sign-in line reads this, so a signed-out first run costs the agent no
            // extra call. The stored state only: a context run never meets a Keychain prompt.
            if code == 0 && !rest.iter().any(|a| a == "-h" || a == "--help") {
                io.out(if impeccable_account::sign_in_recorded(io) { "ACCOUNT: signed in\n" } else { "ACCOUNT: not signed in\n" });
            }
            code
        }
        "pin" => impeccable_context::run_pin(rest, io),
        "detect-csp" => impeccable_context::run_detect_csp(rest, io),
        "palette" => impeccable_context::run_palette(rest, io),
        "surface-brief" => impeccable_context::run_surface_brief(rest, io),
        "critique-storage" => report_json(rest, io, impeccable_context::critique_storage::run),
        "audit-storage" => report_json(rest, io, impeccable_context::critique_storage::run_audit),
        "embed-prompt" => impeccable_context::run_embed_prompt(rest, io),
        "signals" | "context-signals" => impeccable_context::run_signals(rest, io),
        "doctor" => impeccable_context::run_doctor(rest, io),
        "design-compact" => impeccable_context::run_design_compact(rest, io),
        "design-lookup" => impeccable_context::run_design_lookup(rest, io),
        "font-fetch" => impeccable_context::run_font_fetch(rest, io),
        "concept-seed" => impeccable_context::run_concept_seed(rest, io),
        "telemetry" => impeccable_context::run_telemetry(rest, io),
        "generate-image" => impeccable_context::run_generate_image(rest, io),
        "serve-question" => impeccable_context::run_serve_question(rest, io),
        "component-review" => impeccable_context::component_review::run_with_capturer(
            rest,
            io,
            Some(&mut crate::component_capture::NativeComponentCapturer),
        ),
        // comp-fidelity verbs (crates/comp-verbs over crates/comp)
        "first-viewport" => crate::first_viewport::run(rest, io),
        "shot" => crate::shot::run(rest, io),
        "comp-spec" => impeccable_comp_verbs::run_comp_spec(rest, io),
        "comp-diff" => impeccable_comp_verbs::run_comp_diff(rest, io),
        "font-match" => {
            let mut renderer = font_render::CdpFontRenderer::from_process_env();
            impeccable_comp_verbs::run_font_match(rest, io, &mut renderer)
        }
        "capture-server" => match crate::capture_service::serve(rest) {
            Ok(()) => 0,
            Err(e) => {
                io.err(&format!("Native capture service: {e}\n"));
                1
            }
        },
        "build-phase" => {
            // Inject the organic-clip-path CSS scanner (a rule that lives in the
            // closed `core` crate) so comp-verbs stays core-free.
            let organic = |html: &str| -> Vec<(Option<String>, String)> {
                impeccable_core::checks::css_scan::scan_css_text_for_organic_clip_path(html)
                    .into_iter()
                    .map(|f| (f.selector, f.snippet))
                    .collect()
            };
            match crate::capture_service::RemoteEntryRenderer::from_env(&io.env) {
                Ok(Some(renderer)) => impeccable_comp_verbs::build_phase::run_with_renderer(
                    rest,
                    io,
                    &organic,
                    Some(&renderer),
                ),
                Ok(None) => {
                    let renderer = crate::reviewed_entry::ReviewedEntryRenderer::local(
                        &io.cwd,
                        io.home().as_deref(),
                    );
                    impeccable_comp_verbs::build_phase::run_with_renderer(
                        rest,
                        io,
                        &organic,
                        Some(&renderer),
                    )
                }
                Err(e) => {
                    io.err(&format!("Native capture service: {e}\n"));
                    1
                }
            }
        }
        "hook" => impeccable_hook::run_hook_with_pack(rest, io, engines.html, pack.rule_pack),
        "hook-before-edit" => {
            impeccable_hook::run_hook_before_edit_with_pack(rest, io, engines.html, pack.rule_pack)
        }
        "hooks" | "hook-admin" => impeccable_hook::run_hook_admin(rest, io),
        v if v.starts_with("live") => impeccable_live::run(v, rest, io),
        // `npx impeccable src/` shorthand: a path-shaped, flag, URL, or existing
        // first arg is a detect target (cli.js looksLikeDetectTarget).
        v if impeccable_detect::looks_like_detect_target(v, &io.cwd.to_string_lossy()) => {
            impeccable_detect::cli::run_detect_with_pack(args, io, &engines, pack.rule_pack)
        }
        "init" => {
            io.err(impeccable_detect::INIT_MESSAGE);
            1
        }
        other => {
            io.err(&format!(
                "Unknown command: \"{other}\"\n\nTo see a list of supported commands, run:\n  impeccable --help\n"
            ));
            1
        }
    }
}

/// A person at a terminal ends a sign-in on one tidy summary of where things stand; anything else ends as before.
pub(crate) fn sign_in_summary(io: &mut Io) {
    let Some(steps) = impeccable_common::steps::Steps::new(io) else {
        return;
    };
    let mut rows = vec![];
    if let Ok(account) = impeccable_account::config::Account::from_env(&io.env) {
        rows.push(("Account", account.display_name()));
    }
    if let Some(said) = crate::loop_install::last_loop() {
        rows.push(("Loop", said));
    }
    steps.summary(io, "You're signed in", &rows);
}

/// `critique-storage` / `audit-storage`: `write ... --json` prints one JSON object, `{"path"}` for a
/// written report, or `{"saved": false, "reportsOff": true, "message"}` when reports are off and nothing
/// was written. Everything else prints as the verb printed it.
fn report_json(args: &[String], io: &mut Io, verb: fn(&[String], &mut Io) -> i32) -> i32 {
    let json = args.iter().any(|a| matches!(a.as_str(), "--json" | "-json"));
    if !json || args.first().is_none_or(|a| a != "write") {
        return verb(args, io);
    }
    let (mut capture, cap) = Io::captured("", io.cwd.clone(), io.env.clone());
    std::mem::swap(&mut io.stdout, &mut capture.stdout);
    let code = verb(args, io);
    std::mem::swap(&mut io.stdout, &mut capture.stdout);
    let out = cap.stdout.borrow();
    let text = String::from_utf8_lossy(&out);
    if code != 0 {
        io.out(&text);
        return code;
    }
    let text = text.trim();
    // Reports off writes no file: say so, never as a path a script would read.
    let value = match text.strip_prefix("REPORTS OFF:") {
        Some(_) => serde_json::json!({"saved": false, "reportsOff": true, "message": text}),
        None => serde_json::json!({"path": text}),
    };
    io.out(&format!("{}\n", serde_json::to_string_pretty(&value).unwrap()));
    code
}

/// Fetch the person's taste in the background when its cache is stale (`impeccable_account::taste`).
fn schedule_taste(io: &Io, focus: Option<&str>) {
    if impeccable_account::taste::wanted_for(io, focus) {
        impeccable_common::proc::spawn_refresh_args(io, &io.cwd, "taste-refresh", &focus.map(|f| vec!["--focus", f]).unwrap_or_default());
    }
}

/// Lets Chrome start the browser relay (REN-2053): the launcher and each present browser's host manifest. Install
/// prints what changed; a failure is named and never fails it. `args` are the verb's own: asking for
/// help changes nothing.
fn register_browser_host(args: &[String], io: &mut Io) {
    // CI runs install in throwaway machines: no browser to register with, and no files left behind.
    if io.env.get("CI").is_some_and(|v| !v.is_empty()) || args.iter().any(|a| a == "-h" || a == "--help") {
        return;
    }
    let Some(home) = impeccable_account::config::impeccable_home(&io.env) else { return };
    let user_home = home.parent().map(std::path::Path::to_path_buf).unwrap_or_default();
    let user_home = io.env.get("HOME").filter(|h| !h.is_empty()).map(std::path::PathBuf::from).unwrap_or(user_home);
    let config_home = io.env.get("XDG_CONFIG_HOME").filter(|v| !v.is_empty()).map(std::path::PathBuf::from);
    for line in impeccable_mcp::host_setup::register(&user_home, &home, config_home.as_deref()) {
        let _ = writeln!(io.stdout, "{line}");
    }
}

/// Whether this invocation is a scan the Pro engine may take over: the
/// verbs that run rule packs (`detect`, its path shorthand, and the hooks).
/// `detect --before` / `--kept` run no rules, and a Pro build older than
/// those flags would ignore them and scan instead, so they stay here.
pub fn is_scan(args: &[String], io: &Io) -> bool {
    if args.iter().any(|a| a == "--before" || a == "--kept") {
        return false;
    }
    match args.first().map(String::as_str) {
        Some("detect" | "hook" | "hook-before-edit") => true,
        // Chrome starting the extension's native host: never a path to scan, never through Pro dispatch.
        Some(v) if impeccable_mcp::browser::is_extension_origin(v) => false,
        Some(v) if !KNOWN_VERBS.contains(&v) && !v.starts_with("live") => {
            impeccable_detect::looks_like_detect_target(v, &io.cwd.to_string_lossy())
        }
        _ => false,
    }
}

/// The named verbs `run` matches before the detect shorthand (other than the
/// scan verbs), so a same-named path in the working directory never makes
/// one of them a scan.
const KNOWN_VERBS: &[&str] = &[
    "--help",
    "-h",
    "--version",
    "-v",
    "engine-probe",
    "motion-capture",
    "ignores",
    "ignore",
    "login",
    "logout",
    "whoami",
    "status",
    "world",
    "foundations",
    "taste",
    "taste-refresh",
    "pro-refresh",
    "agents",
    "loop",
    "switches",
    "switches-refresh",
    "walkthrough",
    "mcp",
    "skills",
    "help",
    "install",
    "link",
    "update",
    "check",
    "context",
    "pin",
    "detect-csp",
    "palette",
    "surface-brief",
    "critique-storage",
    "audit-storage",
    "embed-prompt",
    "signals",
    "context-signals",
    "doctor",
    "design-compact",
    "design-lookup",
    "font-fetch",
    "concept-seed",
    "telemetry",
    "generate-image",
    "serve-question",
    "component-review",
    "first-viewport",
    "shot",
    "comp-spec",
    "comp-diff",
    "font-match",
    "capture-server",
    "build-phase",
    "hooks",
    "hook-admin",
    "init",
];

// --- browser engine (crates/browser) -------------------------------------
/// The URL engine, built once from the process environment (browser
/// discovery reads `IMPECCABLE_BROWSER` / `PUPPETEER_EXECUTABLE_PATH` /
/// `CHROME_PATH`, sandbox flags read `CI`).
fn url_engine() -> &'static impeccable_browser::BrowserEngine {
    static ENGINE: std::sync::OnceLock<impeccable_browser::BrowserEngine> =
        std::sync::OnceLock::new();
    ENGINE.get_or_init(impeccable_browser::BrowserEngine::from_process_env)
}
// -------------------------------------------------------------------------

#[cfg(test)]
mod verb_tests {
    #[test]
    fn taste_refresh_is_a_known_internal_verb() {
        assert!(super::KNOWN_VERBS.contains(&"taste-refresh"));
    }

    /// Catches (review, Greptile and Cursor): a verb `run` handles by name but
    /// missing from `KNOWN_VERBS`, so a same-named path in the working
    /// directory sends it through Pro dispatch as if it were a scan.
    #[test]
    fn every_named_verb_is_known_or_a_scan() {
        let src = include_str!("router.rs");
        let body = &src[src.find("pub fn run(").unwrap()..src.find("pub fn is_scan(").unwrap()];
        let mut named = Vec::new();
        for line in body.lines() {
            let line = line.trim_start();
            let Some((arm, _)) = line.split_once("=>") else {
                continue;
            };
            if !arm.starts_with('"') {
                continue;
            }
            named.extend(
                arm.split('|')
                    .map(|v| v.trim().trim_matches('"').to_string()),
            );
        }
        assert!(named.len() > 30, "parsed {named:?}");
        let scans = ["detect", "hook", "hook-before-edit"];
        let missing: Vec<_> = named
            .iter()
            .filter(|v| !scans.contains(&v.as_str()) && !super::KNOWN_VERBS.contains(&v.as_str()))
            .collect();
        assert!(
            missing.is_empty(),
            "verbs run handles but KNOWN_VERBS lacks: {missing:?}"
        );
    }

    /// The wiring check runs no rules, so it never goes to a Pro build that
    /// may predate its flags (#1291).
    #[test]
    fn the_wiring_check_is_not_a_scan() {
        let (io, _) = impeccable_common::Io::captured("", std::env::temp_dir(), Default::default());
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(super::is_scan(&args(&["detect", "page.html"]), &io));
        assert!(!super::is_scan(&args(&["detect", "--before", "page.html"]), &io));
        assert!(!super::is_scan(&args(&["detect", "--kept", "--json", "page.html"]), &io));
        assert!(!super::is_scan(&args(&["--kept", "page.html"]), &io));
    }

    /// Catches asking install or update for help registering a browser host, and CI leaving one behind (#1533).
    #[test]
    fn help_and_ci_register_no_browser_host() {
        let home = std::env::temp_dir().join(format!("imp-router-host-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let launcher = home.join(".impeccable/browser/host");
        let run = |args: &[&str], ci: bool| {
            let mut env: std::collections::HashMap<String, String> = [("HOME".to_string(), home.to_string_lossy().into_owned())].into();
            if ci {
                env.insert("CI".into(), "true".into());
            }
            let (mut io, _) = impeccable_common::Io::captured("", std::env::temp_dir(), env);
            super::register_browser_host(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>(), &mut io);
        };
        // A verified engine in the cache, so only help and CI stand in the way.
        let bin = home.join(".impeccable/bin/1.0.0/impeccable");
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(&bin, b"#!/bin/sh\n").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        std::fs::write(bin.with_file_name("impeccable.verified"), b"abc 10\n").unwrap();
        run(&["--help"], false);
        run(&["-y"], true);
        assert!(!launcher.exists());
        run(&["-y"], false);
        assert_eq!(launcher.exists(), cfg!(unix));
        let _ = std::fs::remove_dir_all(&home);
    }
}

#[cfg(test)]
mod report_json_tests {
    use super::*;

    // Catches a local report write with --json printing a bare path, or reports off reading as a path.
    #[test]
    fn report_json_names_the_path_or_that_reports_are_off() {
        let home = std::env::temp_dir().join(format!("imp-report-json-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join(".impeccable")).unwrap();
        std::fs::write(home.join("body.md"), "Report").unwrap();
        let body = home.join("body.md").to_string_lossy().into_owned();
        let env = std::collections::HashMap::from([("IMPECCABLE_HOME".into(), home.to_string_lossy().into_owned())]);
        for verb in ["critique-storage", "audit-storage"] {
            let (mut io, cap) = Io::captured("", home.clone(), env.clone());
            let args = [verb, "write", "home", body.as_str(), "--json"].map(str::to_owned);
            assert_eq!(run(&args, &mut io, InstalledPack::NONE), 0);
            let value: serde_json::Value = serde_json::from_slice(&cap.stdout.borrow()).unwrap();
            assert!(std::path::Path::new(value["path"].as_str().unwrap()).is_file(), "{value}");
            assert_eq!(value.as_object().unwrap().len(), 1);
        }
        std::fs::write(home.join(".impeccable/config.json"), r#"{"reports":{"enabled":false}}"#).unwrap();
        let (mut io, cap) = Io::captured("", home.clone(), env);
        let args = ["critique-storage", "write", "home", body.as_str(), "--json"].map(str::to_owned);
        assert_eq!(run(&args, &mut io, InstalledPack::NONE), 0);
        let value: serde_json::Value = serde_json::from_slice(&cap.stdout.borrow()).unwrap();
        assert_eq!(value["reportsOff"], true, "{value}");
        assert!(value.get("path").is_none());
        std::fs::remove_dir_all(home).unwrap();
    }
}
