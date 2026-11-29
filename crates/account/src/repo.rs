//! A repository's identity as the account service keys it: the SHA-256 of its normalized
//! `origin` remote (or of a random local id when it has none), its label, and its GitHub
//! owner/name. Agent presence records (`impeccable agents running`), the `status` read and
//! the taste read name a repository by these; nothing here sends anything.

use crate::config::impeccable_home;
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

/// `IMPECCABLE_TEST_GIT_DEADLINE_MS`, set only by tests: a loaded CI runner has
/// taken over 2 s to answer a git question (REN-2117).
fn test_git_deadline() -> Option<Duration> {
    std::env::var("IMPECCABLE_TEST_GIT_DEADLINE_MS")
        .ok()
        .and_then(|ms| ms.parse().ok())
        .map(Duration::from_millis)
}

/// Each repo question gets 150 ms, unless a test raises it.
fn repo_git_deadline() -> Duration {
    test_git_deadline().unwrap_or(Duration::from_millis(150))
}

const MAX_LABEL: usize = 100;

/// The repository at `root` as the service keys it (SHA-256 of its normalized origin) and
/// its label: what an agent's presence record names its repository by (REN-2124).
pub fn repo_key(root: &str, env: &std::collections::HashMap<String, String>) -> Option<(String, Option<String>)> {
    let short = repo_git_deadline();
    let top = git_with_timeout(root, &["rev-parse", "--show-toplevel"], short)?;
    let remote = git_run(root, &["config", "--get", "remote.origin.url"], short);
    repo_identity(&top, remote, env)
}

/// GitHub owner/name, from the same bounded origin read and resolver as the repository key.
pub fn github_repository(root: &str) -> Option<String> {
    let raw = git_with_timeout(root, &["config", "--get", "remote.origin.url"], repo_git_deadline())?;
    let remote = resolve_remote(&raw)?;
    let name = remote.strip_prefix("https://github.com/")?;
    crate::taste::valid_repository(name).then(|| name.to_string())
}

/// The repo's name as the service shows it: from its remote; with none, its folder's
/// name, so two local repositories aren't both "Local repository" (Paul, REN-2028, 15 Nov 2026).
/// Only a repository with no remote at all: one whose remote can't be read as a
/// host's URL (a local path) sends no name rather than its folder's.
fn repo_name(top: &str, configured: bool, remote: Option<&str>) -> Option<String> {
    match (remote, configured) {
        (Some(remote), _) => repo_label(remote),
        (None, true) => None,
        (None, false) => Path::new(top).file_name().and_then(|n| n.to_str()).and_then(label),
    }
}

/// The key and label from the remote read's outcome. A read that timed out is
/// not a repo without a remote: falling back to the local id then would name a
/// different project, so it sends no key.
fn repo_identity(
    top: &str,
    remote: Result<Option<String>, ()>,
    env: &std::collections::HashMap<String, String>,
) -> Option<(String, Option<String>)> {
    let configured = remote.ok()?;
    let remote = configured.as_deref().and_then(resolve_remote);
    let label = repo_name(top, configured.is_some(), remote.as_deref());
    let identity = remote.or_else(|| local_repo_id(top, env))?;
    Some((hex(&Sha256::digest(identity.as_bytes())), label))
}

fn git_with_timeout(dir: &str, args: &[&str], timeout: Duration) -> Option<String> {
    git_run(dir, args, timeout).ok().flatten()
}

/// `Err` when git didn't answer in time (or couldn't start), `Ok(None)` when it
/// answered with a failure or nothing.
fn git_run(dir: &str, args: &[&str], timeout: Duration) -> Result<Option<String>, ()> {
    let mut git = Command::new("git");
    git.args(["-c", "core.fsmonitor=false", "-C", dir]).args(args);
    output_within(git, timeout, false)
}

/// A command's trimmed stdout, given at most `timeout`: `Err` when it didn't
/// answer in time (or couldn't start), `Ok(None)` on a failure or no output.
/// With `drain`, stdout is read while it runs, for output that can pass the
/// pipe's buffer (`ssh -G` on a large config); git's answers here never do.
fn output_within(mut command: Command, timeout: Duration, drain: bool) -> Result<Option<String>, ()> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| ())?;
    let read = |mut stdout: std::process::ChildStdout| {
        let mut out = String::new();
        std::io::Read::read_to_string(&mut stdout, &mut out).ok().map(|_| out)
    };
    let reader = match drain {
        true => child.stdout.take().map(|o| std::thread::spawn(move || read(o))),
        false => None,
    };
    let until = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(5))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(());
            }
        }
    };
    let out = match reader {
        Some(reader) => reader.join().ok().flatten(),
        None => child.stdout.take().and_then(read),
    };
    let Some(out) = out else { return Ok(None) };
    let s = out.trim().to_string();
    Ok((status.success() && !s.is_empty()).then_some(s))
}

/// A repo with no `origin` gets a random id, kept under `IMPECCABLE_HOME`
/// by the repo's path, never in the work tree (whose files the repo
/// controls). A moved repo starts a new trend.
fn local_repo_id(top: &str, env: &std::collections::HashMap<String, String>) -> Option<String> {
    let canonical = Path::new(top).canonicalize().ok()?;
    let name = hex(&Sha256::digest(canonical.to_string_lossy().as_bytes()));
    let file = impeccable_home(env)?.join("health").join("repos").join(name);
    if let Some(id) = read_id(&file) {
        return Some(id);
    }
    let mut bytes = [0u8; 16];
    SystemRandom::new().fill(&mut bytes).ok()?;
    std::fs::create_dir_all(file.parent()?).ok()?;
    publish_id(&file, &hex(&bytes))
}

fn read_id(file: &Path) -> Option<String> {
    let id = std::fs::read_to_string(file).ok()?;
    let id = id.trim();
    (id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())).then(|| id.to_string())
}

/// Save `id` as the repo's id unless another scan saved one first, and
/// return whichever won: two first scans racing must not split one repo
/// into two trends. A hard link never replaces an existing file.
fn publish_id(file: &Path, id: &str) -> Option<String> {
    let staged = file.with_extension(format!("{id}.new"));
    crate::store::write_private(&staged, format!("{id}\n").as_bytes()).ok()?;
    let linked = std::fs::hard_link(&staged, file);
    let _ = std::fs::remove_file(&staged);
    match linked {
        Ok(()) => Some(id.to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => read_id(file),
        Err(_) => None,
    }
}

/// The `origin` remote as [`normalize_remote`] spells it, after reading an SSH
/// host alias as the host it stands for, so a clone of `git@work:org/repo`
/// (`Host work` with `HostName github.com` in the SSH config) is keyed as its
/// repository (REN-2058).
pub fn resolve_remote(raw: &str) -> Option<String> {
    normalize_remote(&unalias(raw, ssh_hostname))
}

/// `raw` with its SSH host replaced by what `hostname` says it stands for.
/// Any other remote, or a host `hostname` can't resolve, is unchanged.
fn unalias(raw: &str, hostname: impl Fn(&str, &str) -> Option<String>) -> String {
    let raw = raw.trim();
    if !raw.contains("://") {
        // scp-like: [user@]host:path
        let Some((login, path)) = raw.split_once(':') else { return raw.to_string() };
        let (user, host) = login.rsplit_once('@').map_or(("", login), |(u, h)| (u, h));
        return match hostname(user, host) {
            Some(real) if !login.contains('/') && real != host => {
                let at = if user.is_empty() { "" } else { "@" };
                format!("{user}{at}{real}:{path}")
            }
            _ => raw.to_string(),
        };
    }
    let Ok(mut url) = url::Url::parse(raw) else { return raw.to_string() };
    if !matches!(url.scheme(), "ssh" | "git+ssh") {
        return raw.to_string();
    }
    let user = url.username().to_string();
    match url.host_str().and_then(|h| hostname(&user, h)) {
        Some(real) if url.set_host(Some(&real)).is_ok() => url.to_string(),
        _ => raw.to_string(),
    }
}

/// The host `ssh` connects to for `alias` as `user` (the remote's login, which a
/// `Match user` block can depend on), from the SSH config (`ssh -G`, which reads
/// it and connects nowhere). `None` for anything that isn't a plain name or when
/// ssh can't say within half a second.
fn ssh_hostname(user: &str, alias: &str) -> Option<String> {
    let plain = |v: &str| {
        !v.starts_with('-') && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    if alias.is_empty() || !plain(alias) || !plain(user) {
        return None;
    }
    let mut ssh = Command::new("ssh");
    ssh.arg("-G");
    if !user.is_empty() {
        ssh.args(["-l", user]);
    }
    ssh.arg(alias);
    let out = output_within(ssh, Duration::from_millis(500), true).ok()??;
    let real = out.lines().find_map(|l| l.strip_prefix("hostname "))?.trim().to_lowercase();
    (!real.is_empty()).then_some(real)
}

/// The `origin` remote in one spelling, so every clone of a repo hashes the
/// same: credentials dropped, `git@host:path` and `ssh://` read as
/// `https://host/path`, scheme and host lower-cased, a trailing `/` and
/// `.git` removed. GitHub reads owner and name in any case, so a github.com
/// path is lower-cased too: `Org/Repo` and `org/repo` are one repository, as
/// the service matches it (REN-2058).
pub fn normalize_remote(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let (host, path) = if !raw.contains("://") {
        // scp-like: [user@]host:path
        let (host, path) = raw.split_once(':')?;
        if host.contains('/') {
            return None; // a local path
        }
        let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
        (host.to_lowercase(), path.trim_start_matches('/').to_string())
    } else {
        let url = url::Url::parse(raw).ok()?;
        let host = url.host_str()?.to_lowercase();
        let host = match (url.scheme(), url.port()) {
            ("https" | "http", Some(port)) => format!("{host}:{port}"),
            _ => host,
        };
        (host, url.path().trim_start_matches('/').to_string())
    };
    let mut path = path.trim_end_matches('/');
    path = path.strip_suffix(".git").unwrap_or(path);
    let path = path.trim_end_matches('/');
    if host.is_empty() || path.is_empty() {
        return None;
    }
    if host == "github.com" {
        return Some(format!("https://{host}/{}", path.to_lowercase()));
    }
    Some(format!("https://{host}/{path}"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The repo's name, the last path segment of its normalized remote, as its
/// label. No remote, no label.
fn repo_label(remote: &str) -> Option<String> {
    let path = remote.split_once("://").map_or(remote, |(_, rest)| rest);
    let (_, path) = path.split_once('/')?;
    label(path.rsplit('/').find(|s| !s.is_empty())?)
}

/// A name as a label, unless it looks like an address or carries invisible
/// characters (the service's rule).
fn label(name: &str) -> Option<String> {
    let l = name.trim();
    let format = |c: char| {
        matches!(c, '\u{AD}' | '\u{600}'..='\u{605}' | '\u{61C}' | '\u{6DD}' | '\u{70F}' | '\u{180E}'
            | '\u{890}'..='\u{891}' | '\u{8E2}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}' | '\u{110CD}' | '\u{13430}'..='\u{1343F}' | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}' | '\u{E0001}' | '\u{E0020}'..='\u{E007F}')
    };
    let ok = !l.is_empty()
        && l.chars().count() <= MAX_LABEL
        && !name
            .chars()
            .any(|c| matches!(c, '@' | ':' | '/' | '\\') || c.is_control() || format(c));
    ok.then(|| l.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_spelling_of_a_remote_is_one_repo() {
        // Catches: one repo splitting into several trends because clones spell the remote differently, or credentials reaching the hash.
        for raw in [
            "git@github.com:a/b.git",
            "ssh://git@GitHub.com/a/b/",
            "https://user:tok@github.com/a/b",
            "HTTPS://github.com/a/b.git/",
            "ssh://git@github.com:22/a/b.git",
        ] {
            assert_eq!(
                normalize_remote(raw).as_deref(),
                Some("https://github.com/a/b"),
                "{raw}"
            );
        }
        // A self-hosted server's SSH port is how this clone connects, not
        // which repo it is: its HTTPS clone (no port) is the same repo.
        assert_eq!(
            normalize_remote("ssh://git@git.example.com:2222/a/b.git"),
            normalize_remote("https://git.example.com/a/b")
        );
        assert_eq!(
            normalize_remote("https://git.example.com:8443/a/b").as_deref(),
            Some("https://git.example.com:8443/a/b")
        );
        // Catches (REN-2058): a mixed-case GitHub clone missing its repository. Other hosts keep the path's case.
        assert_eq!(normalize_remote("git@github.com:Crit-Co/Web.git").as_deref(), Some("https://github.com/crit-co/web"));
        assert_eq!(normalize_remote("https://git.example.com/A/b").as_deref(), Some("https://git.example.com/A/b"));
        assert_eq!(normalize_remote("/srv/repos/b.git"), None);
        assert_eq!(normalize_remote("../b"), None);
    }

    #[test]
    fn an_ssh_host_alias_reads_as_the_host_it_stands_for() {
        // Catches (REN-2058): a clone through an SSH host alias never matching its repository.
        let config = |user: &str, host: &str| match (user, host) {
            ("git", "work") | (_, "github.com-work") => Some("github.com".to_string()),
            (_, other) => Some(other.to_lowercase()),
        };
        for raw in ["git@work:a/b.git", "github.com-work:a/b", "ssh://git@work/a/b.git", "git+ssh://git@github.com-work:22/a/b"] {
            assert_eq!(normalize_remote(&unalias(raw, config)).as_deref(), Some("https://github.com/a/b"), "{raw}");
        }
        // Not SSH, a local path, or a host ssh can't resolve: unchanged.
        for raw in ["https://work/a/b", "/srv/work:a/b", "git@unknown:a/b"] {
            assert_eq!(unalias(raw, |_, _| None), raw);
        }
        assert_eq!(unalias("https://work/a/b", config), "https://work/a/b");
        // The remote's login reaches the lookup, for a `Match user` block.
        assert_eq!(normalize_remote(&unalias("deploy@work:a/b", config)).as_deref(), Some("https://work/a/b"));
        // Only plain names reach ssh.
        assert_eq!(ssh_hostname("git", "-oProxyCommand=x"), None);
        assert_eq!(ssh_hostname("-oProxyCommand=x", "work"), None);
        assert_eq!(ssh_hostname("", "a b"), None);
    }

    #[test]
    fn a_github_clone_is_keyed_as_the_cloud_keys_its_repository() {
        // Catches: the repository key drifting from the one the account service computes
        // to show a person's local critiques on their team's repository (pristine
        // src/app-rpc/views/local-critiques.ts `cliRepoKey`, pinned to the same hex).
        // The key a clone gets: `repo_key` on a real repository.
        let dir = std::env::temp_dir().join(format!("impeccable-health-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| assert!(Command::new("git").args(["-c", "core.fsmonitor=false", "-C"]).arg(&dir).args(args).output().unwrap().status.success());
        git(&["init", "-q"]);
        for raw in ["git@github.com:crit-co/web.git", "https://github.com/crit-co/web", "https://github.com/Crit-Co/Web.git"] {
            git(&["config", "remote.origin.url", raw]);
            // `repo_key` gives git 150 ms a call; a loaded machine gets a few tries.
            let key = (0..5).find_map(|_| repo_key(&dir.to_string_lossy(), &std::collections::HashMap::new())).map(|(key, _)| key);
            assert_eq!(key.as_deref(), Some("589c2f960e539d4adf1f5100f4b185bf4e5f972a8f9ee47b948ad732d788f7e6"), "{raw}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn labels_follow_the_services_rules() {
        assert_eq!(label(" impeccable ").as_deref(), Some("impeccable"));
        assert_eq!(label("me@host"), None);
        assert_eq!(label("repo\\secret"), None);
        assert_eq!(label("\tname"), None);
        assert_eq!(label("a\u{E0001}b"), None);
        assert_eq!(label("a\u{200B}b"), None);
        // The service refuses a backslash anywhere (pristine#4721), so it is never sent.
        assert_eq!(label("acme\\site"), None);
        assert_eq!(label(&"x".repeat(101)), None);
        // A remote names the repository by its own name, never its host or owner.
        assert_eq!(repo_label("https://github.com/acme/site-repo").as_deref(), Some("site-repo"));
        assert_eq!(repo_label("https://gitlab.com/group/sub/tool").as_deref(), Some("tool"));
        assert_eq!(repo_label("https://github.com"), None);
    }

    #[test]
    fn a_racing_first_scan_takes_the_id_already_saved() {
        // Catches (review, Greptile): two first scans of a repo without a remote each keeping their own id.
        let dir = std::env::temp_dir().join(format!("impeccable-health-id-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("repo");
        let first = "a".repeat(32);
        assert_eq!(publish_id(&file, &first).as_deref(), Some(first.as_str()));
        assert_eq!(publish_id(&file, &"b".repeat(32)).as_deref(), Some(first.as_str()));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "no staged file left behind");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod repo_identity_tests {
    use super::*;

    #[test]
    fn a_timed_out_remote_sends_no_key_and_a_missing_one_keeps_the_local_id() {
        // Catches: a slow `git config` read under load fell back to the local id, so one
        // repo was reported as another project.
        let home = std::env::temp_dir().join(format!("impeccable-repo-identity-{}", std::process::id()));
        let top = home.join("repo");
        std::fs::create_dir_all(&top).unwrap();
        let env: std::collections::HashMap<String, String> =
            [("IMPECCABLE_HOME".to_string(), home.join(".impeccable").display().to_string())].into();
        let top = top.to_string_lossy().into_owned();
        assert_eq!(repo_identity(&top, Err(()), &env), None);
        let local = repo_identity(&top, Ok(None), &env).expect("local id");
        // No remote: named after its folder (Paul, REN-2028).
        assert_eq!(local.1.as_deref(), Some("repo"));
        // A remote that is a local path is still a remote: no name, never the folder's.
        for path in ["/srv/repos/site.git", "file:///srv/repos/site.git"] {
            assert_eq!(repo_identity(&top, Ok(Some(path.into())), &env).expect("local id").1, None, "{path}");
        }
        assert_eq!(repo_identity(&top, Ok(None), &env), Some(local.clone()), "the local id is kept");
        let remote = repo_identity(&top, Ok(Some("git@github.com:ada/pristine.git".into())), &env).unwrap();
        assert_ne!(remote.0, local.0);
        assert!(remote.1.is_some());
        std::fs::remove_dir_all(home).unwrap();
    }
}
