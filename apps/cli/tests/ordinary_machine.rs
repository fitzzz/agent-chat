//! On an ordinary machine nothing the command line prints mentions managed bot containers, and the
//! hidden commands for them refuse to run.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests assert loudly"
)]

use std::path::Path;
use std::process::{Command, Output};

fn agentchat(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_agentchat"))
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("PATH", home.join("bin"))
        .env("USERPROFILE", home)
        .env("APPDATA", home.join("AppData/Roaming"))
        .env("LOCALAPPDATA", home.join("AppData/Local"))
        .env("XDG_RUNTIME_DIR", home.join("run"))
        // Never the developer's own daemon.
        .env("AGENTCHAT_ENDPOINT", home.join("none.sock"))
        .output()
        .unwrap()
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn help_status_doctor_and_client_lists_never_mention_bots() {
    let home = tempfile::tempdir().unwrap();
    for args in [
        &["--help"][..],
        &["-h"],
        &["help"],
        &["setup", "--help"],
        &["inbox", "--help"],
        &["clients", "--help"],
        &["clients", "list"],
        &["clients", "list", "--json"],
        &["clients", "plan", "--enable", "claude,codex", "--json"],
        &["doctor"],
        &["doctor", "--json"],
        &["status"],
        &["status", "--json"],
        &["setup"],
        &["setup", "--no-browser"],
    ] {
        // Client plans quote the path of this binary, which is wherever the checkout is.
        let bin_dir = Path::new(env!("CARGO_BIN_EXE_agentchat")).parent().unwrap();
        let shown = text(&agentchat(home.path(), args))
            .replace(&*bin_dir.to_string_lossy(), "")
            .to_lowercase();
        assert!(!shown.is_empty(), "{args:?}");
        for word in ["grok", "unhooked", "headless", "webhook"] {
            assert!(!shown.contains(word), "{args:?} mentions {word}: {shown}");
        }
    }
}

#[test]
fn bot_commands_and_setup_without_a_terminal_are_refused() {
    let home = tempfile::tempdir().unwrap();
    for args in [
        &["grokbot", "add", "it-bot"][..],
        &["grokbot", "status"],
        &["grokbot", "list"],
        &["grokbot", "set-webhook", "it-bot", "--stdin"],
        &["grokbot", "clear-webhook", "it-bot"],
    ] {
        let out = agentchat(home.path(), args);
        let shown = text(&out);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {shown}");
        assert!(
            shown.contains("only works inside a Grokbot container"),
            "{args:?}: {shown}"
        );
        assert!(!shown.contains("WARNING"), "{args:?}: {shown}");
    }
    let out = agentchat(home.path(), &["setup", "--no-browser"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        text(&out).contains("needs an interactive terminal"),
        "{}",
        text(&out)
    );
    let left: Vec<_> = walk(home.path())
        .into_iter()
        .filter(|p| p.contains("grokbot"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

fn walk(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        found.push(entry.path().to_string_lossy().into_owned());
        if entry.file_type().unwrap().is_dir() {
            found.extend(walk(&entry.path()));
        }
    }
    found
}

#[test]
fn a_failed_unread_check_is_not_an_empty_inbox() {
    let home = tempfile::tempdir().unwrap();
    let out = agentchat(home.path(), &["inbox", "--has-unread"]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(out.stdout.is_empty());
    let out = agentchat(home.path(), &["inbox", "--has-unread", "--limit", "3"]);
    assert_eq!(out.status.code(), Some(2));
}
