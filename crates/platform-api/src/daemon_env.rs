//! The environment an on-demand daemon starts with. It outlives the session that starts it and
//! serves every other session of this user, so that session's keys and tokens stay behind.
//!
//! The command line and the MCP shim apply this list before they run `agentchatd --daemonize`;
//! the daemon applies it again to the detached process. The install scripts carry the same list
//! for the start they do themselves.

use std::ffi::OsString;

/// Set by whoever starts the daemon on demand: the detached process gets only [`daemon_env`].
pub const CLEAN_ENV_REQUEST: &str = "AGENTCHAT_DAEMON_CLEAN_ENV";

/// Carries the per-user runtime directory to the daemon, which knows what its operating system
/// calls that variable.
pub const RUNTIME_DIR_HANDOFF: &str = "AGENTCHAT_DAEMON_RUNTIME_DIR";

const ALLOWLIST: &[&str] = &[
    // Where the daemon keeps its files and finds the desktop.
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "PATH",
    "LANG",
    "LC_ALL",
    "TZ",
    "TMPDIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "XDG_CURRENT_DESKTOP",
    "DBUS_SESSION_BUS_ADDRESS",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "TERMINAL",
    // Windows equivalents.
    "SystemRoot",
    "USERPROFILE",
    "USERNAME",
    "APPDATA",
    "LOCALAPPDATA",
    "TEMP",
    "TMP",
    // Where the host apps it talks to live.
    "CODEX_HOME",
    "PASEO_HOME",
    // TLS roots.
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    // Our own settings that hold no credentials.
    "AGENTCHAT_HOME",
    "AGENTCHAT_PROFILE",
    "AGENTCHAT_RUNTIME_PROFILE",
    "AGENTCHAT_SECRET_STORE",
    "AGENTCHAT_SERVER",
    "AGENTCHAT_ALLOW_INSECURE_HTTP",
    "AGENTCHAT_DEVICE_NAME",
    "AGENTCHAT_LOG",
    "AGENTCHAT_RELAY_ONLY",
];

/// Proxy settings, passed on only when they carry no `user:password@`.
const PROXY: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
];

/// Host markers the platform layer only tests for presence; their values are never passed on.
const PRESENCE: &[&str] = &["GROKBOT_SANDBOX", "GROKBOT_BOX_ID", "XAI_BOT_ID"];

/// The part of the environment `lookup` reads that a daemon may keep. The runtime directory is
/// missing here; see [`RUNTIME_DIR_HANDOFF`].
pub fn daemon_env(
    lookup: impl Fn(&str) -> Option<OsString>,
) -> impl Iterator<Item = (&'static str, OsString)> {
    let get = move |name: &'static str| Some((name, lookup(name).filter(|v| !v.is_empty())?));
    ALLOWLIST
        .iter()
        .chain(PROXY)
        .chain(PRESENCE)
        .filter_map(move |name| get(name))
        .filter(|(name, value)| !PROXY.contains(name) || !value.to_string_lossy().contains('@'))
        .map(|(name, value)| {
            if PRESENCE.contains(&name) {
                (name, "1".into())
            } else {
                (name, value)
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_install_scripts_pass_on_the_same_settings() {
        const WINDOWS: &[&str] = &[
            "SystemRoot",
            "USERPROFILE",
            "USERNAME",
            "APPDATA",
            "LOCALAPPDATA",
            "TEMP",
            "TMP",
        ];
        let mut settings: Vec<_> = ALLOWLIST
            .iter()
            .copied()
            .filter(|name| !WINDOWS.contains(name))
            .chain(["XDG_RUNTIME_DIR"])
            .collect();
        settings.sort_unstable();
        for script in [
            "packaging/install.sh",
            "apps/server/resources/install/install.sh",
        ] {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .join(script);
            let text = std::fs::read_to_string(path).unwrap();
            let start = text.split_once("\nstart_daemon_detached() {").unwrap().1;
            let mut lists = start.split("for name in ").skip(1).map(|rest| {
                let mut names: Vec<_> = rest
                    .split_once("; do")
                    .unwrap()
                    .0
                    .split_whitespace()
                    .filter(|word| *word != "\\")
                    .collect();
                names.sort_unstable();
                names
            });
            let sorted = |names: &[&'static str]| {
                let mut names = names.to_vec();
                names.sort_unstable();
                names
            };
            assert_eq!(lists.next().unwrap(), settings, "{script}");
            assert_eq!(lists.next().unwrap(), sorted(PROXY), "{script}");
            assert_eq!(lists.next().unwrap(), sorted(PRESENCE), "{script}");
        }
    }

    #[test]
    fn credentials_stay_behind() {
        let got: Vec<_> = daemon_env(|name| {
            let value = match name {
                "HOME" => "/home/box",
                "PATH" => "/usr/bin",
                "LANG" => "",
                "AGENTCHAT_SERVER" => "https://chat.example.com",
                "HTTPS_PROXY" => "http://user:secret@proxy:8080",
                "HTTP_PROXY" => "http://proxy:8080",
                "XAI_BOT_ID" => "bot-secret",
                "AGENTCHAT_IPC_COOKIE" | "AGENTCHAT_MODEL_API_KEY" | "XAI_API_KEY" => {
                    panic!("{name} must not even be read")
                }
                _ => return None,
            };
            Some(value.into())
        })
        .collect();
        let want = [
            ("HOME", "/home/box"),
            ("PATH", "/usr/bin"),
            ("AGENTCHAT_SERVER", "https://chat.example.com"),
            ("HTTP_PROXY", "http://proxy:8080"),
            ("XAI_BOT_ID", "1"),
        ];
        assert_eq!(got, want.map(|(k, v)| (k, OsString::from(v))));
    }
}
