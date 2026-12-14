//! `systemd --user` autostart, `loginctl` linger, and the `.desktop` URL-scheme handler.
//!
//! The unit and desktop-entry templates here are the single source for the committed files in
//! `packaging/linux/` (a test keeps them identical).

use std::path::PathBuf;
use std::sync::Arc;

use agentchat_brand::Brand;
use agentchat_platform_api::{AutostartStatus, Lifecycle, PlatformError};
use async_trait::async_trait;

use crate::command::CommandRunner;
use crate::files::write_user_file;

/// Escapes an executable path for a `systemd` `ExecStart=` line (rejecting control characters,
/// doubling `%` specifiers, and quoting paths containing whitespace or special characters).
///
/// # Errors
/// Returns `PermissionDenied` if `exec` is empty or contains control characters (including newlines).
pub fn escape_systemd_exec(exec: &str) -> Result<String, PlatformError> {
    if exec.is_empty() || exec.chars().any(char::is_control) {
        return Err(PlatformError::PermissionDenied(
            "systemd executable path cannot be empty or contain control characters".to_string(),
        ));
    }
    let doubled_pct = exec.replace('%', "%%");
    let needs_quote = doubled_pct.chars().any(|c| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '\\' | ';' | '$' | '`' | '&' | '|' | '<' | '>'
            )
    });
    if !needs_quote {
        return Ok(doubled_pct);
    }
    let escaped = doubled_pct.replace('\\', "\\\\").replace('"', "\\\"");
    Ok(format!("\"{escaped}\""))
}

/// Escapes an executable path for a Freedesktop `.desktop` `Exec=` key (rejecting control
/// characters, doubling `%` field codes, and quoting per the Desktop Entry Specification).
///
/// # Errors
/// Returns `PermissionDenied` if `exec` is empty or contains control characters (including newlines).
pub fn escape_desktop_exec(exec: &str) -> Result<String, PlatformError> {
    if exec.is_empty() || exec.chars().any(char::is_control) {
        return Err(PlatformError::PermissionDenied(
            "desktop executable path cannot be empty or contain control characters".to_string(),
        ));
    }
    let doubled_pct = exec.replace('%', "%%");
    let needs_quote = doubled_pct.chars().any(|c| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\''
                    | '\\'
                    | '`'
                    | '$'
                    | '>'
                    | '<'
                    | '~'
                    | '|'
                    | '&'
                    | ';'
                    | '*'
                    | '?'
                    | '#'
                    | '('
                    | ')'
            )
    });
    if !needs_quote {
        return Ok(doubled_pct);
    }
    let mut escaped = String::with_capacity(doubled_pct.len() + 8);
    escaped.push('"');
    for ch in doubled_pct.chars() {
        if matches!(ch, '"' | '`' | '$' | '\\') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped.push('"');
    Ok(escaped)
}

/// `systemd --user` unit for the headless daemon (`default.target`, survives logout with linger).
#[must_use]
pub fn daemon_unit(brand: &Brand, exec: &str) -> String {
    let safe_exec = escape_systemd_exec(exec).unwrap_or_else(|_| exec.to_string());
    format!(
        "[Unit]\n\
         Description={name} daemon\n\
         Documentation=https://github.com/agent-chat/agent-chat\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={safe_exec}\n\
         Restart=on-failure\n\
         RestartSec=2\n\
         NoNewPrivileges=yes\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n",
        name = brand.display_name,
    )
}

/// `systemd --user` unit for the tray (`graphical-session.target`).
#[must_use]
pub fn tray_unit(brand: &Brand, exec: &str) -> String {
    let safe_exec = escape_systemd_exec(exec).unwrap_or_else(|_| exec.to_string());
    format!(
        "[Unit]\n\
         Description={name} tray\n\
         PartOf=graphical-session.target\n\
         After=graphical-session.target {daemon}.service\n\
         Wants={daemon}.service\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={safe_exec}\n\
         Restart=on-failure\n\
         RestartSec=2\n\
         \n\
         [Install]\n\
         WantedBy=graphical-session.target\n",
        name = brand.display_name,
        daemon = brand.bin_daemon,
    )
}

/// `.desktop` entry registering `x-scheme-handler/<scheme>` (`Exec=<cli> open-url %u`).
#[must_use]
pub fn url_handler_entry(brand: &Brand, scheme: &str, cli_exec: &str) -> String {
    let safe_exec = escape_desktop_exec(cli_exec).unwrap_or_else(|_| cli_exec.to_string());
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name={name}\n\
         Comment=Open {name} share links\n\
         Exec={safe_exec} open-url %u\n\
         Icon={slug}-idle-symbolic\n\
         Terminal=false\n\
         NoDisplay=true\n\
         MimeType=x-scheme-handler/{scheme};\n\
         Categories=Network;Chat;\n",
        name = brand.display_name,
        slug = brand.slug,
    )
}

/// URL schemes: ASCII letter followed by letters, digits, `+`, `-`, `.` (RFC 3986).
#[must_use]
pub fn is_valid_scheme(scheme: &str) -> bool {
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "+-.".contains(c))
}

#[derive(Clone)]
pub struct SystemdLifecycle {
    brand: Brand,
    runner: Arc<dyn CommandRunner>,
    config_home: PathBuf,
    data_home: PathBuf,
    user: String,
    bin_dir: PathBuf,
}

impl std::fmt::Debug for SystemdLifecycle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemdLifecycle")
            .field("config_home", &self.config_home)
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

impl SystemdLifecycle {
    /// `config_home`/`data_home` are the XDG base directories (`~/.config`, `~/.local/share`);
    /// `bin_dir` holds the installed binaries.
    #[must_use]
    pub fn new(
        brand: Brand,
        runner: Arc<dyn CommandRunner>,
        config_home: PathBuf,
        data_home: PathBuf,
        user: String,
        bin_dir: PathBuf,
    ) -> Self {
        Self {
            brand,
            runner,
            config_home,
            data_home,
            user,
            bin_dir,
        }
    }

    fn unit_dir(&self) -> PathBuf {
        self.config_home.join("systemd/user")
    }

    fn exec(&self, bin: &str) -> String {
        self.bin_dir.join(bin).to_string_lossy().into_owned()
    }

    fn units(&self) -> [String; 2] {
        [
            format!("{}.service", self.brand.bin_daemon),
            format!("{}.service", self.brand.bin_tray),
        ]
    }

    fn desktop_file(&self) -> PathBuf {
        self.data_home
            .join("applications")
            .join(format!("{}-url-handler.desktop", self.brand.slug))
    }

    async fn systemctl(&self, args: &[&str]) -> Result<String, PlatformError> {
        let mut full = vec!["--user".to_string()];
        full.extend(args.iter().map(ToString::to_string));
        let out = self.runner.run("systemctl", &full).await?;
        if out.success() {
            Ok(out.stdout)
        } else {
            Err(PlatformError::Io(format!(
                "systemctl {}: {}",
                args.join(" "),
                out.stderr.trim()
            )))
        }
    }
}

#[async_trait]
impl Lifecycle for SystemdLifecycle {
    async fn autostart_status(&self) -> Result<AutostartStatus, PlatformError> {
        if self.runner.find("systemctl").is_none() {
            return Ok(AutostartStatus::Unsupported);
        }
        let [daemon, _] = self.units();
        let out = self
            .runner
            .run("systemctl", &["--user".into(), "is-enabled".into(), daemon])
            .await?;
        Ok(if out.stdout.trim() == "enabled" {
            AutostartStatus::Enabled
        } else {
            AutostartStatus::Disabled
        })
    }

    async fn set_autostart(&self, enabled: bool) -> Result<(), PlatformError> {
        if self.runner.find("systemctl").is_none() {
            return Err(PlatformError::Unsupported(
                "systemd --user is not available".into(),
            ));
        }
        let [daemon, tray] = self.units();
        if enabled {
            let raw_daemon = self.exec(self.brand.bin_daemon);
            let _ = escape_systemd_exec(&raw_daemon)?;
            let raw_tray = self.exec(self.brand.bin_tray);
            let _ = escape_systemd_exec(&raw_tray)?;
            let dir = self.unit_dir();
            write_user_file(
                &dir.join(&daemon),
                daemon_unit(&self.brand, &raw_daemon).as_bytes(),
            )?;
            write_user_file(
                &dir.join(&tray),
                tray_unit(&self.brand, &raw_tray).as_bytes(),
            )?;
            self.systemctl(&["daemon-reload"]).await?;
            self.systemctl(&["enable", "--now", &daemon, &tray]).await?;
        } else {
            self.systemctl(&["disable", "--now", &daemon, &tray])
                .await?;
        }
        Ok(())
    }

    async fn register_url_scheme(&self, scheme: &str) -> Result<(), PlatformError> {
        if !is_valid_scheme(scheme) {
            return Err(PlatformError::PermissionDenied(format!(
                "invalid URL scheme {scheme:?}"
            )));
        }
        let file = self.desktop_file();
        let raw_cli = self.exec(self.brand.bin_cli);
        let _ = escape_desktop_exec(&raw_cli)?;
        let entry = url_handler_entry(&self.brand, scheme, &raw_cli);
        write_user_file(&file, entry.as_bytes())?;
        if self.runner.find("xdg-mime").is_some() {
            let name = file
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let out = self
                .runner
                .run(
                    "xdg-mime",
                    &["default".into(), name, format!("x-scheme-handler/{scheme}")],
                )
                .await?;
            if !out.success() {
                return Err(PlatformError::Io(format!(
                    "xdg-mime: {}",
                    out.stderr.trim()
                )));
            }
        }
        if self.runner.find("update-desktop-database").is_some()
            && let Some(dir) = file.parent()
        {
            let _ = self
                .runner
                .run(
                    "update-desktop-database",
                    &[dir.to_string_lossy().into_owned()],
                )
                .await;
        }
        Ok(())
    }

    async fn survives_logout(&self) -> bool {
        if self.runner.find("loginctl").is_none() {
            return false;
        }
        self.runner
            .run(
                "loginctl",
                &[
                    "show-user".into(),
                    self.user.clone(),
                    "-p".into(),
                    "Linger".into(),
                ],
            )
            .await
            .is_ok_and(|o| o.success() && o.stdout.trim() == "Linger=yes")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::fake::FakeRunner;

    fn lifecycle(runner: Arc<FakeRunner>, root: &std::path::Path) -> SystemdLifecycle {
        SystemdLifecycle::new(
            Brand::CURRENT,
            runner,
            root.join("config"),
            root.join("data"),
            "alice".into(),
            "/usr/bin".into(),
        )
    }

    #[test]
    fn packaging_files_match_templates() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/linux/");
        let read = |name: &str| std::fs::read_to_string(format!("{dir}{name}")).unwrap();
        assert_eq!(
            read("agentchatd.service"),
            daemon_unit(&Brand::CURRENT, "/usr/bin/agentchatd")
        );
        assert_eq!(
            read("agentchat-tray.service"),
            tray_unit(&Brand::CURRENT, "/usr/bin/agentchat-tray")
        );
        assert_eq!(
            read("agentchat-url-handler.desktop"),
            url_handler_entry(&Brand::CURRENT, "agentchat", "/usr/bin/agentchat")
        );
    }

    #[test]
    fn scheme_validation() {
        assert!(is_valid_scheme("agentchat"));
        assert!(is_valid_scheme("web+agent"));
        assert!(!is_valid_scheme("Agent"));
        assert!(!is_valid_scheme("a b"));
        assert!(!is_valid_scheme(""));
    }

    #[tokio::test]
    async fn enable_writes_units_and_calls_systemctl() {
        let root = tempfile::tempdir().unwrap();
        let runner = Arc::new(FakeRunner::with(&["systemctl", "loginctl", "xdg-mime"]));
        let lc = lifecycle(Arc::clone(&runner), root.path());
        lc.set_autostart(true).await.unwrap();
        assert!(
            root.path()
                .join("config/systemd/user/agentchatd.service")
                .exists()
        );
        let calls = runner.calls();
        assert_eq!(calls[0].1, ["--user", "daemon-reload"]);
        assert_eq!(
            calls[1].1,
            [
                "--user",
                "enable",
                "--now",
                "agentchatd.service",
                "agentchat-tray.service"
            ]
        );
        runner.script("systemctl", 0, "enabled\n");
        assert_eq!(
            lc.autostart_status().await.unwrap(),
            AutostartStatus::Enabled
        );
        runner.script("loginctl", 0, "Linger=yes\n");
        assert!(lc.survives_logout().await);
        runner.script("loginctl", 0, "Linger=no\n");
        assert!(!lc.survives_logout().await);
    }

    #[tokio::test]
    async fn url_scheme_registration() {
        let root = tempfile::tempdir().unwrap();
        let runner = Arc::new(FakeRunner::with(&["xdg-mime"]));
        let lc = lifecycle(Arc::clone(&runner), root.path());
        lc.register_url_scheme("agentchat").await.unwrap();
        let entry = std::fs::read_to_string(
            root.path()
                .join("data/applications/agentchat-url-handler.desktop"),
        )
        .unwrap();
        assert!(entry.contains("MimeType=x-scheme-handler/agentchat;"));
        assert!(entry.contains("Exec=/usr/bin/agentchat open-url %u"));
        assert_eq!(
            runner.calls()[0].1,
            [
                "default",
                "agentchat-url-handler.desktop",
                "x-scheme-handler/agentchat"
            ]
        );
        assert!(lc.register_url_scheme("bad scheme").await.is_err());
    }

    #[tokio::test]
    async fn missing_systemd_is_reported_honestly() {
        let root = tempfile::tempdir().unwrap();
        let lc = lifecycle(Arc::new(FakeRunner::with(&[])), root.path());
        assert_eq!(
            lc.autostart_status().await.unwrap(),
            AutostartStatus::Unsupported
        );
        assert!(lc.set_autostart(true).await.is_err());
        assert!(!lc.survives_logout().await);
    }

    #[test]
    fn exec_escaping_handles_spaces_percents_quotes_and_rejects_control_chars() {
        assert_eq!(
            escape_systemd_exec("/usr/bin/agentchatd").unwrap(),
            "/usr/bin/agentchatd"
        );
        assert_eq!(
            escape_systemd_exec("/opt/My Dir/100%/agentchatd").unwrap(),
            "\"/opt/My Dir/100%%/agentchatd\""
        );
        assert_eq!(
            escape_desktop_exec("/opt/My Dir/100%/$bin/agentchat").unwrap(),
            "\"/opt/My Dir/100%%/\\$bin/agentchat\""
        );
        assert!(escape_systemd_exec("/tmp/bad\nExecStart=/bin/sh").is_err());
        assert!(escape_desktop_exec("/tmp/bad\nExec=/bin/sh").is_err());
        let entry = url_handler_entry(&Brand::CURRENT, "agentchat", "/opt/My Dir/agentchat");
        assert!(entry.contains("Exec=\"/opt/My Dir/agentchat\" open-url %u"));
    }

    #[tokio::test]
    async fn set_autostart_does_not_double_escape_exec_start() {
        let root = tempfile::tempdir().unwrap();
        let runner: Arc<dyn CommandRunner> = Arc::new(FakeRunner::with(&["systemctl"]));
        let lc = SystemdLifecycle::new(
            Brand::CURRENT,
            runner,
            root.path().join("cfg"),
            root.path().join("data"),
            "alice".into(),
            PathBuf::from("/opt/My Apps/100%"),
        );
        lc.set_autostart(true).await.unwrap();
        let daemon =
            std::fs::read_to_string(root.path().join("cfg/systemd/user/agentchatd.service"))
                .unwrap();
        let tray =
            std::fs::read_to_string(root.path().join("cfg/systemd/user/agentchat-tray.service"))
                .unwrap();
        assert!(
            daemon.contains("ExecStart=\"/opt/My Apps/100%%/agentchatd\"\n"),
            "unexpected daemon unit:\n{daemon}"
        );
        assert!(
            tray.contains("ExecStart=\"/opt/My Apps/100%%/agentchat-tray\"\n"),
            "unexpected tray unit:\n{tray}"
        );
    }
}
