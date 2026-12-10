//! Opens surfaces for the desktop shell.
//!
//! Web URLs (http/https only) open through `xdg-open`. Approvals never open a terminal: on the
//! desktop they live in the native GTK panel (`crate::panel`), so `SurfaceRequest::Approval` is
//! refused here. `Setup` and `Sessions` keep a data-driven terminal fallback (Omarchy's
//! presentation terminal, then `xdg-terminal-exec`, then `$TERMINAL -e`) used only when no
//! panel or web portal is available.

use std::sync::Arc;

use agentchat_brand::Brand;
use agentchat_platform_api::{PlatformError, SurfaceLauncher, SurfaceRequest};
use agentchat_platform_portable::desktop::is_safe_web_url;
use async_trait::async_trait;

use crate::command::CommandRunner;

/// One way to open a terminal running a command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminalSpec {
    pub program: String,
    /// Arguments placed before the command to run.
    pub prefix: Vec<String>,
}

/// Window title every review surface uses (Hyprland rules match it).
#[must_use]
pub fn review_title(brand: &Brand) -> String {
    format!("{} review", brand.display_name)
}

/// The launcher preference table.
#[must_use]
pub fn default_terminals(terminal_env: Option<&str>) -> Vec<TerminalSpec> {
    let mut specs = vec![
        TerminalSpec {
            program: "omarchy-launch-floating-terminal-with-presentation".into(),
            prefix: vec![],
        },
        TerminalSpec {
            program: "xdg-terminal-exec".into(),
            prefix: vec![],
        },
    ];
    if let Some(t) =
        terminal_env.filter(|t| !t.trim().is_empty() && !t.contains(char::is_whitespace))
    {
        specs.push(TerminalSpec {
            program: t.to_string(),
            prefix: vec!["-e".into()],
        });
    }
    specs
}

/// Hyprland window rules for review popups. Printed by `agentchatd print-hyprland-rules`;
/// nothing ever edits `~/.config/hypr/` automatically.
#[must_use]
pub fn hyprland_rules(brand: &Brand) -> String {
    let title = review_title(brand);
    format!(
        "# {name}: float and center review popups.\n\
         # Paste into ~/.config/hypr/hyprland.conf ({name} never edits it for you).\n\
         windowrule = float, title:^({title})$\n\
         windowrule = center, title:^({title})$\n\
         windowrule = size 960 640, title:^({title})$\n",
        name = brand.display_name,
    )
}

#[derive(Clone)]
pub struct TerminalLauncher {
    brand: Brand,
    cli: String,
    terminals: Vec<TerminalSpec>,
    runner: Arc<dyn CommandRunner>,
}

impl std::fmt::Debug for TerminalLauncher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TerminalLauncher")
            .field("cli", &self.cli)
            .field("terminals", &self.terminals)
            .finish_non_exhaustive()
    }
}

impl TerminalLauncher {
    #[must_use]
    pub fn new(
        brand: Brand,
        cli: String,
        terminals: Vec<TerminalSpec>,
        runner: Arc<dyn CommandRunner>,
    ) -> Self {
        Self {
            brand,
            cli,
            terminals,
            runner,
        }
    }

    fn cli_args(&self, request: &SurfaceRequest) -> Option<Vec<String>> {
        let mut args = vec![self.cli.clone()];
        match request {
            SurfaceRequest::Setup => args.push("setup".into()),
            SurfaceRequest::Sessions => args.push("sessions".into()),
            SurfaceRequest::Approval { .. } | SurfaceRequest::Web { .. } => return None,
        }
        args.extend(["--title".into(), review_title(&self.brand)]);
        Some(args)
    }
}

fn shell_quote_arg(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('\'');
    for ch in arg.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn shell_quote_command(argv: &[String]) -> String {
    argv.iter()
        .map(|a| shell_quote_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

#[async_trait]
impl SurfaceLauncher for TerminalLauncher {
    async fn open(&self, request: SurfaceRequest) -> Result<(), PlatformError> {
        if let SurfaceRequest::Web { url } = &request {
            if !is_safe_web_url(url) {
                return Err(PlatformError::PermissionDenied(
                    "only http(s) URLs can be opened".into(),
                ));
            }
            return self
                .runner
                .spawn("xdg-open", std::slice::from_ref(url))
                .await;
        }
        if let SurfaceRequest::Approval { .. } = &request {
            return Err(PlatformError::Unsupported(
                "approvals open in the desktop panel, never a terminal".into(),
            ));
        }
        let Some(command) = self.cli_args(&request) else {
            return Err(PlatformError::Unsupported("unknown surface".into()));
        };
        let spec = self
            .terminals
            .iter()
            .find(|t| self.runner.find(&t.program).is_some())
            .ok_or_else(|| PlatformError::Unsupported("no terminal launcher found".into()))?;
        let mut args = spec.prefix.clone();
        if spec.program == "omarchy-launch-floating-terminal-with-presentation" {
            // Omarchy's presentation wrapper joins `$*` into `bash -c "$cmd"`, so each argument
            // must be POSIX single-quoted to keep spaces (such as `--title "Agent Chat review"`) intact.
            args.push(shell_quote_command(&command));
        } else {
            args.extend(command);
        }
        self.runner.spawn(&spec.program, &args).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::fake::FakeRunner;

    fn launcher(installed: &[&str]) -> (TerminalLauncher, Arc<FakeRunner>) {
        let runner = Arc::new(FakeRunner::with(installed));
        (
            TerminalLauncher::new(
                Brand::CURRENT,
                "agentchat".into(),
                default_terminals(Some("alacritty")),
                runner.clone(),
            ),
            runner,
        )
    }

    #[tokio::test]
    async fn approvals_never_launch_a_terminal() {
        let (l, runner) = launcher(&[
            "omarchy-launch-floating-terminal-with-presentation",
            "xdg-terminal-exec",
            "alacritty",
        ]);
        let err = l
            .open(SurfaceRequest::Approval {
                hold: "hd_01M9D0FWM0040G2081040G2081".parse().unwrap(),
                token_path: "/run/user/1/agent-chat/popup-1.token".into(),
            })
            .await
            .unwrap_err();
        assert!(matches!(err, PlatformError::Unsupported(_)));
        assert!(runner.calls().is_empty(), "nothing was spawned");
    }

    #[tokio::test]
    async fn setup_fallback_prefers_omarchy_floating_terminal_with_quoted_args() {
        let (l, runner) = launcher(&[
            "omarchy-launch-floating-terminal-with-presentation",
            "xdg-terminal-exec",
        ]);
        l.open(SurfaceRequest::Setup).await.unwrap();
        let (program, args, detached) = runner.calls()[0].clone();
        assert!(detached);
        assert_eq!(
            program,
            "omarchy-launch-floating-terminal-with-presentation"
        );
        assert_eq!(args.len(), 1);
        assert_eq!(args[0], "'agentchat' 'setup' '--title' 'Agent Chat review'");
    }

    #[tokio::test]
    async fn falls_back_through_the_table() {
        let (l, runner) = launcher(&["alacritty"]);
        l.open(SurfaceRequest::Setup).await.unwrap();
        let (program, args, _) = runner.calls()[0].clone();
        assert_eq!(program, "alacritty");
        assert_eq!(
            args[0..3],
            ["-e".to_string(), "agentchat".into(), "setup".into()]
        );
        let (none, _) = launcher(&[]);
        assert!(none.open(SurfaceRequest::Sessions).await.is_err());
    }

    #[tokio::test]
    async fn web_urls_are_allowlisted() {
        let (l, runner) = launcher(&[]);
        l.open(SurfaceRequest::Web {
            url: "https://chat.example.com/".into(),
        })
        .await
        .unwrap();
        assert_eq!(runner.calls()[0].0, "xdg-open");
        assert!(
            l.open(SurfaceRequest::Web {
                url: "file:///etc/shadow".into()
            })
            .await
            .is_err()
        );
    }

    #[test]
    fn terminal_env_is_sanitized_and_rules_print() {
        assert_eq!(default_terminals(Some("rm -rf /")).len(), 2);
        assert_eq!(default_terminals(None).len(), 2);
        let rules = hyprland_rules(&Brand::CURRENT);
        assert!(rules.contains("title:^(Agent Chat review)$"));
        assert!(
            rules
                .lines()
                .filter(|l| l.starts_with("windowrule"))
                .count()
                == 3
        );
    }
}
