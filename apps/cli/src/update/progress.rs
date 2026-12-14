//! Animated terminal progress & installer-matched ANSI formatting for `agentchat update`.
//!
//! Matches the visual palette and aligned-row layout of `apps/server/resources/install/install.sh`
//! (`🤖 Agent Chat` header, green `✓` / amber `!` / violet `→` icons, 10-char muted lavender
//! labels) while rendering a smooth violet-to-pink braille spinner during every network,
//! verification, swap, service-restart, and client-check phase on interactive TTYs.

use std::io::{self, Write as _};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Exact ANSI palette matching `apps/server/resources/install/install.sh`.
pub mod style {
    pub const BOLD: &str = "\x1b[1m";
    pub const RESET: &str = "\x1b[0m";
    pub const VIOLET: &str = "\x1b[38;2;156;140;255m";
    pub const ORCHID: &str = "\x1b[38;2;208;132;242m";
    pub const PINK: &str = "\x1b[38;2;255;121;184m";
    pub const GREEN: &str = "\x1b[38;2;95;227;166m";
    pub const MUTED: &str = "\x1b[38;2;157;153;184m";
    pub const AMBER: &str = "\x1b[38;2;255;190;110m";
}

const SPINNER_FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const SPINNER_COLORS: &[&str] = &[
    style::VIOLET,
    style::VIOLET,
    style::ORCHID,
    style::ORCHID,
    style::PINK,
    style::PINK,
    style::ORCHID,
    style::ORCHID,
    style::VIOLET,
    style::VIOLET,
];
const SPINNER_TICK: Duration = Duration::from_millis(80);

/// Returns `true` when ANSI color should be emitted (interactive TTY and `NO_COLOR` unset/empty).
#[must_use]
pub fn use_color(is_tty: bool) -> bool {
    is_tty && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
}

/// Formats the `🤖 Agent Chat` brand header matching `install.sh`.
#[must_use]
pub fn format_header(display_name: &str, color: bool) -> String {
    if color {
        format!("\n  🤖 {}{display_name}{}\n", style::BOLD, style::RESET)
    } else {
        format!("\n  🤖 {display_name}\n")
    }
}

/// Formats one aligned status row (`✓`, `!`, or `→`) matching `install.sh`.
#[must_use]
pub fn format_row(icon: &str, icon_color: &str, label: &str, value: &str, color: bool) -> String {
    if color {
        format!(
            "  {icon_color}{icon}{} {}{label:<10}{} {value}",
            style::RESET,
            style::MUTED,
            style::RESET,
        )
    } else {
        format!("  {icon} {label:<10} {value}")
    }
}

/// Formats a green checkmark row (`✓`).
#[must_use]
pub fn format_ok(label: &str, value: &str, color: bool) -> String {
    format_row("✓", style::GREEN, label, value, color)
}

/// Formats an amber warning/notice row (`!`).
#[must_use]
pub fn format_warn(label: &str, value: &str, color: bool) -> String {
    format_row("!", style::AMBER, label, value, color)
}

/// Formats a violet next-step row (`→`).
#[must_use]
pub fn format_next(label: &str, value: &str, color: bool) -> String {
    format_row("→", style::VIOLET, label, value, color)
}

/// Formats a secondary detail line aligned beneath the value column of status rows.
#[must_use]
pub fn format_detail(text: &str, color: bool) -> String {
    if color {
        format!("               {}·{} {text}", style::MUTED, style::RESET)
    } else {
        format!("               · {text}")
    }
}

/// Formats a single animated spinner frame line (without trailing newline).
#[must_use]
pub fn format_spinner_frame(tick: usize, label: &str, detail: &str, color: bool) -> String {
    let glyph = SPINNER_FRAMES[tick % SPINNER_FRAMES.len()];
    if color {
        let spin_color = SPINNER_COLORS[tick % SPINNER_COLORS.len()];
        format!(
            "  {spin_color}{glyph}{} {}{label:<10}{} {detail}",
            style::RESET,
            style::MUTED,
            style::RESET,
        )
    } else {
        format!("  {glyph} {label:<10} {detail}")
    }
}

/// Formats a byte count cleanly in MB (or KB for small local payloads).
#[must_use]
pub fn format_size(bytes: u64) -> String {
    if bytes >= 1_048_576 {
        let mb = (bytes + 524_288) / 1_048_576;
        format!("{mb} MB")
    } else if bytes >= 1_024 {
        let kb = (bytes + 512) / 1_024;
        format!("{kb} KB")
    } else {
        format!("{bytes} B")
    }
}

#[derive(Default)]
struct SpinnerState {
    active: Option<(String, String)>,
    tick: usize,
    stopped: bool,
    /// Tracks whether the header + at least one completed phase row was already printed live.
    streamed_core: bool,
}

/// Live progress reporter for `agentchat update`.
///
/// Silent (zero I/O, zero background tasks) for `--json`, piped/non-TTY runs, and unit tests.
/// On interactive TTYs, prints the `🤖 Agent Chat` header immediately, animates a smooth braille
/// spinner on the active phase line, and replaces it cleanly with `✓` rows as each step completes.
pub struct UpdateProgress {
    enabled: bool,
    color: bool,
    state: Arc<Mutex<SpinnerState>>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl UpdateProgress {
    /// Creates a no-op silent reporter (for `--json`, non-TTY, and tests).
    #[must_use]
    pub fn silent() -> Self {
        Self {
            enabled: false,
            color: false,
            state: Arc::new(Mutex::new(SpinnerState::default())),
            handle: None,
        }
    }

    /// Creates an interactive TTY progress reporter, printing the brand header and starting the
    /// background spinner loop on the current Tokio runtime.
    #[must_use]
    pub fn interactive(display_name: &str) -> Self {
        let color = use_color(true);
        let state = Arc::new(Mutex::new(SpinnerState::default()));
        {
            let mut out = io::stdout().lock();
            let _ = writeln!(out, "{}", format_header(display_name, color));
            let _ = out.flush();
        }
        let bg = Arc::clone(&state);
        let handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(SPINNER_TICK);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let mut guard = match bg.lock() {
                    Ok(g) => g,
                    Err(_) => break,
                };
                if guard.stopped {
                    break;
                }
                if let Some((ref label, ref detail)) = guard.active {
                    let frame = format_spinner_frame(guard.tick, label, detail, color);
                    guard.tick = guard.tick.wrapping_add(1);
                    let mut out = io::stdout().lock();
                    let _ = write!(out, "\r\x1b[2K{frame}");
                    let _ = out.flush();
                }
            }
        });
        Self {
            enabled: true,
            color,
            state,
            handle: Some(handle),
        }
    }

    /// Whether this reporter is actively streaming interactive rows.
    #[must_use]
    pub fn is_interactive(&self) -> bool {
        self.enabled
    }

    /// Whether core update rows (`Release`/`Verified`/`Updated`/`Services`) were already streamed.
    #[must_use]
    pub fn streamed_core(&self) -> bool {
        self.enabled && self.state.lock().is_ok_and(|g| g.streamed_core)
    }

    /// Starts or updates the active spinning phase line immediately.
    pub fn step(&self, label: &str, detail: impl Into<String>) {
        if !self.enabled {
            return;
        }
        let detail = detail.into();
        if let Ok(mut guard) = self.state.lock() {
            let frame = format_spinner_frame(guard.tick, label, &detail, self.color);
            guard.active = Some((label.to_string(), detail));
            guard.tick = guard.tick.wrapping_add(1);
            let mut out = io::stdout().lock();
            let _ = write!(out, "\r\x1b[2K{frame}");
            let _ = out.flush();
        }
    }

    /// Completes the active phase, clearing the spinner and printing a permanent `✓` row.
    pub fn done(&self, label: &str, value: impl AsRef<str>) {
        if !self.enabled {
            return;
        }
        if let Ok(mut guard) = self.state.lock() {
            guard.active = None;
            guard.streamed_core = true;
            let line = format_ok(label, value.as_ref(), self.color);
            let mut out = io::stdout().lock();
            let _ = writeln!(out, "\r\x1b[2K{line}");
            let _ = out.flush();
        }
    }

    /// Clears the active spinner and prints an amber `!` row.
    pub fn warn(&self, label: &str, value: impl AsRef<str>) {
        if !self.enabled {
            return;
        }
        if let Ok(mut guard) = self.state.lock() {
            guard.active = None;
            guard.streamed_core = true;
            let line = format_warn(label, value.as_ref(), self.color);
            let mut out = io::stdout().lock();
            let _ = writeln!(out, "\r\x1b[2K{line}");
            let _ = out.flush();
        }
    }

    /// Clears the active spinner line and halts the background animation task cleanly.
    pub fn finish(&self) {
        if !self.enabled {
            return;
        }
        if let Ok(mut guard) = self.state.lock() {
            let was_active = guard.active.take().is_some();
            guard.stopped = true;
            if was_active {
                let mut out = io::stdout().lock();
                let _ = write!(out, "\r\x1b[2K");
                let _ = out.flush();
            }
        }
    }
}

impl Drop for UpdateProgress {
    fn drop(&mut self) {
        self.finish();
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formatting_matches_installer_grammar_with_and_without_color() {
        let plain_hdr = format_header("Agent Chat", false);
        assert!(plain_hdr.contains("🤖 Agent Chat"));
        assert!(!plain_hdr.contains('\x1b'));

        let color_hdr = format_header("Agent Chat", true);
        assert!(color_hdr.contains(style::BOLD));

        let ok = format_ok("Verified", "sha256 14df6939...16308c8a", false);
        assert_eq!(ok, "  ✓ Verified   sha256 14df6939...16308c8a");

        let warn = format_warn("Clients", "3 config edits available", false);
        assert_eq!(warn, "  ! Clients    3 config edits available");

        let next = format_next("Next step", "agentchat update --apply-clients", false);
        assert_eq!(next, "  → Next step  agentchat update --apply-clients");

        let detail = format_detail("Raise Agent Chat hook timeout to 35s", false);
        assert_eq!(
            detail,
            "               · Raise Agent Chat hook timeout to 35s"
        );

        let frame0 = format_spinner_frame(0, "Download", "Downloading v0.127 (25 MB)...", true);
        assert!(frame0.contains('⠋') && frame0.contains(style::VIOLET));
        let frame4 = format_spinner_frame(4, "Download", "Downloading v0.127 (25 MB)...", true);
        assert!(frame4.contains('⠼') && frame4.contains(style::PINK));
    }

    #[test]
    fn format_size_rounds_human_units() {
        assert_eq!(format_size(512), "512 B");
        assert_eq!(format_size(4096), "4 KB");
        assert_eq!(format_size(26_294_081), "25 MB");
    }
}
