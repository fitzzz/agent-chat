//! The real GTK4 desktop panel, driven off-screen.
//!
//! The outer tests start a private `gtk4-broadwayd` (GTK's HTML5 backend: nothing appears on the
//! developer's desktop) inside a throwaway `XDG_RUNTIME_DIR`, then re-execute this binary with
//! `GDK_BACKEND=broadway` and no Wayland/X11 variables. Broadway has no `wlr-layer-shell`, so this
//! also covers the floating-window fallback. Hosts without `gtk4-broadwayd` print a notice.
#![cfg(feature = "desktop")]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration test helpers fail loudly"
)]

use std::process::{Child, Command, Stdio};
use std::sync::mpsc as std_mpsc;
use std::time::Duration;

use agentchat_brand::Brand;
use agentchat_platform_api::{PanelCommand, PanelEvent, PanelHost};
use agentchat_platform_linux::command::find_in_path;
use agentchat_platform_linux::panel::{GtkPanelHost, STYLE_CSS, fonts, ui};
use agentchat_policy::{HoldReason, OwnerDecision};
use agentchat_protocol::{ActionPolicy, AnsweringMode, HoldId, Intent, SharedSessionId, Timestamp};
use agentchat_viewmodel::{
    ActionButton, ActionRequestView, ActionStyle, ActionToken, ActiveTurnBanner, ApprovalCard,
    ConnectionState, SessionRow, SettingRequestBanner, SharedState, Tone, TrayView, ViewIntent,
};
use gtk4::glib;
use gtk4::prelude::*;
use tokio::sync::mpsc;

const CHILD_ENV: &str = "AGENTCHAT_BROADWAY_CHILD";

struct Broadway {
    child: Child,
    display: String,
    runtime: tempfile::TempDir,
}

impl Broadway {
    fn start() -> Option<Self> {
        let daemon = find_in_path("gtk4-broadwayd", std::env::var_os("PATH"))?;
        let runtime = tempfile::tempdir().ok()?;
        let port = std::net::TcpListener::bind(("127.0.0.1", 0))
            .ok()?
            .local_addr()
            .ok()?
            .port();
        let display = format!(":{}", 40 + std::process::id() % 50);
        let child = Command::new(daemon)
            .args([
                "--address",
                "127.0.0.1",
                "--port",
                &port.to_string(),
                &display,
            ])
            .env("XDG_RUNTIME_DIR", runtime.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        for _ in 0..200 {
            let ready = std::fs::read_dir(runtime.path())
                .ok()?
                .filter_map(Result::ok)
                .any(|e| e.file_name().to_string_lossy().starts_with("broadway"));
            if ready {
                return Some(Self {
                    child,
                    display,
                    runtime,
                });
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        None
    }

    fn run(&self, test: &str) {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                test,
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, "1")
            .env("GDK_BACKEND", "broadway")
            .env("BROADWAY_DISPLAY", &self.display)
            .env("XDG_RUNTIME_DIR", self.runtime.path())
            .env("XDG_CACHE_HOME", self.runtime.path().join("cache"))
            .env("GSETTINGS_BACKEND", "memory")
            .env("GTK_A11Y", "none")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("DISPLAY")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{test} failed under broadway:\n{stdout}\n{stderr}"
        );
    }
}

impl Drop for Broadway {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn gtk_panel_surfaces_render_and_route_clicks_off_screen() {
    let Some(broadway) = Broadway::start() else {
        eprintln!("gtk4-broadwayd not installed; off-screen panel test not run");
        return;
    };
    broadway.run("broadway_panel_surfaces");
}

#[test]
fn gtk_panel_host_runs_on_its_own_thread_off_screen() {
    let Some(broadway) = Broadway::start() else {
        eprintln!("gtk4-broadwayd not installed; off-screen panel host test not run");
        return;
    };
    broadway.run("broadway_panel_host");
}

// --- Fixtures ---

fn hold(n: u8) -> HoldId {
    HoldId::from_timestamp_and_random(1_796_807_520_000, [n; 10])
}

fn session(n: u8) -> SharedSessionId {
    SharedSessionId::from_timestamp_and_random(1_796_807_520_000, [n; 10])
}

fn choice(label: &str, style: ActionStyle, token: &str) -> ActionButton {
    ActionButton {
        label: label.into(),
        style,
        token: ActionToken(token.into()),
    }
}

fn now_ms() -> u64 {
    u64::try_from(glib::real_time() / 1_000).unwrap()
}

fn action_card(deadline_ms: u64) -> ApprovalCard {
    ApprovalCard {
        hold: hold(1),
        from_display: "Fitz".into(),
        from_verified: true,
        session_title: "agent-chat".into(),
        intent: Intent::RequestAction,
        why_held: HoldReason::IntentRequiresOwner,
        text: "Edit the auth module".into(),
        risk_chips: Vec::new(),
        draft: None,
        choices: vec![
            choice("Allow", ActionStyle::Primary, "t-allow"),
            choice("Allow once", ActionStyle::Secondary, "t-once"),
            choice("Decline", ActionStyle::Danger, "t-decline"),
        ],
        received_at: Timestamp(1),
        peer_device: Some("office-pc".into()),
        action_request: Some(ActionRequestView {
            verb: "edit".into(),
            summary: "Edit a file in your shared session".into(),
            target: Some("src/auth.rs".into()),
            command_preview: None,
            wait_deadline_ms: Some(Timestamp(deadline_ms)),
        }),
        attachments: Vec::new(),
    }
}

fn ask_card() -> ApprovalCard {
    ApprovalCard {
        hold: hold(2),
        from_display: "Bob Tanaka".into(),
        from_verified: true,
        session_title: "payments-api".into(),
        intent: Intent::Ask,
        why_held: HoldReason::AskMeFirstMode,
        text: "How does the retry backoff work?".into(),
        risk_chips: Vec::new(),
        draft: None,
        choices: vec![
            choice("Answer from shared files", ActionStyle::Primary, "t-files"),
            choice("Decline", ActionStyle::Danger, "t-no"),
        ],
        received_at: Timestamp(2),
        peer_device: None,
        action_request: None,
        attachments: Vec::new(),
    }
}

fn view(waiting: Vec<ApprovalCard>) -> TrayView {
    TrayView {
        headline: "1 request needs you".into(),
        tone: Tone::NeedsAttention,
        waiting,
        sessions: vec![SessionRow {
            key: "claude-code:agent-chat".into(),
            title: "agent-chat".into(),
            runs_in: "Claude Code".into(),
            shared: Some(SharedState {
                session: session(1),
                mode: AnsweringMode::LiveReadOnly,
                share_url: Some("https://chat.example.com/s/demo#v=1&k=abc".into()),
                active_grants: 1,
                action_policy: None,
                effective_action_policy: ActionPolicy::AskBeforeActions,
                connected_peers: vec!["Fitz · office-pc".into()],
                is_grantee: false,
                group_title: None,
                group_member_count: 0,
            }),
            wakes_by_itself: true,
        }],
        paused: false,
        connection: ConnectionState::Connected,
        setting_requests: vec![SettingRequestBanner {
            request_id: "req-1".into(),
            summary: "Let your other computers make changes without asking".into(),
            accept_token: ActionToken("t-accept".into()),
            decline_token: ActionToken("t-keep".into()),
        }],
        actions: Vec::new(),
        active_turn: Some(ActiveTurnBanner {
            session: session(1),
            peer_display: "Fitz".into(),
            read_only: true,
            started_at: Timestamp(1),
        }),
        allow_own_computer_actions: false,
    }
}

// --- Widget helpers ---

fn pump(ms: u64) {
    let ctx = glib::MainContext::default();
    let end = glib::monotonic_time() + i64::try_from(ms).unwrap() * 1_000;
    loop {
        while ctx.iteration(false) {}
        if glib::monotonic_time() >= end {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn panel_windows() -> Vec<gtk4::Window> {
    let list = gtk4::Window::toplevels();
    (0..list.n_items())
        .filter_map(|i| list.item(i).and_downcast::<gtk4::Window>())
        .filter(|w| w.has_css_class("agentchat-panel"))
        .collect()
}

fn surface(decision: bool) -> gtk4::Window {
    panel_windows()
        .into_iter()
        .find(|w| {
            w.child()
                .is_some_and(|c| c.has_css_class("decision-stack") == decision)
        })
        .unwrap()
}

fn walk(widget: &gtk4::Widget, f: &mut dyn FnMut(&gtk4::Widget)) {
    f(widget);
    let mut child = widget.first_child();
    while let Some(c) = child {
        walk(&c, f);
        child = c.next_sibling();
    }
}

fn texts(window: &gtk4::Window) -> Vec<String> {
    let mut out = Vec::new();
    walk(window.upcast_ref(), &mut |w| {
        if let Some(l) = w.downcast_ref::<gtk4::Label>() {
            out.push(l.text().to_string());
        }
    });
    out
}

fn find<T: IsA<gtk4::Widget>>(window: &gtk4::Window, pred: impl Fn(&T) -> bool) -> T {
    let mut found = None;
    walk(window.upcast_ref(), &mut |w| {
        if found.is_none()
            && let Some(t) = w.downcast_ref::<T>()
            && pred(t)
        {
            found = Some(t.clone());
        }
    });
    found.unwrap_or_else(|| panic!("widget not found; texts: {:?}", texts(window)))
}

fn button(window: &gtk4::Window, label: &str) -> gtk4::Button {
    find::<gtk4::Button>(window, |b| b.label().as_deref() == Some(label))
}

fn next_event(rx: &mut mpsc::Receiver<PanelEvent>) -> PanelEvent {
    for _ in 0..200 {
        pump(5);
        if let Ok(e) = rx.try_recv() {
            return e;
        }
    }
    panic!("no panel event");
}

#[test]
#[ignore = "entry point re-executed under gtk4-broadwayd by the outer test"]
fn broadway_panel_surfaces() {
    assert_eq!(
        std::env::var(CHILD_ENV).as_deref(),
        Ok("1"),
        "run via the outer test"
    );
    gtk4::init().unwrap();
    assert!(
        !gtk4_layer_shell::is_supported(),
        "broadway has no layer shell"
    );

    // Inter Variable loads through the safe Pango API.
    let cache = tempfile::tempdir().unwrap();
    let font = fonts::ensure_font_file(cache.path()).unwrap();
    fonts::register(&font).unwrap();
    let probe = gtk4::Label::new(None);
    let families: Vec<String> = probe
        .pango_context()
        .list_families()
        .iter()
        .map(|f| f.name().to_string())
        .collect();
    assert!(
        families.iter().any(|f| f.starts_with("Inter")),
        "{families:?}"
    );
    let css = gtk4::CssProvider::new();
    css.load_from_string(STYLE_CSS);
    gtk4::style_context_add_provider_for_display(
        &gtk4::gdk::Display::default().unwrap(),
        &css,
        gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION,
    );

    let (tx, mut rx) = mpsc::channel(64);
    let slot = std::sync::Arc::new(std::sync::Mutex::new(Some(tx)));
    let ui_handle = ui::install(ui::Emitter::new(slot), "Agent Chat", false);
    assert!(!ui_handle.layer_shell());

    // 1. Floating decision card: plain English, countdown, four buttons, no focus grab.
    let card = action_card(now_ms() + 25_000);
    ui::dispatch(PanelCommand::UpdateTray(view(vec![card.clone()])));
    ui::dispatch(PanelCommand::ShowDecision(card.clone()));
    pump(30);
    assert_eq!(ui_handle.floating(), vec![hold(1)]);
    assert!(ui_handle.decision_visible());
    assert!(!ui_handle.popover_visible());
    let decision = surface(true);
    let shown = texts(&decision);
    for expected in [
        "Fitz · office-pc",
        "agent-chat",
        "Fitz's agent on office-pc wants to edit",
        "src/auth.rs",
        "Edit a file in your shared session",
        "Allow",
        "Allow once",
        "Decline",
        "Later",
    ] {
        assert!(shown.iter().any(|t| t == expected), "{expected}: {shown:?}");
    }
    assert!(
        shown
            .iter()
            .any(|t| t.starts_with("Your agent is waiting · ")),
        "{shown:?}"
    );
    assert!(
        shown
            .iter()
            .all(|t| !t.contains('\u{2014}') && !t.contains("hd_"))
    );
    let decline = button(&decision, "Decline");
    assert!(decline.has_css_class("decline-right"));
    assert!(button(&decision, "Allow").has_css_class("primary"));
    find::<gtk4::ProgressBar>(&decision, |b| b.fraction() > 0.9);

    // Tokens rotate every revision: the click resolves the latest one.
    let mut fresher = card.clone();
    fresher.choices[0].token = ActionToken("t-allow-v2".into());
    ui::dispatch(PanelCommand::UpdateTray(view(vec![fresher])));
    pump(20);
    button(&surface(true), "Allow").emit_clicked();
    assert_eq!(
        next_event(&mut rx),
        PanelEvent::Intent(ViewIntent::InvokeToken {
            token: ActionToken("t-allow-v2".into())
        })
    );
    pump(20);
    assert!(
        texts(&surface(true))
            .iter()
            .any(|t| t == "Allowed · continuing")
    );
    // The shell's HideDecision waits for the in-place transition, then the card leaves.
    ui::dispatch(PanelCommand::HideDecision(hold(1)));
    pump(50);
    assert_eq!(ui_handle.floating(), vec![hold(1)]);
    pump(1_300);
    assert!(ui_handle.floating().is_empty());
    assert!(!ui_handle.decision_visible());

    // 2. Inline reply switches the card to typing, then sends a typed decision.
    let ask = ask_card();
    ui::dispatch(PanelCommand::UpdateTray(view(vec![ask.clone()])));
    ui::dispatch(PanelCommand::ShowDecision(ask.clone()));
    pump(30);
    button(&surface(true), "Reply").emit_clicked();
    pump(30);
    let entry = find::<gtk4::Entry>(&surface(true), |_| true);
    entry.set_text("It doubles each retry.");
    entry.emit_activate();
    assert_eq!(
        next_event(&mut rx),
        PanelEvent::Intent(ViewIntent::Decide {
            hold: hold(2),
            decision: OwnerDecision::SendEditedReply,
            edited_reply: Some("It doubles each retry.".into()),
        })
    );
    pump(20);
    assert!(texts(&surface(true)).iter().any(|t| t == "Reply sent"));
    pump(1_300);
    assert!(ui_handle.floating().is_empty());

    // 3. "Later" parks a card without resolving it; an expired hook wait parks by itself.
    ui::dispatch(PanelCommand::ShowDecision(ask.clone()));
    pump(30);
    button(&surface(true), "Later").emit_clicked();
    pump(30);
    assert!(ui_handle.floating().is_empty());
    assert!(rx.try_recv().is_err(), "parking never decides");
    let short = action_card(now_ms() + 400);
    ui::dispatch(PanelCommand::UpdateTray(view(vec![short.clone()])));
    ui::dispatch(PanelCommand::ShowDecision(short));
    pump(30);
    assert_eq!(ui_handle.floating(), vec![hold(1)]);
    pump(900);
    assert!(
        ui_handle.floating().is_empty(),
        "expired wait parks in the popover"
    );

    // 4. Popover: every section, dials, setting confirmation, quick connect, footer.
    let full = view(vec![action_card(now_ms() + 25_000)]);
    ui::dispatch(PanelCommand::UpdateTray(full));
    ui::dispatch(PanelCommand::ShowDecision(action_card(now_ms() + 25_000)));
    ui::dispatch(PanelCommand::TogglePopover);
    pump(30);
    assert!(ui_handle.popover_visible());
    assert!(!ui_handle.decision_visible(), "never stack both surfaces");
    let popover = surface(false);
    let shown = texts(&popover);
    for expected in [
        "Agent Chat",
        "Answering…",
        "Answering Fitz · Read-only",
        "Needs you",
        "Let your other computers make changes without asking",
        "Allow this change",
        "Keep my setting",
        "Fitz's agent on office-pc wants to edit",
        "Shared sessions",
        "agent-chat",
        "Claude Code · Fitz · office-pc",
        "Copy link",
        "Connect",
        "Open Web Portal",
        "Quit",
    ] {
        assert!(shown.iter().any(|t| t == expected), "{expected}: {shown:?}");
    }
    assert!(
        shown
            .iter()
            .all(|t| !t.contains('\u{2014}') && !t.contains("ss_"))
    );

    button(&popover, "Stop").emit_clicked();
    assert_eq!(
        next_event(&mut rx),
        PanelEvent::Intent(ViewIntent::StopActiveTurn {
            session: session(1)
        })
    );
    button(&popover, "Allow this change").emit_clicked();
    assert_eq!(
        next_event(&mut rx),
        PanelEvent::Intent(ViewIntent::InvokeToken {
            token: ActionToken("t-accept".into())
        })
    );
    // Visible inline feedback when a setting confirmation fails (e.g. polkit missing/cancelled).
    let setting_err = "OS confirmation is unavailable because /usr/share/polkit-1/actions/dev.agentchat.policy is not installed.";
    ui::dispatch(PanelCommand::DispatchFailed {
        setting_request_id: Some("req-1".into()),
        message: setting_err.into(),
    });
    pump(20);
    assert!(
        texts(&surface(false)).iter().any(|t| t == setting_err),
        "setting card should show inline error: {:?}",
        texts(&surface(false))
    );
    // Retrying clears the stale error immediately before re-emitting.
    button(&surface(false), "Allow this change").emit_clicked();
    assert_eq!(
        next_event(&mut rx),
        PanelEvent::Intent(ViewIntent::InvokeToken {
            token: ActionToken("t-accept".into())
        })
    );
    pump(20);
    assert!(
        !texts(&surface(false)).iter().any(|t| t == setting_err),
        "setting error should clear on retry"
    );

    // Panel-wide error banner for non-setting dispatch failures, dismissible via Dismiss.
    let panel_err = "OS confirmation was cancelled, denied, or failed.";
    ui::dispatch(PanelCommand::DispatchFailed {
        setting_request_id: None,
        message: panel_err.into(),
    });
    pump(20);
    assert!(
        texts(&surface(false)).iter().any(|t| t == panel_err),
        "popover should show panel-wide error banner: {:?}",
        texts(&surface(false))
    );
    button(&surface(false), "Dismiss").emit_clicked();
    pump(20);
    assert!(
        !texts(&surface(false)).iter().any(|t| t == panel_err),
        "panel error banner should disappear on Dismiss"
    );

    // 4a. DispatchFailed arriving while the popover is hidden (e.g. after polkit steals focus)
    // must re-show the popover with the error visible.
    ui::dispatch(PanelCommand::HidePopover);
    pump(20);
    assert!(!ui_handle.popover_visible());
    let hidden_err = "Confirmation was cancelled. Click again if you want to allow this change.";
    ui::dispatch(PanelCommand::DispatchFailed {
        setting_request_id: None,
        message: hidden_err.into(),
    });
    pump(20);
    assert!(
        ui_handle.popover_visible(),
        "DispatchFailed while hidden must re-show the popover"
    );
    assert!(
        texts(&surface(false)).iter().any(|t| t == hidden_err),
        "re-shown popover must display the error: {:?}",
        texts(&surface(false))
    );
    button(&surface(false), "Dismiss").emit_clicked();
    pump(20);

    // 4b. DispatchFailed for an absent setting request ID promotes immediately to the dismissible
    // panel-error banner; a setting error whose card vanishes in a later snapshot also promotes.
    let vanished_before_err = "Confirmation was denied by the system authentication prompt.";
    ui::dispatch(PanelCommand::DispatchFailed {
        setting_request_id: Some("req-already-gone".into()),
        message: vanished_before_err.into(),
    });
    pump(20);
    assert!(
        texts(&surface(false))
            .iter()
            .any(|t| t == vanished_before_err),
        "absent setting request error must appear in panel-error banner: {:?}",
        texts(&surface(false))
    );
    button(&surface(false), "Dismiss").emit_clicked();
    pump(20);

    let vanished_after_err =
        "OS confirmation could not open because no desktop polkit authentication agent is running.";
    ui::dispatch(PanelCommand::DispatchFailed {
        setting_request_id: Some("req-1".into()),
        message: vanished_after_err.into(),
    });
    pump(20);
    assert!(
        texts(&surface(false))
            .iter()
            .any(|t| t == vanished_after_err),
        "present setting request error should render inline first"
    );
    let mut no_settings = view(vec![action_card(now_ms() + 25_000)]);
    no_settings.setting_requests.clear();
    ui::dispatch(PanelCommand::UpdateTray(no_settings));
    pump(20);
    assert!(
        texts(&surface(false))
            .iter()
            .any(|t| t == vanished_after_err),
        "setting error must promote to panel-error banner when card vanishes: {:?}",
        texts(&surface(false))
    );
    button(&surface(false), "Dismiss").emit_clicked();
    pump(20);
    // Restore the view with req-1 for subsequent checks.
    ui::dispatch(PanelCommand::UpdateTray(view(vec![action_card(
        now_ms() + 25_000,
    )])));
    pump(20);
    let popover = surface(false);
    find::<gtk4::Switch>(&popover, |_| true).set_active(false);
    assert_eq!(
        next_event(&mut rx),
        PanelEvent::Intent(ViewIntent::SetPaused { paused: true })
    );
    button(&popover, "Copy link").emit_clicked();
    assert_eq!(
        next_event(&mut rx),
        PanelEvent::CopyText("https://chat.example.com/s/demo#v=1&k=abc".into())
    );
    pump(20);
    assert!(texts(&surface(false)).iter().any(|t| t == "Copied"));

    button(&surface(false), "Settings").emit_clicked();
    pump(20);
    let popover = surface(false);
    let shown = texts(&popover);
    for expected in [
        "Questions go to",
        "Auto-reply",
        "Read-only helper",
        "Actions without asking",
        "Use account default (Ask me first)",
        "My other computers",
        "Everyone connected here",
        "Stop sharing",
    ] {
        assert!(shown.iter().any(|t| t == expected), "{expected}: {shown:?}");
    }
    assert!(
        rx.try_recv().is_err(),
        "expanding the dials never dispatches"
    );
    find::<gtk4::CheckButton>(&popover, |c| c.label().as_deref() == Some("Ask me first"))
        .set_active(true);
    assert_eq!(
        next_event(&mut rx),
        PanelEvent::Intent(ViewIntent::SetAnsweringMode {
            session: session(1),
            mode: AnsweringMode::AskMeFirst
        })
    );
    find::<gtk4::CheckButton>(&popover, |c| {
        c.label().as_deref() == Some("Everyone connected here")
    })
    .set_active(true);
    assert_eq!(
        next_event(&mut rx),
        PanelEvent::Intent(ViewIntent::SetSessionActionPolicy {
            session: session(1),
            policy: Some(ActionPolicy::AllowEveryoneHere)
        })
    );
    // 4c. Two consecutive identical DispatchFailed rejections on a policy dial without dismissing
    // the banner must still re-render via render_nonce and restore the authoritative radio option.
    let repeated_err = "Confirmation was cancelled. Click again if you want to allow this change.";
    let before_nonce = ui_handle.render_nonce();
    ui::dispatch(PanelCommand::DispatchFailed {
        setting_request_id: None,
        message: repeated_err.into(),
    });
    pump(20);
    assert_eq!(ui_handle.render_nonce(), before_nonce + 1);
    let popover = surface(false);
    assert!(
        find::<gtk4::CheckButton>(&popover, |c| {
            c.label().as_deref() == Some("Use account default (Ask me first)")
        })
        .is_active(),
        "first rejection must restore authoritative radio selection"
    );
    // Click the rejected option a second time WITHOUT dismissing the banner.
    find::<gtk4::CheckButton>(&popover, |c| {
        c.label().as_deref() == Some("Everyone connected here")
    })
    .set_active(true);
    assert_eq!(
        next_event(&mut rx),
        PanelEvent::Intent(ViewIntent::SetSessionActionPolicy {
            session: session(1),
            policy: Some(ActionPolicy::AllowEveryoneHere)
        })
    );
    ui::dispatch(PanelCommand::DispatchFailed {
        setting_request_id: None,
        message: repeated_err.into(),
    });
    pump(20);
    assert_eq!(ui_handle.render_nonce(), before_nonce + 2);
    let popover = surface(false);
    assert!(
        find::<gtk4::CheckButton>(&popover, |c| {
            c.label().as_deref() == Some("Use account default (Ask me first)")
        })
        .is_active(),
        "second identical rejection without dismissing banner must still restore radio selection"
    );
    assert!(
        !find::<gtk4::CheckButton>(&popover, |c| {
            c.label().as_deref() == Some("Everyone connected here")
        })
        .is_active(),
        "rejected option must not stay selected after second rejection"
    );
    button(&popover, "Dismiss").emit_clicked();
    pump(20);
    let popover = surface(false);
    button(&popover, "Stop sharing").emit_clicked();
    assert_eq!(
        next_event(&mut rx),
        PanelEvent::Intent(ViewIntent::StopSharing {
            session: session(1)
        })
    );

    // Quick connect only accepts share links.
    let connect = button(&popover, "Connect");
    let link = find::<gtk4::Entry>(&popover, |e| {
        e.placeholder_text().as_deref() == Some("Paste a share link…")
    });
    link.set_text("not a link");
    assert!(!connect.is_sensitive());
    link.set_text("https://chat.example.com/s/sh_demo#v=1&k=abc");
    assert!(connect.is_sensitive());
    connect.emit_clicked();
    assert_eq!(
        next_event(&mut rx),
        PanelEvent::Intent(ViewIntent::ConnectShareUrl {
            url: "https://chat.example.com/s/sh_demo#v=1&k=abc".into()
        })
    );
    assert_eq!(link.text(), "");

    button(&popover, "Quit").emit_clicked();
    assert_eq!(next_event(&mut rx), PanelEvent::QuitRequested);
    button(&popover, "Open Web Portal").emit_clicked();
    assert_eq!(next_event(&mut rx), PanelEvent::OpenWeb("/".into()));
    pump(20);
    assert!(!ui_handle.popover_visible());
    assert!(ui_handle.decision_visible(), "the floating card returns");

    // 5. Toggle and HidePopover; stop hides everything.
    ui::dispatch(PanelCommand::TogglePopover);
    pump(20);
    assert!(ui_handle.popover_visible());
    ui::dispatch(PanelCommand::TogglePopover);
    pump(20);
    assert!(!ui_handle.popover_visible());
    assert_eq!(next_event(&mut rx), PanelEvent::PopoverClosed);
    ui::dispatch(PanelCommand::ShowPopover);
    pump(20);
    ui::dispatch(PanelCommand::HidePopover);
    pump(20);
    assert!(!ui_handle.popover_visible());
    ui_handle.stop();
    pump(20);
    assert!(!ui_handle.decision_visible());
    assert!(ui_handle.floating().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "entry point re-executed under gtk4-broadwayd by the outer test"]
async fn broadway_panel_host() {
    assert_eq!(
        std::env::var(CHILD_ENV).as_deref(),
        Ok("1"),
        "run via the outer test"
    );
    let cache = tempfile::tempdir().unwrap();
    let host = GtkPanelHost::new(Brand::CURRENT, true, cache.path().to_path_buf());
    assert!(host.available());
    let (tx, mut rx) = mpsc::channel(16);
    host.start(tx).await.unwrap();
    assert!(!host.uses_layer_shell());
    assert!(cache.path().join(fonts::FONT_FILE).exists());

    let card = action_card(now_ms() + 25_000);
    host.send(PanelCommand::UpdateTray(view(vec![card.clone()])))
        .await
        .unwrap();
    host.send(PanelCommand::ShowDecision(card)).await.unwrap();

    // Commands land on the GTK thread; read its state back from there.
    let (probe_tx, probe_rx) = std_mpsc::channel();
    let mut floating = Vec::new();
    for _ in 0..100 {
        let tx = probe_tx.clone();
        glib::MainContext::default().invoke(move || {
            ui::with(|u| {
                let _ = tx.send((u.floating(), u.decision_visible()));
            });
        });
        let (now, visible) = probe_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        if visible {
            floating = now;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(floating, vec![hold(1)]);

    // Events cross back to the tokio side.
    glib::MainContext::default().invoke(|| ui::with(|u| u.emit(PanelEvent::QuitRequested)));
    let event = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(event, PanelEvent::QuitRequested);

    // Stop detaches the shell; a later start reuses the same GTK thread.
    host.stop().await.unwrap();
    let (tx2, _rx2) = mpsc::channel(16);
    host.start(tx2).await.unwrap();
    assert!(host.available());
    host.send(PanelCommand::HidePopover).await.unwrap();
}
