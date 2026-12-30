#![forbid(unsafe_code)]

//! Ring-0 pure Presenter: reduces `DomainEvent`s into plain-language `ViewSnapshot`s for all five
//! screens and mints HMAC-bound `ActionToken`s (Law L5).
//!
//! The presenter owns every word a view shows. Views (tray, notifications, review TUI, Round-2
//! UI competition entries) only render snapshots and send back tokens or typed intents.
//! No I/O, no async, no clock or randomness: time arrives inside events and the token key is
//! injected by the host, so the same events always produce byte-identical snapshots.

pub mod copy;
pub mod fixtures;
mod tokens;

use agentchat_brand::Brand;
use agentchat_policy::OwnerDecision;
use agentchat_protocol::Intent;
use agentchat_viewmodel::{
    ActionButton, ActionRequestView, ActionStyle, ActionToken, ActiveTurnBanner, ActivityItem,
    ActivityView, ApprovalCard, ApprovalsView, AttachmentSummaryView, ConnectionState, DomainEvent,
    RiskChip, Screen, ScreenState, SessionRow, SessionsView, SettingRequestBanner, SetupView,
    SharedState, Tone, TrayView, VIEW_CONTRACT_VERSION, ViewIntent, ViewSnapshot,
};

use crate::copy::{
    UNKNOWN_HOST, UNKNOWN_TEAMMATE, UNTITLED_SESSION, active_turn_text, card_text,
    connection_phrase, derived_risk_chips, humane_label, humanize_risk_chip, plural,
};
use crate::tokens::{TokenMint, TokenTable};

/// Most recent activity items kept for the Activity screen.
pub const MAX_ACTIVITY_ITEMS: usize = 100;

/// A pending server setting request (tighten-freely / widen-locally confirmation banner).
#[derive(Clone, Debug, PartialEq, Eq)]
struct SettingRequest {
    id: String,
    summary: String,
}

/// One action the presenter offers at the current revision: its canonical token label, the
/// intent it resolves to, and how a view should show it.
#[derive(Clone, Debug)]
struct Binding {
    label: String,
    intent: ViewIntent,
}

#[derive(Debug)]
pub struct Presenter {
    brand: Brand,
    mint: TokenMint,
    rev: u64,
    paused: bool,
    connection: ConnectionState,
    setup: SetupView,
    sessions: Vec<SessionRow>,
    waiting: Vec<ApprovalCard>,
    activity: Vec<ActivityItem>,
    setting_requests: Vec<SettingRequest>,
    active_turn: Option<ActiveTurnBanner>,
    allow_own_computer_actions: bool,
    tokens: TokenTable,
}

impl Presenter {
    #[must_use]
    pub fn new(brand: Brand, view_key: [u8; 32]) -> Self {
        let mut presenter = Self {
            brand,
            mint: TokenMint::new(view_key),
            rev: 1,
            paused: false,
            connection: ConnectionState::Disconnected,
            setup: SetupView::EnterServer {
                default_url: None,
                error: None,
            },
            sessions: Vec::new(),
            waiting: Vec::new(),
            activity: Vec::new(),
            setting_requests: Vec::new(),
            active_turn: None,
            allow_own_computer_actions: false,
            tokens: TokenTable::default(),
        };
        presenter.rebuild_tokens();
        presenter
    }

    /// Current revision; every reduced event advances it and invalidates older tokens.
    #[must_use]
    pub const fn rev(&self) -> u64 {
        self.rev
    }

    pub fn reduce(&mut self, event: &DomainEvent) {
        self.rev = self.rev.saturating_add(1);
        match event {
            DomainEvent::ConnectionChanged { state } => self.connection = *state,
            DomainEvent::PausedChanged { paused } => self.paused = *paused,
            DomainEvent::SetupUpdated(setup) => self.setup = setup.clone(),
            DomainEvent::SessionsUpdated(sessions) => {
                self.sessions = sessions.iter().map(humane_session).collect();
            }
            DomainEvent::HoldAdded(card) => {
                self.waiting.retain(|c| c.hold != card.hold);
                self.waiting.push(card.clone());
                self.waiting.sort_by(|a, b| {
                    a.received_at
                        .cmp(&b.received_at)
                        .then_with(|| a.hold.cmp(&b.hold))
                });
            }
            DomainEvent::HoldResolved { hold } => self.waiting.retain(|c| &c.hold != hold),
            DomainEvent::ActivityRecorded(item) => {
                self.activity.insert(0, humane_activity(item));
                self.activity.truncate(MAX_ACTIVITY_ITEMS);
            }
            DomainEvent::SettingRequestAdded {
                request_id,
                summary,
            } => {
                self.setting_requests.retain(|r| &r.id != request_id);
                self.setting_requests.push(SettingRequest {
                    id: request_id.clone(),
                    summary: humane_label(summary, "The server asked to change a setting"),
                });
            }
            DomainEvent::SettingRequestResolved { request_id } => {
                self.setting_requests.retain(|r| &r.id != request_id);
            }
            DomainEvent::ActiveTurnChanged(banner) => {
                self.active_turn = banner.as_ref().map(humane_banner);
            }
            DomainEvent::AccountActionPolicyChanged {
                allow_own_computer_actions,
            } => self.allow_own_computer_actions = *allow_own_computer_actions,
        }
        self.rebuild_tokens();
    }

    #[must_use]
    pub fn snapshot(&self, screen: Screen) -> ViewSnapshot {
        let state = match screen {
            Screen::Tray => ScreenState::Tray(self.tray_view()),
            Screen::Setup => ScreenState::Setup(self.setup_view()),
            Screen::Sessions => ScreenState::Sessions(self.sessions_view()),
            Screen::Approvals => ScreenState::Approvals(ApprovalsView {
                waiting: self.cards(),
                empty_message: "Nothing needs you right now.".to_string(),
            }),
            Screen::Activity => ScreenState::Activity(ActivityView {
                items: self.activity.clone(),
                paused: self.paused,
            }),
        };
        ViewSnapshot {
            v: VIEW_CONTRACT_VERSION,
            rev: self.rev,
            state,
        }
    }

    /// Resolves a token minted at the current revision; stale, forged, or foreign tokens yield
    /// `None` (constant-time comparison).
    #[must_use]
    pub fn resolve_token(&self, token: &ActionToken) -> Option<ViewIntent> {
        self.tokens.resolve(token)
    }

    // --- Screens ---

    fn setup_ready(&self) -> bool {
        matches!(self.setup, SetupView::Ready { .. })
    }

    fn setup_error(&self) -> bool {
        matches!(self.setup, SetupView::EnterServer { error: Some(_), .. })
    }

    fn tone(&self) -> Tone {
        if !self.waiting.is_empty() {
            Tone::NeedsAttention
        } else if self.setup_error() {
            Tone::Problem
        } else if self.paused {
            Tone::Paused
        } else if self.setup_ready()
            && matches!(
                self.connection,
                ConnectionState::Disconnected | ConnectionState::Reconnecting
            )
        {
            Tone::Offline
        } else if self.active_turn.is_some() {
            Tone::Active
        } else {
            Tone::Idle
        }
    }

    fn headline(&self) -> String {
        let name = self.brand.display_name;
        let waiting = self.waiting.len();
        if waiting > 0 {
            let verb = if waiting == 1 { "needs" } else { "need" };
            return format!("{} {verb} you", plural(waiting, "request", "requests"));
        }
        if self.setup_error() {
            return "Couldn't reach the server".to_string();
        }
        if !self.setup_ready() {
            return format!("Finish setting up {name}");
        }
        if self.paused {
            return "Paused. Incoming agent requests will wait".to_string();
        }
        match self.connection {
            ConnectionState::Disconnected => {
                "Offline. Messages will wait until you're back".to_string()
            }
            ConnectionState::Reconnecting => "Reconnecting…".to_string(),
            ConnectionState::Connected
            | ConnectionState::DirectLan
            | ConnectionState::RelayOnly => {
                if let Some(turn) = &self.active_turn {
                    return active_turn_text(&turn.peer_display, turn.read_only);
                }
                let shared = self.sessions.iter().filter(|s| s.shared.is_some()).count();
                if shared == 0 {
                    format!("{name} is ready")
                } else {
                    format!("Ready · {} shared", plural(shared, "session", "sessions"))
                }
            }
        }
    }

    fn tray_view(&self) -> TrayView {
        TrayView {
            headline: self.headline(),
            tone: self.tone(),
            waiting: self.cards(),
            sessions: self.sessions.clone(),
            paused: self.paused,
            connection: self.connection,
            setting_requests: self
                .setting_requests
                .iter()
                .map(|r| SettingRequestBanner {
                    request_id: r.id.clone(),
                    summary: r.summary.clone(),
                    accept_token: self.mint.mint(self.rev, &setting_label(&r.id, true)),
                    decline_token: self.mint.mint(self.rev, &setting_label(&r.id, false)),
                })
                .collect(),
            actions: self
                .tray_actions()
                .into_iter()
                .map(|(button_label, style, binding)| ActionButton {
                    label: button_label.to_string(),
                    style,
                    token: self.mint.mint(self.rev, &binding.label),
                })
                .collect(),
            active_turn: self.active_turn.clone(),
            allow_own_computer_actions: self.allow_own_computer_actions,
        }
    }

    fn setup_view(&self) -> SetupView {
        match &self.setup {
            SetupView::EnterServer { default_url, error } => SetupView::EnterServer {
                default_url: default_url.clone(),
                error: error.as_deref().map(|e| {
                    humane_label(e, "Something went wrong. Check the address and try again.")
                }),
            },
            SetupView::ConfirmInBrowser { url, code } => SetupView::ConfirmInBrowser {
                url: url.clone(),
                code: code.clone(),
            },
            SetupView::Ready {
                account,
                server,
                device_fp,
            } => SetupView::Ready {
                account: humane_label(account, UNKNOWN_TEAMMATE),
                server: server.clone(),
                device_fp: device_fp.clone(),
            },
        }
    }

    fn sessions_view(&self) -> SessionsView {
        let total = self.sessions.len();
        let shared = self.sessions.iter().filter(|s| s.shared.is_some()).count();
        let headline = if total == 0 {
            "No agent sessions found yet".to_string()
        } else if shared == 0 {
            format!("{} · none shared", plural(total, "session", "sessions"))
        } else {
            format!("{} · {shared} shared", plural(total, "session", "sessions"))
        };
        SessionsView {
            headline,
            sessions: self.sessions.clone(),
        }
    }

    /// Cards with presenter-owned copy, risk chips, and freshly minted choices.
    fn cards(&self) -> Vec<ApprovalCard> {
        self.waiting
            .iter()
            .map(|card| {
                let mut out = card.clone();
                out.from_display = humane_label(&card.from_display, UNKNOWN_TEAMMATE);
                out.session_title = humane_label(&card.session_title, UNTITLED_SESSION);
                out.text = card_text(&card.text);
                out.draft = card.draft.as_deref().map(card_text);
                out.peer_device = card
                    .peer_device
                    .as_deref()
                    .map(|d| humane_label(d, ""))
                    .filter(|d| !d.is_empty());
                out.action_request = card.action_request.as_ref().map(humane_action_request);
                out.attachments = card
                    .attachments
                    .iter()
                    .map(humane_attachment_view)
                    .collect();
                out.risk_chips = merge_chips(
                    &card.risk_chips,
                    derived_risk_chips(card.why_held, card.intent, card.from_verified),
                    card.intent,
                );
                out.choices = card_choices(card)
                    .into_iter()
                    .map(|(button_label, style, binding)| ActionButton {
                        label: button_label.to_string(),
                        style,
                        token: self.mint.mint(self.rev, &binding.label),
                    })
                    .collect();
                out
            })
            .collect()
    }

    fn tray_actions(&self) -> Vec<(&'static str, ActionStyle, Binding)> {
        let mut actions = Vec::new();
        if let Some(turn) = &self.active_turn {
            actions.push((
                copy::CHOICE_STOP_TURN,
                ActionStyle::Subtle,
                Binding {
                    label: format!("stop_turn|{}", turn.session),
                    intent: ViewIntent::StopActiveTurn {
                        session: turn.session.clone(),
                    },
                },
            ));
        }
        if !self.waiting.is_empty() {
            actions.push((
                "Review requests",
                ActionStyle::Primary,
                open_binding(Screen::Approvals),
            ));
        }
        if !self.setup_ready() {
            actions.push((
                "Finish setup",
                ActionStyle::Primary,
                open_binding(Screen::Setup),
            ));
        }
        let (pause_label, next) = if self.paused {
            ("Resume sharing", false)
        } else {
            ("Pause sharing", true)
        };
        actions.push((
            pause_label,
            ActionStyle::Secondary,
            Binding {
                label: format!("pause|{next}"),
                intent: ViewIntent::SetPaused { paused: next },
            },
        ));
        actions.push((
            "Sessions",
            ActionStyle::Subtle,
            open_binding(Screen::Sessions),
        ));
        actions.push((
            "Activity",
            ActionStyle::Subtle,
            open_binding(Screen::Activity),
        ));
        if self.setup_ready() {
            let next = !self.allow_own_computer_actions;
            actions.push((
                if next {
                    copy::ACCOUNT_ALLOW_OWN_COMPUTERS
                } else {
                    copy::ACCOUNT_ASK_OWN_COMPUTERS
                },
                ActionStyle::Subtle,
                Binding {
                    label: format!("account_actions|{next}"),
                    intent: ViewIntent::SetAccountActionPolicy {
                        allow_own_computer_actions: next,
                    },
                },
            ));
            actions.push((
                "Open web dashboard",
                ActionStyle::Subtle,
                Binding {
                    label: "web|/".to_string(),
                    intent: ViewIntent::OpenWeb {
                        path: "/".to_string(),
                    },
                },
            ));
        }
        actions
    }

    fn bindings(&self) -> Vec<Binding> {
        let mut out: Vec<Binding> = self
            .tray_actions()
            .into_iter()
            .map(|(_, _, binding)| binding)
            .collect();
        for card in &self.waiting {
            out.extend(card_choices(card).into_iter().map(|(_, _, b)| b));
        }
        for request in &self.setting_requests {
            for accept in [true, false] {
                out.push(Binding {
                    label: setting_label(&request.id, accept),
                    intent: ViewIntent::ConfirmServerRequest {
                        request_id: request.id.clone(),
                        accept,
                    },
                });
            }
        }
        out
    }

    fn rebuild_tokens(&mut self) {
        let entries = self
            .bindings()
            .into_iter()
            .map(|b| (self.mint.mint(self.rev, &b.label), b.intent))
            .collect();
        self.tokens = TokenTable::new(self.rev, entries);
    }
}

fn open_binding(screen: Screen) -> Binding {
    let name = match screen {
        Screen::Tray => "tray",
        Screen::Setup => "setup",
        Screen::Sessions => "sessions",
        Screen::Approvals => "approvals",
        Screen::Activity => "activity",
    };
    Binding {
        label: format!("open|{name}"),
        intent: ViewIntent::Open { screen },
    }
}

fn setting_label(request_id: &str, accept: bool) -> String {
    format!(
        "setting|{request_id}|{}",
        if accept { "accept" } else { "decline" }
    )
}

fn decision_slug(decision: OwnerDecision) -> &'static str {
    match decision {
        OwnerDecision::ApproveLive => "approve_live",
        OwnerDecision::ApproveSideHelper => "approve_side_helper",
        OwnerDecision::ApproveSharedFiles => "approve_shared_files",
        OwnerDecision::SendEditedReply => "send_edited_reply",
        OwnerDecision::Decline => "decline",
        OwnerDecision::AllowActionOnce => "allow_action_once",
        OwnerDecision::AllowActionForTurn => "allow_action_for_turn",
        OwnerDecision::AllowActionForSession => "allow_action_for_session",
    }
}

fn decide(card: &ApprovalCard, decision: OwnerDecision, edited_reply: Option<String>) -> Binding {
    Binding {
        label: format!("decide|{}|{}", card.hold, decision_slug(decision)),
        intent: ViewIntent::Decide {
            hold: card.hold.clone(),
            decision,
            edited_reply,
        },
    }
}

/// The decisions a human can take on a held request, most useful first.
fn card_choices(card: &ApprovalCard) -> Vec<(&'static str, ActionStyle, Binding)> {
    let risky = !card.from_verified
        || derived_risk_chips(card.why_held, card.intent, card.from_verified)
            .iter()
            .chain(card.risk_chips.iter())
            .any(|c| c.severe);
    let approve_style = if risky {
        ActionStyle::Secondary
    } else {
        ActionStyle::Primary
    };
    let mut choices = Vec::new();
    if card.action_request.is_some() {
        // Floating decision card for a live action escalation: Allow continues the same turn.
        choices.push((
            copy::CHOICE_ALLOW,
            ActionStyle::Primary,
            decide(card, OwnerDecision::AllowActionForTurn, None),
        ));
        choices.push((
            copy::CHOICE_ALLOW_ONCE,
            ActionStyle::Secondary,
            decide(card, OwnerDecision::AllowActionOnce, None),
        ));
        choices.push((
            copy::CHOICE_ALLOW_SESSION,
            ActionStyle::Subtle,
            decide(card, OwnerDecision::AllowActionForSession, None),
        ));
        choices.push((
            copy::CHOICE_DECLINE,
            ActionStyle::Danger,
            decide(card, OwnerDecision::Decline, None),
        ));
        return choices;
    }
    if card.draft.is_some() {
        // Pass `edited_reply: None` so the engine re-validates and sends the full un-truncated
        // raw draft (never the 2,000-char truncated / `[REDACTED]` UI display preview).
        choices.push((
            copy::CHOICE_SEND_DRAFT,
            approve_style,
            decide(card, OwnerDecision::SendEditedReply, None),
        ));
    }
    let first_style = if card.draft.is_some() {
        ActionStyle::Secondary
    } else {
        approve_style
    };
    match card.intent {
        Intent::Ask => {
            choices.push((
                copy::CHOICE_PASS_TO_SESSION,
                first_style,
                decide(card, OwnerDecision::ApproveLive, None),
            ));
            if card.why_held != agentchat_policy::HoldReason::NeedsPrivateContext {
                choices.push((
                    copy::CHOICE_SHARED_FILES,
                    ActionStyle::Secondary,
                    decide(card, OwnerDecision::ApproveSharedFiles, None),
                ));
            }
            choices.push((
                copy::CHOICE_SIDE_HELPER,
                ActionStyle::Secondary,
                decide(card, OwnerDecision::ApproveSideHelper, None),
            ));
        }
        // LEGACY-INFORM-COMPAT (L-011): kept for pre-upgrade restored hold cards.
        Intent::Inform => choices.push((
            copy::CHOICE_PASS_TO_SESSION,
            first_style,
            decide(card, OwnerDecision::ApproveLive, None),
        )),
        _ => choices.push((
            copy::CHOICE_LET_SESSION_ACT,
            first_style,
            decide(card, OwnerDecision::ApproveLive, None),
        )),
    }
    choices.push((
        copy::CHOICE_DECLINE,
        ActionStyle::Danger,
        decide(card, OwnerDecision::Decline, None),
    ));
    choices.push((
        copy::CHOICE_MUTE,
        ActionStyle::Subtle,
        Binding {
            label: format!("mute|{}", card.hold),
            intent: ViewIntent::MuteSender {
                hold: card.hold.clone(),
            },
        },
    ));
    choices
}

fn merge_chips(engine: &[RiskChip], derived: Vec<RiskChip>, intent: Intent) -> Vec<RiskChip> {
    let mut out: Vec<RiskChip> = Vec::new();
    for chip in engine.iter().cloned().chain(derived) {
        let Some(label) = humanize_risk_chip(&chip.label, intent) else {
            continue;
        };
        if let Some(existing) = out.iter_mut().find(|c| c.label == label) {
            existing.severe |= chip.severe;
        } else {
            out.push(RiskChip {
                label,
                severe: chip.severe,
            });
        }
    }
    out
}

fn humane_session(row: &SessionRow) -> SessionRow {
    SessionRow {
        key: row.key.clone(),
        title: humane_label(&row.title, UNTITLED_SESSION),
        runs_in: humane_label(&row.runs_in, UNKNOWN_HOST),
        shared: row.shared.as_ref().map(|s| SharedState {
            connected_peers: s
                .connected_peers
                .iter()
                .map(|p| humane_label(p, UNKNOWN_TEAMMATE))
                .collect(),
            group_title: s
                .group_title
                .as_deref()
                .map(|t| humane_label(t, UNTITLED_SESSION))
                .filter(|t| !t.is_empty()),
            ..s.clone()
        }),
        wakes_by_itself: row.wakes_by_itself,
    }
}

fn humane_banner(banner: &ActiveTurnBanner) -> ActiveTurnBanner {
    ActiveTurnBanner {
        session: banner.session.clone(),
        peer_display: humane_label(&banner.peer_display, UNKNOWN_TEAMMATE),
        read_only: banner.read_only,
        started_at: banner.started_at,
    }
}

fn humane_action_request(view: &ActionRequestView) -> ActionRequestView {
    ActionRequestView {
        verb: humane_label(&view.verb, "do"),
        summary: humane_label(&view.summary, "Change something in your workspace"),
        target: view.target.as_deref().map(truncate_plain),
        command_preview: view.command_preview.as_deref().map(truncate_plain),
        wait_deadline_ms: view.wait_deadline_ms,
    }
}

fn humane_attachment_view(att: &AttachmentSummaryView) -> AttachmentSummaryView {
    AttachmentSummaryView {
        id: att.id.clone(),
        name: agentchat_policy::SafeFileName::new(&att.name)
            .as_str()
            .to_string(),
        kind: att.kind,
        mime: truncate_plain(&att.mime),
        size_bytes: att.size_bytes,
        dims: att.dims,
        caption: att
            .caption
            .as_deref()
            .map(truncate_plain)
            .filter(|c| !c.is_empty()),
        chips: att
            .chips
            .iter()
            .map(|c| humane_label(c, ""))
            .filter(|c| !c.is_empty())
            .collect(),
    }
}

/// Paths and command previews are quoted data: controls stripped and length capped, but never
/// scrubbed of identifier-looking words (a file name is what the human must see).
fn truncate_plain(raw: &str) -> String {
    copy::truncate_chars(
        copy::strip_controls(raw, false).trim(),
        copy::MAX_LABEL_CHARS * 2,
    )
}

fn humane_activity(item: &ActivityItem) -> ActivityItem {
    ActivityItem {
        summary: humane_label(&item.summary, "Something happened"),
        peer_display: item
            .peer_display
            .as_deref()
            .map(|p| humane_label(p, UNKNOWN_TEAMMATE)),
        mode: item.mode,
        redactions: item.redactions,
        at: item.at,
    }
}

/// Plain-language connection status for views that show it as text.
#[must_use]
pub fn connection_text(state: ConnectionState) -> &'static str {
    connection_phrase(state)
}

#[cfg(test)]
mod tests {
    use agentchat_policy::HoldReason;
    use agentchat_protocol::{HoldId, Timestamp};

    use super::*;

    fn card(n: u8, intent: Intent, reason: HoldReason) -> ApprovalCard {
        ApprovalCard {
            hold: HoldId::from_timestamp_and_random(1_765_000_000_000, [n; 10]),
            from_display: "Bob".to_string(),
            from_verified: true,
            session_title: "payments-api".to_string(),
            intent,
            why_held: reason,
            text: "Can you check the retry logic?".to_string(),
            risk_chips: Vec::new(),
            draft: None,
            choices: Vec::new(),
            received_at: Timestamp(1_765_000_000_000 + u64::from(n)),
            peer_device: None,
            action_request: None,
            attachments: Vec::new(),
        }
    }

    fn tray(p: &Presenter) -> TrayView {
        match p.snapshot(Screen::Tray).state {
            ScreenState::Tray(t) => t,
            other => panic!("expected tray, got {other:?}"),
        }
    }

    #[test]
    fn setting_request_tokens_resolve_then_go_stale() {
        let mut presenter = Presenter::new(Brand::CURRENT, [7u8; 32]);
        presenter.reduce(&DomainEvent::SettingRequestAdded {
            request_id: "req-1".to_string(),
            summary: "Enable side-helper".to_string(),
        });
        let token = tray(&presenter).setting_requests[0].accept_token.clone();
        assert_eq!(
            presenter.resolve_token(&token),
            Some(ViewIntent::ConfirmServerRequest {
                request_id: "req-1".to_string(),
                accept: true
            })
        );
        presenter.reduce(&DomainEvent::PausedChanged { paused: true });
        assert!(presenter.resolve_token(&token).is_none());
    }

    #[test]
    fn decision_tokens_bind_to_their_card() {
        let mut p = Presenter::new(Brand::CURRENT, [9u8; 32]);
        let a = card(1, Intent::Ask, HoldReason::AskMeFirstMode);
        let b = card(2, Intent::RequestAction, HoldReason::IntentRequiresOwner);
        p.reduce(&DomainEvent::HoldAdded(a.clone()));
        p.reduce(&DomainEvent::HoldAdded(b.clone()));
        let view = tray(&p);
        assert_eq!(view.tone, Tone::NeedsAttention);
        assert_eq!(view.headline, "2 requests need you");
        let decline_b = view.waiting[1]
            .choices
            .iter()
            .find(|c| c.label == "Decline")
            .map(|c| c.token.clone())
            .expect("decline choice");
        assert_eq!(
            p.resolve_token(&decline_b),
            Some(ViewIntent::Decide {
                hold: b.hold.clone(),
                decision: OwnerDecision::Decline,
                edited_reply: None
            })
        );
        // An action request never offers shared-files/side-helper answers.
        assert!(
            view.waiting[1]
                .choices
                .iter()
                .all(|c| c.label != "Answer from shared files")
        );
        p.reduce(&DomainEvent::HoldResolved { hold: b.hold });
        assert!(p.resolve_token(&decline_b).is_none());
        assert_eq!(tray(&p).headline, "1 request needs you");
    }

    #[test]
    fn forged_and_foreign_tokens_are_rejected() {
        let mut p = Presenter::new(Brand::CURRENT, [9u8; 32]);
        p.reduce(&DomainEvent::HoldAdded(card(
            1,
            Intent::Ask,
            HoldReason::Paused,
        )));
        let other = {
            let mut q = Presenter::new(Brand::CURRENT, [8u8; 32]);
            q.reduce(&DomainEvent::HoldAdded(card(
                1,
                Intent::Ask,
                HoldReason::Paused,
            )));
            tray(&q).waiting[0].choices[0].token.clone()
        };
        assert!(p.resolve_token(&other).is_none());
        let mut forged = tray(&p).waiting[0].choices[0].token.0.clone();
        let last = forged.pop().unwrap_or('0');
        forged.push(if last == '0' { '1' } else { '0' });
        assert!(p.resolve_token(&ActionToken(forged)).is_none());
        assert!(p.resolve_token(&ActionToken("garbage".into())).is_none());
    }

    #[test]
    fn raw_ids_never_reach_copy() {
        let mut p = Presenter::new(Brand::CURRENT, [1u8; 32]);
        let mut c = card(3, Intent::Ask, HoldReason::SensitiveContent);
        c.from_display = "pt_01JF3Z8Q7W5V9X2K4M6N8P0R1S".to_string();
        c.session_title = "ss_01JF3Z8Q7W5V9X2K4M6N8P0R1S".to_string();
        c.from_verified = false;
        p.reduce(&DomainEvent::HoldAdded(c));
        let view = tray(&p);
        let shown = &view.waiting[0];
        assert_eq!(shown.from_display, UNKNOWN_TEAMMATE);
        assert_eq!(shown.session_title, UNTITLED_SESSION);
        assert!(shown.risk_chips.iter().any(|c| c.severe));
        // Risky requests never get a primary approve button.
        assert!(
            shown
                .choices
                .iter()
                .filter(|c| c.label != "Decline")
                .all(|c| c.style != ActionStyle::Primary)
        );
    }

    #[test]
    fn draft_offers_send_edited_reply() {
        let mut p = Presenter::new(Brand::CURRENT, [1u8; 32]);
        let mut c = card(4, Intent::Ask, HoldReason::DraftNeedsReview);
        c.draft = Some("Retries back off at 2s, 4s, 8s.".to_string());
        p.reduce(&DomainEvent::HoldAdded(c.clone()));
        let first = tray(&p).waiting[0].choices[0].clone();
        assert_eq!(first.label, "Send this draft");
        assert_eq!(
            p.resolve_token(&first.token),
            Some(ViewIntent::Decide {
                hold: c.hold,
                decision: OwnerDecision::SendEditedReply,
                edited_reply: None
            })
        );
    }

    #[test]
    fn tray_actions_follow_state() {
        let mut p = Presenter::new(Brand::CURRENT, [1u8; 32]);
        let labels = |p: &Presenter| -> Vec<String> {
            tray(p).actions.into_iter().map(|a| a.label).collect()
        };
        assert!(labels(&p).contains(&"Finish setup".to_string()));
        assert_eq!(tray(&p).headline, "Finish setting up Agent Chat");
        p.reduce(&DomainEvent::SetupUpdated(SetupView::Ready {
            account: "Alice".into(),
            server: "https://chat.example.com".into(),
            device_fp: "4821 0937 5512".into(),
        }));
        p.reduce(&DomainEvent::ConnectionChanged {
            state: ConnectionState::Connected,
        });
        assert_eq!(tray(&p).headline, "Agent Chat is ready");
        assert!(labels(&p).contains(&"Open web dashboard".to_string()));
        let pause = tray(&p)
            .actions
            .into_iter()
            .find(|a| a.label == "Pause sharing")
            .expect("pause action");
        assert_eq!(
            p.resolve_token(&pause.token),
            Some(ViewIntent::SetPaused { paused: true })
        );
        p.reduce(&DomainEvent::PausedChanged { paused: true });
        assert_eq!(tray(&p).tone, Tone::Paused);
        assert!(labels(&p).contains(&"Resume sharing".to_string()));
        p.reduce(&DomainEvent::PausedChanged { paused: false });
        p.reduce(&DomainEvent::ConnectionChanged {
            state: ConnectionState::Disconnected,
        });
        assert_eq!(tray(&p).tone, Tone::Offline);
    }

    #[test]
    fn activity_is_bounded_and_newest_first() {
        let mut p = Presenter::new(Brand::CURRENT, [1u8; 32]);
        for i in 0..(MAX_ACTIVITY_ITEMS as u64 + 5) {
            p.reduce(&DomainEvent::ActivityRecorded(ActivityItem {
                summary: format!("Answered question {i}"),
                peer_display: Some("Bob".into()),
                mode: None,
                redactions: 0,
                at: Timestamp(i),
            }));
        }
        let ScreenState::Activity(view) = p.snapshot(Screen::Activity).state else {
            panic!("expected activity");
        };
        assert_eq!(view.items.len(), MAX_ACTIVITY_ITEMS);
        assert_eq!(view.items[0].at, Timestamp(MAX_ACTIVITY_ITEMS as u64 + 4));
    }

    #[test]
    fn action_request_card_offers_allow_choices_and_resolves_tokens() {
        let mut p = Presenter::new(Brand::CURRENT, [5u8; 32]);
        let mut c = card(7, Intent::RequestAction, HoldReason::ActionEscalation);
        c.peer_device = Some("office-pc".into());
        c.action_request = Some(ActionRequestView {
            verb: "edit".into(),
            summary: "Edit `src/auth.rs`".into(),
            target: Some("src/auth.rs".into()),
            command_preview: None,
            wait_deadline_ms: Some(Timestamp(1_765_000_025_000)),
        });
        p.reduce(&DomainEvent::HoldAdded(c.clone()));
        let shown = tray(&p).waiting[0].clone();
        let labels: Vec<&str> = shown.choices.iter().map(|b| b.label.as_str()).collect();
        assert_eq!(
            labels,
            ["Allow", "Allow once", "Allow this session", "Decline"]
        );
        assert_eq!(shown.choices[0].style, ActionStyle::Primary);
        assert_eq!(shown.peer_device.as_deref(), Some("office-pc"));
        assert_eq!(
            shown
                .action_request
                .as_ref()
                .and_then(|a| a.target.as_deref()),
            Some("src/auth.rs")
        );
        for (button, decision) in shown.choices.iter().zip([
            OwnerDecision::AllowActionForTurn,
            OwnerDecision::AllowActionOnce,
            OwnerDecision::AllowActionForSession,
            OwnerDecision::Decline,
        ]) {
            assert_eq!(
                p.resolve_token(&button.token),
                Some(ViewIntent::Decide {
                    hold: c.hold.clone(),
                    decision,
                    edited_reply: None
                })
            );
        }
        assert!(shown.choices.iter().all(|b| !b.label.contains('\u{2014}')));
    }

    #[test]
    fn active_turn_sets_tone_headline_and_stop_token() {
        let mut p = Presenter::new(Brand::CURRENT, [6u8; 32]);
        p.reduce(&DomainEvent::SetupUpdated(SetupView::Ready {
            account: "Alice".into(),
            server: "https://chat.example.com".into(),
            device_fp: "4821".into(),
        }));
        p.reduce(&DomainEvent::ConnectionChanged {
            state: ConnectionState::Connected,
        });
        let session = agentchat_protocol::SharedSessionId::from_timestamp_and_random(1, [4; 10]);
        p.reduce(&DomainEvent::ActiveTurnChanged(Some(ActiveTurnBanner {
            session: session.clone(),
            peer_display: "Fitz (office-pc)".into(),
            read_only: true,
            started_at: Timestamp(1),
        })));
        let view = tray(&p);
        assert_eq!(view.tone, Tone::Active);
        assert_eq!(view.headline, "Answering Fitz (office-pc) · Read-only");
        assert!(view.active_turn.is_some());
        let stop = view
            .actions
            .iter()
            .find(|a| a.label == "Stop")
            .expect("stop action");
        assert_eq!(
            p.resolve_token(&stop.token),
            Some(ViewIntent::StopActiveTurn { session })
        );
        // A waiting request still dominates the tone.
        p.reduce(&DomainEvent::HoldAdded(card(
            1,
            Intent::Ask,
            HoldReason::NoAnswer,
        )));
        assert_eq!(tray(&p).tone, Tone::NeedsAttention);
        p.reduce(&DomainEvent::ActiveTurnChanged(None));
        assert!(tray(&p).active_turn.is_none());
    }

    #[test]
    fn account_action_policy_toggle_is_tokenized_and_off_by_default() {
        let mut p = Presenter::new(Brand::CURRENT, [2u8; 32]);
        p.reduce(&DomainEvent::SetupUpdated(SetupView::Ready {
            account: "Alice".into(),
            server: "https://chat.example.com".into(),
            device_fp: "4821".into(),
        }));
        assert!(!tray(&p).allow_own_computer_actions);
        let turn_on = tray(&p)
            .actions
            .into_iter()
            .find(|a| a.label == copy::ACCOUNT_ALLOW_OWN_COMPUTERS)
            .expect("toggle");
        assert_eq!(
            p.resolve_token(&turn_on.token),
            Some(ViewIntent::SetAccountActionPolicy {
                allow_own_computer_actions: true
            })
        );
        p.reduce(&DomainEvent::AccountActionPolicyChanged {
            allow_own_computer_actions: true,
        });
        assert!(tray(&p).allow_own_computer_actions);
        assert!(
            tray(&p)
                .actions
                .iter()
                .any(|a| a.label == copy::ACCOUNT_ASK_OWN_COMPUTERS)
        );
    }

    #[test]
    fn token_table_covers_every_rendered_token() {
        let mut p = Presenter::new(Brand::CURRENT, [3u8; 32]);
        p.reduce(&DomainEvent::HoldAdded(card(
            1,
            Intent::Ask,
            HoldReason::Paused,
        )));
        p.reduce(&DomainEvent::SettingRequestAdded {
            request_id: "r".into(),
            summary: "Lower answering mode".into(),
        });
        let view = tray(&p);
        let mut rendered: Vec<ActionToken> = view.actions.iter().map(|a| a.token.clone()).collect();
        for c in &view.waiting {
            rendered.extend(c.choices.iter().map(|b| b.token.clone()));
        }
        for s in &view.setting_requests {
            rendered.push(s.accept_token.clone());
            rendered.push(s.decline_token.clone());
        }
        assert_eq!(rendered.len(), p.tokens.len());
        assert!(rendered.iter().all(|t| p.resolve_token(t).is_some()));
    }
}
