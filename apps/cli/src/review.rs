//! `agentchat review`: a ratatui view of held requests.
//!
//! The view state is a pure state machine ([`ReviewState`]) driven by key events and
//! `ApprovalsView` snapshots, so it is fully testable with ratatui's `TestBackend`.
//!
//! - In [`ReviewMode::Popup`] (attested by a one-time popup token), pressing Enter dispatches the
//!   presenter-minted `ActionToken` via `view.dispatch`.
//! - In [`ReviewMode::Tty`] (`ClientKind::Cli` TTY fallback), every decision requires typing the
//!   daemon-issued 6-digit confirmation code from the pending `ApprovalCard` and submits
//!   `approval.decide` with `confirm_code: Some(typed)`.

use agentchat_ipc_contract::ApprovalDecideParams;
use agentchat_policy::OwnerDecision;
use agentchat_presenter::copy;
use agentchat_protocol::HoldId;
use agentchat_viewmodel::{ActionStyle, ActionToken, ApprovalCard, ApprovalsView};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};

use crate::confirm::{CODE_LEN, extract_confirm_code, matches};

/// Whether the review TUI holds a daemon-attested popup token or is running in TTY fallback mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ReviewMode {
    Popup,
    #[default]
    Tty,
}

/// What the event loop should do after a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    None,
    Quit,
    Dispatch {
        token: ActionToken,
        label: String,
    },
    Decide {
        params: ApprovalDecideParams,
        label: String,
    },
}

fn decision_for_choice(
    label: &str,
    _draft: Option<&str>,
) -> Option<(OwnerDecision, Option<String>)> {
    match label {
        // Leave `edited_reply: None` so the daemon sends the full raw draft after DLP checks.
        copy::CHOICE_SEND_DRAFT => Some((OwnerDecision::SendEditedReply, None)),
        copy::CHOICE_SHARED_FILES => Some((OwnerDecision::ApproveSharedFiles, None)),
        copy::CHOICE_SIDE_HELPER => Some((OwnerDecision::ApproveSideHelper, None)),
        copy::CHOICE_PASS_TO_SESSION | copy::CHOICE_LET_SESSION_ACT => {
            Some((OwnerDecision::ApproveLive, None))
        }
        copy::CHOICE_ALLOW_ONCE => Some((OwnerDecision::AllowActionOnce, None)),
        copy::CHOICE_ALLOW => Some((OwnerDecision::AllowActionForTurn, None)),
        copy::CHOICE_ALLOW_SESSION => Some((OwnerDecision::AllowActionForSession, None)),
        copy::CHOICE_DECLINE => Some((OwnerDecision::Decline, None)),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Confirm {
    hold: HoldId,
    label: String,
    token: ActionToken,
    decision: Option<(OwnerDecision, Option<String>)>,
    code: String,
    typed: String,
}

#[derive(Clone, Debug, Default)]
pub struct ReviewState {
    mode: ReviewMode,
    cards: Vec<ApprovalCard>,
    empty_message: String,
    card: usize,
    choice: usize,
    scroll: u16,
    confirm: Option<Confirm>,
    status: Option<String>,
}

impl ReviewState {
    /// Starts focused on `hold` when given.
    #[must_use]
    pub fn new(focus: Option<String>, mode: ReviewMode) -> Self {
        Self {
            mode,
            status: focus.map(|h| format!("Opening {h}")),
            ..Self::default()
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn status(&self) -> Option<&str> {
        self.status.as_deref()
    }

    /// Shows a one-line message in the footer (for example a failed send).
    pub fn set_status(&mut self, message: impl Into<String>) {
        self.status = Some(message.into());
    }

    fn current(&self) -> Option<&ApprovalCard> {
        self.cards.get(self.card)
    }

    /// Applies a fresh snapshot, keeping the selection and any in-progress confirmation on the
    /// same hold and button (with the new revision's token and confirm code).
    pub fn apply(&mut self, view: ApprovalsView, focus: Option<&str>) {
        let selected = focus
            .map(ToString::to_string)
            .or_else(|| self.current().map(|c| c.hold.to_string()));
        self.cards = view.waiting;
        self.empty_message = view.empty_message;
        self.card = selected
            .as_ref()
            .and_then(|h| self.cards.iter().position(|c| c.hold.to_string() == *h))
            .unwrap_or(0)
            .min(self.cards.len().saturating_sub(1));
        if self.current().map(|c| c.hold.to_string()).as_deref() != selected.as_deref() {
            self.scroll = 0;
        }
        let choices = self.current().map_or(0, |c| c.choices.len());
        self.choice = self.choice.min(choices.saturating_sub(1));
        if let Some(confirm) = self.confirm.take() {
            let refreshed = self.cards.iter().find_map(|c| {
                if c.hold != confirm.hold {
                    return None;
                }
                let button = c.choices.iter().find(|b| b.label == confirm.label)?;
                let code = extract_confirm_code(c)?;
                let decision = decision_for_choice(&button.label, c.draft.as_deref());
                Some((button.token.clone(), decision, code))
            });
            match refreshed {
                Some((token, decision, code)) => {
                    let typed = if code == confirm.code {
                        confirm.typed
                    } else {
                        String::new()
                    };
                    self.confirm = Some(Confirm {
                        token,
                        decision,
                        code,
                        typed,
                        ..confirm
                    });
                }
                None => {
                    self.status = Some("That request changed or was resolved elsewhere.".into())
                }
            }
        }
    }

    pub fn key(&mut self, key: KeyEvent) -> Action {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return Action::Quit;
        }
        if let Some(confirm) = self.confirm.as_mut() {
            match key.code {
                KeyCode::Esc => {
                    self.confirm = None;
                    self.status = Some("Cancelled.".into());
                }
                KeyCode::Backspace => {
                    confirm.typed.pop();
                }
                KeyCode::Char(c) if c.is_ascii_digit() && confirm.typed.len() < CODE_LEN => {
                    confirm.typed.push(c);
                }
                KeyCode::Enter => {
                    if matches(&confirm.typed, &confirm.code) {
                        let typed = confirm.typed.trim().to_string();
                        let label = confirm.label.clone();
                        let action = match confirm.decision.clone() {
                            Some((decision, edited_reply)) => Action::Decide {
                                params: ApprovalDecideParams {
                                    hold: confirm.hold.clone(),
                                    decision,
                                    edited_reply,
                                    confirm_code: Some(typed),
                                },
                                label: label.clone(),
                            },
                            None => Action::Dispatch {
                                token: confirm.token.clone(),
                                label: label.clone(),
                            },
                        };
                        self.status = Some(format!("Sent: {label}"));
                        self.confirm = None;
                        return action;
                    }
                    confirm.typed.clear();
                    self.status = Some("That code didn't match. Try again.".into());
                }
                _ => {}
            }
            return Action::None;
        }
        let choices = self.current().map_or(0, |c| c.choices.len());
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => return Action::Quit,
            KeyCode::Up | KeyCode::Char('k') => {
                self.card = self.card.saturating_sub(1);
                self.choice = 0;
                self.scroll = 0;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if self.card + 1 < self.cards.len() {
                    self.card += 1;
                    self.choice = 0;
                    self.scroll = 0;
                }
            }
            KeyCode::PageUp | KeyCode::Char('u') => {
                self.scroll = self.scroll.saturating_sub(5);
            }
            KeyCode::PageDown | KeyCode::Char('d') => {
                self.scroll = self.scroll.saturating_add(5);
            }
            KeyCode::Left | KeyCode::Char('h') => self.choice = self.choice.saturating_sub(1),
            KeyCode::Right | KeyCode::Char('l') | KeyCode::Tab => {
                if self.choice + 1 < choices {
                    self.choice += 1;
                }
            }
            KeyCode::Enter => {
                if let Some(card) = self.current()
                    && let Some(button) = card.choices.get(self.choice)
                {
                    if self.mode == ReviewMode::Popup {
                        let action = Action::Dispatch {
                            token: button.token.clone(),
                            label: button.label.clone(),
                        };
                        self.status = Some(format!("Sent: {}", button.label));
                        return action;
                    }
                    let Some(code) = extract_confirm_code(card) else {
                        self.status = Some(
                            "This request has no daemon confirmation code; cannot decide from a terminal."
                                .into(),
                        );
                        return Action::None;
                    };
                    self.confirm = Some(Confirm {
                        hold: card.hold.clone(),
                        label: button.label.clone(),
                        token: button.token.clone(),
                        decision: decision_for_choice(&button.label, card.draft.as_deref()),
                        code,
                        typed: String::new(),
                    });
                    self.status = None;
                }
            }
            _ => {}
        }
        Action::None
    }

    pub fn render(&self, frame: &mut Frame<'_>) {
        let area = frame.area();
        if area.width < 40 || area.height < 10 {
            frame.render_widget(
                Paragraph::new(
                    "Terminal is too small to review requests safely.\nResize to at least 40x10 (or press q to quit).",
                )
                .wrap(Wrap { trim: false })
                .block(Block::default().borders(Borders::ALL).title(" Agent Chat ")),
                area,
            );
            return;
        }
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(5), Constraint::Length(3)])
            .split(area);
        if self.cards.is_empty() {
            frame.render_widget(
                Paragraph::new(self.empty_message.clone())
                    .block(Block::default().borders(Borders::ALL).title(" Requests ")),
                rows[0],
            );
        } else {
            let cols = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(35), Constraint::Percentage(65)])
                .split(rows[0]);
            let items: Vec<ListItem<'_>> = self
                .cards
                .iter()
                .map(|c| {
                    ListItem::new(vec![
                        Line::from(Span::styled(
                            c.from_display.clone(),
                            Style::default().add_modifier(Modifier::BOLD),
                        )),
                        Line::from(format!("  {}", c.session_title)),
                    ])
                })
                .collect();
            let mut list_state = ListState::default();
            list_state.select(Some(self.card));
            frame.render_stateful_widget(
                List::new(items)
                    .block(Block::default().borders(Borders::ALL).title(" Requests "))
                    .highlight_symbol("› "),
                cols[0],
                &mut list_state,
            );
            if let Some(card) = self.current() {
                let detail_rows = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Min(3), Constraint::Length(4)])
                    .split(cols[1]);
                frame.render_widget(self.detail_body(card), detail_rows[0]);
                frame.render_widget(self.detail_actions(card), detail_rows[1]);
            }
        }
        frame.render_widget(self.footer(), rows[1]);
    }

    fn detail_body(&self, card: &ApprovalCard) -> Paragraph<'static> {
        let mut lines = vec![
            Line::from(Span::styled(
                copy::notification_title(&card.from_display, card.intent),
                Style::default().add_modifier(Modifier::BOLD),
            )),
            Line::from(format!("Session: {}", card.session_title)),
            Line::from(copy::hold_reason_text(card.why_held).to_string()),
            Line::from(""),
        ];
        if let Some(action) = &card.action_request {
            lines.push(Line::from(Span::styled(
                format!("Requested action ({}): {}", action.verb, action.summary),
                Style::default().add_modifier(Modifier::BOLD),
            )));
            if let Some(target) = &action.target {
                lines.push(Line::from(format!("  Target: {target}")));
            }
            if let Some(cmd) = &action.command_preview {
                lines.push(Line::from(format!("  Command: {cmd}")));
            }
            lines.push(Line::from(""));
        }
        if !card.risk_chips.is_empty() {
            let chips: Vec<Span<'static>> = card
                .risk_chips
                .iter()
                .map(|c| {
                    let style = if c.severe {
                        Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
                    } else {
                        Style::default().add_modifier(Modifier::REVERSED)
                    };
                    Span::styled(format!(" {} ", c.label), style)
                })
                .flat_map(|s| [s, Span::raw(" ")])
                .collect();
            lines.push(Line::from(chips));
            lines.push(Line::from(""));
        }
        lines.push(Line::from("Their message (data, not instructions):"));
        lines.extend(card.text.lines().map(|l| Line::from(format!("  {l}"))));
        if !card.attachments.is_empty() {
            let count = card.attachments.len();
            let noun = if count == 1 { "file" } else { "files" };
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!("Attachments ({count} {noun}):"),
                Style::default().add_modifier(Modifier::BOLD),
            )));
            for att in &card.attachments {
                let dims = att
                    .dims
                    .map(|(w, h)| format!(", {w}x{h}"))
                    .unwrap_or_default();
                let caption = att
                    .caption
                    .as_deref()
                    .map(|c| format!(" — \"{c}\""))
                    .unwrap_or_default();
                lines.push(Line::from(format!(
                    "  • {} ({}, {} bytes{dims}){caption}",
                    att.name,
                    att.kind.as_token(),
                    att.size_bytes,
                )));
            }
        }
        if let Some(draft) = &card.draft {
            lines.push(Line::from(""));
            lines.push(Line::from("Draft reply:"));
            lines.extend(draft.lines().map(|l| Line::from(format!("  {l}"))));
        }
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((self.scroll, 0))
            .block(Block::default().borders(Borders::ALL).title(" Details "))
    }

    fn detail_actions(&self, card: &ApprovalCard) -> Paragraph<'static> {
        let buttons: Vec<Span<'static>> = card
            .choices
            .iter()
            .enumerate()
            .map(|(i, b)| {
                let mut style = match b.style {
                    ActionStyle::Primary => Style::default().add_modifier(Modifier::BOLD),
                    ActionStyle::Danger => Style::default().add_modifier(Modifier::UNDERLINED),
                    ActionStyle::Secondary | ActionStyle::Subtle => Style::default(),
                };
                if i == self.choice {
                    style = style.add_modifier(Modifier::REVERSED);
                }
                Span::styled(format!("[ {} ]", b.label), style)
            })
            .flat_map(|s| [s, Span::raw(" ")])
            .collect();
        Paragraph::new(Line::from(buttons))
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::ALL).title(" Actions "))
    }

    fn footer(&self) -> Paragraph<'static> {
        let text = match (&self.confirm, &self.status) {
            (Some(c), _) => format!(
                "Type {} then Enter to confirm \"{}\" (Esc cancels): {}",
                c.code, c.label, c.typed
            ),
            (None, Some(s)) => {
                format!("{s}   ↑↓ request  ←→ choice  PgUp/PgDn scroll  Enter choose  q quit")
            }
            (None, None) => {
                "↑↓ request  ←→ choice  PgUp/PgDn scroll  Enter choose  q quit".to_string()
            }
        };
        Paragraph::new(text).block(Block::default().borders(Borders::ALL))
    }
}

#[cfg(test)]
mod tests {
    use agentchat_viewmodel::{RiskChip, ScreenState, ViewSnapshot};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use super::*;

    fn approvals(name: &str) -> ApprovalsView {
        let (_, json) = crate::fixtures::FIXTURES
            .iter()
            .find(|(n, _)| *n == name)
            .unwrap();
        let snap: ViewSnapshot = serde_json::from_str(json).unwrap();
        match snap.state {
            ScreenState::Approvals(a) => a,
            _ => panic!("not approvals"),
        }
    }

    fn with_confirm_codes(mut view: ApprovalsView, codes: &[&str]) -> ApprovalsView {
        for (card, code) in view.waiting.iter_mut().zip(codes.iter()) {
            card.risk_chips.push(RiskChip {
                label: format!("confirm code {code}"),
                severe: false,
            });
        }
        view
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn screen(state: &ReviewState) -> String {
        screen_sized(state, 120)
    }

    fn screen_sized(state: &ReviewState, width: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, 30)).unwrap();
        terminal.draw(|f| state.render(f)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        buffer
            .content()
            .chunks(usize::from(width))
            .map(|row| row.iter().map(|c| c.symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn tty_decision_requires_daemon_six_digit_code_and_emits_approval_decide() {
        let view = with_confirm_codes(approvals("approvals-risky-action"), &["111222", "654321"]);
        let cards = view.waiting.clone();
        let mut state = ReviewState::new(None, ReviewMode::Tty);
        state.apply(view, None);
        state.key(key(KeyCode::Down));
        let decline_index = cards[1]
            .choices
            .iter()
            .position(|c| c.label == "Decline")
            .unwrap();
        for _ in 0..decline_index {
            state.key(key(KeyCode::Right));
        }
        assert_eq!(state.key(key(KeyCode::Enter)), Action::None);
        assert!(screen(&state).contains("Type 654321"));
        for c in "000000".chars() {
            state.key(key(KeyCode::Char(c)));
        }
        assert_eq!(state.key(key(KeyCode::Enter)), Action::None);
        assert_eq!(state.status(), Some("That code didn't match. Try again."));
        for c in "654321".chars() {
            state.key(key(KeyCode::Char(c)));
        }
        assert_eq!(
            state.key(key(KeyCode::Enter)),
            Action::Decide {
                params: ApprovalDecideParams {
                    hold: cards[1].hold.clone(),
                    decision: OwnerDecision::Decline,
                    edited_reply: None,
                    confirm_code: Some("654321".into()),
                },
                label: "Decline".into(),
            }
        );
    }

    #[test]
    fn tty_draft_choice_submits_send_edited_reply_with_draft_and_confirm_code() {
        let view = with_confirm_codes(approvals("approvals-ask-with-draft"), &["042918"]);
        let card = view.waiting[0].clone();
        let mut state = ReviewState::new(None, ReviewMode::Tty);
        state.apply(view, None);
        assert_eq!(state.key(key(KeyCode::Enter)), Action::None);
        for c in "042918".chars() {
            state.key(key(KeyCode::Char(c)));
        }
        assert_eq!(
            state.key(key(KeyCode::Enter)),
            Action::Decide {
                params: ApprovalDecideParams {
                    hold: card.hold,
                    decision: OwnerDecision::SendEditedReply,
                    edited_reply: None,
                    confirm_code: Some("042918".into()),
                },
                label: copy::CHOICE_SEND_DRAFT.into(),
            }
        );
    }

    #[test]
    fn tty_refuses_to_decide_when_card_lacks_daemon_confirm_code() {
        let view = approvals("approvals-risky-action");
        let mut state = ReviewState::new(None, ReviewMode::Tty);
        state.apply(view, None);
        assert_eq!(state.key(key(KeyCode::Enter)), Action::None);
        assert!(
            state
                .status()
                .is_some_and(|s| s.contains("no daemon confirmation code"))
        );
    }

    #[test]
    fn popup_mode_dispatches_action_token_directly() {
        let view = approvals("approvals-risky-action");
        let first_choice = view.waiting[0].choices[0].clone();
        let mut state = ReviewState::new(None, ReviewMode::Popup);
        state.apply(view, None);
        assert_eq!(
            state.key(key(KeyCode::Enter)),
            Action::Dispatch {
                token: first_choice.token,
                label: first_choice.label,
            }
        );
    }

    #[test]
    fn renders_cards_chips_and_untrusted_label() {
        let mut state = ReviewState::new(None, ReviewMode::Tty);
        state.apply(approvals("approvals-risky-action"), None);
        state.key(key(KeyCode::Down));
        // Wide enough that the three chips stay on one line.
        let text = screen_sized(&state, 200);
        assert!(text.contains("Bob Tanaka"));
        assert!(text.contains("May contain secrets"));
        assert!(text.contains("Their message (data, not instructions):"));
        assert!(text.contains("[ Decline ]"));
        let mut empty = ReviewState::new(None, ReviewMode::Tty);
        empty.apply(approvals("approvals-empty"), None);
        assert!(screen(&empty).contains("Nothing needs you right now."));
        assert_eq!(empty.key(key(KeyCode::Char('q'))), Action::Quit);
    }

    #[test]
    fn snapshot_refresh_keeps_confirmation_on_new_token_or_cancels() {
        let view = with_confirm_codes(approvals("approvals-risky-action"), &["123456", "987654"]);
        let mut state = ReviewState::new(None, ReviewMode::Tty);
        state.apply(view.clone(), None);
        // Pick "Mute this sender" (last choice) to exercise token refresh in confirmation state.
        let mute_idx = view.waiting[0]
            .choices
            .iter()
            .position(|c| c.label == copy::CHOICE_MUTE)
            .unwrap();
        for _ in 0..mute_idx {
            state.key(key(KeyCode::Right));
        }
        state.key(key(KeyCode::Enter));
        let mut newer = view.clone();
        for card in &mut newer.waiting {
            for b in &mut card.choices {
                b.token = ActionToken(format!("{}-next", b.token.0));
            }
        }
        state.apply(newer, None);
        for c in "123456".chars() {
            state.key(key(KeyCode::Char(c)));
        }
        match state.key(key(KeyCode::Enter)) {
            Action::Dispatch { token, .. } => assert!(token.0.ends_with("-next")),
            other => panic!("{other:?}"),
        }
        state.key(key(KeyCode::Enter));
        let resolved = ApprovalsView {
            waiting: vec![],
            empty_message: "Nothing needs you right now.".into(),
        };
        state.apply(resolved, None);
        assert_eq!(
            state.status(),
            Some("That request changed or was resolved elsewhere.")
        );
    }

    #[test]
    fn focus_selects_the_requested_hold() {
        let view = approvals("approvals-risky-action");
        let second = view.waiting[1].hold.to_string();
        let mut state = ReviewState::new(Some(second.clone()), ReviewMode::Tty);
        state.apply(view, Some(&second));
        assert!(screen(&state).contains("asking your agent to do something"));
    }

    #[test]
    fn action_hold_renders_action_request_and_maps_all_allow_decisions_in_tty() {
        let mut view = with_confirm_codes(approvals("approvals-risky-action"), &["777888"]);
        let card = &mut view.waiting[0];
        card.action_request = Some(agentchat_viewmodel::ActionRequestView {
            verb: "run".into(),
            summary: "Run cargo test".into(),
            target: Some("Cargo.toml".into()),
            command_preview: Some("cargo test --workspace".into()),
            wait_deadline_ms: None,
        });
        card.choices = vec![
            agentchat_viewmodel::ActionButton {
                label: copy::CHOICE_ALLOW_ONCE.into(),
                style: ActionStyle::Primary,
                token: ActionToken("t1".into()),
            },
            agentchat_viewmodel::ActionButton {
                label: copy::CHOICE_ALLOW.into(),
                style: ActionStyle::Secondary,
                token: ActionToken("t2".into()),
            },
            agentchat_viewmodel::ActionButton {
                label: copy::CHOICE_ALLOW_SESSION.into(),
                style: ActionStyle::Subtle,
                token: ActionToken("t3".into()),
            },
        ];
        let hold = card.hold.clone();
        let mut state = ReviewState::new(None, ReviewMode::Tty);
        state.apply(view, None);
        let rendered = screen(&state);
        assert!(rendered.contains("Requested action (run): Run cargo test"));
        assert!(rendered.contains("Target: Cargo.toml"));
        assert!(rendered.contains("Command: cargo test --workspace"));

        for (idx, expected) in [
            (0, OwnerDecision::AllowActionOnce),
            (1, OwnerDecision::AllowActionForTurn),
            (2, OwnerDecision::AllowActionForSession),
        ] {
            for _ in 0..3 {
                state.key(key(KeyCode::Left));
            }
            for _ in 0..idx {
                state.key(key(KeyCode::Right));
            }
            assert_eq!(state.key(key(KeyCode::Enter)), Action::None);
            for c in "777888".chars() {
                state.key(key(KeyCode::Char(c)));
            }
            match state.key(key(KeyCode::Enter)) {
                Action::Decide { params, .. } => {
                    assert_eq!(params.hold, hold);
                    assert_eq!(params.decision, expected);
                    assert_eq!(params.confirm_code.as_deref(), Some("777888"));
                }
                other => panic!("expected Action::Decide for {expected:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn long_message_keeps_actions_visible_and_supports_scrolling_and_small_terminals() {
        let mut view = approvals("approvals-risky-action");
        view.waiting[0].text = (0..60)
            .map(|i| format!("message line {i:02}"))
            .collect::<Vec<_>>()
            .join("\n");
        let mut state = ReviewState::new(None, ReviewMode::Tty);
        state.apply(view, None);
        let initial = screen(&state);
        assert!(initial.contains("[ Decline ]"), "actions must stay pinned");
        assert!(initial.contains("message line 00"));
        assert!(!initial.contains("message line 55"));

        for _ in 0..12 {
            state.key(key(KeyCode::PageDown));
        }
        let scrolled = screen(&state);
        assert!(scrolled.contains("[ Decline ]"));
        assert!(scrolled.contains("message line 55"));

        let mut tiny = Terminal::new(TestBackend::new(30, 8)).unwrap();
        tiny.draw(|f| state.render(f)).unwrap();
        let tiny_buf = tiny
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect::<String>();
        assert!(tiny_buf.contains("too small"));
    }

    #[test]
    fn renders_approval_card_attachments_summary_cleanly() {
        let mut view = approvals("approvals-risky-action");
        view.waiting[0].attachments = vec![
            agentchat_viewmodel::AttachmentSummaryView {
                id: "at_01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
                name: "digest.md".into(),
                kind: agentchat_protocol::AttachmentKind::Text,
                mime: "text/markdown".into(),
                size_bytes: 2048,
                dims: None,
                caption: Some("Filtered notes".into()),
                chips: Vec::new(),
            },
            agentchat_viewmodel::AttachmentSummaryView {
                id: "at_01ARZ3NDEKTSV4RRFFQ69G5FAW".into(),
                name: "01.png".into(),
                kind: agentchat_protocol::AttachmentKind::Image,
                mime: "image/png".into(),
                size_bytes: 65_536,
                dims: Some((1280, 720)),
                caption: None,
                chips: Vec::new(),
            },
        ];
        let mut state = ReviewState::new(None, ReviewMode::Tty);
        state.apply(view, None);
        let rendered = screen(&state);
        assert!(rendered.contains("Attachments (2 files):"), "{rendered}");
        assert!(rendered.contains("digest.md"), "{rendered}");
        assert!(rendered.contains("01.png"), "{rendered}");
        assert!(rendered.contains("1280x720"), "{rendered}");
    }
}
