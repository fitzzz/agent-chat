//! `agentchat review`: a ratatui view of held requests.
//!
//! The view state is a pure state machine ([`ReviewState`]) driven by key events and
//! `ApprovalsView` snapshots, so it is fully testable with ratatui's `TestBackend`. Every decision
//! needs the confirmation code typed in; the decision itself is the presenter-minted token for
//! the chosen button, resolved by the daemon (stale tokens are rejected there).

use agentchat_presenter::copy;
use agentchat_viewmodel::{ActionStyle, ActionToken, ApprovalCard, ApprovalsView};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};

use crate::confirm::{CODE_LEN, confirm_code, matches};

/// What the event loop should do after a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    None,
    Quit,
    Dispatch { token: ActionToken, label: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Confirm {
    hold: String,
    label: String,
    token: ActionToken,
    code: String,
    typed: String,
}

#[derive(Clone, Debug, Default)]
pub struct ReviewState {
    cards: Vec<ApprovalCard>,
    empty_message: String,
    card: usize,
    choice: usize,
    confirm: Option<Confirm>,
    status: Option<String>,
}

impl ReviewState {
    /// Starts focused on `hold` when given.
    #[must_use]
    pub fn new(focus: Option<String>) -> Self {
        Self {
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
    /// same hold and button (with the new revision's token).
    pub fn apply(&mut self, view: ApprovalsView, focus: Option<&str>) {
        let selected = focus
            .map(ToString::to_string)
            .or_else(|| self.current().map(|c| c.hold.to_string()));
        self.cards = view.waiting;
        self.empty_message = view.empty_message;
        self.card = selected
            .and_then(|h| self.cards.iter().position(|c| c.hold.to_string() == h))
            .unwrap_or(0)
            .min(self.cards.len().saturating_sub(1));
        let choices = self.current().map_or(0, |c| c.choices.len());
        self.choice = self.choice.min(choices.saturating_sub(1));
        if let Some(confirm) = self.confirm.take() {
            let refreshed = self
                .cards
                .iter()
                .find(|c| c.hold.to_string() == confirm.hold)
                .and_then(|c| c.choices.iter().find(|b| b.label == confirm.label));
            match refreshed {
                Some(button) => {
                    self.confirm = Some(Confirm {
                        token: button.token.clone(),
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
                KeyCode::Char(c) if c.is_ascii_alphanumeric() && confirm.typed.len() < CODE_LEN => {
                    confirm.typed.push(c.to_ascii_uppercase());
                }
                KeyCode::Enter => {
                    if matches(&confirm.typed, &confirm.code) {
                        let action = Action::Dispatch {
                            token: confirm.token.clone(),
                            label: confirm.label.clone(),
                        };
                        self.status = Some(format!("Sent: {}", confirm.label));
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
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if self.card + 1 < self.cards.len() {
                    self.card += 1;
                    self.choice = 0;
                }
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
                    self.confirm = Some(Confirm {
                        hold: card.hold.to_string(),
                        label: button.label.clone(),
                        token: button.token.clone(),
                        code: confirm_code(&card.hold),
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
                frame.render_widget(self.detail(card), cols[1]);
            }
        }
        frame.render_widget(self.footer(), rows[1]);
    }

    fn detail(&self, card: &ApprovalCard) -> Paragraph<'static> {
        let mut lines = vec![
            Line::from(Span::styled(
                copy::notification_title(&card.from_display, card.intent),
                Style::default().add_modifier(Modifier::BOLD),
            )),
            Line::from(format!("Session: {}", card.session_title)),
            Line::from(copy::hold_reason_text(card.why_held).to_string()),
            Line::from(""),
        ];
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
        if let Some(draft) = &card.draft {
            lines.push(Line::from(""));
            lines.push(Line::from("Draft reply:"));
            lines.extend(draft.lines().map(|l| Line::from(format!("  {l}"))));
        }
        lines.push(Line::from(""));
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
        lines.push(Line::from(buttons));
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::ALL))
    }

    fn footer(&self) -> Paragraph<'static> {
        let text = match (&self.confirm, &self.status) {
            (Some(c), _) => format!(
                "Type {} then Enter to confirm \"{}\" (Esc cancels): {}",
                c.code, c.label, c.typed
            ),
            (None, Some(s)) => format!("{s}   ↑↓ request  ←→ choice  Enter choose  q quit"),
            (None, None) => "↑↓ request  ←→ choice  Enter choose  q quit".to_string(),
        };
        Paragraph::new(text).block(Block::default().borders(Borders::ALL))
    }
}

#[cfg(test)]
mod tests {
    use agentchat_viewmodel::{ScreenState, ViewSnapshot};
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
    fn decision_requires_the_typed_code() {
        let view = approvals("approvals-risky-action");
        let cards = view.waiting.clone();
        let mut state = ReviewState::new(None);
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
        let code = confirm_code(&cards[1].hold);
        assert!(screen(&state).contains(&format!("Type {code}")));
        for c in "ZZZZ".chars() {
            state.key(key(KeyCode::Char(c)));
        }
        assert_eq!(state.key(key(KeyCode::Enter)), Action::None);
        assert_eq!(state.status(), Some("That code didn't match. Try again."));
        for c in code.to_lowercase().chars() {
            state.key(key(KeyCode::Char(c)));
        }
        assert_eq!(
            state.key(key(KeyCode::Enter)),
            Action::Dispatch {
                token: cards[1].choices[decline_index].token.clone(),
                label: "Decline".into()
            }
        );
    }

    #[test]
    fn renders_cards_chips_and_untrusted_label() {
        let mut state = ReviewState::new(None);
        state.apply(approvals("approvals-risky-action"), None);
        state.key(key(KeyCode::Down));
        // Wide enough that the three chips stay on one line.
        let text = screen_sized(&state, 200);
        assert!(text.contains("Bob Tanaka"));
        assert!(text.contains("May contain secrets"));
        assert!(text.contains("Their message (data, not instructions):"));
        assert!(text.contains("[ Decline ]"));
        let mut empty = ReviewState::new(None);
        empty.apply(approvals("approvals-empty"), None);
        assert!(screen(&empty).contains("Nothing needs you right now."));
        assert_eq!(empty.key(key(KeyCode::Char('q'))), Action::Quit);
    }

    #[test]
    fn snapshot_refresh_keeps_confirmation_on_new_token_or_cancels() {
        let view = approvals("approvals-risky-action");
        let mut state = ReviewState::new(None);
        state.apply(view.clone(), None);
        state.key(key(KeyCode::Enter));
        let mut newer = view.clone();
        for card in &mut newer.waiting {
            for b in &mut card.choices {
                b.token = ActionToken(format!("{}-next", b.token.0));
            }
        }
        state.apply(newer.clone(), None);
        let code = confirm_code(&newer.waiting[0].hold);
        for c in code.chars() {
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
        let mut state = ReviewState::new(Some(second.clone()));
        state.apply(view, Some(&second));
        assert!(screen(&state).contains("asking your agent to do something"));
    }
}
