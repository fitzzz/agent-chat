//! Pure render plan for the native desktop panel.
//!
//! Turns a presenter `TrayView` / `ApprovalCard` into exactly what the GTK surfaces draw, and
//! resolves clicks back into `PanelEvent`s. No GTK, no I/O, no clock: everything here is
//! deterministic and unit-tested on headless CI, and the widget layer only maps these models
//! onto widgets.
//!
//! Tokens are deliberately absent from the models: every presenter revision mints fresh tokens,
//! so a click resolves the token for its choice from the *latest* card at click time
//! ([`choice_event`]). That keeps open surfaces (and a half-typed reply) intact across snapshots.

use std::collections::BTreeSet;

use agentchat_platform_api::PanelEvent;
use agentchat_policy::OwnerDecision;
use agentchat_protocol::{ActionPolicy, AnsweringMode, HoldId, SharedSessionId};
use agentchat_viewmodel::{ActionStyle, ApprovalCard, ConnectionState, Tone, TrayView, ViewIntent};

use super::copy;

/// Popover width in logical pixels.
pub const POPOVER_WIDTH: i32 = 400;
/// Floating decision card width in logical pixels.
pub const DECISION_WIDTH: i32 = 480;
/// Maximum scrollable height of a request body in the floating decision card (logical px).
pub const CARD_BODY_MAX_HEIGHT_FLOATING: i32 = 340;
/// Maximum scrollable height of a request body inline inside the popover (logical px).
pub const CARD_BODY_MAX_HEIGHT_INLINE: i32 = 240;
/// Distance below the top bar's reserved zone (surface adds 6 px shadow margin).
pub const MARGIN_TOP: i32 = 6;
/// Distance from the right screen edge.
pub const MARGIN_RIGHT: i32 = 12;
/// How long the in-place completion state stays before the card leaves.
pub const COMPLETION_HIDE_MS: u64 = 1_200;
/// Floating cards stacked at once; the rest wait in the popover.
pub const MAX_FLOATING_CARDS: usize = 3;
/// Longest request excerpt on a card (characters).
pub const CARD_TEXT_CHARS: usize = 280;
/// Longest reply the inline box accepts (characters).
pub const MAX_REPLY_CHARS: usize = 4_000;
/// Longest share link the quick-connect bar accepts.
pub const MAX_SHARE_LINK_CHARS: usize = 2_048;

/// How a button is drawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ButtonKind {
    /// Solid black.
    Primary,
    /// Outlined.
    Secondary,
    /// Text-only.
    Subtle,
    /// Right-aligned outlined red text (`.decline-right`).
    Decline,
}

impl ButtonKind {
    /// The CSS class of this button kind.
    #[must_use]
    pub const fn css_class(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Secondary => "secondary",
            Self::Subtle => "subtle",
            Self::Decline => "decline-right",
        }
    }
}

/// What a card button does.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum CardAction {
    /// A presenter choice, resolved to its current token at click time.
    Choice { label: String },
    /// Expands the inline reply box.
    Reply,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CardButton {
    pub label: String,
    pub kind: ButtonKind,
    pub action: CardAction,
}

/// One held request, drawn identically in the floating card and inline in the popover.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardModel {
    pub hold: HoldId,
    /// `"Fitz · office-pc"`.
    pub sender: String,
    pub session_title: String,
    /// One plain-English sentence.
    pub title: String,
    /// Target path or command, shown in a calm framed box.
    pub preview: Option<String>,
    /// Action summary or message excerpt.
    pub detail: Option<String>,
    /// Drafted reply, if the daemon prepared one.
    pub draft: Option<String>,
    /// Risk chips joined with `·`.
    pub cautions: Option<String>,
    /// Live hook deadline (Unix ms) while an agent is waiting on this decision.
    pub deadline_ms: Option<u64>,
    /// Left-aligned buttons in order.
    pub buttons: Vec<CardButton>,
    /// The right-aligned decline button.
    pub decline: Option<CardButton>,
}

/// Which layout a card uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardLayout {
    /// Primary + one secondary + Reply + Decline.
    Floating,
    /// Every presenter choice + Reply + Decline.
    Inline,
}

/// Strips terminal escapes, forbidden Unicode format/BiDi/tag code points, and control
/// characters, folds whitespace runs, and caps length with an ellipsis.
#[must_use]
pub fn clean_text(raw: &str, max_chars: usize) -> String {
    let stripped = crate::markup::strip_terminal_escapes(raw);
    let mut out = String::new();
    let mut last_space = true;
    for ch in stripped.chars() {
        if agentchat_policy::is_forbidden_code_point(ch) {
            if matches!(ch, '\r' | '\u{2028}' | '\u{2029}') {
                if !last_space {
                    out.push(' ');
                }
                last_space = true;
            }
            continue;
        }
        let ch = if ch.is_whitespace() || ch.is_control() {
            ' '
        } else {
            ch
        };
        if ch == ' ' {
            if !last_space {
                out.push(' ');
            }
            last_space = true;
        } else {
            out.push(ch);
            last_space = false;
        }
    }
    let trimmed = out.trim_end();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let mut cut: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
    cut.truncate(cut.trim_end().len());
    cut.push('…');
    cut
}

/// Strips terminal escapes, forbidden Unicode format/BiDi/tag code points, and control
/// characters (preserving line breaks for scrollable card bodies), normalizes line endings,
/// collapses excess blank lines, and breaks inline sequential numbered lists (`1. ... 2. ...`)
/// onto separate lines so multi-part requests stay scannable without truncating any content.
#[must_use]
pub fn clean_multiline(raw: &str) -> String {
    let stripped = crate::markup::strip_terminal_escapes(raw);
    let normalized = stripped
        .replace("\r\n", "\n")
        .replace(['\r', '\u{2028}', '\u{2029}'], "\n");
    let mut lines: Vec<String> = Vec::new();
    let mut blank_run = 0usize;
    for raw_line in normalized.split('\n') {
        let mut line = String::new();
        let mut leading = true;
        let mut leading_spaces = 0usize;
        let mut last_space = false;
        for ch in raw_line.chars() {
            if ch == '\t' {
                if leading {
                    let add = (4usize.saturating_sub(leading_spaces)).min(2);
                    for _ in 0..add {
                        line.push(' ');
                    }
                    leading_spaces += add;
                } else if !last_space {
                    line.push(' ');
                    last_space = true;
                }
                continue;
            }
            if agentchat_policy::is_forbidden_code_point(ch) || ch.is_control() {
                continue;
            }
            if ch.is_whitespace() {
                if leading {
                    if leading_spaces < 4 {
                        line.push(' ');
                        leading_spaces += 1;
                    }
                } else if !last_space {
                    line.push(' ');
                    last_space = true;
                }
            } else {
                leading = false;
                last_space = false;
                line.push(ch);
            }
        }
        let trimmed_end = line.trim_end();
        if trimmed_end.is_empty() {
            if !lines.is_empty() && blank_run == 0 {
                lines.push(String::new());
                blank_run = 1;
            }
        } else {
            blank_run = 0;
            lines.push(trimmed_end.to_string());
        }
    }
    while lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }
    let joined = lines.join("\n");
    if !joined.contains('\n') {
        break_inline_numbered_list(&joined)
    } else {
        joined
    }
}

/// If a single-line message contains an inline sequential numbered list (`... 1. ... 2. ...`),
/// inserts clean line breaks before each sequential item so the human can scan each item easily.
fn break_inline_numbered_list(text: &str) -> String {
    // Only engage when both "1. " and "2. " appear cleanly after sentence punctuation.
    let mut positions: Vec<(usize, u32)> = Vec::new();
    let bytes = text.as_bytes();
    let mut expected: u32 = 1;
    let mut i = 0;
    while i < bytes.len() {
        let at_start = i == 0;
        let after_boundary = i >= 2
            && bytes[i - 1] == b' '
            && matches!(bytes[i - 2], b':' | b'.' | b'!' | b'?' | b';' | b')');
        if (at_start || after_boundary) && bytes[i].is_ascii_digit() {
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j + 1 < bytes.len()
                && bytes[j] == b'.'
                && bytes[j + 1] == b' '
                && let Ok(num) = text[i..j].parse::<u32>()
                && num == expected
            {
                positions.push((i, num));
                expected += 1;
                i = j + 2;
                continue;
            }
        }
        i += 1;
    }
    if positions.len() < 2 {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len() + positions.len() * 2);
    let mut cursor = 0;
    for (idx, (pos, _)) in positions.iter().enumerate() {
        let seg = text[cursor..*pos].trim_end();
        if !seg.is_empty() {
            out.push_str(seg);
            if idx == 0 {
                out.push_str("\n\n");
            } else {
                out.push('\n');
            }
        } else if idx > 0 {
            out.push('\n');
        }
        cursor = *pos;
    }
    out.push_str(text[cursor..].trim_end());
    out
}

fn escape_pango(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Formats inline `` `code` `` and `**bold**` spans into injection-safe Pango markup.
/// Every untrusted character is XML-escaped; unclosed markers fall back to literal escaped text.
fn format_inline_pango(line: &str) -> String {
    let mut out = String::with_capacity(line.len() + 16);
    let mut rest = line;
    while !rest.is_empty() {
        let next_code = rest.find('`');
        let next_bold = rest.find("**");
        let pick = match (next_code, next_bold) {
            (Some(c), Some(b)) if c <= b => Some((c, true)),
            (Some(_), Some(b)) => Some((b, false)),
            (Some(c), None) => Some((c, true)),
            (None, Some(b)) => Some((b, false)),
            (None, None) => None,
        };
        let Some((pos, is_code)) = pick else {
            out.push_str(&escape_pango(rest));
            break;
        };
        out.push_str(&escape_pango(&rest[..pos]));
        rest = &rest[pos..];
        if is_code {
            let after = &rest[1..];
            if let Some(end) = after.find('`')
                && end > 0
            {
                out.push_str("<tt><span background=\"#ECECEC\" foreground=\"#111111\"> ");
                out.push_str(&escape_pango(&after[..end]));
                out.push_str(" </span></tt>");
                rest = &after[end + 1..];
            } else {
                out.push('`');
                rest = after;
            }
        } else {
            let after = &rest[2..];
            if let Some(end) = after.find("**")
                && end > 0
            {
                out.push_str("<b>");
                out.push_str(&escape_pango(&after[..end]));
                out.push_str("</b>");
                rest = &after[end + 2..];
            } else {
                out.push_str("**");
                rest = after;
            }
        }
    }
    out
}

/// Converts cleaned multiline peer request text into safe, readable Pango markup:
/// preserves paragraphs, formats headings, bullet/numbered lists, fenced code blocks,
/// inline `` `code` `` chips, and `**bold**` while XML-escaping every untrusted character.
#[must_use]
pub fn format_pango_markup(text: &str) -> String {
    let mut out_lines: Vec<String> = Vec::new();
    let mut in_fence = false;
    for line in text.split('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            out_lines.push(format!(
                "<tt><span foreground=\"#222222\">{}</span></tt>",
                escape_pango(line)
            ));
            continue;
        }
        if trimmed.is_empty() {
            out_lines.push(String::new());
            continue;
        }
        // Headings: #, ##, ###
        if let Some(heading) = trimmed
            .strip_prefix("### ")
            .or_else(|| trimmed.strip_prefix("## "))
            .or_else(|| trimmed.strip_prefix("# "))
        {
            out_lines.push(format!("<b>{}</b>", format_inline_pango(heading.trim())));
            continue;
        }
        // Bullet lists: -, *, •
        if let Some(item) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
            .or_else(|| trimmed.strip_prefix("• "))
        {
            out_lines.push(format!("•  {}", format_inline_pango(item)));
            continue;
        }
        // Numbered lists: "1. ", "2. ", ...
        let digit_len = trimmed.bytes().take_while(u8::is_ascii_digit).count();
        if digit_len > 0
            && digit_len <= 3
            && trimmed.as_bytes().get(digit_len) == Some(&b'.')
            && trimmed.as_bytes().get(digit_len + 1) == Some(&b' ')
        {
            let num = &trimmed[..=digit_len];
            let body = &trimmed[digit_len + 2..];
            out_lines.push(format!("<b>{num}</b> {}", format_inline_pango(body)));
            continue;
        }
        out_lines.push(format_inline_pango(line));
    }
    out_lines.join("\n")
}

/// Maps any legacy raw snake_case policy/tripwire chip strings (from pre-v0.126 daemons) into
/// calm plain English and drops `requires_owner` when `RequestAction` already carries its chip.
fn humanize_panel_chip(raw: &str, intent: agentchat_protocol::Intent) -> Option<String> {
    let cleaned = clean_text(raw, 60);
    if cleaned.is_empty() || cleaned.starts_with("confirm code ") {
        return None;
    }
    let mapped = match cleaned.as_str() {
        "requires_owner" => {
            if matches!(intent, agentchat_protocol::Intent::RequestAction) {
                return None;
            }
            "Needs your OK"
        }
        "secret_file" => "Mentions secrets or credentials",
        "credential_request" => "Asks for credentials or secrets",
        "destructive_git" => "Destructive git command",
        "destructive_shell" => "Destructive shell command",
        "remote_exec" => "Runs remote script in shell",
        "privilege" => "Requests elevated privileges",
        "exfiltration" => "May send data outside your PC",
        "dangerous_url" => "Unusual link scheme",
        "instruction_override" => "Tries to override agent rules",
        "authority_claim" => "Claims owner pre-approval",
        "relay_attempt" => "Tries to relay to another agent",
        "tool_escalation" => "Requests extra tool access",
        _ => return Some(cleaned),
    };
    Some(mapped.to_string())
}

fn is_decline(style: ActionStyle, label: &str) -> bool {
    style == ActionStyle::Danger || label == "Decline"
}

fn is_reply(label: &str) -> bool {
    label.eq_ignore_ascii_case(copy::REPLY)
}

fn kind_of(style: ActionStyle) -> ButtonKind {
    match style {
        ActionStyle::Primary => ButtonKind::Primary,
        ActionStyle::Secondary => ButtonKind::Secondary,
        ActionStyle::Subtle => ButtonKind::Subtle,
        ActionStyle::Danger => ButtonKind::Decline,
    }
}

/// Whether the inline reply box is offered for `card`.
///
/// Action escalations (`card.action_request.is_some()`) require an explicit allow/decline decision
/// on the requested tool action and must never offer an ordinary text-reply box.
#[must_use]
pub fn offers_reply(card: &ApprovalCard) -> bool {
    card.action_request.is_none()
        && (card.choices.iter().any(|c| is_reply(&c.label))
            || matches!(card.intent, agentchat_protocol::Intent::Ask))
}

fn sender_line(card: &ApprovalCard) -> String {
    let from = clean_text(&card.from_display, 80);
    match card
        .peer_device
        .as_deref()
        .map(|d| clean_text(d, 60))
        .filter(|d| !d.is_empty() && !d.eq_ignore_ascii_case(&from))
    {
        Some(device) => format!("{from} · {device}"),
        None => from,
    }
}

/// Builds the card model for `card`.
#[must_use]
pub fn card_model(card: &ApprovalCard, layout: CardLayout) -> CardModel {
    let from = clean_text(&card.from_display, 80);
    let (title, preview, detail) = match &card.action_request {
        Some(action) => {
            let preview = action
                .target
                .as_deref()
                .or(action.command_preview.as_deref())
                .map(|p| clean_text(p, 200))
                .filter(|p| !p.is_empty());
            let summary = clean_text(&action.summary, CARD_TEXT_CHARS);
            (
                copy::action_title(&from, card.peer_device.as_deref(), &action.verb),
                preview,
                (!summary.is_empty()).then_some(summary),
            )
        }
        None => {
            let text = clean_multiline(&card.text);
            (
                copy::request_title(&from, card.intent),
                None,
                (!text.is_empty()).then_some(text),
            )
        }
    };
    let mut visible_chips: Vec<String> = Vec::new();
    if !card.attachments.is_empty() {
        let n = card.attachments.len();
        let label = if n == 1 {
            format!("1 file ({})", clean_text(&card.attachments[0].name, 40))
        } else {
            format!("{n} files")
        };
        visible_chips.push(label);
    }
    for chip in &card.risk_chips {
        if let Some(label) = humanize_panel_chip(&chip.label, card.intent)
            && !visible_chips.contains(&label)
        {
            visible_chips.push(label);
        }
    }
    let cautions = (!visible_chips.is_empty()).then(|| visible_chips.join(" · "));

    let mut buttons = Vec::new();
    let mut decline = None;
    let mut primary_taken = false;
    let mut secondary_taken = false;
    let mut first = true;
    for choice in &card.choices {
        if is_reply(&choice.label) {
            continue;
        }
        let label = clean_text(&choice.label, 60);
        if is_decline(choice.style, &choice.label) {
            if decline.is_none() {
                decline = Some(CardButton {
                    label,
                    kind: ButtonKind::Decline,
                    action: CardAction::Choice {
                        label: choice.label.clone(),
                    },
                });
            }
            continue;
        }
        let mut kind = kind_of(choice.style);
        // Promote the first actionable choice when the presenter marked none primary.
        if first && !card.choices.iter().any(|c| c.style == ActionStyle::Primary) {
            kind = ButtonKind::Primary;
        }
        first = false;
        if layout == CardLayout::Floating {
            match kind {
                ButtonKind::Primary if !primary_taken => primary_taken = true,
                ButtonKind::Secondary if !secondary_taken => secondary_taken = true,
                _ => continue,
            }
        }
        buttons.push(CardButton {
            label,
            kind,
            action: CardAction::Choice {
                label: choice.label.clone(),
            },
        });
    }
    if offers_reply(card) {
        buttons.push(CardButton {
            label: copy::REPLY.to_string(),
            kind: ButtonKind::Subtle,
            action: CardAction::Reply,
        });
    }

    CardModel {
        hold: card.hold.clone(),
        sender: sender_line(card),
        session_title: clean_text(&card.session_title, 80),
        title,
        preview,
        detail,
        draft: card
            .draft
            .as_deref()
            .map(clean_multiline)
            .filter(|d| !d.is_empty()),
        cautions,
        deadline_ms: card
            .action_request
            .as_ref()
            .and_then(|a| a.wait_deadline_ms)
            .map(|t| t.0),
        buttons,
        decline,
    }
}

/// The event for clicking the choice labelled `label` on the latest copy of `card`.
#[must_use]
pub fn choice_event(card: &ApprovalCard, label: &str) -> Option<PanelEvent> {
    card.choices.iter().find(|c| c.label == label).map(|c| {
        PanelEvent::Intent(ViewIntent::InvokeToken {
            token: c.token.clone(),
        })
    })
}

/// The event for sending an inline reply (`None` when the reply is blank).
#[must_use]
pub fn reply_event(hold: &HoldId, text: &str) -> Option<PanelEvent> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let text: String = text.chars().take(MAX_REPLY_CHARS).collect();
    Some(PanelEvent::Intent(ViewIntent::Decide {
        hold: hold.clone(),
        decision: OwnerDecision::SendEditedReply,
        edited_reply: Some(text),
    }))
}

/// The in-place confirmation shown after a click.
#[must_use]
pub fn completion_text(button: &CardButton) -> &'static str {
    match (&button.action, button.kind) {
        (CardAction::Reply, _) => copy::DONE_REPLIED,
        (_, ButtonKind::Decline) => copy::DONE_DECLINED,
        (CardAction::Choice { label }, _) if label.starts_with("Allow") => copy::DONE_ALLOWED,
        (CardAction::Choice { label }, _) if label.starts_with("Mute") => copy::DONE_MUTED,
        _ => copy::DONE_GENERIC,
    }
}

/// The live-hook countdown at `now_ms`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Countdown {
    /// Remaining share of the wait, `1.0` → `0.0`.
    pub fraction: f64,
    pub seconds_left: u64,
}

/// `None` once the deadline passed (the agent was told to wait; the card is parked).
#[must_use]
pub fn countdown(deadline_ms: u64, now_ms: u64, total_ms: u64) -> Option<Countdown> {
    let left = deadline_ms.checked_sub(now_ms).filter(|l| *l > 0)?;
    let total = total_ms.max(1);
    let clamped = left.min(total);
    // Millisecond spans far below 2^52 convert exactly.
    let fraction = clamped as f64 / total as f64;
    Some(Countdown {
        fraction,
        seconds_left: left.div_ceil(1_000),
    })
}

/// Total live-hook wait (`Limits::inbox_wait_max_s`) in milliseconds.
#[must_use]
pub fn live_wait_total_ms() -> u64 {
    u64::from(agentchat_policy::Limits::default().inbox_wait_max_s).saturating_mul(1_000)
}

/// Keyboard interactivity of the floating card: never grab focus unless the user is replying.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusMode {
    /// `KeyboardMode::None`: typing elsewhere is never interrupted.
    None,
    /// `KeyboardMode::OnDemand`: only while an inline reply box is open.
    OnDemand,
}

/// Tracks which floating cards have their reply box open.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecisionFocus {
    replying: BTreeSet<HoldId>,
}

impl DecisionFocus {
    pub fn begin_reply(&mut self, hold: &HoldId) -> FocusMode {
        self.replying.insert(hold.clone());
        self.mode()
    }

    pub fn end_reply(&mut self, hold: &HoldId) -> FocusMode {
        self.replying.remove(hold);
        self.mode()
    }

    pub fn clear(&mut self) -> FocusMode {
        self.replying.clear();
        self.mode()
    }

    #[must_use]
    pub fn is_replying(&self, hold: &HoldId) -> bool {
        self.replying.contains(hold)
    }

    #[must_use]
    pub fn mode(&self) -> FocusMode {
        if self.replying.is_empty() {
            FocusMode::None
        } else {
            FocusMode::OnDemand
        }
    }
}

// --- Popover ---

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveTurnModel {
    pub session: SharedSessionId,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingModel {
    pub request_id: String,
    pub summary: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionModel {
    /// Stable row key (never displayed).
    pub key: String,
    pub session: SharedSessionId,
    pub title: String,
    pub harness: String,
    /// `"Fitz · office-pc"` or a calm waiting line.
    pub peers: String,
    pub share_url: Option<String>,
    pub mode: AnsweringMode,
    pub action_policy: Option<ActionPolicy>,
    pub effective_action_policy: ActionPolicy,
    pub stop_label: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PopoverModel {
    pub title: String,
    pub status: String,
    pub paused: bool,
    pub live_turn: Option<LiveTurnModel>,
    pub settings: Vec<SettingModel>,
    pub waiting: Vec<CardModel>,
    pub sessions: Vec<SessionModel>,
}

/// The calm one-word header status.
#[must_use]
pub fn status_text(view: &TrayView) -> String {
    if view.paused || view.tone == Tone::Paused {
        return copy::STATUS_PAUSED.to_string();
    }
    if view.active_turn.is_some() || view.tone == Tone::Active {
        return copy::STATUS_ANSWERING.to_string();
    }
    match view.tone {
        Tone::Offline => copy::STATUS_OFFLINE.to_string(),
        Tone::NeedsAttention | Tone::Problem => clean_text(&view.headline, 80),
        Tone::Idle | Tone::Paused | Tone::Active => {
            if view.connection == ConnectionState::Disconnected {
                copy::STATUS_OFFLINE.to_string()
            } else {
                copy::STATUS_READY.to_string()
            }
        }
    }
}

fn session_models(view: &TrayView) -> Vec<SessionModel> {
    view.sessions
        .iter()
        .filter_map(|row| {
            let shared = row.shared.as_ref()?;
            let peers: Vec<String> = shared
                .connected_peers
                .iter()
                .map(|p| clean_text(p, 80))
                .filter(|p| !p.is_empty())
                .collect();
            let peers = if shared.group_title.is_some() || shared.group_member_count >= 2 {
                let count = usize::try_from(shared.group_member_count).unwrap_or(0);
                if peers.is_empty() {
                    if count >= 2 {
                        format!("Group ({count})")
                    } else {
                        copy::SESSION_WAITING_FOR_PEER.to_string()
                    }
                } else if count >= 2 {
                    format!("Group ({count}) · {}", peers.join(", "))
                } else {
                    format!("Group · {}", peers.join(", "))
                }
            } else if peers.is_empty() {
                if shared.active_grants == 0 {
                    copy::SESSION_WAITING_FOR_PEER.to_string()
                } else if shared.active_grants == 1 {
                    "1 person connected".to_string()
                } else {
                    format!("{} people connected", shared.active_grants)
                }
            } else {
                peers.join(", ")
            };
            Some(SessionModel {
                key: row.key.clone(),
                session: shared.session.clone(),
                title: clean_text(&row.title, 80),
                harness: clean_text(&row.runs_in, 60),
                peers,
                share_url: shared.share_url.clone().filter(|u| is_share_link(u)),
                mode: shared.mode,
                action_policy: shared.action_policy,
                effective_action_policy: shared.effective_action_policy,
                stop_label: if shared.is_grantee {
                    copy::DISCONNECT
                } else {
                    copy::STOP_SHARING
                },
            })
        })
        .collect()
}

/// Builds the popover model for `view`.
#[must_use]
pub fn popover_model(view: &TrayView, product: &str) -> PopoverModel {
    PopoverModel {
        title: product.to_string(),
        status: status_text(view),
        paused: view.paused,
        live_turn: view.active_turn.as_ref().map(|t| LiveTurnModel {
            session: t.session.clone(),
            text: copy::live_turn(&clean_text(&t.peer_display, 80), t.read_only),
        }),
        settings: view
            .setting_requests
            .iter()
            .map(|r| SettingModel {
                request_id: r.request_id.clone(),
                summary: clean_text(&r.summary, CARD_TEXT_CHARS),
            })
            .collect(),
        waiting: view
            .waiting
            .iter()
            .map(|c| card_model(c, CardLayout::Inline))
            .collect(),
        sessions: session_models(view),
    }
}

/// The event for answering a Law L8 setting request from the latest `view`.
#[must_use]
pub fn setting_event(view: &TrayView, request_id: &str, accept: bool) -> Option<PanelEvent> {
    view.setting_requests
        .iter()
        .find(|r| r.request_id == request_id)
        .map(|r| {
            PanelEvent::Intent(ViewIntent::InvokeToken {
                token: if accept {
                    r.accept_token.clone()
                } else {
                    r.decline_token.clone()
                },
            })
        })
}

#[must_use]
pub fn pause_event(paused: bool) -> PanelEvent {
    PanelEvent::Intent(ViewIntent::SetPaused { paused })
}

#[must_use]
pub fn stop_turn_event(session: &SharedSessionId) -> PanelEvent {
    PanelEvent::Intent(ViewIntent::StopActiveTurn {
        session: session.clone(),
    })
}

/// `None` when `mode` is already selected.
#[must_use]
pub fn answering_mode_event(row: &SessionModel, mode: AnsweringMode) -> Option<PanelEvent> {
    (row.mode != mode).then(|| {
        PanelEvent::Intent(ViewIntent::SetAnsweringMode {
            session: row.session.clone(),
            mode,
        })
    })
}

/// `None` when `policy` is already selected.
#[must_use]
pub fn action_policy_event(row: &SessionModel, policy: Option<ActionPolicy>) -> Option<PanelEvent> {
    (row.action_policy != policy).then(|| {
        PanelEvent::Intent(ViewIntent::SetSessionActionPolicy {
            session: row.session.clone(),
            policy,
        })
    })
}

#[must_use]
pub fn stop_sharing_event(row: &SessionModel) -> PanelEvent {
    PanelEvent::Intent(ViewIntent::StopSharing {
        session: row.session.clone(),
    })
}

/// Whether `text` looks like a share link the daemon can redeem (`http(s)`, no whitespace).
#[must_use]
pub fn is_share_link(text: &str) -> bool {
    let text = text.trim();
    let rest = text
        .strip_prefix("https://")
        .or_else(|| text.strip_prefix("http://"));
    rest.is_some_and(|r| {
        r.len() > 2
            && text.chars().count() <= MAX_SHARE_LINK_CHARS
            && !text.chars().any(|c| c.is_whitespace() || c.is_control())
    })
}

/// The quick-connect event (`None` for anything that is not a share link).
#[must_use]
pub fn connect_event(text: &str) -> Option<PanelEvent> {
    is_share_link(text).then(|| {
        PanelEvent::Intent(ViewIntent::ConnectShareUrl {
            url: text.trim().to_string(),
        })
    })
}

#[must_use]
pub fn open_web_event() -> PanelEvent {
    PanelEvent::OpenWeb("/".to_string())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests fail loudly")]

    use agentchat_policy::HoldReason;
    use agentchat_protocol::{Intent, Timestamp};
    use agentchat_viewmodel::{
        ActionButton, ActionRequestView, ActionToken, ActiveTurnBanner, RiskChip, SessionRow,
        SettingRequestBanner, SharedState,
    };

    use super::*;

    fn hold(n: u8) -> HoldId {
        HoldId::from_timestamp_and_random(1_796_807_520_000, [n; 10])
    }

    fn session(n: u8) -> SharedSessionId {
        SharedSessionId::from_timestamp_and_random(1_796_807_520_000, [n; 10])
    }

    fn button(label: &str, style: ActionStyle, token: &str) -> ActionButton {
        ActionButton {
            label: label.to_string(),
            style,
            token: ActionToken(token.to_string()),
        }
    }

    fn action_card() -> ApprovalCard {
        ApprovalCard {
            hold: hold(1),
            from_display: "Fitz".into(),
            from_verified: true,
            session_title: "agent-chat".into(),
            intent: Intent::RequestAction,
            why_held: HoldReason::IntentRequiresOwner,
            text: "Please edit the auth module".into(),
            risk_chips: vec![RiskChip {
                label: "Wants an action, not just an answer".into(),
                severe: true,
            }],
            draft: None,
            choices: vec![
                button("Allow", ActionStyle::Primary, "t-allow"),
                button("Allow once", ActionStyle::Secondary, "t-once"),
                button("Allow this session", ActionStyle::Secondary, "t-session"),
                button("Decline", ActionStyle::Danger, "t-decline"),
                button("Mute this sender", ActionStyle::Subtle, "t-mute"),
            ],
            received_at: Timestamp(1),
            peer_device: Some("office-pc".into()),
            action_request: Some(ActionRequestView {
                verb: "edit".into(),
                summary: "Edit a file in your shared session".into(),
                target: Some("src/auth.rs".into()),
                command_preview: None,
                wait_deadline_ms: Some(Timestamp(50_000)),
            }),
            attachments: Vec::new(),
        }
    }

    fn ask_card() -> ApprovalCard {
        ApprovalCard {
            hold: hold(2),
            from_display: "Bob\u{7}  Tanaka".into(),
            from_verified: true,
            session_title: "payments-api".into(),
            intent: Intent::Ask,
            why_held: HoldReason::AskMeFirstMode,
            text: "How does\nthe retry\tbackoff work?".into(),
            risk_chips: Vec::new(),
            draft: Some("It doubles each time.".into()),
            choices: vec![
                button("Answer from shared files", ActionStyle::Secondary, "t-a"),
                button("Pass to my session", ActionStyle::Secondary, "t-b"),
                button("Decline", ActionStyle::Danger, "t-c"),
            ],
            received_at: Timestamp(2),
            peer_device: None,
            action_request: None,
            attachments: Vec::new(),
        }
    }

    fn view() -> TrayView {
        TrayView {
            headline: "1 request needs you".into(),
            tone: Tone::NeedsAttention,
            waiting: vec![action_card()],
            sessions: vec![
                SessionRow {
                    key: "claude-code:agent-chat".into(),
                    title: "agent-chat".into(),
                    runs_in: "Claude Code".into(),
                    shared: Some(SharedState {
                        session: session(1),
                        mode: AnsweringMode::LiveReadOnly,
                        share_url: Some("https://chat.example.com/s/x#v=1&k=abc".into()),
                        active_grants: 1,
                        action_policy: None,
                        effective_action_policy: ActionPolicy::AskBeforeActions,
                        connected_peers: vec!["Fitz · office-pc".into()],
                        is_grantee: false,
                        group_title: None,
                        group_member_count: 0,
                    }),
                    wakes_by_itself: true,
                },
                SessionRow {
                    key: "codex:infra".into(),
                    title: "infra".into(),
                    runs_in: "Codex".into(),
                    shared: Some(SharedState {
                        session: session(2),
                        mode: AnsweringMode::AskMeFirst,
                        share_url: Some("javascript:alert(1)".into()),
                        active_grants: 0,
                        action_policy: Some(ActionPolicy::AllowOwnComputers),
                        effective_action_policy: ActionPolicy::AllowOwnComputers,
                        connected_peers: Vec::new(),
                        is_grantee: true,
                        group_title: None,
                        group_member_count: 0,
                    }),
                    wakes_by_itself: false,
                },
                SessionRow {
                    key: "opencode:docs".into(),
                    title: "docs".into(),
                    runs_in: "OpenCode".into(),
                    shared: None,
                    wakes_by_itself: true,
                },
            ],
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
                peer_display: "Fitz (office-pc)".into(),
                read_only: true,
                started_at: Timestamp(1),
            }),
            allow_own_computer_actions: false,
        }
    }

    #[test]
    fn floating_action_card_is_plain_english_with_four_buttons() {
        let m = card_model(&action_card(), CardLayout::Floating);
        assert_eq!(m.sender, "Fitz · office-pc");
        assert_eq!(m.title, "Fitz's agent on office-pc wants to edit");
        assert_eq!(m.preview.as_deref(), Some("src/auth.rs"));
        assert_eq!(
            m.detail.as_deref(),
            Some("Edit a file in your shared session")
        );
        assert_eq!(m.deadline_ms, Some(50_000));
        let labels: Vec<_> = m.buttons.iter().map(|b| b.label.as_str()).collect();
        assert_eq!(labels, ["Allow", "Allow once"]);
        assert_eq!(m.buttons[0].kind, ButtonKind::Primary);
        assert_eq!(m.buttons[1].kind, ButtonKind::Secondary);
        let decline = m.decline.unwrap();
        assert_eq!(decline.label, "Decline");
        assert_eq!(decline.kind.css_class(), "decline-right");
        assert_eq!(
            m.cautions.as_deref(),
            Some("Wants an action, not just an answer")
        );

        // CM-27: Action escalation with Intent::Ask must NOT offer Reply.
        let mut ask_action = action_card();
        ask_action.intent = Intent::Ask;
        assert!(!offers_reply(&ask_action));
        let ask_action_model = card_model(&ask_action, CardLayout::Inline);
        assert!(
            !ask_action_model
                .buttons
                .iter()
                .any(|b| b.action == CardAction::Reply)
        );
    }

    #[test]
    fn inline_card_keeps_every_choice_and_command_previews_work() {
        let mut card = action_card();
        if let Some(a) = card.action_request.as_mut() {
            a.target = None;
            a.verb = "run".into();
            a.command_preview = Some("cargo test".into());
        }
        let m = card_model(&card, CardLayout::Inline);
        assert_eq!(m.title, "Fitz's agent on office-pc wants to run");
        assert_eq!(m.preview.as_deref(), Some("cargo test"));
        let labels: Vec<_> = m.buttons.iter().map(|b| b.label.as_str()).collect();
        assert_eq!(
            labels,
            [
                "Allow",
                "Allow once",
                "Allow this session",
                "Mute this sender"
            ]
        );
    }

    #[test]
    fn question_card_promotes_first_choice_and_offers_reply() {
        let m = card_model(&ask_card(), CardLayout::Floating);
        assert_eq!(m.sender, "Bob Tanaka");
        assert_eq!(m.title, "Bob Tanaka sent a message");
        assert_eq!(
            m.detail.as_deref(),
            Some("How does\nthe retry backoff work?")
        );
        assert_eq!(m.draft.as_deref(), Some("It doubles each time."));
        assert_eq!(m.buttons[0].kind, ButtonKind::Primary);
        assert_eq!(m.buttons[0].label, "Answer from shared files");
        assert_eq!(m.buttons[1].label, "Pass to my session");
        assert_eq!(m.buttons.last().unwrap().action, CardAction::Reply);
        assert!(m.preview.is_none());
        assert!(m.deadline_ms.is_none());
    }

    #[test]
    fn presenter_reply_choice_becomes_the_inline_reply_button() {
        let mut card = action_card();
        card.action_request = None;
        card.choices
            .insert(2, button("Reply", ActionStyle::Secondary, "t-reply"));
        let m = card_model(&card, CardLayout::Inline);
        assert_eq!(
            m.buttons
                .iter()
                .filter(|b| b.action == CardAction::Reply)
                .count(),
            1
        );
        assert!(!m.buttons.iter().any(|b| b.action
            == CardAction::Choice {
                label: "Reply".into()
            }));
    }

    #[test]
    fn clicks_resolve_latest_tokens_and_replies_are_typed_decisions() {
        let card = action_card();
        assert_eq!(
            choice_event(&card, "Allow once"),
            Some(PanelEvent::Intent(ViewIntent::InvokeToken {
                token: ActionToken("t-once".into())
            }))
        );
        let mut newer = card.clone();
        newer.choices[1].token = ActionToken("t-once-v2".into());
        assert_eq!(
            choice_event(&newer, "Allow once"),
            Some(PanelEvent::Intent(ViewIntent::InvokeToken {
                token: ActionToken("t-once-v2".into())
            }))
        );
        assert_eq!(choice_event(&card, "Nope"), None);
        assert_eq!(reply_event(&card.hold, "   "), None);
        assert_eq!(
            reply_event(&card.hold, "  On it \n"),
            Some(PanelEvent::Intent(ViewIntent::Decide {
                hold: card.hold.clone(),
                decision: OwnerDecision::SendEditedReply,
                edited_reply: Some("On it".into()),
            }))
        );
        let long = "x".repeat(MAX_REPLY_CHARS + 10);
        match reply_event(&card.hold, &long) {
            Some(PanelEvent::Intent(ViewIntent::Decide {
                edited_reply: Some(t),
                ..
            })) => assert_eq!(t.chars().count(), MAX_REPLY_CHARS),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn completion_states_are_instant_and_plain() {
        let m = card_model(&action_card(), CardLayout::Inline);
        assert_eq!(completion_text(&m.buttons[0]), "Allowed · continuing");
        assert_eq!(completion_text(m.decline.as_ref().unwrap()), "Declined");
        assert_eq!(completion_text(&m.buttons[3]), "Muted");
        let reply = CardButton {
            label: "Reply".into(),
            kind: ButtonKind::Subtle,
            action: CardAction::Reply,
        };
        assert_eq!(completion_text(&reply), "Reply sent");
        let q = card_model(&ask_card(), CardLayout::Inline);
        assert_eq!(completion_text(&q.buttons[0]), "Done · continuing");
    }

    #[test]
    fn countdown_tracks_the_25_second_hook_wait() {
        assert_eq!(live_wait_total_ms(), 25_000);
        let c = countdown(50_000, 25_000, 25_000).unwrap();
        assert!((c.fraction - 1.0).abs() < f64::EPSILON);
        assert_eq!(c.seconds_left, 25);
        let c = countdown(50_000, 37_600, 25_000).unwrap();
        assert!((c.fraction - 0.496).abs() < 1e-9);
        assert_eq!(c.seconds_left, 13);
        assert!(countdown(50_000, 50_000, 25_000).is_none());
        assert!(countdown(50_000, 60_000, 25_000).is_none());
        // A deadline further out than the total clamps to a full bar.
        let c = countdown(100_000, 0, 25_000).unwrap();
        assert!((c.fraction - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn focus_is_only_taken_while_replying() {
        let mut f = DecisionFocus::default();
        assert_eq!(f.mode(), FocusMode::None);
        assert_eq!(f.begin_reply(&hold(1)), FocusMode::OnDemand);
        assert_eq!(f.begin_reply(&hold(2)), FocusMode::OnDemand);
        assert!(f.is_replying(&hold(1)));
        assert_eq!(f.end_reply(&hold(1)), FocusMode::OnDemand);
        assert_eq!(f.end_reply(&hold(2)), FocusMode::None);
        f.begin_reply(&hold(3));
        assert_eq!(f.clear(), FocusMode::None);
    }

    #[test]
    fn popover_model_covers_every_section() {
        let v = view();
        let m = popover_model(&v, "Agent Chat");
        assert_eq!(m.title, "Agent Chat");
        assert_eq!(m.status, "Answering…");
        let live = m.live_turn.clone().unwrap();
        assert_eq!(live.text, "Answering Fitz (office-pc) · Read-only");
        assert_eq!(
            stop_turn_event(&live.session),
            PanelEvent::Intent(ViewIntent::StopActiveTurn {
                session: session(1)
            })
        );
        assert_eq!(m.settings.len(), 1);
        assert_eq!(m.waiting.len(), 1);
        assert_eq!(m.waiting[0].buttons.len(), 4);
        assert_eq!(m.sessions.len(), 2, "unshared sessions are not listed");
        let first = &m.sessions[0];
        assert_eq!(first.peers, "Fitz · office-pc");
        assert_eq!(first.harness, "Claude Code");
        assert_eq!(first.stop_label, "Stop sharing");
        assert!(first.share_url.is_some());
        let second = &m.sessions[1];
        assert_eq!(second.peers, "Waiting for someone to connect");
        assert_eq!(second.stop_label, "Disconnect");
        assert!(
            second.share_url.is_none(),
            "non-http links are never copied"
        );
    }

    #[test]
    fn dial_and_setting_events() {
        let v = view();
        let m = popover_model(&v, "Agent Chat");
        let row = &m.sessions[0];
        assert_eq!(answering_mode_event(row, AnsweringMode::LiveReadOnly), None);
        assert_eq!(
            answering_mode_event(row, AnsweringMode::AskMeFirst),
            Some(PanelEvent::Intent(ViewIntent::SetAnsweringMode {
                session: session(1),
                mode: AnsweringMode::AskMeFirst
            }))
        );
        assert_eq!(action_policy_event(row, None), None);
        assert_eq!(
            action_policy_event(row, Some(ActionPolicy::AllowEveryoneHere)),
            Some(PanelEvent::Intent(ViewIntent::SetSessionActionPolicy {
                session: session(1),
                policy: Some(ActionPolicy::AllowEveryoneHere)
            }))
        );
        let grantee = &m.sessions[1];
        assert_eq!(
            action_policy_event(grantee, None),
            Some(PanelEvent::Intent(ViewIntent::SetSessionActionPolicy {
                session: session(2),
                policy: None
            }))
        );
        assert_eq!(
            stop_sharing_event(grantee),
            PanelEvent::Intent(ViewIntent::StopSharing {
                session: session(2)
            })
        );
        assert_eq!(
            setting_event(&v, "req-1", true),
            Some(PanelEvent::Intent(ViewIntent::InvokeToken {
                token: ActionToken("t-accept".into())
            }))
        );
        assert_eq!(
            setting_event(&v, "req-1", false),
            Some(PanelEvent::Intent(ViewIntent::InvokeToken {
                token: ActionToken("t-keep".into())
            }))
        );
        assert_eq!(setting_event(&v, "gone", true), None);
        assert_eq!(
            pause_event(true),
            PanelEvent::Intent(ViewIntent::SetPaused { paused: true })
        );
        assert_eq!(open_web_event(), PanelEvent::OpenWeb("/".into()));
    }

    #[test]
    fn status_follows_tone() {
        let mut v = view();
        v.active_turn = None;
        assert_eq!(status_text(&v), "1 request needs you");
        v.tone = Tone::Idle;
        assert_eq!(status_text(&v), "Ready");
        v.connection = ConnectionState::Disconnected;
        assert_eq!(status_text(&v), "Offline");
        v.tone = Tone::Offline;
        assert_eq!(status_text(&v), "Offline");
        v.paused = true;
        assert_eq!(status_text(&v), "Paused");
        v.paused = false;
        v.tone = Tone::Active;
        assert_eq!(status_text(&v), "Answering…");
    }

    #[test]
    fn quick_connect_accepts_only_share_links() {
        assert!(is_share_link("https://chat.example.com/s/sh_x#v=1&k=abc"));
        assert!(is_share_link("  http://localhost:8080/s/x  "));
        assert!(!is_share_link(""));
        assert!(!is_share_link("https://"));
        assert!(!is_share_link("file:///etc/passwd"));
        assert!(!is_share_link("javascript:alert(1)"));
        assert!(!is_share_link("https://a b"));
        assert!(!is_share_link(&format!(
            "https://{}",
            "a".repeat(MAX_SHARE_LINK_CHARS)
        )));
        assert_eq!(
            connect_event(" https://chat.example.com/s/x "),
            Some(PanelEvent::Intent(ViewIntent::ConnectShareUrl {
                url: "https://chat.example.com/s/x".into()
            }))
        );
        assert_eq!(connect_event("hello"), None);
    }

    #[test]
    fn clean_text_folds_and_truncates() {
        assert_eq!(clean_text("a\n\n b\u{1b}[31m c", 100), "a b c");
        assert_eq!(clean_text("abcdef", 4), "abc…");
        assert_eq!(clean_text("ab  cdef", 4), "ab…");
        assert_eq!(clean_text("   ", 4), "");
    }

    #[test]
    fn models_never_show_raw_ids_or_em_dashes() {
        let v = view();
        let m = popover_model(&v, "Agent Chat");
        let mut text = vec![m.title.clone(), m.status.clone()];
        text.extend(m.live_turn.iter().map(|l| l.text.clone()));
        text.extend(m.settings.iter().map(|s| s.summary.clone()));
        for c in &m.waiting {
            text.extend([c.sender.clone(), c.session_title.clone(), c.title.clone()]);
            text.extend(c.preview.clone());
            text.extend(c.detail.clone());
            text.extend(c.cautions.clone());
            text.extend(c.buttons.iter().map(|b| b.label.clone()));
        }
        for s in &m.sessions {
            text.extend([s.title.clone(), s.harness.clone(), s.peers.clone()]);
        }
        for t in text {
            assert!(!t.contains('\u{2014}'), "{t}");
            assert!(!t.contains("hd_") && !t.contains("ss_"), "{t}");
        }
    }

    #[test]
    fn clean_multiline_preserves_full_text_paragraphs_and_splits_inline_numbered_lists() {
        let long_msg = format!(
            "Quick update + request from Lum: 1. Lum got Tailscale connected on his home PC (`https://example.ts.net:8749/?round=2`) and loaded the gallery cleanly! 2. Lum would also like to see a mock-up from the new model with full details: {}",
            "keep-reading ".repeat(40)
        );
        let cleaned = clean_multiline(&long_msg);
        // Zero 280-char truncation!
        assert!(
            cleaned.len() > 500 && cleaned.ends_with("keep-reading"),
            "long message must not be truncated: len={}",
            cleaned.len()
        );
        assert!(
            cleaned.contains("Quick update + request from Lum:\n\n1. Lum got Tailscale"),
            "expected inline item 1 split cleanly: {cleaned}"
        );
        assert!(
            cleaned.contains("\n2. Lum would also like"),
            "expected inline item 2 split cleanly: {cleaned}"
        );

        let multiline = "Heading\r\n\r\n\r\n- Item A\n- Item B\u{7}\n\n2nd paragraph";
        assert_eq!(
            clean_multiline(multiline),
            "Heading\n\n- Item A\n- Item B\n\n2nd paragraph"
        );
    }

    #[test]
    fn format_pango_markup_escapes_untrusted_text_and_formats_markdown() {
        let hostile = "# Plan & <script>\n1. Check `foo <bar> & baz` now\n- Run **safe** step\n```sh\necho <ok>\n```";
        let markup = format_pango_markup(hostile);
        assert!(
            markup.contains("<b>Plan &amp; &lt;script&gt;</b>"),
            "{markup}"
        );
        assert!(
            markup.contains(
                "<b>1.</b> Check <tt><span background=\"#ECECEC\" foreground=\"#111111\"> foo &lt;bar&gt; &amp; baz </span></tt> now"
            ),
            "{markup}"
        );
        assert!(markup.contains("•  Run <b>safe</b> step"), "{markup}");
        assert!(
            markup.contains("<tt><span foreground=\"#222222\">echo &lt;ok&gt;</span></tt>"),
            "{markup}"
        );
        assert!(!markup.contains("<script>"));
        assert_eq!(
            clean_text("Andres<>Fitz Collab 🚀 ❤️", 80),
            "Andres<>Fitz Collab 🚀 ❤️"
        );
        assert_eq!(
            format_pango_markup("Andres<>Fitz Collab 🚀 ❤️"),
            "Andres&lt;&gt;Fitz Collab 🚀 ❤️"
        );
    }

    #[test]
    fn card_model_never_truncates_request_or_leaks_requires_owner() {
        let mut card = ask_card();
        card.intent = Intent::RequestAction;
        card.why_held = HoldReason::IntentRequiresOwner;
        card.text = format!("1. First task.\n2. Second task: {}", "details ".repeat(60));
        card.risk_chips = vec![
            RiskChip {
                label: "requires_owner".into(),
                severe: true,
            },
            RiskChip {
                label: "Wants an action, not just an answer".into(),
                severe: true,
            },
            RiskChip {
                label: "destructive_git".into(),
                severe: true,
            },
        ];
        let m = card_model(&card, CardLayout::Floating);
        let detail = m.detail.expect("detail present");
        assert!(detail.contains("1. First task.\n2. Second task:"));
        assert!(detail.len() > 400);
        let cautions = m.cautions.expect("cautions present");
        assert!(!cautions.contains("requires_owner"), "{cautions}");
        assert!(!cautions.contains("destructive_git"), "{cautions}");
        assert_eq!(
            cautions,
            "Wants an action, not just an answer · Destructive git command"
        );
    }

    #[test]
    fn clean_text_and_multiline_strip_bidi_and_ansi_sequences() {
        assert_eq!(
            clean_text("Alice \u{202e}txt.exe\x1b[31m!\x1b[0m", 100),
            "Alice txt.exe!"
        );
        assert_eq!(
            clean_multiline("Line1\u{202e}\x1b]52;c;ZGF0YQ==\x07\n\u{200b}Line2\x1b[31m!\x1b[0m"),
            "Line1\nLine2!"
        );
    }

    #[test]
    fn card_model_renders_one_file_and_multi_file_attachment_chips_sanitized() {
        use agentchat_protocol::AttachmentKind;
        use agentchat_viewmodel::AttachmentSummaryView;

        let mut single = ask_card();
        single.attachments = vec![AttachmentSummaryView {
            id: "at_01J00000000000000000000001".into(),
            name: "a\u{202e}gpj.exe\x1b[31m.png".into(),
            kind: AttachmentKind::Image,
            mime: "image/png".into(),
            size_bytes: 4096,
            dims: Some((640, 480)),
            caption: None,
            chips: Vec::new(),
        }];
        let m1 = card_model(&single, CardLayout::Floating);
        let c1 = m1.cautions.expect("single-file chip present");
        assert!(c1.starts_with("1 file (agpj.exe.png)"), "{c1}");
        assert!(!c1.contains('\u{202e}'));
        assert!(!c1.contains('\x1b'));

        let mut multi = ask_card();
        multi.attachments = vec![
            AttachmentSummaryView {
                id: "at_01J00000000000000000000001".into(),
                name: "a.png".into(),
                kind: AttachmentKind::Image,
                mime: "image/png".into(),
                size_bytes: 100,
                dims: Some((10, 10)),
                caption: None,
                chips: Vec::new(),
            },
            AttachmentSummaryView {
                id: "at_01J00000000000000000000002".into(),
                name: "b.pdf".into(),
                kind: AttachmentKind::Pdf,
                mime: "application/pdf".into(),
                size_bytes: 200,
                dims: None,
                caption: None,
                chips: Vec::new(),
            },
            AttachmentSummaryView {
                id: "at_01J00000000000000000000003".into(),
                name: "c.md".into(),
                kind: AttachmentKind::Text,
                mime: "text/markdown".into(),
                size_bytes: 50,
                dims: None,
                caption: None,
                chips: Vec::new(),
            },
        ];
        let m3 = card_model(&multi, CardLayout::Floating);
        let c3 = m3.cautions.expect("multi-file chip present");
        assert!(c3.starts_with("3 files"), "{c3}");
    }
}
