//! `FloatingDecisionWindow`: the 480 px card that appears top-right only when a request genuinely
//! needs the owner (`Layer::Overlay`).
//!
//! Zero focus stealing: the surface uses `KeyboardMode::None`, so typing in a terminal or editor
//! is never interrupted. Only opening the inline Reply box switches to `KeyboardMode::OnDemand`;
//! sending, cancelling, Escape, or hiding switches back. While a live hook waits, a 25 s bar
//! counts down; when it runs out the card parks in the popover (the request keeps waiting there).
//! Clicking a choice shows the in-place confirmation, then the card leaves after 1.2 s.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::Duration;

use agentchat_protocol::HoldId;
use agentchat_viewmodel::ApprovalCard;
use gtk4::prelude::*;
use gtk4::{Orientation, gdk, glib};

use super::copy;
use super::model::{
    self, ButtonKind, CardLayout, CardModel, DECISION_WIDTH, DecisionFocus, FocusMode,
    MAX_FLOATING_CARDS,
};
use super::ui::{PanelUi, Surface};
use super::widgets::{self, CardState, CountdownWidgets};

/// Countdown refresh interval.
const TICK: Duration = Duration::from_millis(250);

#[derive(Clone, Debug, PartialEq)]
struct RenderKey {
    cards: Vec<CardModel>,
    completed: Vec<Option<&'static str>>,
    errors: Vec<Option<String>>,
    replying: DecisionFocus,
    overflow: usize,
    suppressed: bool,
}

pub struct DecisionWindow {
    window: gtk4::Window,
    stack: gtk4::Box,
    layer_shell: bool,
    shown: RefCell<Vec<HoldId>>,
    cards: RefCell<BTreeMap<HoldId, ApprovalCard>>,
    focus: RefCell<DecisionFocus>,
    countdowns: RefCell<Vec<CountdownWidgets>>,
    ticker: RefCell<Option<glib::SourceId>>,
    last: RefCell<Option<RenderKey>>,
}

impl std::fmt::Debug for DecisionWindow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecisionWindow")
            .field("layer_shell", &self.layer_shell)
            .finish_non_exhaustive()
    }
}

impl DecisionWindow {
    pub fn new(product: &str, layer_shell: bool) -> Self {
        let window = widgets::panel_window(
            product,
            "agentchat-decision",
            DECISION_WIDTH,
            FocusMode::None,
            layer_shell,
        );
        let stack = gtk4::Box::new(Orientation::Vertical, 0);
        stack.add_css_class("panel-surface");
        stack.add_css_class("decision-stack");
        stack.set_size_request(DECISION_WIDTH, -1);
        window.set_child(Some(&stack));

        let keys = gtk4::EventControllerKey::new();
        keys.connect_key_pressed(|_, key, _, _| {
            if key == gdk::Key::Escape {
                super::ui::with(|u| u.decision.escape(u));
                glib::Propagation::Stop
            } else {
                glib::Propagation::Proceed
            }
        });
        window.add_controller(keys);

        Self {
            window,
            stack,
            layer_shell,
            shown: RefCell::new(Vec::new()),
            cards: RefCell::new(BTreeMap::new()),
            focus: RefCell::new(DecisionFocus::default()),
            countdowns: RefCell::new(Vec::new()),
            ticker: RefCell::new(None),
            last: RefCell::new(None),
        }
    }

    #[must_use]
    pub fn is_visible(&self) -> bool {
        self.window.is_visible()
    }

    /// The latest copy of a floating request.
    #[must_use]
    pub fn card(&self, hold: &HoldId) -> Option<ApprovalCard> {
        self.cards.borrow().get(hold).cloned()
    }

    /// Holds currently floating, oldest first.
    #[must_use]
    pub fn shown(&self) -> Vec<HoldId> {
        self.shown.borrow().clone()
    }

    pub fn show(&self, ui: &Rc<PanelUi>, card: ApprovalCard) {
        let hold = card.hold.clone();
        self.cards.borrow_mut().insert(hold.clone(), card);
        {
            let mut shown = self.shown.borrow_mut();
            if !shown.contains(&hold) {
                shown.push(hold);
            }
        }
        self.refresh(ui);
    }

    /// The shell saw the request resolved; a card mid-confirmation finishes its transition first.
    pub fn hide(&self, ui: &Rc<PanelUi>, hold: &HoldId) {
        if ui.completed(hold).is_some() {
            return;
        }
        self.park(ui, hold);
    }

    /// Stops floating `hold` without resolving it.
    pub fn park(&self, ui: &Rc<PanelUi>, hold: &HoldId) {
        self.shown.borrow_mut().retain(|h| h != hold);
        self.cards.borrow_mut().remove(hold);
        self.focus.borrow_mut().end_reply(hold);
        self.refresh(ui);
    }

    pub fn clear(&self, ui: &Rc<PanelUi>) {
        self.shown.borrow_mut().clear();
        self.cards.borrow_mut().clear();
        self.focus.borrow_mut().clear();
        self.refresh(ui);
    }

    fn escape(&self, ui: &Rc<PanelUi>) {
        let replying: Vec<HoldId> = self
            .shown
            .borrow()
            .iter()
            .filter(|h| self.focus.borrow().is_replying(h))
            .cloned()
            .collect();
        if replying.is_empty() {
            for hold in self.shown() {
                self.park(ui, &hold);
            }
        } else {
            for hold in replying {
                self.end_reply(ui, &hold);
            }
        }
    }

    pub fn begin_reply(&self, ui: &Rc<PanelUi>, hold: &HoldId) {
        self.focus.borrow_mut().begin_reply(hold);
        self.refresh(ui);
    }

    pub fn end_reply(&self, ui: &Rc<PanelUi>, hold: &HoldId) {
        self.focus.borrow_mut().end_reply(hold);
        self.refresh(ui);
    }

    fn sync_cards(&self, ui: &Rc<PanelUi>) {
        let Some(view) = ui.view() else {
            return;
        };
        let mut cards = self.cards.borrow_mut();
        let mut gone = Vec::new();
        for hold in self.shown.borrow().iter() {
            match view.waiting.iter().find(|c| &c.hold == hold) {
                Some(fresh) => {
                    cards.insert(hold.clone(), fresh.clone());
                }
                None if ui.completed(hold).is_none() => gone.push(hold.clone()),
                None => {}
            }
        }
        drop(cards);
        for hold in gone {
            self.shown.borrow_mut().retain(|h| h != &hold);
            self.cards.borrow_mut().remove(&hold);
            self.focus.borrow_mut().end_reply(&hold);
        }
    }

    /// Re-syncs tokens from the latest view and rebuilds only when what is shown changed.
    pub fn refresh(&self, ui: &Rc<PanelUi>) {
        self.sync_cards(ui);
        let now = widgets::now_ms();
        let total = model::live_wait_total_ms();
        // Expired hook waits park into the popover.
        let expired: Vec<HoldId> = self
            .shown
            .borrow()
            .iter()
            .filter(|h| ui.completed(h).is_none())
            .filter(|h| {
                self.cards
                    .borrow()
                    .get(*h)
                    .and_then(|c| c.action_request.as_ref())
                    .and_then(|a| a.wait_deadline_ms)
                    .is_some_and(|d| model::countdown(d.0, now, total).is_none())
            })
            .cloned()
            .collect();
        for hold in expired {
            self.shown.borrow_mut().retain(|h| h != &hold);
            self.cards.borrow_mut().remove(&hold);
            self.focus.borrow_mut().end_reply(&hold);
        }

        let shown = self.shown();
        let visible: Vec<&HoldId> = shown.iter().take(MAX_FLOATING_CARDS).collect();
        let cards = self.cards.borrow();
        let models: Vec<CardModel> = visible
            .iter()
            .filter_map(|h| cards.get(*h))
            .map(|c| model::card_model(c, CardLayout::Floating))
            .collect();
        drop(cards);
        let key = RenderKey {
            completed: models.iter().map(|m| ui.completed(&m.hold)).collect(),
            errors: models.iter().map(|m| ui.action_error(&m.hold)).collect(),
            cards: models,
            replying: self.focus.borrow().clone(),
            overflow: shown.len().saturating_sub(MAX_FLOATING_CARDS),
            suppressed: ui.popover.is_visible(),
        };
        if self.last.borrow().as_ref() != Some(&key) {
            self.rebuild(ui, &key, now, total);
            *self.last.borrow_mut() = Some(key);
        }
    }

    fn rebuild(&self, ui: &Rc<PanelUi>, key: &RenderKey, now: u64, total: u64) {
        widgets::clear(&self.stack);
        self.countdowns.borrow_mut().clear();
        let mode = self.focus.borrow().mode();
        widgets::set_focus_mode(&self.window, mode, self.layer_shell);

        // The popover already lists every request inline; never stack both surfaces.
        if key.cards.is_empty() || key.suppressed {
            self.window.set_visible(false);
            self.stop_ticker();
            return;
        }
        let mut focus_entry = None;
        for ((card, done), err) in key.cards.iter().zip(&key.completed).zip(&key.errors) {
            let state = CardState {
                completed: *done,
                error: err.clone(),
                replying: key.replying.is_replying(&card.hold),
                draft: ui.draft(&card.hold),
                countdown: card
                    .deadline_ms
                    .and_then(|d| model::countdown(d, now, total)),
                show_later: true,
            };
            let (widget, countdown, entry) = widgets::card(card, &state, Surface::Floating);
            self.stack.append(&widget);
            if let Some(c) = countdown {
                self.countdowns.borrow_mut().push(c);
            }
            if focus_entry.is_none() {
                focus_entry = entry;
            }
        }
        if key.overflow > 0 {
            let more = widgets::button(&copy::more_in_panel(key.overflow), ButtonKind::Subtle);
            more.add_css_class("link");
            more.set_margin_bottom(8);
            more.connect_clicked(|_| super::ui::with(|u| u.popover.show(u)));
            self.stack.append(&more);
        }
        if !self.window.is_visible() {
            self.window.present();
        }
        if let Some(entry) = focus_entry {
            entry.grab_focus();
            entry.set_position(-1);
        }
        if self.countdowns.borrow().is_empty() {
            self.stop_ticker();
        } else {
            self.start_ticker();
        }
    }

    fn start_ticker(&self) {
        if self.ticker.borrow().is_some() {
            return;
        }
        let id = glib::timeout_add_local(TICK, || {
            let mut keep = glib::ControlFlow::Break;
            super::ui::with(|u| {
                if u.decision.tick(u) {
                    keep = glib::ControlFlow::Continue;
                }
            });
            keep
        });
        *self.ticker.borrow_mut() = Some(id);
    }

    fn stop_ticker(&self) {
        if let Some(id) = self.ticker.borrow_mut().take() {
            id.remove();
        }
    }

    /// Advances the countdown bars; returns whether this ticker keeps running. When it returns
    /// `false` it has already forgotten its own source id (the source then ends by itself).
    fn tick(&self, ui: &Rc<PanelUi>) -> bool {
        let now = widgets::now_ms();
        let total = model::live_wait_total_ms();
        let mut expired = false;
        for c in self.countdowns.borrow().iter() {
            match model::countdown(c.deadline_ms, now, total) {
                Some(left) => {
                    c.bar.set_fraction(left.fraction);
                    c.caption
                        .set_text(&copy::waiting_caption(left.seconds_left));
                }
                None => expired = true,
            }
        }
        if expired {
            // Rebuilding parks the expired cards; a new ticker starts only if others remain.
            self.ticker.borrow_mut().take();
            self.refresh(ui);
            return false;
        }
        if self.countdowns.borrow().is_empty() {
            self.ticker.borrow_mut().take();
            return false;
        }
        true
    }
}
