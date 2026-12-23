//! GTK-thread controller: owns the popover and the floating decision window, applies
//! `PanelCommand`s, and turns clicks into `PanelEvent`s. Lives in a thread-local on the dedicated
//! `agentchat-gtk` thread; nothing here is `Send`.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use agentchat_platform_api::{PanelCommand, PanelEvent};
use agentchat_protocol::HoldId;
use agentchat_viewmodel::{ApprovalCard, TrayView};
use tokio::sync::mpsc;

use super::decision::DecisionWindow;
use super::model::{
    self, COMPLETION_HIDE_MS, CardAction, CardButton, choice_event, completion_text, reply_event,
};
use super::popover::TrayPopover;
use super::widgets;

/// Where a click happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Surface {
    Popover,
    Floating,
}

/// The shell's event channel, swappable across `start`/`stop`.
pub type EventSlot = Arc<Mutex<Option<mpsc::Sender<PanelEvent>>>>;

/// Sends panel events to the shell without ever blocking the GTK thread.
#[derive(Clone, Debug)]
pub struct Emitter {
    slot: EventSlot,
}

impl Emitter {
    #[must_use]
    pub fn new(slot: EventSlot) -> Self {
        Self { slot }
    }

    pub fn emit(&self, event: PanelEvent) -> bool {
        let sender = self.slot.lock().ok().and_then(|g| g.clone());
        match sender {
            Some(tx) => match tx.try_send(event) {
                Ok(()) => true,
                Err(_) => {
                    tracing::warn!("panel event dropped (shell busy or gone)");
                    false
                }
            },
            None => {
                tracing::debug!("panel event ignored while stopped");
                false
            }
        }
    }
}

pub struct PanelUi {
    emitter: Emitter,
    product: String,
    layer_shell: bool,
    view: RefCell<Option<TrayView>>,
    completed: RefCell<BTreeMap<HoldId, &'static str>>,
    drafts: RefCell<BTreeMap<HoldId, String>>,
    pending_reply: RefCell<BTreeMap<HoldId, Surface>>,
    action_errors: RefCell<BTreeMap<HoldId, String>>,
    setting_errors: RefCell<BTreeMap<String, String>>,
    panel_error: RefCell<Option<String>>,
    render_nonce: Cell<u64>,
    pub(crate) popover: TrayPopover,
    pub(crate) decision: DecisionWindow,
}

impl std::fmt::Debug for PanelUi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PanelUi")
            .field("layer_shell", &self.layer_shell)
            .finish_non_exhaustive()
    }
}

thread_local! {
    static UI: RefCell<Option<Rc<PanelUi>>> = const { RefCell::new(None) };
}

/// Builds the surfaces and installs the controller on the current (GTK) thread.
pub fn install(emitter: Emitter, product: &str, layer_shell: bool) -> Rc<PanelUi> {
    let ui = Rc::new(PanelUi {
        emitter,
        product: product.to_string(),
        layer_shell,
        view: RefCell::new(None),
        completed: RefCell::new(BTreeMap::new()),
        drafts: RefCell::new(BTreeMap::new()),
        pending_reply: RefCell::new(BTreeMap::new()),
        action_errors: RefCell::new(BTreeMap::new()),
        setting_errors: RefCell::new(BTreeMap::new()),
        panel_error: RefCell::new(None),
        render_nonce: Cell::new(0),
        popover: TrayPopover::new(product, layer_shell),
        decision: DecisionWindow::new(product, layer_shell),
    });
    UI.with(|slot| *slot.borrow_mut() = Some(Rc::clone(&ui)));
    ui
}

/// Runs `f` with the installed controller (no-op before `install`).
pub fn with(f: impl FnOnce(&Rc<PanelUi>)) {
    let ui = UI.with(|slot| slot.borrow().clone());
    if let Some(ui) = ui {
        f(&ui);
    }
}

/// Applies one command on the GTK thread.
pub fn dispatch(cmd: PanelCommand) {
    with(|ui| ui.handle(cmd));
}

impl PanelUi {
    pub fn handle(self: &Rc<Self>, cmd: PanelCommand) {
        match cmd {
            PanelCommand::UpdateTray(view) => self.update(view),
            PanelCommand::TogglePopover => self.popover.toggle(self),
            PanelCommand::ShowPopover => self.popover.show(self),
            PanelCommand::HidePopover => self.popover.hide(self, false),
            PanelCommand::ShowDecision(card) => self.decision.show(self, card),
            PanelCommand::HideDecision(hold) => self.decision.hide(self, &hold),
            PanelCommand::ActionFailed { hold, message } => self.action_failed(&hold, message),
            PanelCommand::DispatchFailed {
                setting_request_id,
                message,
            } => self.dispatch_failed(setting_request_id, message),
        }
    }

    fn update(self: &Rc<Self>, view: TrayView) {
        {
            let live: std::collections::BTreeSet<&HoldId> =
                view.waiting.iter().map(|c| &c.hold).collect();
            self.drafts.borrow_mut().retain(|h, _| live.contains(h));
            self.pending_reply
                .borrow_mut()
                .retain(|h, _| live.contains(h));
            self.action_errors
                .borrow_mut()
                .retain(|h, _| live.contains(h));
            let live_settings: std::collections::BTreeSet<&str> = view
                .setting_requests
                .iter()
                .map(|r| r.request_id.as_str())
                .collect();
            let mut vanished_setting_error = None;
            self.setting_errors.borrow_mut().retain(|id, msg| {
                if live_settings.contains(id.as_str()) {
                    true
                } else {
                    vanished_setting_error = Some(msg.clone());
                    false
                }
            });
            if let Some(msg) = vanished_setting_error {
                let mut panel_error = self.panel_error.borrow_mut();
                if panel_error.is_none() {
                    *panel_error = Some(msg);
                }
            }
        }
        *self.view.borrow_mut() = Some(view);
        self.popover.render(self);
        self.decision.refresh(self);
    }

    fn dispatch_failed(self: &Rc<Self>, setting_request_id: Option<String>, message: String) {
        self.popover.clear_connect_note();
        self.bump_render_nonce();
        let setting_present = setting_request_id.as_deref().is_some_and(|id| {
            self.view
                .borrow()
                .as_ref()
                .is_some_and(|v| v.setting_requests.iter().any(|r| r.request_id == id))
        });
        if let Some(id) = setting_request_id
            && setting_present
        {
            *self.panel_error.borrow_mut() = None;
            self.setting_errors.borrow_mut().insert(id, message);
        } else {
            *self.panel_error.borrow_mut() = Some(message);
        }
        if !self.popover.is_visible() {
            self.popover.show(self);
        } else {
            self.popover.render(self);
        }
    }

    fn action_failed(self: &Rc<Self>, hold: &HoldId, message: String) {
        self.completed.borrow_mut().remove(hold);
        self.bump_render_nonce();
        let hold_present = self.latest_card(hold).is_some();
        if hold_present {
            self.action_errors
                .borrow_mut()
                .insert(hold.clone(), message);
        } else {
            *self.panel_error.borrow_mut() = Some(message);
        }
        let surface = self.pending_reply.borrow_mut().remove(hold);
        if let Some(surface) = surface {
            match surface {
                Surface::Popover => {
                    self.popover.begin_reply(self, hold);
                    if !self.popover.is_visible() {
                        self.popover.show(self);
                    }
                }
                Surface::Floating => {
                    if let Some(card) = self.latest_card(hold)
                        && !self.decision.shown().contains(hold)
                    {
                        self.decision.show(self, card);
                    }
                    self.decision.begin_reply(self, hold);
                }
            }
        } else {
            let shown_in_decision =
                hold_present && self.decision.is_visible() && self.decision.shown().contains(hold);
            if !self.popover.is_visible() && !shown_in_decision {
                self.popover.show(self);
            } else {
                self.popover.render(self);
            }
            self.decision.refresh(self);
        }
    }

    /// Hides everything (the shell stopped).
    pub fn stop(self: &Rc<Self>) {
        self.popover.hide(self, false);
        self.decision.clear(self);
    }

    #[must_use]
    pub fn product(&self) -> &str {
        &self.product
    }

    #[must_use]
    pub fn layer_shell(&self) -> bool {
        self.layer_shell
    }

    #[must_use]
    pub fn view(&self) -> Option<TrayView> {
        self.view.borrow().clone()
    }

    /// The freshest copy of a held request (tokens rotate every revision).
    #[must_use]
    pub fn latest_card(&self, hold: &HoldId) -> Option<ApprovalCard> {
        self.view
            .borrow()
            .as_ref()
            .and_then(|v| v.waiting.iter().find(|c| &c.hold == hold).cloned())
            .or_else(|| self.decision.card(hold))
    }

    #[must_use]
    pub fn completed(&self, hold: &HoldId) -> Option<&'static str> {
        self.completed.borrow().get(hold).copied()
    }

    #[must_use]
    pub fn action_error(&self, hold: &HoldId) -> Option<String> {
        self.action_errors.borrow().get(hold).cloned()
    }

    #[must_use]
    pub fn setting_error(&self, request_id: &str) -> Option<String> {
        self.setting_errors.borrow().get(request_id).cloned()
    }

    #[must_use]
    pub fn panel_error(&self) -> Option<String> {
        self.panel_error.borrow().clone()
    }

    #[must_use]
    pub fn render_nonce(&self) -> u64 {
        self.render_nonce.get()
    }

    fn bump_render_nonce(&self) {
        self.render_nonce
            .set(self.render_nonce.get().wrapping_add(1));
    }

    pub fn clear_setting_error(self: &Rc<Self>, request_id: &str) {
        if self
            .setting_errors
            .borrow_mut()
            .remove(request_id)
            .is_some()
        {
            self.popover.render(self);
        }
    }

    pub fn clear_panel_error(self: &Rc<Self>) {
        if self.panel_error.borrow_mut().take().is_some() {
            self.popover.render(self);
        }
    }

    pub fn clear_transient_errors(&self) {
        *self.panel_error.borrow_mut() = None;
    }

    #[must_use]
    pub fn draft(&self, hold: &HoldId) -> String {
        self.drafts.borrow().get(hold).cloned().unwrap_or_default()
    }

    pub fn save_draft(&self, hold: &HoldId, text: String) {
        self.action_errors.borrow_mut().remove(hold);
        self.drafts.borrow_mut().insert(hold.clone(), text);
    }

    pub fn emit(&self, event: PanelEvent) {
        let _ = self.emitter.emit(event);
    }

    pub fn try_emit(&self, event: PanelEvent) -> bool {
        self.emitter.emit(event)
    }

    pub fn card_clicked(self: &Rc<Self>, surface: Surface, hold: &HoldId, button: &CardButton) {
        match &button.action {
            CardAction::Reply => match surface {
                Surface::Popover => self.popover.begin_reply(self, hold),
                Surface::Floating => self.decision.begin_reply(self, hold),
            },
            CardAction::Choice { label } => {
                let Some(event) = self
                    .latest_card(hold)
                    .and_then(|card| choice_event(&card, label))
                else {
                    tracing::debug!("choice no longer offered; ignoring click");
                    return;
                };
                if self.try_emit(event) {
                    self.action_errors.borrow_mut().remove(hold);
                    self.pending_reply.borrow_mut().remove(hold);
                    self.complete(hold, completion_text(button));
                }
            }
        }
    }

    pub fn send_reply(self: &Rc<Self>, surface: Surface, hold: &HoldId, text: &str) {
        let Some(event) = reply_event(hold, text) else {
            return;
        };
        // Keep the draft intact until the daemon confirms via UpdateTray (removing `hold`) so
        // an offline or failed IPC dispatch can restore the editable reply box with zero data loss.
        self.save_draft(hold, text.to_string());
        if !self.try_emit(event) {
            return;
        }
        self.pending_reply
            .borrow_mut()
            .insert(hold.clone(), surface);
        self.end_reply(surface, hold);
        self.complete(
            hold,
            completion_text(&CardButton {
                label: String::new(),
                kind: model::ButtonKind::Subtle,
                action: CardAction::Reply,
            }),
        );
    }

    pub fn cancel_reply(self: &Rc<Self>, surface: Surface, hold: &HoldId) {
        self.end_reply(surface, hold);
    }

    fn end_reply(self: &Rc<Self>, surface: Surface, hold: &HoldId) {
        match surface {
            Surface::Popover => self.popover.end_reply(self, hold),
            Surface::Floating => self.decision.end_reply(self, hold),
        }
    }

    /// Hides one floating card; the request keeps waiting in the popover.
    pub fn park_floating(self: &Rc<Self>, hold: &HoldId) {
        self.decision.park(self, hold);
    }

    /// Shows the in-place confirmation on both surfaces, then lets the card go.
    fn complete(self: &Rc<Self>, hold: &HoldId, text: &'static str) {
        self.completed.borrow_mut().insert(hold.clone(), text);
        self.popover.render(self);
        self.decision.refresh(self);
        let hold = hold.clone();
        widgets::after_ms(COMPLETION_HIDE_MS, move || {
            with(|ui| {
                // Only park if `complete` is still active; an `ActionFailed` cancels it.
                if ui.completed.borrow_mut().remove(&hold).is_some() {
                    ui.decision.park(ui, &hold);
                    ui.popover.render(ui);
                }
            });
        });
    }

    /// Whether the popover is on screen.
    #[must_use]
    pub fn popover_visible(&self) -> bool {
        self.popover.is_visible()
    }

    /// Whether the floating decision card is on screen.
    #[must_use]
    pub fn decision_visible(&self) -> bool {
        self.decision.is_visible()
    }

    /// Requests currently floating, oldest first.
    #[must_use]
    pub fn floating(&self) -> Vec<HoldId> {
        self.decision.shown()
    }

    /// Re-renders the floating card stack after the popover opened or closed.
    pub fn popover_visibility_changed(self: &Rc<Self>) {
        self.decision.refresh(self);
    }
}
