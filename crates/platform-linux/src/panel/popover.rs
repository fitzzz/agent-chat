//! `TrayPopoverWindow`: the 360 px panel a left click on the tray icon toggles, anchored top-right
//! directly below the bar (`Layer::Overlay`, `KeyboardMode::OnDemand`). Clicking the tray icon,
//! the close button, or pressing Escape closes it; it never grabs exclusive screen input and never
//! auto-hides on pointer hover under Hyprland `follow_mouse`.
//!
//! Sections: header with the sharing switch, the live-turn strip, Law L8 setting confirmations,
//! requests that need you (full inline cards), shared sessions with the two dials, quick
//! connect, and the footer. The body is rebuilt only when what it shows changes; tokens are
//! resolved at click time, so snapshot churn never disturbs an open popover.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use agentchat_platform_api::PanelEvent;
use agentchat_protocol::HoldId;
use gtk4::prelude::*;
use gtk4::{Align, Orientation, PolicyType, gdk, glib};

use super::copy;
use super::model::{self, ButtonKind, FocusMode, POPOVER_WIDTH, PopoverModel, SessionModel};
use super::ui::{PanelUi, Surface};
use super::widgets::{self, CardState};

/// A focus-out hide this recent (µs) swallows the tray click that caused it.
const TOGGLE_DEBOUNCE_US: i64 = 350_000;
/// Tallest scrolling body before it scrolls.
const MAX_BODY_HEIGHT: i32 = 560;

#[derive(Clone, Debug, PartialEq)]
struct RenderKey {
    model: PopoverModel,
    expanded: BTreeSet<String>,
    replying: BTreeSet<HoldId>,
    completed: BTreeMap<HoldId, &'static str>,
    errors: BTreeMap<HoldId, String>,
    setting_errors: BTreeMap<String, String>,
    panel_error: Option<String>,
    render_nonce: u64,
    copied: Option<String>,
}

pub struct TrayPopover {
    window: gtk4::Window,
    body: gtk4::Box,
    connect_note: gtk4::Label,
    expanded: RefCell<BTreeSet<String>>,
    replying: RefCell<BTreeSet<HoldId>>,
    copied: RefCell<Option<String>>,
    last: RefCell<Option<RenderKey>>,
    had_focus: Cell<bool>,
    auto_hidden_at: Cell<i64>,
}

impl std::fmt::Debug for TrayPopover {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrayPopover").finish_non_exhaustive()
    }
}

impl TrayPopover {
    pub fn new(product: &str, layer_shell: bool) -> Self {
        let window = widgets::panel_window(
            product,
            "agentchat-popover",
            POPOVER_WIDTH,
            FocusMode::OnDemand,
            layer_shell,
        );

        let surface = gtk4::Box::new(Orientation::Vertical, 0);
        surface.add_css_class("panel-surface");
        surface.set_size_request(POPOVER_WIDTH, -1);

        let body = gtk4::Box::new(Orientation::Vertical, 0);
        body.add_css_class("panel-body");
        let scroller = gtk4::ScrolledWindow::new();
        scroller.set_policy(PolicyType::Never, PolicyType::Automatic);
        scroller.set_propagate_natural_height(true);
        scroller.set_max_content_height(MAX_BODY_HEIGHT);
        scroller.set_child(Some(&body));
        surface.append(&scroller);

        // Quick connect (persistent so a half-pasted link survives snapshots).
        let connect = gtk4::Box::new(Orientation::Vertical, 4);
        connect.add_css_class("quick-connect");
        let row = gtk4::Box::new(Orientation::Horizontal, 6);
        let connect_entry = gtk4::Entry::new();
        connect_entry.set_placeholder_text(Some(copy::QUICK_CONNECT_PLACEHOLDER));
        connect_entry.set_hexpand(true);
        connect_entry.set_max_length(i32::try_from(model::MAX_SHARE_LINK_CHARS).unwrap_or(2_048));
        let connect_button = widgets::button(copy::QUICK_CONNECT_BUTTON, ButtonKind::Primary);
        connect_button.set_sensitive(false);
        let connect_note = widgets::single_line("", "muted");
        connect_note.set_visible(false);
        {
            let button = connect_button.clone();
            let note = connect_note.clone();
            connect_entry.connect_changed(move |e| {
                button.set_sensitive(model::is_share_link(&e.text()));
                note.set_visible(false);
            });
        }
        let submit = {
            let entry = connect_entry.clone();
            let note = connect_note.clone();
            move || {
                let text = entry.text().to_string();
                if let Some(event) = model::connect_event(&text) {
                    super::ui::with(|u| u.emit(event));
                    entry.set_text("");
                    note.set_text(copy::QUICK_CONNECT_SENT);
                    note.set_visible(true);
                }
            }
        };
        {
            let submit = submit.clone();
            connect_button.connect_clicked(move |_| submit());
        }
        connect_entry.connect_activate(move |_| submit());
        row.append(&connect_entry);
        row.append(&connect_button);
        connect.append(&row);
        connect.append(&connect_note);
        surface.append(&connect);

        // Footer.
        let footer = gtk4::Box::new(Orientation::Horizontal, 6);
        footer.add_css_class("panel-footer");
        let web = widgets::button(copy::OPEN_WEB_PORTAL, ButtonKind::Secondary);
        web.set_hexpand(true);
        web.set_halign(Align::Start);
        web.connect_clicked(|_| {
            super::ui::with(|u| {
                u.emit(model::open_web_event());
                u.popover.hide(u, false);
            });
        });
        let quit = widgets::button(copy::QUIT, ButtonKind::Subtle);
        quit.add_css_class("link");
        quit.connect_clicked(|_| super::ui::with(|u| u.emit(PanelEvent::QuitRequested)));
        footer.append(&web);
        footer.append(&quit);
        surface.append(&footer);

        window.set_child(Some(&surface));

        let keys = gtk4::EventControllerKey::new();
        keys.connect_key_pressed(|_, key, _, _| {
            if key == gdk::Key::Escape {
                super::ui::with(|u| u.popover.hide(u, true));
                glib::Propagation::Stop
            } else {
                glib::Propagation::Proceed
            }
        });
        window.add_controller(keys);
        if !layer_shell {
            window.connect_is_active_notify(|w| {
                let active = w.is_active();
                super::ui::with(|u| u.popover.focus_changed(u, active));
            });
        }

        Self {
            window,
            body,
            connect_note,
            expanded: RefCell::new(BTreeSet::new()),
            replying: RefCell::new(BTreeSet::new()),
            copied: RefCell::new(None),
            last: RefCell::new(None),
            had_focus: Cell::new(false),
            auto_hidden_at: Cell::new(0),
        }
    }

    #[must_use]
    pub fn is_visible(&self) -> bool {
        self.window.is_visible()
    }

    pub fn toggle(&self, ui: &Rc<PanelUi>) {
        if self.is_visible() {
            self.hide(ui, true);
        } else if glib::monotonic_time() - self.auto_hidden_at.get() > TOGGLE_DEBOUNCE_US {
            self.show(ui);
        }
    }

    pub fn show(&self, ui: &Rc<PanelUi>) {
        self.render(ui);
        if !self.is_visible() {
            self.had_focus.set(false);
            self.connect_note.set_visible(false);
            self.window.present();
            gtk4::prelude::GtkWindowExt::set_focus(&self.window, None::<&gtk4::Widget>);
            ui.popover_visibility_changed();
        }
    }

    /// Hides the popover; `notify` tells the shell it was dismissed.
    pub fn hide(&self, ui: &Rc<PanelUi>, notify: bool) {
        if !self.is_visible() {
            return;
        }
        self.window.set_visible(false);
        self.replying.borrow_mut().clear();
        *self.copied.borrow_mut() = None;
        ui.clear_transient_errors();
        if notify {
            ui.emit(PanelEvent::PopoverClosed);
        }
        ui.popover_visibility_changed();
    }

    pub fn clear_connect_note(&self) {
        self.connect_note.set_visible(false);
    }

    fn focus_changed(&self, ui: &Rc<PanelUi>, active: bool) {
        if active {
            self.had_focus.set(true);
        } else if self.had_focus.get() && self.is_visible() {
            // Clicking anywhere else dismisses, like a native popover.
            self.auto_hidden_at.set(glib::monotonic_time());
            self.hide(ui, true);
        }
    }

    pub fn begin_reply(&self, ui: &Rc<PanelUi>, hold: &HoldId) {
        self.replying.borrow_mut().insert(hold.clone());
        self.render(ui);
    }

    pub fn end_reply(&self, ui: &Rc<PanelUi>, hold: &HoldId) {
        self.replying.borrow_mut().remove(hold);
        self.render(ui);
    }

    fn toggle_expanded(&self, ui: &Rc<PanelUi>, key: &str) {
        {
            let mut expanded = self.expanded.borrow_mut();
            if !expanded.remove(key) {
                expanded.insert(key.to_string());
            }
        }
        self.render(ui);
    }

    fn copied(&self, ui: &Rc<PanelUi>, key: &str, url: &str) {
        if let Some(display) = gdk::Display::default() {
            display.clipboard().set_text(url);
        }
        ui.emit(PanelEvent::CopyText(url.to_string()));
        *self.copied.borrow_mut() = Some(key.to_string());
        self.render(ui);
        let key = key.to_string();
        widgets::after_ms(model::COMPLETION_HIDE_MS, move || {
            super::ui::with(|u| {
                let still = u.popover.copied.borrow().as_deref() == Some(key.as_str());
                if still {
                    *u.popover.copied.borrow_mut() = None;
                    u.popover.render(u);
                }
            });
        });
    }

    /// Rebuilds the body when what it shows changed.
    pub fn render(&self, ui: &Rc<PanelUi>) {
        let Some(view) = ui.view() else {
            return;
        };
        let model = model::popover_model(&view, ui.product());
        {
            let live: BTreeSet<&HoldId> = view.waiting.iter().map(|c| &c.hold).collect();
            self.replying.borrow_mut().retain(|h| live.contains(h));
            let keys: BTreeSet<&String> = model.sessions.iter().map(|s| &s.key).collect();
            self.expanded.borrow_mut().retain(|k| keys.contains(k));
        }
        let completed = model
            .waiting
            .iter()
            .filter_map(|c| ui.completed(&c.hold).map(|t| (c.hold.clone(), t)))
            .collect();
        let errors = model
            .waiting
            .iter()
            .filter_map(|c| ui.action_error(&c.hold).map(|e| (c.hold.clone(), e)))
            .collect();
        let setting_errors = model
            .settings
            .iter()
            .filter_map(|s| {
                ui.setting_error(&s.request_id)
                    .map(|e| (s.request_id.clone(), e))
            })
            .collect();
        let key = RenderKey {
            model,
            expanded: self.expanded.borrow().clone(),
            replying: self.replying.borrow().clone(),
            completed,
            errors,
            setting_errors,
            panel_error: ui.panel_error(),
            render_nonce: ui.render_nonce(),
            copied: self.copied.borrow().clone(),
        };
        if self.last.borrow().as_ref() == Some(&key) {
            return;
        }
        widgets::clear(&self.body);
        let focus = self.build(ui, &key);
        *self.last.borrow_mut() = Some(key);
        if let Some(entry) = focus {
            entry.grab_focus();
            entry.set_position(-1);
        }
    }

    fn build(&self, ui: &Rc<PanelUi>, key: &RenderKey) -> Option<gtk4::Entry> {
        let model = &key.model;
        self.body.append(&header(model));

        if let Some(live) = &model.live_turn {
            let strip = gtk4::Box::new(Orientation::Horizontal, 8);
            strip.add_css_class("live-strip");
            strip.append(&widgets::single_line(&live.text, "live-text"));
            let stop = widgets::button(copy::STOP_TURN, ButtonKind::Subtle);
            let session = live.session.clone();
            stop.connect_clicked(move |_| {
                super::ui::with(|u| u.emit(model::stop_turn_event(&session)));
            });
            strip.append(&stop);
            self.body.append(&strip);
        }

        if let Some(err) = &key.panel_error {
            self.body.append(&panel_error_banner(err));
        }

        let mut focus = None;
        if !model.settings.is_empty() || !model.waiting.is_empty() {
            self.body.append(&widgets::single_line(
                copy::SECTION_NEEDS_YOU,
                "section-title",
            ));
        }
        for setting in &model.settings {
            self.body.append(&setting_card(
                setting,
                key.setting_errors
                    .get(&setting.request_id)
                    .map(String::as_str),
            ));
        }
        for card in &model.waiting {
            let replying = key.replying.contains(&card.hold);
            let state = CardState {
                completed: key.completed.get(&card.hold).copied(),
                error: key.errors.get(&card.hold).cloned(),
                replying,
                draft: ui.draft(&card.hold),
                countdown: None,
                show_later: false,
            };
            let (widget, _, entry) = widgets::card(card, &state, Surface::Popover);
            self.body.append(&widget);
            if replying && focus.is_none() {
                focus = entry;
            }
        }

        self.body.append(&widgets::single_line(
            copy::SECTION_SESSIONS,
            "section-title",
        ));
        if model.sessions.is_empty() {
            let empty = widgets::label(copy::SESSIONS_EMPTY, "muted");
            empty.set_margin_start(16);
            empty.set_margin_end(16);
            empty.set_margin_bottom(8);
            self.body.append(&empty);
        }
        for row in &model.sessions {
            self.body.append(&session_row(
                row,
                key.expanded.contains(&row.key),
                key.copied.as_deref() == Some(row.key.as_str()),
            ));
        }
        focus
    }
}

fn header(model: &PopoverModel) -> gtk4::Box {
    let header = gtk4::Box::new(Orientation::Horizontal, 8);
    header.add_css_class("panel-header");
    let titles = gtk4::Box::new(Orientation::Vertical, 2);
    titles.set_hexpand(true);
    titles.append(&widgets::single_line(&model.title, "panel-title"));
    titles.append(&widgets::single_line(&model.status, "panel-status"));
    header.append(&titles);
    let switch_box = gtk4::Box::new(Orientation::Horizontal, 6);
    switch_box.set_valign(Align::Center);
    switch_box.append(&widgets::single_line(copy::PAUSE_SWITCH, "muted"));
    let switch = gtk4::Switch::new();
    switch.set_active(!model.paused);
    switch.set_can_focus(false);
    switch.set_valign(Align::Center);
    // Connected after the initial state so building never dispatches.
    switch.connect_state_set(|_, sharing| {
        super::ui::with(|u| u.emit(model::pause_event(!sharing)));
        glib::Propagation::Proceed
    });
    switch_box.append(&switch);
    header.append(&switch_box);
    let close = widgets::button("×", ButtonKind::Subtle);
    close.add_css_class("panel-close");
    close.set_tooltip_text(Some("Close"));
    close.set_valign(Align::Center);
    close.connect_clicked(|_| super::ui::with(|u| u.popover.hide(u, true)));
    header.append(&close);
    header
}

fn panel_error_banner(message: &str) -> gtk4::Box {
    let banner = gtk4::Box::new(Orientation::Vertical, 6);
    banner.add_css_class("panel-error");
    let text = widgets::label(message, "panel-error-text");
    text.set_selectable(true);
    banner.append(&text);
    let dismiss = widgets::button(copy::DISMISS, ButtonKind::Subtle);
    dismiss.add_css_class("link");
    dismiss.set_halign(Align::End);
    dismiss.connect_clicked(|_| super::ui::with(|u| u.clear_panel_error()));
    banner.append(&dismiss);
    banner
}

fn setting_card(setting: &model::SettingModel, error: Option<&str>) -> gtk4::Box {
    let card = gtk4::Box::new(Orientation::Vertical, 8);
    card.add_css_class("card");
    card.append(&widgets::label(&setting.summary, "card-title"));
    if let Some(err) = error {
        let notice = widgets::label(err, "card-error");
        notice.set_selectable(true);
        card.append(&notice);
    }
    let row = gtk4::Box::new(Orientation::Horizontal, 6);
    let accept = widgets::button(copy::SETTING_ACCEPT, ButtonKind::Primary);
    let keep = widgets::button(copy::SETTING_DECLINE, ButtonKind::Secondary);
    for (button, accept_it) in [(&accept, true), (&keep, false)] {
        let id = setting.request_id.clone();
        button.connect_clicked(move |_| {
            super::ui::with(|u| {
                u.clear_setting_error(&id);
                if let Some(event) = u
                    .view()
                    .and_then(|v| model::setting_event(&v, &id, accept_it))
                {
                    u.emit(event);
                }
            });
        });
        row.append(button);
    }
    card.append(&row);
    card
}

fn session_row(row: &SessionModel, expanded: bool, copied: bool) -> gtk4::Box {
    let root = gtk4::Box::new(Orientation::Vertical, 2);
    root.add_css_class("session-row");

    let top = gtk4::Box::new(Orientation::Horizontal, 6);
    top.append(&widgets::single_line(&row.title, "session-title"));
    if let Some(url) = &row.share_url {
        let label = if copied {
            copy::COPIED
        } else {
            copy::COPY_LINK
        };
        let copy_button = widgets::button(label, ButtonKind::Subtle);
        let key = row.key.clone();
        let url = url.clone();
        copy_button.connect_clicked(move |_| {
            super::ui::with(|u| u.popover.copied(u, &key, &url));
        });
        top.append(&copy_button);
    }
    let details_label = if expanded {
        copy::SESSION_DETAILS_HIDE
    } else {
        copy::SESSION_DETAILS_SHOW
    };
    let details = widgets::button(details_label, ButtonKind::Secondary);
    {
        let key = row.key.clone();
        details.connect_clicked(move |_| {
            super::ui::with(|u| u.popover.toggle_expanded(u, &key));
        });
    }
    top.append(&details);
    root.append(&top);
    root.append(&widgets::single_line(
        &format!("{} · {}", row.harness, row.peers),
        "muted",
    ));

    if expanded {
        root.append(&questions_dial(row));
        root.append(&actions_dial(row));
        let stop = widgets::button(row.stop_label, ButtonKind::Decline);
        stop.set_halign(Align::End);
        stop.set_margin_top(8);
        let event = model::stop_sharing_event(row);
        stop.connect_clicked(move |_| super::ui::with(|u| u.emit(event.clone())));
        root.append(&stop);
    }
    root
}

fn questions_dial(row: &SessionModel) -> gtk4::Box {
    let dial = gtk4::Box::new(Orientation::Vertical, 4);
    dial.add_css_class("dial");
    dial.append(&widgets::single_line(copy::DIAL_QUESTIONS, "dial-title"));
    let mut group: Option<gtk4::CheckButton> = None;
    for mode in copy::QUESTION_OPTIONS {
        let option = gtk4::CheckButton::with_label(copy::question_label(mode));
        option.set_can_focus(false);
        if let Some(first) = &group {
            option.set_group(Some(first));
        } else {
            group = Some(option.clone());
        }
        option.set_active(row.mode == mode);
        let event = model::answering_mode_event(row, mode);
        option.connect_toggled(move |b| {
            if b.is_active()
                && let Some(event) = event.clone()
            {
                super::ui::with(|u| u.emit(event));
            }
        });
        dial.append(&option);
    }
    dial
}

fn actions_dial(row: &SessionModel) -> gtk4::Box {
    let dial = gtk4::Box::new(Orientation::Vertical, 4);
    dial.add_css_class("dial");
    dial.append(&widgets::single_line(copy::DIAL_ACTIONS, "dial-title"));
    let mut group: Option<gtk4::CheckButton> = None;
    for policy in copy::ACTION_OPTIONS {
        let text = match policy {
            None => format!(
                "{} ({})",
                copy::action_label(None),
                copy::action_label(Some(row.effective_action_policy))
            ),
            Some(_) => copy::action_label(policy).to_string(),
        };
        let option = gtk4::CheckButton::with_label(&text);
        option.set_can_focus(false);
        if let Some(first) = &group {
            option.set_group(Some(first));
        } else {
            group = Some(option.clone());
        }
        option.set_active(row.action_policy == policy);
        let event = model::action_policy_event(row, policy);
        option.connect_toggled(move |b| {
            if b.is_active()
                && let Some(event) = event.clone()
            {
                super::ui::with(|u| u.emit(event));
            }
        });
        dial.append(&option);
    }
    dial
}
