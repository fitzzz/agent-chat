//! GTK widget builders shared by the popover and the floating decision card. They only map the
//! pure models in [`super::model`] onto widgets; every click is routed to [`super::ui`].

use gtk4::prelude::*;
use gtk4::{Align, Orientation, glib, pango};
use gtk4_layer_shell::{Edge, KeyboardMode, Layer, LayerShell as _};

use super::copy;
use super::model::{
    ButtonKind, CardButton, CardModel, Countdown, FocusMode, MARGIN_RIGHT, MARGIN_TOP,
};
use super::ui::{self, Surface};

/// CSS class on every panel window (scopes `style.css`).
pub const WINDOW_CLASS: &str = "agentchat-panel";

/// An undecorated panel window, anchored top-right on the overlay layer when the compositor
/// supports `wlr-layer-shell` and a plain floating window otherwise.
pub fn panel_window(
    title: &str,
    namespace: &str,
    width: i32,
    keyboard: FocusMode,
    layer_shell: bool,
) -> gtk4::Window {
    let window = gtk4::Window::new();
    window.add_css_class(WINDOW_CLASS);
    window.set_title(Some(title));
    window.set_decorated(false);
    window.set_resizable(false);
    window.set_default_size(width, -1);
    if layer_shell {
        window.init_layer_shell();
        window.set_layer(Layer::Overlay);
        window.set_namespace(Some(namespace));
        window.set_anchor(Edge::Top, true);
        window.set_anchor(Edge::Right, true);
        window.set_margin(Edge::Top, MARGIN_TOP);
        window.set_margin(Edge::Right, MARGIN_RIGHT);
        window.set_exclusive_zone(0);
    }
    set_focus_mode(&window, keyboard, layer_shell);
    window
}

/// Full-monitor transparent click-catcher overlay for the tray popover on `wlr-layer-shell`
/// (starts below the top bar's reserved zone so clicking the tray icon still toggles, while
/// clicking anywhere outside the card dismisses without Hyprland `follow_mouse` stealing focus on
/// hover). Falls back to a plain floating window when layer-shell is unavailable.
pub fn popover_window(title: &str, namespace: &str, width: i32, layer_shell: bool) -> gtk4::Window {
    let window = gtk4::Window::new();
    window.add_css_class(WINDOW_CLASS);
    window.set_title(Some(title));
    window.set_decorated(false);
    window.set_resizable(false);
    if layer_shell {
        window.init_layer_shell();
        window.set_layer(Layer::Overlay);
        window.set_namespace(Some(namespace));
        for edge in [Edge::Top, Edge::Bottom, Edge::Left, Edge::Right] {
            window.set_anchor(edge, true);
            window.set_margin(edge, 0);
        }
        window.set_exclusive_zone(0);
        window.set_keyboard_mode(KeyboardMode::None);
    } else {
        window.set_default_size(width, -1);
    }
    window
}

/// Switches a layer-shell popover between `KeyboardMode::Exclusive` (while visible, so Escape and
/// text entry work regardless of compositor `follow_mouse`) and `KeyboardMode::None` (while
/// hidden).
pub fn set_popover_keyboard(window: &gtk4::Window, visible: bool, layer_shell: bool) {
    if layer_shell {
        window.set_keyboard_mode(if visible {
            KeyboardMode::Exclusive
        } else {
            KeyboardMode::None
        });
    }
}

/// Applies the keyboard interactivity for a panel window.
pub fn set_focus_mode(window: &gtk4::Window, mode: FocusMode, layer_shell: bool) {
    if layer_shell {
        window.set_keyboard_mode(match mode {
            FocusMode::None => KeyboardMode::None,
            FocusMode::OnDemand => KeyboardMode::OnDemand,
        });
    }
}

pub fn clear(container: &gtk4::Box) {
    while let Some(child) = container.first_child() {
        container.remove(&child);
    }
}

pub fn label(text: &str, class: &str) -> gtk4::Label {
    let l = gtk4::Label::new(Some(text));
    l.set_xalign(0.0);
    l.set_halign(Align::Fill);
    l.set_wrap(true);
    l.set_wrap_mode(pango::WrapMode::WordChar);
    l.add_css_class(class);
    l
}

pub fn single_line(text: &str, class: &str) -> gtk4::Label {
    let l = gtk4::Label::new(Some(text));
    l.set_xalign(0.0);
    l.set_hexpand(true);
    l.set_ellipsize(pango::EllipsizeMode::End);
    l.add_css_class(class);
    l
}

pub fn button(text: &str, kind: ButtonKind) -> gtk4::Button {
    let b = gtk4::Button::with_label(text);
    b.add_css_class(kind.css_class());
    b.set_can_focus(false);
    b
}

/// Transient per-card UI state.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CardState {
    pub completed: Option<&'static str>,
    pub replying: bool,
    pub draft: String,
    pub countdown: Option<Countdown>,
    pub show_later: bool,
}

/// Countdown widgets of one card, refreshed by the decision window's ticker.
#[derive(Clone, Debug)]
pub struct CountdownWidgets {
    pub deadline_ms: u64,
    pub bar: gtk4::ProgressBar,
    pub caption: gtk4::Label,
}

/// Builds one request card. Returns the card and, while a hook waits, its countdown widgets.
pub fn card(
    model: &CardModel,
    state: &CardState,
    surface: Surface,
) -> (gtk4::Box, Option<CountdownWidgets>, Option<gtk4::Entry>) {
    let root = gtk4::Box::new(Orientation::Vertical, 6);
    root.add_css_class("card");

    let top = gtk4::Box::new(Orientation::Horizontal, 8);
    let who = if model.session_title.is_empty() {
        model.sender.clone()
    } else {
        format!("{} · {}", model.sender, model.session_title)
    };
    top.append(&single_line(&who, "card-sender"));
    if state.show_later && state.completed.is_none() {
        let later = button(copy::LATER, ButtonKind::Subtle);
        later.add_css_class("link");
        let hold = model.hold.clone();
        later.connect_clicked(move |_| ui::with(|u| u.park_floating(&hold)));
        top.append(&later);
    }
    root.append(&top);
    root.append(&label(&model.title, "card-title"));
    if let Some(preview) = &model.preview {
        let framed = label(preview, "card-preview");
        framed.set_selectable(false);
        root.append(&framed);
    }
    if let Some(detail) = &model.detail {
        root.append(&label(detail, "card-detail"));
    }
    if let Some(draft) = &model.draft {
        root.append(&label(draft, "card-preview"));
    }
    if let Some(cautions) = &model.cautions {
        root.append(&label(cautions, "card-caution"));
    }

    let mut countdown = None;
    if let (Some(deadline_ms), Some(c), None) =
        (model.deadline_ms, state.countdown, state.completed)
    {
        let bar = gtk4::ProgressBar::new();
        bar.add_css_class("countdown");
        bar.set_fraction(c.fraction);
        let caption = single_line(&copy::waiting_caption(c.seconds_left), "countdown-caption");
        root.append(&bar);
        root.append(&caption);
        countdown = Some(CountdownWidgets {
            deadline_ms,
            bar,
            caption,
        });
    }

    if let Some(done) = state.completed {
        root.append(&label(done, "card-done"));
        return (root, countdown, None);
    }

    if state.replying {
        let entry = gtk4::Entry::new();
        entry.set_placeholder_text(Some(copy::REPLY_PLACEHOLDER));
        entry.set_text(&state.draft);
        entry.set_max_length(i32::try_from(super::model::MAX_REPLY_CHARS).unwrap_or(4_000));
        {
            let hold = model.hold.clone();
            entry.connect_changed(move |e| {
                let text = e.text().to_string();
                ui::with(|u| u.save_draft(&hold, text));
            });
        }
        {
            let hold = model.hold.clone();
            entry.connect_activate(move |e| {
                let text = e.text().to_string();
                ui::with(|u| u.send_reply(surface, &hold, &text));
            });
        }
        let row = gtk4::Box::new(Orientation::Horizontal, 6);
        let send = button(copy::REPLY_SEND, ButtonKind::Primary);
        {
            let hold = model.hold.clone();
            let entry = entry.clone();
            send.connect_clicked(move |_| {
                let text = entry.text().to_string();
                ui::with(|u| u.send_reply(surface, &hold, &text));
            });
        }
        let cancel = button(copy::REPLY_CANCEL, ButtonKind::Subtle);
        {
            let hold = model.hold.clone();
            cancel.connect_clicked(move |_| ui::with(|u| u.cancel_reply(surface, &hold)));
        }
        root.append(&entry);
        row.append(&send);
        row.append(&cancel);
        root.append(&row);
        return (root, countdown, Some(entry));
    }

    let row = gtk4::Box::new(Orientation::Horizontal, 6);
    row.set_margin_top(4);
    let left = gtk4::FlowBox::new();
    left.set_selection_mode(gtk4::SelectionMode::None);
    left.set_column_spacing(6);
    left.set_row_spacing(6);
    left.set_hexpand(true);
    left.set_max_children_per_line(3);
    left.set_homogeneous(false);
    for b in &model.buttons {
        left.insert(&card_button(model, b, surface), -1);
    }
    row.append(&left);
    if let Some(decline) = &model.decline {
        let d = card_button(model, decline, surface);
        d.set_halign(Align::End);
        d.set_valign(Align::Start);
        row.append(&d);
    }
    root.append(&row);
    (root, countdown, None)
}

fn card_button(model: &CardModel, spec: &CardButton, surface: Surface) -> gtk4::Button {
    let b = button(&spec.label, spec.kind);
    let hold = model.hold.clone();
    let spec = spec.clone();
    b.connect_clicked(move |_| ui::with(|u| u.card_clicked(surface, &hold, &spec)));
    b
}

/// Runs `f` once after `ms` milliseconds on the GTK thread.
pub fn after_ms(ms: u64, f: impl FnOnce() + 'static) {
    glib::timeout_add_local_once(std::time::Duration::from_millis(ms), f);
}

/// Wall-clock milliseconds since the Unix epoch, from GLib.
#[must_use]
pub fn now_ms() -> u64 {
    u64::try_from(glib::real_time() / 1_000).unwrap_or(0)
}
