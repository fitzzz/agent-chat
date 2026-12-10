//! Pure projection of a presenter `TrayView` into a platform `TrayModel` plus the table that maps
//! each menu id back to what a click means.
//!
//! With the native desktop panel, a left click opens the popover and the right-click menu is a
//! crisp four-item fallback (`Open panel`, `Pause / Resume sharing`, `Open Web Portal`, quit).
//! Without a panel (headless hosts or GTK unavailable) the menu keeps the full request,
//! setting, and session submenus. Labels come from the snapshot, `agentchat_presenter::copy`,
//! or the four fallback-menu constants below.

use std::collections::BTreeMap;

use agentchat_brand::Brand;
use agentchat_platform_api::{TrayIcon, TrayMenuItem, TrayModel};
use agentchat_presenter::copy;
use agentchat_viewmodel::{ActionToken, ApprovalCard, Tone, TrayView, ViewIntent};

/// Cards shown directly in the tray menu (the rest are one click away in the review view).
pub const MAX_MENU_CARDS: usize = 5;
/// Menu id of the quit item.
pub const QUIT_ID: &str = "quit";
/// Menu id of the fallback menu's "Open panel" item.
pub const OPEN_PANEL_ID: &str = "panel";
/// Menu id of the fallback menu's pause toggle.
pub const PAUSE_ID: &str = "pause";
/// Menu id of the fallback menu's web portal item.
pub const WEB_ID: &str = "web";

pub const MENU_OPEN_PANEL: &str = "Open panel";
pub const MENU_PAUSE: &str = "Pause sharing";
pub const MENU_RESUME: &str = "Resume sharing";
pub const MENU_OPEN_WEB: &str = "Open Web Portal";

/// What a menu click does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MenuTarget {
    /// Send this intent to the daemon (`view.dispatch`).
    Dispatch(ViewIntent),
    /// Show a held request: the floating decision card, or the web portal without a panel.
    Review(Box<ApprovalCard>),
    /// Open the native popover.
    OpenPanel,
    /// Stop the tray process.
    Quit,
}

#[must_use]
pub fn tray_icon(tone: Tone) -> TrayIcon {
    match tone {
        Tone::Idle => TrayIcon::Idle,
        Tone::Active => TrayIcon::Active,
        Tone::NeedsAttention => TrayIcon::NeedsYou,
        Tone::Paused => TrayIcon::Paused,
        Tone::Offline => TrayIcon::Offline,
        Tone::Problem => TrayIcon::Problem,
    }
}

fn token_intent(token: &ActionToken) -> MenuTarget {
    MenuTarget::Dispatch(ViewIntent::InvokeToken {
        token: token.clone(),
    })
}

/// Builds the tray menu for `view`: the minimal fallback menu when the desktop panel is
/// available, the full menu otherwise.
#[must_use]
pub fn project(view: &TrayView, panel: bool) -> (TrayModel, BTreeMap<String, MenuTarget>) {
    if panel { minimal(view) } else { full(view) }
}

/// The right-click fallback menu next to the native popover.
#[must_use]
pub fn minimal(view: &TrayView) -> (TrayModel, BTreeMap<String, MenuTarget>) {
    let mut targets = BTreeMap::new();
    targets.insert(OPEN_PANEL_ID.to_string(), MenuTarget::OpenPanel);
    targets.insert(
        PAUSE_ID.to_string(),
        MenuTarget::Dispatch(ViewIntent::SetPaused {
            paused: !view.paused,
        }),
    );
    targets.insert(
        WEB_ID.to_string(),
        MenuTarget::Dispatch(ViewIntent::OpenWeb {
            path: "/".to_string(),
        }),
    );
    targets.insert(QUIT_ID.to_string(), MenuTarget::Quit);
    let action = |id: &str, label: &str| TrayMenuItem::Action {
        id: id.to_string(),
        label: label.to_string(),
        enabled: true,
    };
    let items = vec![
        TrayMenuItem::Header {
            label: view.headline.clone(),
        },
        TrayMenuItem::Separator,
        action(OPEN_PANEL_ID, MENU_OPEN_PANEL),
        action(PAUSE_ID, if view.paused { MENU_RESUME } else { MENU_PAUSE }),
        action(WEB_ID, MENU_OPEN_WEB),
        TrayMenuItem::Separator,
        action(QUIT_ID, copy::MENU_QUIT),
    ];
    (
        TrayModel {
            icon: tray_icon(view.tone),
            tooltip: view.headline.clone(),
            items,
        },
        targets,
    )
}

/// The full menu used when no desktop panel is available.
#[must_use]
pub fn full(view: &TrayView) -> (TrayModel, BTreeMap<String, MenuTarget>) {
    let mut targets = BTreeMap::new();
    let mut items = vec![TrayMenuItem::Header {
        label: view.headline.clone(),
    }];

    if !view.waiting.is_empty() {
        items.push(TrayMenuItem::Separator);
        for (i, card) in view.waiting.iter().take(MAX_MENU_CARDS).enumerate() {
            let mut sub = Vec::new();
            for (j, choice) in card.choices.iter().enumerate() {
                let id = format!("card:{i}:choice:{j}");
                targets.insert(id.clone(), token_intent(&choice.token));
                sub.push(TrayMenuItem::Action {
                    id,
                    label: choice.label.clone(),
                    enabled: true,
                });
            }
            let review_id = format!("card:{i}:review");
            targets.insert(
                review_id.clone(),
                MenuTarget::Review(Box::new(card.clone())),
            );
            sub.push(TrayMenuItem::Separator);
            sub.push(TrayMenuItem::Action {
                id: review_id,
                label: copy::MENU_REVIEW.to_string(),
                enabled: true,
            });
            items.push(TrayMenuItem::Submenu {
                label: format!("{} · {}", card.from_display, card.session_title),
                items: sub,
            });
        }
    }

    for (i, request) in view.setting_requests.iter().enumerate() {
        let accept = format!("setting:{i}:accept");
        let decline = format!("setting:{i}:decline");
        targets.insert(accept.clone(), token_intent(&request.accept_token));
        targets.insert(decline.clone(), token_intent(&request.decline_token));
        items.push(TrayMenuItem::Submenu {
            label: request.summary.clone(),
            items: vec![
                TrayMenuItem::Action {
                    id: accept,
                    label: copy::SETTING_ACCEPT.to_string(),
                    enabled: true,
                },
                TrayMenuItem::Action {
                    id: decline,
                    label: copy::SETTING_DECLINE.to_string(),
                    enabled: true,
                },
            ],
        });
    }

    let shared: Vec<_> = view
        .sessions
        .iter()
        .filter_map(|row| row.shared.as_ref().map(|s| (row, s)))
        .collect();
    if !shared.is_empty() {
        let mut sessions = Vec::new();
        for (i, (row, state)) in shared.iter().enumerate() {
            let mut sub = Vec::new();
            for (m, mode) in copy::ANSWERING_MODES.iter().enumerate() {
                let id = format!("session:{i}:mode:{m}");
                targets.insert(
                    id.clone(),
                    MenuTarget::Dispatch(ViewIntent::SetAnsweringMode {
                        session: state.session.clone(),
                        mode: *mode,
                    }),
                );
                sub.push(TrayMenuItem::Toggle {
                    id,
                    label: copy::mode_label(*mode).to_string(),
                    checked: state.mode == *mode,
                    enabled: state.mode != *mode,
                });
            }
            let stop = format!("session:{i}:stop");
            targets.insert(
                stop.clone(),
                MenuTarget::Dispatch(ViewIntent::StopSharing {
                    session: state.session.clone(),
                }),
            );
            sub.push(TrayMenuItem::Separator);
            sub.push(TrayMenuItem::Action {
                id: stop,
                label: copy::MENU_STOP_SHARING.to_string(),
                enabled: true,
            });
            sessions.push(TrayMenuItem::Submenu {
                label: row.title.clone(),
                items: sub,
            });
        }
        items.push(TrayMenuItem::Submenu {
            label: copy::MENU_SHARED_SESSIONS.to_string(),
            items: sessions,
        });
    }

    items.push(TrayMenuItem::Separator);
    for (i, action) in view.actions.iter().enumerate() {
        let id = format!("action:{i}");
        targets.insert(id.clone(), token_intent(&action.token));
        items.push(TrayMenuItem::Action {
            id,
            label: action.label.clone(),
            enabled: true,
        });
    }
    items.push(TrayMenuItem::Separator);
    targets.insert(QUIT_ID.to_string(), MenuTarget::Quit);
    items.push(TrayMenuItem::Action {
        id: QUIT_ID.to_string(),
        label: copy::MENU_QUIT.to_string(),
        enabled: true,
    });

    (
        TrayModel {
            icon: tray_icon(view.tone),
            tooltip: view.headline.clone(),
            items,
        },
        targets,
    )
}

/// The minimal model shown before the first snapshot or while the daemon is unreachable.
#[must_use]
pub fn placeholder(brand: &Brand, reachable: bool) -> (TrayModel, BTreeMap<String, MenuTarget>) {
    let headline = if reachable {
        copy::shell_connecting(brand.display_name)
    } else {
        copy::shell_unreachable(brand.display_name)
    };
    let mut targets = BTreeMap::new();
    targets.insert(QUIT_ID.to_string(), MenuTarget::Quit);
    (
        TrayModel {
            icon: if reachable {
                TrayIcon::Idle
            } else {
                TrayIcon::Offline
            },
            tooltip: headline.clone(),
            items: vec![
                TrayMenuItem::Header { label: headline },
                TrayMenuItem::Separator,
                TrayMenuItem::Action {
                    id: QUIT_ID.to_string(),
                    label: copy::MENU_QUIT.to_string(),
                    enabled: true,
                },
            ],
        },
        targets,
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests fail loudly")]

    use agentchat_viewmodel::ConnectionState;

    use super::*;

    fn view(paused: bool, tone: Tone) -> TrayView {
        TrayView {
            headline: "Agent Chat is ready".into(),
            tone,
            waiting: Vec::new(),
            sessions: Vec::new(),
            paused,
            connection: ConnectionState::Connected,
            setting_requests: Vec::new(),
            actions: Vec::new(),
            active_turn: None,
            allow_own_computer_actions: false,
        }
    }

    fn labels(model: &TrayModel) -> Vec<String> {
        model
            .items
            .iter()
            .filter_map(|i| match i {
                TrayMenuItem::Header { label } | TrayMenuItem::Action { label, .. } => {
                    Some(label.clone())
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn panel_hosts_get_a_crisp_four_item_fallback_menu() {
        let (model, targets) = project(&view(false, Tone::Active), true);
        assert_eq!(model.icon, TrayIcon::Active);
        assert_eq!(
            labels(&model),
            [
                "Agent Chat is ready",
                "Open panel",
                "Pause sharing",
                "Open Web Portal",
                copy::MENU_QUIT
            ]
        );
        assert_eq!(targets[OPEN_PANEL_ID], MenuTarget::OpenPanel);
        assert_eq!(
            targets[PAUSE_ID],
            MenuTarget::Dispatch(ViewIntent::SetPaused { paused: true })
        );
        assert_eq!(
            targets[WEB_ID],
            MenuTarget::Dispatch(ViewIntent::OpenWeb { path: "/".into() })
        );
        assert_eq!(targets[QUIT_ID], MenuTarget::Quit);
        assert_eq!(targets.len(), 4);

        let (paused, targets) = project(&view(true, Tone::Paused), true);
        assert!(labels(&paused).contains(&"Resume sharing".to_string()));
        assert_eq!(
            targets[PAUSE_ID],
            MenuTarget::Dispatch(ViewIntent::SetPaused { paused: false })
        );
    }

    #[test]
    fn every_tone_maps_to_an_icon() {
        for (tone, icon) in [
            (Tone::Idle, TrayIcon::Idle),
            (Tone::Active, TrayIcon::Active),
            (Tone::NeedsAttention, TrayIcon::NeedsYou),
            (Tone::Paused, TrayIcon::Paused),
            (Tone::Offline, TrayIcon::Offline),
            (Tone::Problem, TrayIcon::Problem),
        ] {
            assert_eq!(tray_icon(tone), icon);
        }
        for label in [MENU_OPEN_PANEL, MENU_PAUSE, MENU_RESUME, MENU_OPEN_WEB] {
            assert!(!label.contains('\u{2014}'));
        }
    }
}
