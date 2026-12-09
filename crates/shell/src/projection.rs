//! Pure projection of a presenter `TrayView` into a platform `TrayModel` plus the table that maps
//! each menu id back to what a click means. No copy is invented here: every label comes from the
//! snapshot or from `agentchat_presenter::copy`.

use std::collections::BTreeMap;

use agentchat_brand::Brand;
use agentchat_platform_api::{TrayIcon, TrayMenuItem, TrayModel};
use agentchat_presenter::copy;
use agentchat_viewmodel::{ActionToken, ApprovalCard, Screen, Tone, TrayView, ViewIntent};

/// Cards shown directly in the tray menu (the rest are one click away in the review view).
pub const MAX_MENU_CARDS: usize = 5;
/// Menu id of the quit item.
pub const QUIT_ID: &str = "quit";

/// What a menu click does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MenuTarget {
    /// Send this intent to the daemon (`view.dispatch`).
    Dispatch(ViewIntent),
    /// Open the review surface for a held request.
    Review(ApprovalCard),
    /// Stop the tray process.
    Quit,
}

#[must_use]
pub fn tray_icon(tone: Tone) -> TrayIcon {
    match tone {
        Tone::Idle => TrayIcon::Idle,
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

/// Builds the tray menu for `view`.
#[must_use]
pub fn project(view: &TrayView) -> (TrayModel, BTreeMap<String, MenuTarget>) {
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
            targets.insert(review_id.clone(), MenuTarget::Review(card.clone()));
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

/// The screen a plain left click opens.
#[must_use]
pub fn activation_screen(view: Option<&TrayView>) -> Screen {
    match view {
        Some(v) if !v.waiting.is_empty() => Screen::Approvals,
        _ => Screen::Sessions,
    }
}
