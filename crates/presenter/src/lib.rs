#![forbid(unsafe_code)]

//! Ring-0 pure Presenter reducing `DomainEvent`s into `ViewSnapshot`s with HMAC `ActionToken`s
//! (WP-0 frozen API baseline; WP-5 completes full copy catalog and 15 golden fixtures).

use std::collections::BTreeMap;

use agentchat_brand::Brand;
use agentchat_viewmodel::{
    ActionToken, ActivityItem, ActivityView, ApprovalCard, ApprovalsView, ConnectionState,
    DomainEvent, Screen, ScreenState, SessionRow, SessionsView, SettingRequestBanner, SetupView,
    Tone, TrayView, VIEW_CONTRACT_VERSION, ViewIntent, ViewSnapshot,
};
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha256;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug)]
pub struct Presenter {
    brand: Brand,
    view_key: Zeroizing<[u8; 32]>,
    rev: u64,
    paused: bool,
    connection: ConnectionState,
    setup: SetupView,
    sessions: Vec<SessionRow>,
    waiting: Vec<ApprovalCard>,
    activity: Vec<ActivityItem>,
    setting_requests: Vec<(String, String)>,
    tokens: BTreeMap<String, ViewIntent>,
}

impl Presenter {
    #[must_use]
    pub fn new(brand: Brand, view_key: [u8; 32]) -> Self {
        Self {
            brand,
            view_key: Zeroizing::new(view_key),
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
            tokens: BTreeMap::new(),
        }
    }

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
            DomainEvent::SessionsUpdated(sessions) => self.sessions = sessions.clone(),
            DomainEvent::HoldAdded(card) => {
                self.waiting.retain(|c| c.hold != card.hold);
                self.waiting.push(card.clone());
            }
            DomainEvent::HoldResolved { hold } => {
                self.waiting.retain(|c| &c.hold != hold);
            }
            DomainEvent::ActivityRecorded(item) => {
                self.activity.insert(0, item.clone());
                self.activity.truncate(100);
            }
            DomainEvent::SettingRequestAdded {
                request_id,
                summary,
            } => {
                self.setting_requests.retain(|(id, _)| id != request_id);
                self.setting_requests
                    .push((request_id.clone(), summary.clone()));
            }
            DomainEvent::SettingRequestResolved { request_id } => {
                self.setting_requests.retain(|(id, _)| id != request_id);
            }
        }
        self.rebuild_tokens();
    }

    #[must_use]
    pub fn snapshot(&self, screen: Screen) -> ViewSnapshot {
        let state = match screen {
            Screen::Tray => {
                let tone = if !self.waiting.is_empty() {
                    Tone::NeedsAttention
                } else if self.paused {
                    Tone::Paused
                } else if self.connection == ConnectionState::Disconnected {
                    Tone::Offline
                } else {
                    Tone::Idle
                };
                let headline = if !self.waiting.is_empty() {
                    format!("{} waiting for your approval", self.waiting.len())
                } else if self.paused {
                    format!("{} is paused", self.brand.display_name)
                } else {
                    format!("{} is ready", self.brand.display_name)
                };
                let setting_requests = self
                    .setting_requests
                    .iter()
                    .map(|(id, summary)| SettingRequestBanner {
                        request_id: id.clone(),
                        summary: summary.clone(),
                        accept_token: self.mint_token_tag(&format!("sr:{id}:accept")),
                        decline_token: self.mint_token_tag(&format!("sr:{id}:decline")),
                    })
                    .collect();
                ScreenState::Tray(TrayView {
                    headline,
                    tone,
                    waiting: self.waiting.clone(),
                    sessions: self.sessions.clone(),
                    paused: self.paused,
                    connection: self.connection,
                    setting_requests,
                    actions: Vec::new(),
                })
            }
            Screen::Setup => ScreenState::Setup(self.setup.clone()),
            Screen::Sessions => ScreenState::Sessions(SessionsView {
                headline: format!("{} active sessions", self.sessions.len()),
                sessions: self.sessions.clone(),
            }),
            Screen::Approvals => ScreenState::Approvals(ApprovalsView {
                waiting: self.waiting.clone(),
                empty_message: "Nothing waiting for approval.".to_string(),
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

    #[must_use]
    pub fn resolve_token(&self, token: &ActionToken) -> Option<ViewIntent> {
        self.tokens.get(&token.0).cloned()
    }

    fn mint_token_tag(&self, label: &str) -> ActionToken {
        let mut mac = match HmacSha256::new_from_slice(self.view_key.as_slice()) {
            Ok(m) => m,
            Err(_) => unreachable!("HMAC-SHA256 accepts any key length"),
        };
        mac.update(&self.rev.to_be_bytes());
        mac.update(label.as_bytes());
        let tag = hex::encode(&mac.finalize().into_bytes()[..16]);
        ActionToken(format!("r{}:{tag}", self.rev))
    }

    fn rebuild_tokens(&mut self) {
        self.tokens.clear();
        for (id, _) in &self.setting_requests {
            let accept = self.mint_token_tag(&format!("sr:{id}:accept"));
            let decline = self.mint_token_tag(&format!("sr:{id}:decline"));
            self.tokens.insert(
                accept.0,
                ViewIntent::ConfirmServerRequest {
                    request_id: id.clone(),
                    accept: true,
                },
            );
            self.tokens.insert(
                decline.0,
                ViewIntent::ConfirmServerRequest {
                    request_id: id.clone(),
                    accept: false,
                },
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presenter_snapshot_and_stale_token_rejection() {
        let mut presenter = Presenter::new(Brand::CURRENT, [7u8; 32]);
        presenter.reduce(&DomainEvent::SettingRequestAdded {
            request_id: "req-1".to_string(),
            summary: "Enable side-helper".to_string(),
        });
        let snap = presenter.snapshot(Screen::Tray);
        let ScreenState::Tray(tray) = snap.state else {
            panic!("expected tray view");
        };
        let token = tray.setting_requests[0].accept_token.clone();
        assert!(presenter.resolve_token(&token).is_some());

        presenter.reduce(&DomainEvent::PausedChanged { paused: true });
        assert!(presenter.resolve_token(&token).is_none());
    }
}
