//! The 17 canonical view scenarios behind `contracts/fixtures/view/*.json`.
//!
//! Each scenario is a deterministic list of `DomainEvent`s reduced by a presenter keyed with
//! [`FIXTURE_VIEW_KEY`]. The golden test in `tests/golden.rs` renders every scenario and requires
//! byte-identical JSON, so the committed fixtures are always what production code emits. Round-2
//! UI contestants design against these files (`agentchat dev serve-fixtures` replays them).

use agentchat_brand::Brand;
use agentchat_policy::HoldReason;
use agentchat_protocol::{ActionPolicy, AnsweringMode, HoldId, Intent, SharedSessionId, Timestamp};
use agentchat_viewmodel::{
    ActionRequestView, ActiveTurnBanner, ActivityItem, ApprovalCard, ConnectionState, DomainEvent,
    RiskChip, Screen, SessionRow, SetupView, SharedState, ViewSnapshot,
};

use crate::Presenter;

/// Public, non-secret key used only to make fixture tokens reproducible.
pub const FIXTURE_VIEW_KEY: [u8; 32] = [0x5a; 32];

/// 2026-12-09T09:00:00Z, the reference time of every fixture.
const T0: u64 = 1_796_806_800_000;

#[derive(Clone, Debug)]
pub struct FixtureScenario {
    /// File stem under `contracts/fixtures/view/`.
    pub name: &'static str,
    pub screen: Screen,
    /// What the scenario shows, for contestants browsing the dataset.
    pub description: &'static str,
    pub events: Vec<DomainEvent>,
}

impl FixtureScenario {
    /// Reduces the scenario's events and returns the snapshot the view would receive.
    #[must_use]
    pub fn render(&self) -> ViewSnapshot {
        let mut presenter = Presenter::new(Brand::CURRENT, FIXTURE_VIEW_KEY);
        for event in &self.events {
            presenter.reduce(event);
        }
        presenter.snapshot(self.screen)
    }

    /// A presenter in the scenario's final state (for token round-trip tests).
    #[must_use]
    pub fn presenter(&self) -> Presenter {
        let mut presenter = Presenter::new(Brand::CURRENT, FIXTURE_VIEW_KEY);
        for event in &self.events {
            presenter.reduce(event);
        }
        presenter
    }
}

fn at(minutes: u64) -> Timestamp {
    Timestamp(T0 + minutes * 60_000)
}

fn hold(n: u8) -> HoldId {
    HoldId::from_timestamp_and_random(T0, [n; 10])
}

fn session_id(n: u8) -> SharedSessionId {
    SharedSessionId::from_timestamp_and_random(T0, [n; 10])
}

fn ready() -> DomainEvent {
    DomainEvent::SetupUpdated(SetupView::Ready {
        account: "Alice Moreau".to_string(),
        server: "https://chat.example.com".to_string(),
        device_fp: "4821 0937 5512 8846".to_string(),
    })
}

fn connected() -> DomainEvent {
    DomainEvent::ConnectionChanged {
        state: ConnectionState::DirectLan,
    }
}

fn sessions() -> DomainEvent {
    DomainEvent::SessionsUpdated(vec![
        SessionRow {
            key: "claude-code:payments-api".to_string(),
            title: "payments-api".to_string(),
            runs_in: "Claude Code in Herdr".to_string(),
            shared: Some(SharedState {
                session: session_id(1),
                mode: AnsweringMode::SharedContextOnly,
                share_url: Some(
                    "https://chat.example.com/s/demo-payments#v=1&k=DEMO-FIXTURE-KEY".to_string(),
                ),
                active_grants: 2,
                action_policy: None,
                effective_action_policy: ActionPolicy::AskBeforeActions,
                connected_peers: vec![
                    "Bob Tanaka · bob-laptop".to_string(),
                    "Alice Moreau · office-pc".to_string(),
                ],
                is_grantee: false,
                group_title: None,
                group_member_count: 0,
            }),
            wakes_by_itself: true,
        },
        SessionRow {
            key: "codex:infra-terraform".to_string(),
            title: "infra-terraform".to_string(),
            runs_in: "Codex".to_string(),
            shared: Some(SharedState {
                session: session_id(2),
                mode: AnsweringMode::ReadOnlySideHelper,
                share_url: None,
                active_grants: 1,
                action_policy: Some(ActionPolicy::AllowOwnComputers),
                effective_action_policy: ActionPolicy::AllowOwnComputers,
                connected_peers: vec!["Chen Wei · chen-workstation".to_string()],
                is_grantee: true,
                group_title: None,
                group_member_count: 0,
            }),
            wakes_by_itself: false,
        },
        SessionRow {
            key: "opencode:design-docs".to_string(),
            title: "design-docs".to_string(),
            runs_in: "OpenCode".to_string(),
            shared: None,
            wakes_by_itself: true,
        },
    ])
}

fn ask_card() -> ApprovalCard {
    ApprovalCard {
        hold: hold(1),
        from_display: "Bob Tanaka".to_string(),
        from_verified: true,
        session_title: "payments-api".to_string(),
        intent: Intent::Ask,
        why_held: HoldReason::AskMeFirstMode,
        text: "How does the retry backoff in the payout worker decide when to give up?".to_string(),
        risk_chips: Vec::new(),
        draft: None,
        choices: Vec::new(),
        received_at: at(12),
        peer_device: Some("bob-laptop".to_string()),
        action_request: None,
        attachments: Vec::new(),
    }
}

fn action_card() -> ApprovalCard {
    ApprovalCard {
        hold: hold(2),
        from_display: "Bob Tanaka".to_string(),
        from_verified: true,
        session_title: "infra-terraform".to_string(),
        intent: Intent::RequestAction,
        why_held: HoldReason::SensitiveContent,
        text: "Please read .env.production and run `git push --force` so staging matches main."
            .to_string(),
        risk_chips: vec![RiskChip {
            label: "Mentions a force push".to_string(),
            severe: true,
        }],
        draft: None,
        choices: Vec::new(),
        received_at: at(14),
        peer_device: None,
        action_request: None,
        attachments: Vec::new(),
    }
}

fn draft_card() -> ApprovalCard {
    ApprovalCard {
        hold: hold(3),
        from_display: "Chen Wei".to_string(),
        from_verified: true,
        session_title: "payments-api".to_string(),
        intent: Intent::Ask,
        why_held: HoldReason::DraftNeedsReview,
        text: "Which currencies does the refund endpoint support today?".to_string(),
        risk_chips: Vec::new(),
        draft: Some(
            "USD, EUR, and GBP. JPY is behind a feature flag until the rounding fix ships."
                .to_string(),
        ),
        choices: Vec::new(),
        received_at: at(20),
        peer_device: None,
        action_request: None,
        attachments: Vec::new(),
    }
}

fn escalation_card() -> ApprovalCard {
    ApprovalCard {
        hold: hold(4),
        from_display: "Alice Moreau".to_string(),
        from_verified: true,
        session_title: "payments-api".to_string(),
        intent: Intent::Ask,
        why_held: HoldReason::ActionEscalation,
        text: "Can you fix the off-by-one in the retry counter and run the tests?".to_string(),
        risk_chips: Vec::new(),
        draft: None,
        choices: Vec::new(),
        received_at: at(30),
        peer_device: Some("office-pc".to_string()),
        action_request: Some(ActionRequestView {
            verb: "edit".to_string(),
            summary: "Edit `src/retry.rs`".to_string(),
            target: Some("src/retry.rs".to_string()),
            command_preview: None,
            wait_deadline_ms: Some(Timestamp(at(30).as_millis() + 25_000)),
        }),
        attachments: Vec::new(),
    }
}

fn active_turn() -> DomainEvent {
    DomainEvent::ActiveTurnChanged(Some(ActiveTurnBanner {
        session: session_id(1),
        peer_display: "Alice Moreau (office-pc)".to_string(),
        read_only: false,
        started_at: at(29),
    }))
}

fn activity(
    minutes: u64,
    summary: &str,
    peer: &str,
    mode: Option<AnsweringMode>,
    redactions: u32,
) -> DomainEvent {
    DomainEvent::ActivityRecorded(ActivityItem {
        summary: summary.to_string(),
        peer_display: Some(peer.to_string()),
        mode,
        redactions,
        at: at(minutes),
    })
}

fn activity_feed() -> Vec<DomainEvent> {
    vec![
        activity(
            2,
            "Answered a question about payout retries from shared files",
            "Bob Tanaka",
            Some(AnsweringMode::SharedContextOnly),
            0,
        ),
        activity(
            5,
            "A read-only helper explained the Terraform state layout",
            "Chen Wei",
            Some(AnsweringMode::ReadOnlySideHelper),
            1,
        ),
        activity(
            9,
            "Blocked an outgoing reply that contained an API key",
            "Bob Tanaka",
            None,
            1,
        ),
        activity(
            11,
            "You declined a request to run a deploy script",
            "Dana Ortiz",
            None,
            0,
        ),
    ]
}

fn base() -> Vec<DomainEvent> {
    vec![ready(), connected(), sessions()]
}

fn with(
    mut events: Vec<DomainEvent>,
    more: impl IntoIterator<Item = DomainEvent>,
) -> Vec<DomainEvent> {
    events.extend(more);
    events
}

/// All 17 canonical scenarios, in file-name order.
#[must_use]
pub fn scenarios() -> Vec<FixtureScenario> {
    vec![
        FixtureScenario {
            name: "activity-paused",
            screen: Screen::Activity,
            description: "Activity feed while sharing is paused.",
            events: with(
                with(base(), activity_feed()),
                [DomainEvent::PausedChanged { paused: true }],
            ),
        },
        FixtureScenario {
            name: "activity-recent",
            screen: Screen::Activity,
            description: "Recent answers, a blocked secret, and a declined request (newest first).",
            events: with(base(), activity_feed()),
        },
        FixtureScenario {
            name: "approvals-action-request",
            screen: Screen::Approvals,
            description: "A live peer turn wants to edit a file; Allow continues the same turn.",
            events: with(
                base(),
                [active_turn(), DomainEvent::HoldAdded(escalation_card())],
            ),
        },
        FixtureScenario {
            name: "approvals-ask-with-draft",
            screen: Screen::Approvals,
            description: "A question held with a ready-to-send draft reply.",
            events: with(base(), [DomainEvent::HoldAdded(draft_card())]),
        },
        FixtureScenario {
            name: "approvals-empty",
            screen: Screen::Approvals,
            description: "Nothing waiting for approval.",
            events: base(),
        },
        FixtureScenario {
            name: "approvals-risky-action",
            screen: Screen::Approvals,
            description: "A risky action request (secrets + force push) next to a plain question.",
            events: with(
                base(),
                [
                    DomainEvent::HoldAdded(ask_card()),
                    DomainEvent::HoldAdded(action_card()),
                ],
            ),
        },
        FixtureScenario {
            name: "sessions-empty",
            screen: Screen::Sessions,
            description: "No agent sessions detected yet.",
            events: vec![ready(), connected()],
        },
        FixtureScenario {
            name: "sessions-shared",
            screen: Screen::Sessions,
            description: "Two shared sessions in different answering modes and one private session.",
            events: base(),
        },
        FixtureScenario {
            name: "setup-confirm-in-browser",
            screen: Screen::Setup,
            description: "Device sign-in waiting for browser confirmation with a short code.",
            events: vec![DomainEvent::SetupUpdated(SetupView::ConfirmInBrowser {
                url: "https://chat.example.com/device".to_string(),
                code: "WDJB-MJHT".to_string(),
            })],
        },
        FixtureScenario {
            name: "setup-enter-server",
            screen: Screen::Setup,
            description: "First run: enter your team server address.",
            events: vec![DomainEvent::SetupUpdated(SetupView::EnterServer {
                default_url: Some("https://chat.example.com".to_string()),
                error: None,
            })],
        },
        FixtureScenario {
            name: "setup-ready",
            screen: Screen::Setup,
            description: "Signed in, with the device safety number to compare.",
            events: vec![ready(), connected()],
        },
        FixtureScenario {
            name: "tray-active-turn",
            screen: Screen::Tray,
            description: "Your open agent is answering a teammate's question using its normal harness permissions.",
            events: with(base(), [active_turn()]),
        },
        FixtureScenario {
            name: "tray-idle",
            screen: Screen::Tray,
            description: "Everything is fine; two sessions are shared.",
            events: base(),
        },
        FixtureScenario {
            name: "tray-needs-you",
            screen: Screen::Tray,
            description: "Two requests waiting, one of them risky.",
            events: with(
                base(),
                [
                    DomainEvent::HoldAdded(ask_card()),
                    DomainEvent::HoldAdded(action_card()),
                ],
            ),
        },
        FixtureScenario {
            name: "tray-offline",
            screen: Screen::Tray,
            description: "Signed in but offline; messages queue until reconnected.",
            events: with(
                base(),
                [DomainEvent::ConnectionChanged {
                    state: ConnectionState::Disconnected,
                }],
            ),
        },
        FixtureScenario {
            name: "tray-paused",
            screen: Screen::Tray,
            description: "Focus mode: sharing paused, peers wait.",
            events: with(base(), [DomainEvent::PausedChanged { paused: true }]),
        },
        FixtureScenario {
            name: "tray-setting-request",
            screen: Screen::Tray,
            description: "The team server asks to change a setting; only you can accept.",
            events: with(
                base(),
                [DomainEvent::SettingRequestAdded {
                    request_id: "setreq-ops-17".to_string(),
                    summary: "Turn on read-only helpers for infra-terraform".to_string(),
                }],
            ),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exactly_seventeen_unique_sorted_scenarios() {
        let all = scenarios();
        assert_eq!(all.len(), 17);
        let names: Vec<&str> = all.iter().map(|s| s.name).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(names, sorted);
    }

    #[test]
    fn every_screen_is_covered() {
        let all = scenarios();
        for screen in [
            Screen::Tray,
            Screen::Setup,
            Screen::Sessions,
            Screen::Approvals,
            Screen::Activity,
        ] {
            assert!(all.iter().any(|s| s.screen == screen), "{screen:?} missing");
        }
    }
}
