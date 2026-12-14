//! ViewModel host: owns the pure `agentchat-presenter` reducer, applies `DomainEvent`s emitted by
//! the engine, and broadcasts revision bumps so every subscribed IPC view client (tray, popup,
//! review TUI, Round-2 UI winners) re-renders the latest `ViewSnapshot`. Zero business logic here.

use std::sync::Mutex;

use agentchat_brand::Brand;
use agentchat_presenter::Presenter;
use agentchat_viewmodel::{ActionToken, DomainEvent, Screen, ViewIntent, ViewSnapshot};
use tokio::sync::broadcast;

/// Snapshot broadcaster around the presenter.
#[derive(Debug)]
pub struct ViewHost {
    presenter: Mutex<Presenter>,
    revs: broadcast::Sender<u64>,
}

impl ViewHost {
    #[must_use]
    pub fn new(brand: Brand, view_key: [u8; 32]) -> Self {
        let (revs, _) = broadcast::channel(64);
        Self {
            presenter: Mutex::new(Presenter::new(brand, view_key)),
            revs,
        }
    }

    /// Applies a domain event and notifies subscribers of the new revision.
    pub fn emit(&self, event: &DomainEvent) {
        let rev = {
            let mut p = self.presenter.lock().unwrap_or_else(|e| e.into_inner());
            p.reduce(event);
            p.rev()
        };
        let _ = self.revs.send(rev);
    }

    #[must_use]
    pub fn snapshot(&self, screen: Screen) -> ViewSnapshot {
        self.presenter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot(screen)
    }

    #[must_use]
    pub fn resolve_token(&self, token: &ActionToken) -> Option<ViewIntent> {
        self.presenter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .resolve_token(token)
    }

    #[must_use]
    pub fn rev(&self) -> u64 {
        self.presenter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .rev()
    }

    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<u64> {
        self.revs.subscribe()
    }

    #[must_use]
    pub fn receiver_count(&self) -> usize {
        self.revs.receiver_count()
    }
}
