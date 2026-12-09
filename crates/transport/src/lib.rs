#![forbid(unsafe_code)]

//! WP-2 hybrid LAN + relay router and jittered-retry outbox pump.
//!
//! `router.rs` is the single workspace module allowed to call `Link::send` (Law L10 / Rule A12).

pub mod pump;
pub mod router;

pub use pump::{OutboxPump, PumpReport, RetryPolicy};
pub use router::{Delivery, HybridRouter, RouterConfig};
