#![forbid(unsafe_code)]

//! WP-2 hybrid LAN + relay router and outbox retry pump.

pub mod router;

pub use router::{HybridRouter, RouterConfig};
