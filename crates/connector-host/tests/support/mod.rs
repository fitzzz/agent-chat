#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "shared integration-test support; each test binary uses a subset"
)]

pub mod custody;
pub mod fake;
