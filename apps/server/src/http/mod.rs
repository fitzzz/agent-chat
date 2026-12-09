//! HTTP layer: guards, extractors, and handlers for the API, the dashboard, and `/s/{share}`.

pub mod extract;
pub mod guards;
pub mod handlers;
pub mod middleware;
pub mod support;
