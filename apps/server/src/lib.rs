#![forbid(unsafe_code)]

//! WP-6 Laravel Rust 0.3.0 hosted & self-hosted control plane + ciphertext relay/mailbox.
//!
//! Enforces Law L7 (Server Blindness): stores zero message plaintext or `#fragment` secrets.

pub mod testing;

use laravel::foundation::ApplicationBuilder;
use laravel::prelude::*;

async fn health_up() -> &'static str {
    "ok"
}

fn web_routes(route: &mut Router) {
    route.get("/up", health_up);
}

pub fn configure() -> ApplicationBuilder {
    Application::configure().with_routing(|routing, _| {
        routing.web(web_routes);
    })
}
