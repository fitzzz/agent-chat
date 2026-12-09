#![forbid(unsafe_code)]

//! WP-6 Laravel Rust 0.3.0 hosted & self-hosted control plane + ciphertext relay/mailbox.
//!
//! Enforces Law L7 (Server Blindness): stores zero message plaintext or `#fragment` secrets.
//! See `docs/architecture/server.md`.

mod console;

pub mod config;
pub mod domain;
pub mod http;
pub mod identity;
pub mod relay;
pub mod routes;
pub mod store;
pub mod testing;

use laravel::foundation::ApplicationBuilder;
use laravel::inertia;
use laravel::prelude::*;

use crate::config::ServerSettings;
use crate::http::guards::DeviceTokens;
use crate::http::middleware::HandleInertiaRequests;
use crate::identity::ServerIdentity;
use crate::relay::hub::Hub;

pub use console::prune;

laravel::db::migrations!(fn migrations = "database/migrations");

/// Builds the hub for this instance (`AGENTCHAT_HUB=redis` needs `--features redis`).
fn build_hub(settings: &ServerSettings) -> laravel::Result<Hub> {
    match settings.hub.as_str() {
        "local" | "" => Ok(Hub::local()),
        "redis" => {
            #[cfg(feature = "redis")]
            {
                Ok(Hub::remote())
            }
            #[cfg(not(feature = "redis"))]
            {
                Err(laravel::abort_with(
                    500,
                    "AGENTCHAT_HUB=redis requires a build with `--features redis`",
                ))
            }
        }
        other => Err(laravel::abort_with(
            500,
            format!("unknown AGENTCHAT_HUB `{other}`"),
        )),
    }
}

pub fn configure() -> ApplicationBuilder {
    Application::configure()
        .with_migrations(migrations())
        .with_services(|app| {
            app.instance(DeviceTokens);
            app.instance(store::users::Users);
            app.singleton(async |app| {
                let config = app.config();
                ServerIdentity::from_config(
                    config.section::<ServerSettings>(),
                    config.app.key.as_deref(),
                )
            });
            app.singleton(async |app| {
                let hub = build_hub(app.config().section::<ServerSettings>())?;
                #[cfg(feature = "redis")]
                if hub.is_remote() {
                    let fan_in = hub.clone();
                    laravel::task::background(relay::hub::run_redis_fan_in(fan_in))?;
                }
                Ok(hub)
            });
        })
        .with_auth(|auth, _| {
            auth.session::<store::users::Users>();
        })
        .with_middleware(|middleware, _| {
            middleware.web(|web| {
                web.append(inertia::middleware(HandleInertiaRequests));
            });
        })
        .with_routing(|routing, _| {
            routing
                .web(routes::web::routes)
                .api(routes::api::routes)
                .api_prefix("/api/v1")
                .routes(routes::bare::routes);
        })
}
