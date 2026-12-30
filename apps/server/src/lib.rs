#![forbid(unsafe_code)]

//! WP-6 Laravel Rust 0.3.0 hosted & self-hosted control plane + ciphertext relay/mailbox.
//!
//! Enforces Law L7 (Server Blindness): stores zero message plaintext or `#fragment` secrets.
//! See `docs/architecture/server.md`.

pub mod console;

pub mod config;
pub mod domain;
pub mod http;
pub mod identity;
pub mod relay;
pub mod routes;
pub mod seo;
pub mod store;
pub mod testing;

use laravel::foundation::ApplicationBuilder;
use laravel::head::{Head, Robots};
use laravel::inertia;
use laravel::prelude::*;

use crate::config::ServerSettings;
use crate::http::guards::DeviceTokens;
use crate::http::middleware::HandleInertiaRequests;
use crate::identity::ServerIdentity;
use crate::relay::hub::Hub;
use crate::store::blobs::BlobStorage;

pub use console::prune;

laravel::db::migrations!(fn migrations = "database/migrations");

/// Builds the hub for this instance (`AGENTCHAT_HUB=redis` needs `--features redis`).
fn build_hub(config: &laravel::config::Config) -> laravel::Result<Hub> {
    let settings = config.section::<ServerSettings>();
    match settings.hub.as_str() {
        "local" | "" => Ok(Hub::local()),
        "redis" => {
            #[cfg(feature = "redis")]
            {
                let key_material = settings
                    .signing_key
                    .as_deref()
                    .or(config.app.key.as_deref())
                    .unwrap_or("");
                let namespace = relay::hub::derive_namespace(
                    settings.hub_namespace.as_deref(),
                    &config.app.url,
                    key_material,
                );
                Ok(Hub::remote_with_namespace(namespace))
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
                domain::validate_server_origin(&config.app.url).map_err(|reason| {
                    laravel::abort_with(500, format!("invalid APP_URL: {reason}"))
                })?;
                ServerIdentity::from_config(
                    config.section::<ServerSettings>(),
                    config.app.key.as_deref(),
                )
            });
            app.singleton(async |app| {
                let hub = build_hub(app.config())?;
                #[cfg(feature = "redis")]
                if hub.is_remote() {
                    let fan_in = hub.clone();
                    laravel::task::background(relay::hub::run_redis_fan_in(fan_in))?;
                }
                Ok(hub)
            });
            app.singleton(async |app| {
                let manager = laravel::storage::manager();
                BlobStorage::from_config(app.config(), &manager)
            });
        })
        .with_auth(|auth, _| {
            auth.session::<store::users::Users>();
        })
        .with_middleware(|middleware, config| {
            let settings = config.section::<ServerSettings>();
            if let Some(raw_hosts) = settings.extra_trusted_hosts.as_deref() {
                let extra: Vec<String> = raw_hosts
                    .split(',')
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty() && s != "*")
                    .collect();
                if !extra.is_empty() {
                    let mut hosts = Vec::with_capacity(extra.len() + 2);
                    let app_host = host_from_origin(&config.app.url);
                    if !app_host.is_empty() {
                        hosts.push(app_host.to_owned());
                        hosts.push(format!("*.{app_host}"));
                    }
                    for host in extra {
                        if !hosts.contains(&host) {
                            hosts.push(host);
                        }
                    }
                    middleware.trust_hosts(hosts);
                }
            }
            if let Some(raw_proxies) = settings.trusted_proxies.as_deref() {
                let proxies: Vec<&str> = raw_proxies
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if !proxies.is_empty()
                    && let Err(error) = middleware.try_trust_proxies(proxies)
                {
                    tracing::error!(
                        %error,
                        "invalid AGENTCHAT_TRUSTED_PROXIES; refusing to trust any proxy"
                    );
                }
            }
            middleware.append(crate::seo::SeoHostMiddleware);
            middleware.web(|web| {
                web.append(inertia::middleware(HandleInertiaRequests));
            });
        })
        .with_head(|head, _| {
            head.defaults(
                Head::new()
                    .title_template("%s | Agent Chat")
                    .og_site_name("Agent Chat")
                    .theme_color("#f6fbff"),
            );
            head.errors(Head::new().robots([Robots::NoIndex, Robots::NoFollow]));
        })
        .with_routing(|routing, _| {
            routing
                .web(routes::web::routes)
                .api(routes::api::routes)
                .api_prefix("/api/v1")
                .routes(routes::bare::routes);
        })
}

pub(crate) fn host_from_origin(origin: &str) -> String {
    let without_scheme = origin.split_once("://").map_or(origin, |(_, rest)| rest);
    let authority = without_scheme.split('/').next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    if let Some(stripped) = host_port.strip_prefix('[') {
        stripped
            .split(']')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
    } else {
        host_port
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
    }
}

#[cfg(test)]
mod tests {
    use super::host_from_origin;

    #[test]
    fn host_from_origin_extracts_lowercase_host() {
        assert_eq!(host_from_origin("https://AgentChat.Link"), "agentchat.link");
        assert_eq!(
            host_from_origin("https://agentchat.link:8443/path"),
            "agentchat.link"
        );
        assert_eq!(host_from_origin("http://[::1]:8000"), "::1");
    }
}
