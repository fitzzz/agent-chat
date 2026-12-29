//! Global host-aware SEO middleware.
//!
//! Enforces two invariants without ever breaking existing agents on legacy vanity domains:
//! 1. On any non-canonical trusted host (such as `agent-chat-production-aqqdz8.laravel.cloud`
//!    when `APP_URL` is `https://agentchat.link`):
//!    - Guest `GET`/`HEAD` requests to public marketing pages (`/`, `/home`, `/install`,
//!      `/sitemap.xml`, `/llms.txt`, `/security`, `/integrations*`, `/use-cases*`) receive a
//!      permanent `301` redirect to `APP_URL` plus `X-Robots-Tag: noindex, nofollow`.
//!    - `GET /robots.txt` passes through (returning `Allow: /` so crawlers can observe the `301`
//!      and `X-Robots-Tag` headers) with `X-Robots-Tag: noindex, nofollow`.
//!    - All existing-agent and session routes (`/api/*`, `/relay/*`, `/.well-known/*`,
//!      `/install/manifest`, `/install/unix`, `/install.sh`, `/install.ps1`, `/s/*`, `/login`,
//!      `/register`, authenticated dashboard) continue serving normally with
//!      `X-Robots-Tag: noindex, nofollow`.
//! 2. On the canonical host (`APP_URL`):
//!    - Private/API/invite routes always carry `X-Robots-Tag: noindex, nofollow` (with
//!      `noarchive` on `/s/*`).
//!    - Alias/auth utility routes (`/home`, `/login`, `/register`) carry `X-Robots-Tag: noindex, follow`.
//!    - Public indexable pages (`/`, `/install` for guests) carry no `noindex` header.

use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
use laravel::http::{Middleware, Next, Request, Response};

use crate::http::support::server_url;
use crate::seo::registry::{
    NOINDEX_FOLLOW_EXACT, NOINDEX_NOFOLLOW_PREFIXES, is_always_redirect_public_path,
};

const X_ROBOTS_TAG: HeaderName = HeaderName::from_static("x-robots-tag");
const VARY: HeaderName = HeaderName::from_static("vary");
const LOCATION: HeaderName = HeaderName::from_static("location");
const NOINDEX_NOFOLLOW: &str = "noindex, nofollow";
const NOINDEX_NOFOLLOW_NOARCHIVE: &str = "noindex, nofollow, noarchive";
const NOINDEX_FOLLOW: &str = "noindex, follow";

/// Global middleware enforcing host canonicalization and per-route `X-Robots-Tag` headers.
#[derive(Clone, Copy, Debug, Default)]
pub struct SeoHostMiddleware;

/// Returns `true` when `request` arrived on a trusted non-canonical host (for example a legacy
/// vanity domain configured via `AGENTCHAT_EXTRA_TRUSTED_HOSTS`).
#[must_use]
pub fn is_non_canonical_host(request: &Request) -> bool {
    let req_host = crate::host_from_origin(&request.origin());
    let canonical_host = crate::host_from_origin(&server_url());
    !req_host.is_empty()
        && !canonical_host.is_empty()
        && !req_host.eq_ignore_ascii_case(&canonical_host)
}

/// Builds a permanent `301` redirect to the canonical `APP_URL` origin for a guest request on a
/// legacy vanity host, carrying `X-Robots-Tag: noindex, nofollow` and `Vary`.
pub fn vanity_guest_redirect(request: &Request, target_path: &str) -> Response {
    let target = redirect_target(&server_url(), target_path, request.uri().query());
    let mut response = Response::new(StatusCode::MOVED_PERMANENTLY);
    if let Ok(loc) = HeaderValue::from_str(&target) {
        response.headers_mut().insert(LOCATION, loc);
    }
    response
        .headers_mut()
        .insert(X_ROBOTS_TAG, HeaderValue::from_static(NOINDEX_NOFOLLOW));
    response
        .headers_mut()
        .insert(VARY, HeaderValue::from_static("Host, Cookie"));
    response
}

fn redirect_target(canonical_origin: &str, path: &str, query: Option<&str>) -> String {
    let base = canonical_origin.trim_end_matches('/');
    let target_path = if path == "/home" { "/" } else { path };
    match query {
        Some(q) if !q.is_empty() && path != "/home" => format!("{base}{target_path}?{q}"),
        _ => format!("{base}{target_path}"),
    }
}

fn has_prefix_or_exact(path: &str, prefix: &str) -> bool {
    if prefix.ends_with('/') {
        path.starts_with(prefix)
    } else {
        path == prefix || path.starts_with(&format!("{prefix}/"))
    }
}

fn set_robots_header(response: &mut Response, value: &'static str, overwrite: bool) {
    let headers = response.headers_mut();
    if overwrite || !headers.contains_key(&X_ROBOTS_TAG) {
        headers.insert(X_ROBOTS_TAG, HeaderValue::from_static(value));
    }
}

impl Middleware for SeoHostMiddleware {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let non_canonical = is_non_canonical_host(&request);
        let path = request.path().to_owned();
        let method = request.method().clone();
        let query = request.uri().query().map(str::to_owned);

        if non_canonical {
            let is_safe_method = method == Method::GET || method == Method::HEAD;
            if is_safe_method && path != "/robots.txt" && is_always_redirect_public_path(&path) {
                let target = redirect_target(&server_url(), &path, query.as_deref());
                let mut response = Response::new(StatusCode::MOVED_PERMANENTLY);
                if let Ok(loc) = HeaderValue::from_str(&target) {
                    response.headers_mut().insert(LOCATION, loc);
                }
                response
                    .headers_mut()
                    .insert(X_ROBOTS_TAG, HeaderValue::from_static(NOINDEX_NOFOLLOW));
                response
                    .headers_mut()
                    .insert(VARY, HeaderValue::from_static("Host"));
                return Ok(response);
            }

            let mut response = next.run(request).await;
            if path.starts_with("/s/") {
                set_robots_header(&mut response, NOINDEX_NOFOLLOW_NOARCHIVE, true);
            } else {
                set_robots_header(&mut response, NOINDEX_NOFOLLOW, true);
            }
            return Ok(response);
        }

        let mut response = next.run(request).await;
        if path.starts_with("/s/") {
            set_robots_header(&mut response, NOINDEX_NOFOLLOW_NOARCHIVE, false);
        } else if NOINDEX_NOFOLLOW_PREFIXES
            .iter()
            .any(|prefix| has_prefix_or_exact(&path, prefix))
        {
            set_robots_header(&mut response, NOINDEX_NOFOLLOW, false);
        } else if NOINDEX_FOLLOW_EXACT.contains(&path.as_str()) {
            set_robots_header(&mut response, NOINDEX_FOLLOW, false);
        }

        Ok(response)
    }
}
