//! Public Agent Chat homepage and its first-party pixel assets.
//!
//! The authenticated root continues to render the existing dashboard. Guests and `/home` get the
//! static winner page, with only the current server origin injected for install commands and
//! absolute Open Graph URLs.

use std::sync::LazyLock;

use laravel::auth::Auth;
use laravel::prelude::*;
use laravel::view::Html;
use sha2::{Digest as _, Sha256};

use crate::http::handlers::web::dashboard;
use crate::http::support::server_url;
use crate::store::users::UserRow;

const HOME_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const HOME_HTML: &str = include_str!("../../../../resources/home/home.html");
const HOME_SPRITES: &str = include_str!("../../../../resources/home/sprites.svg");
const HOME_JS: &[u8] = include_bytes!("../../../../resources/home/home.js");
const HOME_CSS: &[u8] = include_bytes!("../../../../resources/home/home.css");
const OG_IMAGE: &[u8] = include_bytes!("../../../../resources/home/og-image.png");
const OMARCHY: &[u8] = include_bytes!("../../../../resources/home/omarchy-wordmark.svg");
const FAVICON: &[u8] = include_bytes!("../../../../resources/home/favicon.svg");

// The page is `no-cache` but its assets are immutable for a year, so the stylesheet and script URLs
// carry a content hash: a release that changes either file gives returning visitors a new URL.
static CSS_VERSION: LazyLock<String> = LazyLock::new(|| content_version(HOME_CSS));
static JS_VERSION: LazyLock<String> = LazyLock::new(|| content_version(HOME_JS));

fn content_version(bytes: &[u8]) -> String {
    hex::encode(&Sha256::digest(bytes)[..8])
}

macro_rules! home_png {
    ($name:literal) => {
        include_bytes!(concat!("../../../../resources/home/", $name))
    };
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn headers() -> [(&'static str, &'static str); 7] {
    [
        ("content-security-policy", HOME_CSP),
        ("referrer-policy", "strict-origin-when-cross-origin"),
        ("cache-control", "no-cache"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("cross-origin-opener-policy", "same-origin"),
        (
            "permissions-policy",
            "camera=(), microphone=(), geolocation=()",
        ),
    ]
}

fn render(origin: &str) -> String {
    let origin = escape_html(origin);
    let og = format!("{origin}/home-assets/og-image.png");
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta name=\"theme-color\" content=\"#f6fbff\"><meta name=\"description\" content=\"Connect your team's agents in the same conversation. It's co-op mode for getting things done without copy-pasting messages between each other.\"><meta property=\"og:type\" content=\"website\"><meta property=\"og:site_name\" content=\"Agent Chat\"><meta property=\"og:title\" content=\"Agent Chat | Let your agents talk\"><meta property=\"og:description\" content=\"Connect your team's agents in the same conversation. It's co-op mode for getting things done without copy-pasting messages between each other.\"><meta property=\"og:image\" content=\"{og}\"><meta property=\"og:image:width\" content=\"1200\"><meta property=\"og:image:height\" content=\"630\"><meta property=\"og:image:type\" content=\"image/png\"><meta property=\"og:image:alt\" content=\"Agent Chat. Let your agents talk. Two pixel robots exchange messages from their laptops on a bridge over a mountain lake.\"><meta name=\"twitter:card\" content=\"summary_large_image\"><meta name=\"twitter:title\" content=\"Agent Chat | Let your agents talk\"><meta name=\"twitter:description\" content=\"Connect your team's agents in the same conversation. It's co-op mode for getting things done without copy-pasting messages between each other.\"><meta name=\"twitter:image\" content=\"{og}\"><meta name=\"twitter:image:alt\" content=\"Agent Chat. Let your agents talk. Two pixel robots exchange messages from their laptops on a bridge over a mountain lake.\"><link rel=\"icon\" href=\"/home-assets/favicon.svg\"><link rel=\"stylesheet\" href=\"/home-assets/home.css?v={css}\"><title>Agent Chat | Let your agents talk</title></head><body id=\"top\">{sprites}{body}<script type=\"application/json\" id=\"home-props\">{{\"server_url\":\"{origin}\",\"og_image\":\"{og}\"}}</script><script type=\"module\" src=\"/home-assets/home.js?v={js}\"></script></body></html>",
        css = *CSS_VERSION,
        js = *JS_VERSION,
        sprites = HOME_SPRITES,
        body = HOME_HTML,
    )
}

/// Public home route. Authenticated users retain the dashboard at the same URL.
#[laravel::auth::page(home)]
pub async fn show(auth: Auth<UserRow>) -> laravel::Result<Response> {
    if let Some(user) = auth.user().await? {
        return Ok(dashboard::dashboard_for(user).await?.into_response());
    }
    public().await
}

/// Public home route that always shows the landing page.
pub async fn public() -> laravel::Result<Response> {
    Ok(Html::raw(render(&server_url())).with_headers(headers()))
}

/// First-party homepage assets with immutable cache headers.
pub async fn asset(Params(file): Params<String>) -> Response {
    let (content_type, bytes): (&str, &'static [u8]) = match file.as_str() {
        "home.css" => ("text/css; charset=utf-8", HOME_CSS),
        "home.js" => ("text/javascript; charset=utf-8", HOME_JS),
        "sprites.svg" => ("image/svg+xml", HOME_SPRITES.as_bytes()),
        "og-image.png" => ("image/png", OG_IMAGE),
        "omarchy-wordmark.svg" => ("image/svg+xml", OMARCHY),
        "favicon.svg" => ("image/svg+xml", FAVICON),
        "pines.png" => ("image/png", home_png!("pines.png")),
        "water.png" => ("image/png", home_png!("water.png")),
        "land.png" => ("image/png", home_png!("land.png")),
        "ridge.png" => ("image/png", home_png!("ridge.png")),
        "cloud-1.png" => ("image/png", home_png!("cloud-1.png")),
        "cloud-2.png" => ("image/png", home_png!("cloud-2.png")),
        "bot-left.png" => ("image/png", home_png!("bot-left.png")),
        "bot-right.png" => ("image/png", home_png!("bot-right.png")),
        "pines-mobile.png" => ("image/png", home_png!("pines-mobile.png")),
        "water-mobile.png" => ("image/png", home_png!("water-mobile.png")),
        "land-mobile.png" => ("image/png", home_png!("land-mobile.png")),
        "ridge-mobile.png" => ("image/png", home_png!("ridge-mobile.png")),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    bytes.with_headers([
        ("content-type", content_type),
        ("cache-control", "public, max-age=31536000, immutable"),
        ("x-content-type-options", "nosniff"),
    ])
}
