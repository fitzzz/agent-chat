//! Public Agent Chat homepage and its first-party pixel assets.
//!
//! The authenticated root continues to render the existing dashboard. Guests and `/home` get the
//! static winner page, with canonical URLs, JSON-LD structured data, Open Graph metadata, and
//! content-hashed assets derived from the current server origin.

use std::sync::LazyLock;

use laravel::auth::Auth;
use laravel::prelude::*;
use laravel::view::Html;
use sha2::{Digest as _, Sha256};

use crate::http::handlers::web::dashboard;
use crate::http::support::server_url;
use crate::seo::escape_html;
use crate::seo::registry::HOME_PAGE;
use crate::seo::schema::home_json_ld;
use crate::store::users::UserRow;

pub(crate) const HOME_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const HOME_HTML: &str = include_str!("../../../../resources/home/home.html");
pub(crate) const HOME_SPRITES: &str = include_str!("../../../../resources/home/sprites.svg");
const HOME_JS: &[u8] = include_bytes!("../../../../resources/home/home.js");
const HOME_CSS: &[u8] = include_bytes!("../../../../resources/home/home.css");
const INSTALL_CSS: &[u8] = include_bytes!("../../../../resources/home/install.css");
const INSTALL_JS: &[u8] = include_bytes!("../../../../resources/home/install.js");
const OG_IMAGE: &[u8] = include_bytes!("../../../../resources/home/og-image.png");
const OMARCHY: &[u8] = include_bytes!("../../../../resources/home/omarchy-wordmark.svg");
const FAVICON: &[u8] = include_bytes!("../../../../resources/home/favicon.svg");
const ICON_48: &[u8] = include_bytes!("../../../../resources/home/icon-48.png");
const APPLE_TOUCH_ICON: &[u8] = include_bytes!("../../../../resources/home/apple-touch-icon.png");

// The page is `no-cache` but its assets are immutable for a year, so the stylesheet and script URLs
// carry a content hash: a release that changes either file gives returning visitors a new URL.
static CSS_VERSION: LazyLock<String> = LazyLock::new(|| content_version(HOME_CSS));
static JS_VERSION: LazyLock<String> = LazyLock::new(|| content_version(HOME_JS));
static INSTALL_CSS_VERSION: LazyLock<String> = LazyLock::new(|| content_version(INSTALL_CSS));
static INSTALL_JS_VERSION: LazyLock<String> = LazyLock::new(|| content_version(INSTALL_JS));

fn content_version(bytes: &[u8]) -> String {
    hex::encode(&Sha256::digest(bytes)[..8])
}

pub(crate) fn home_css_version() -> &'static str {
    &CSS_VERSION
}

pub(crate) fn install_css_version() -> &'static str {
    &INSTALL_CSS_VERSION
}

pub(crate) fn install_js_version() -> &'static str {
    &INSTALL_JS_VERSION
}

macro_rules! home_png {
    ($name:literal) => {
        include_bytes!(concat!("../../../../resources/home/", $name))
    };
}

fn guest_headers() -> [(&'static str, &'static str); 8] {
    [
        ("content-security-policy", HOME_CSP),
        ("referrer-policy", "strict-origin-when-cross-origin"),
        ("cache-control", "no-cache"),
        ("vary", "Cookie"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("cross-origin-opener-policy", "same-origin"),
        (
            "permissions-policy",
            "camera=(), microphone=(), geolocation=()",
        ),
    ]
}

fn alias_headers() -> [(&'static str, &'static str); 8] {
    [
        ("content-security-policy", HOME_CSP),
        ("referrer-policy", "strict-origin-when-cross-origin"),
        ("cache-control", "no-cache"),
        ("x-robots-tag", "noindex, follow"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("cross-origin-opener-policy", "same-origin"),
        (
            "permissions-policy",
            "camera=(), microphone=(), geolocation=()",
        ),
    ]
}

fn render(origin: &str, is_alias_home: bool) -> String {
    let clean_origin = origin.trim_end_matches('/');
    let escaped_origin = escape_html(clean_origin);
    let canonical = escape_html(&HOME_PAGE.canonical_url(clean_origin));
    let title = escape_html(HOME_PAGE.title);
    let description = escape_html(HOME_PAGE.description);
    let og = format!("{escaped_origin}{}", HOME_PAGE.og_image_path);
    let og_alt = escape_html(HOME_PAGE.og_image_alt);
    let robots_meta = if is_alias_home {
        "<meta name=\"robots\" content=\"noindex, follow\">"
    } else {
        ""
    };
    let json_ld = home_json_ld(clean_origin);
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta name=\"theme-color\" content=\"#f6fbff\">{robots_meta}<meta name=\"description\" content=\"{description}\"><link rel=\"canonical\" href=\"{canonical}\"><meta property=\"og:type\" content=\"website\"><meta property=\"og:site_name\" content=\"Agent Chat\"><meta property=\"og:url\" content=\"{canonical}\"><meta property=\"og:title\" content=\"{title}\"><meta property=\"og:description\" content=\"{description}\"><meta property=\"og:image\" content=\"{og}\"><meta property=\"og:image:width\" content=\"1200\"><meta property=\"og:image:height\" content=\"630\"><meta property=\"og:image:type\" content=\"image/png\"><meta property=\"og:image:alt\" content=\"{og_alt}\"><meta name=\"twitter:card\" content=\"summary_large_image\"><meta name=\"twitter:title\" content=\"{title}\"><meta name=\"twitter:description\" content=\"{description}\"><meta name=\"twitter:image\" content=\"{og}\"><meta name=\"twitter:image:alt\" content=\"{og_alt}\"><link rel=\"icon\" href=\"/home-assets/favicon.svg\" type=\"image/svg+xml\"><link rel=\"icon\" href=\"/home-assets/icon-48.png\" sizes=\"48x48\" type=\"image/png\"><link rel=\"apple-touch-icon\" href=\"/home-assets/apple-touch-icon.png\"><link rel=\"stylesheet\" href=\"/home-assets/home.css?v={css}\"><title>{title}</title>{json_ld}</head><body id=\"top\">{sprites}{body}<script type=\"application/json\" id=\"home-props\">{{\"server_url\":\"{escaped_origin}\",\"og_image\":\"{og}\"}}</script><script type=\"module\" src=\"/home-assets/home.js?v={js}\"></script></body></html>",
        css = *CSS_VERSION,
        js = *JS_VERSION,
        sprites = HOME_SPRITES,
        body = HOME_HTML,
    )
}

/// Public home route. Authenticated users retain the dashboard at the same URL.
#[laravel::auth::page(home)]
pub async fn show(auth: Auth<UserRow>, request: Request) -> laravel::Result<Response> {
    if let Some(user) = auth.user().await? {
        return Ok(dashboard::dashboard_for(user)
            .await?
            .with_headers([("x-robots-tag", "noindex, nofollow"), ("vary", "Cookie")])
            .into_response());
    }
    if crate::seo::middleware::is_non_canonical_host(&request) {
        return Ok(crate::seo::middleware::vanity_guest_redirect(&request, "/"));
    }
    Ok(Html::raw(render(&server_url(), false)).with_headers(guest_headers()))
}

/// Public home alias route that always shows the landing page (canonicalized to `/`, `noindex, follow`).
pub async fn public() -> laravel::Result<Response> {
    Ok(Html::raw(render(&server_url(), true)).with_headers(alias_headers()))
}

/// First-party homepage assets with immutable cache headers.
pub async fn asset(Params(file): Params<String>) -> Response {
    let (content_type, bytes): (&str, &'static [u8]) = match file.as_str() {
        "home.css" => ("text/css; charset=utf-8", HOME_CSS),
        "home.js" => ("text/javascript; charset=utf-8", HOME_JS),
        "install.css" => ("text/css; charset=utf-8", INSTALL_CSS),
        "install.js" => ("text/javascript; charset=utf-8", INSTALL_JS),
        "sprites.svg" => ("image/svg+xml", HOME_SPRITES.as_bytes()),
        "og-image.png" => ("image/png", OG_IMAGE),
        "omarchy-wordmark.svg" => ("image/svg+xml", OMARCHY),
        "favicon.svg" => ("image/svg+xml", FAVICON),
        "icon-48.png" => ("image/png", ICON_48),
        "apple-touch-icon.png" => ("image/png", APPLE_TOUCH_ICON),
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
