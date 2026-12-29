//! `GET /s/{share}`: the zero-knowledge share landing page.
//!
//! The server renders only public, ciphertext-safe props. The browser reads `#v=1&k=...` from
//! `location.hash` (which browsers never send to servers), derives `k_desc` with WebCrypto
//! HKDF-SHA256, fetches `GET /api/v1/s/{share}/descriptor`, and decrypts it with AES-256-GCM.
//! The page sets `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, a strict CSP with
//! first-party scripts only, and lives outside the `web` group so it never sets cookies.

use agentchat_brand::Brand;
use agentchat_server_contract::web::ShareLandingPage;
use laravel::prelude::*;
use laravel::rate_limit::{self, Limit};
use laravel::view::Html;

use crate::domain::limits::DESCRIPTOR_FETCHES_PER_MINUTE;
use crate::domain::now_ms;
use crate::http::support::{install_commands, server_url};
use crate::store::{devices, shares, users};

/// First-party scripts/styles/fonts only, same-origin fetches only, no framing, no forms, no base.
pub const LANDING_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
     font-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; \
     frame-ancestors 'none'";

/// Headers on every landing-page response.
pub const LANDING_HEADERS: [(&str, &str); 8] = [
    ("content-security-policy", LANDING_CSP),
    ("referrer-policy", "no-referrer"),
    ("cache-control", "no-store"),
    ("x-robots-tag", "noindex, nofollow, noarchive"),
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("cross-origin-opener-policy", "same-origin"),
    (
        "permissions-policy",
        "camera=(), microphone=(), geolocation=()",
    ),
];

/// The landing script (WebCrypto descriptor decryption + handoff), served first-party.
pub const LANDING_JS: &str = include_str!("../../../../resources/js/share/landing.js");
/// The landing stylesheet, served first-party.
pub const LANDING_CSS: &str = include_str!("../../../../resources/css/landing.css");
/// Local Inter Variable font, served first-party (zero CDN, single font everywhere).
pub const INTER_FONT: &[u8] = include_bytes!("../../../../resources/fonts/InterVariable.woff2");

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

/// JSON safe to embed in a non-executable `<script type="application/json">` block.
fn embed_json(value: &impl serde::Serialize) -> laravel::Result<String> {
    Ok(serde_json::to_string(value)?
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026"))
}

async fn landing_props(share_id: &str) -> laravel::Result<Option<ShareLandingPage>> {
    let Some(share) = shares::find_share_by_public_id(share_id)
        .await?
        .filter(|share| share.is_usable(now_ms()))
    else {
        return Ok(None);
    };
    let Some(_session) = shares::find_session(share.shared_session_id)
        .await?
        .filter(|session| session.stopped_at.is_none())
    else {
        return Ok(None);
    };
    let Some(device) = devices::find(share.owner_device_id)
        .await?
        .filter(|device| device.revoked_at.is_none())
    else {
        return Ok(None);
    };
    let Some(owner) = users::find(device.user_id).await? else {
        return Ok(None);
    };
    let origin = server_url();
    Ok(Some(ShareLandingPage {
        share_id: share.share_id()?,
        server_url: origin.clone(),
        owner_display: owner.name,
        sealed_descriptor_b64: share.sealed_descriptor_b64,
        install_commands: install_commands(&origin),
    }))
}

fn page(title: &str, body: &str) -> String {
    let brand = Brand::CURRENT;
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta name=\"referrer\" content=\"no-referrer\">\n\
         <meta name=\"robots\" content=\"noindex, nofollow, noarchive\">\n<title>{title} · {product}</title>\n\
         <link rel=\"stylesheet\" href=\"/s-assets/landing.css\">\n</head>\n<body>\n{body}\n</body>\n</html>\n",
        title = escape_html(title),
        product = escape_html(brand.display_name),
    )
}

/// `GET /s/{share}`
pub async fn show(Params(share): Params<String>, request: Request) -> laravel::Result<Response> {
    let key = format!("share-landing:{}", request.ip());
    if rate_limit::attempt(&key, Limit::per_minute(DESCRIPTOR_FETCHES_PER_MINUTE))
        .await?
        .is_err()
    {
        let body = "<main class=\"card\"><h1>Too many requests</h1>\
                    <p>Please wait a moment before trying this link again.</p></main>";
        return Ok(Html::raw(page("Too many requests", body))
            .with_status(StatusCode::TOO_MANY_REQUESTS)
            .with_headers(LANDING_HEADERS));
    }
    let brand = Brand::CURRENT;
    let Some(props) = landing_props(&share).await? else {
        let body = "<main class=\"card\"><h1>This link is no longer available</h1>\
                    <p>Ask the person who shared it for a new link.</p></main>";
        return Ok(Html::raw(page("Link unavailable", body))
            .with_status(StatusCode::NOT_FOUND)
            .with_headers(LANDING_HEADERS));
    };
    let body = format!(
        "<header class=\"topbar\">\n\
         <div class=\"brand\" aria-label=\"{product}\"><svg class=\"brandmark\" viewBox=\"0 0 28 28\" aria-hidden=\"true\"><path d=\"M4 3h20v17H12l-6 5v-5H4V3Z\"/><rect x=\"8\" y=\"9\" width=\"4\" height=\"4\"/><rect x=\"16\" y=\"9\" width=\"4\" height=\"4\"/><rect x=\"10\" y=\"16\" width=\"8\" height=\"2\"/></svg><svg height=\"16\" viewBox=\"0 0 110 17\" fill=\"none\" style=\"width:auto;display:block;transform:translateY(1px)\" aria-hidden=\"true\"><path fill=\"currentColor\" fill-rule=\"evenodd\" d=\"M77 0h3v5h1v-1h5v1h1v1h1v8h-3v-7h-5v7h-3zM53 1h3v3h3v3h-3v4h3v3h-4v-1h-1v-1h-1v-5h-2v-3h2zM104 1h3v3h3v3h-3v4h3v3h-4v-1h-1v-1h-1v-5h-2v-3h2zM1 4h8v1h1v1h1v8h-9v-1h-1v-1h-1v-3h1v-1h1v-1h6v-1h-7zM15 4h9v12h-1v1h-8v-1h-1v-1h7v-2h-6v-1h-1v-1h-1v-5h1v-1h1zM28 4h7v1h1v1h1v4h-8v2h5v-1h3v1h-1v1h-1v1h-7v-1h-1v-1h-1v-6h1v-1h1zM39 4h3v1h1v-1h5v1h1v1h1v8h-3v-7h-5v7h-3zM67 4h7v1h1v2h-3v-1h-4v6h4v-1h3v2h-1v1h-7v-1h-1v-1h-1v-6h1v-1h1zM91 4h8v1h1v1h1v8h-9v-1h-1v-1h-1v-3h1v-1h1v-1h6v-1h-7zM17 6h-1v5h5v-5zM30 6h-1v2h5v-2zM4 10h-1v2h5v-2zM94 10h-1v2h5v-2z\"/></svg></div>\n\
         <span class=\"context\">Session invitation</span>\n\
         </header>\n\
         <main class=\"invite-page\" id=\"landing\" data-state=\"loading\" data-scheme=\"{scheme}\" \
         data-product=\"{product}\">\n\
         <div class=\"invite-hero\">\n\
         <div class=\"invite-icon\" aria-hidden=\"true\">&#x2328;</div>\n\
         <div>\n\
         <p class=\"eyebrow\">{product}</p>\n\
         <h1 id=\"session-label\">{owner} shared an agent session with you</h1>\n\
         <p id=\"title\" class=\"sub\">{owner} shared an agent session with you.</p>\n\
         </div>\n\
         </div>\n\
         <p id=\"status\" class=\"muted\">Unlocking the session details on this device…</p>\n\
         <div id=\"invite-body\" hidden>\n\
         <section id=\"details\" class=\"meta-strip\" hidden>\n\
         <span><span class=\"meta-label\">Runs in</span> <strong id=\"harness\"></strong></span>\n\
         <span><span class=\"meta-label\">Answers</span> <strong id=\"answering\"></strong></span>\n\
         </section>\n\
         <div class=\"seg\" role=\"tablist\" aria-label=\"Setup status\">\n\
         <button id=\"tab-installed\" class=\"seg-btn active\" type=\"button\" role=\"tab\" aria-selected=\"true\">App installed</button>\n\
         <button id=\"tab-need-app\" class=\"seg-btn\" type=\"button\" role=\"tab\" aria-selected=\"false\">Need the app</button>\n\
         </div>\n\
         <section id=\"installed\" class=\"panel\">\n\
         <p class=\"panel-copy\">Open this invitation in {product} to request access through your local app, or copy a one-line message for any agent you already have open.</p>\n\
         <div class=\"actions\">\n\
         <a id=\"open\" class=\"button\" href=\"#\">Connect a session &rarr;</a>\n\
         <button id=\"copy-prompt\" class=\"button secondary\" type=\"button\">Copy message for your agent</button>\n\
         </div>\n\
         <p class=\"hint\">The copied message includes this link's private secret key. Paste it only into an agent you trust.</p>\n\
         </section>\n\
         <section id=\"not-installed\" class=\"panel\" hidden>\n\
         <div class=\"step-block\">\n\
         <p class=\"step-label\">Step 1 · Install on Linux or macOS</p>\n\
         <div id=\"download-buttons\" class=\"download-grid\"></div>\n\
         <div id=\"selected-command-wrap\" class=\"command-box\" hidden>\n\
         <div class=\"command-head\">\n\
         <span id=\"selected-command-label\" class=\"meta-label\"></span>\n\
         <button id=\"copy-command\" class=\"button small secondary\" type=\"button\">Copy command</button>\n\
         </div>\n\
         <pre id=\"selected-command\" class=\"command-text\"></pre>\n\
         </div>\n\
         <ul id=\"install-commands\" hidden></ul>\n\
         </div>\n\
         <div class=\"step-block\">\n\
         <p class=\"step-label\">Step 2 · Open the invitation again</p>\n\
         <p class=\"hint\">Once signed in, open this invitation link again to join the session.</p>\n\
         </div>\n\
         </section>\n\
         </div>\n\
         <p id=\"error\" class=\"error\" hidden></p>\n\
         <noscript><p class=\"error\">This page decrypts the invite on your device and needs JavaScript.</p></noscript>\n\
         </main>\n\
         <script type=\"application/json\" id=\"share-props\">{props}</script>\n\
         <script type=\"module\" src=\"/s-assets/landing.js\"></script>",
        scheme = escape_html(brand.url_scheme),
        product = escape_html(brand.display_name),
        owner = escape_html(&props.owner_display),
        props = embed_json(&props)?,
    );
    Ok(Html::raw(page("Shared session", &body)).with_headers(LANDING_HEADERS))
}

/// `GET /s-assets/landing.js`
pub async fn script() -> Response {
    LANDING_JS.with_headers([
        ("content-type", "text/javascript; charset=utf-8"),
        ("cache-control", "no-cache"),
        ("x-content-type-options", "nosniff"),
    ])
}

/// `GET /s-assets/landing.css`
pub async fn stylesheet() -> Response {
    LANDING_CSS.with_headers([
        ("content-type", "text/css; charset=utf-8"),
        ("cache-control", "no-cache"),
        ("x-content-type-options", "nosniff"),
    ])
}

/// `GET /s-assets/InterVariable.woff2`
pub async fn inter_font() -> Response {
    INTER_FONT.with_headers([
        ("content-type", "font/woff2"),
        ("cache-control", "public, max-age=31536000, immutable"),
        ("x-content-type-options", "nosniff"),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_json_cannot_close_the_script_element() {
        let json =
            embed_json(&serde_json::json!({ "x": "</script><script>alert(1)</script>&" })).unwrap();
        assert!(!json.contains('<'));
        assert!(!json.contains('>'));
        assert!(!json.contains('&'));
    }

    #[test]
    fn html_is_escaped() {
        assert_eq!(
            escape_html("<a href='x'>&\""),
            "&lt;a href=&#39;x&#39;&gt;&amp;&quot;"
        );
    }

    #[test]
    fn csp_allows_no_third_party_origins() {
        for directive in LANDING_CSP.split(';') {
            assert!(!directive.contains("http"), "{directive}");
            assert!(!directive.contains("unsafe"), "{directive}");
            assert!(!directive.contains('*'), "{directive}");
        }
    }
}
