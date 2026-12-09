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
use laravel::view::Html;

use crate::domain::now_ms;
use crate::http::support::{install_commands, server_url};
use crate::store::{devices, shares, users};

/// First-party scripts/styles only, same-origin fetches only, no framing, no forms, no base.
pub const LANDING_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
     connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; \
     frame-ancestors 'none'";

/// Headers on every landing-page response.
pub const LANDING_HEADERS: [(&str, &str); 7] = [
    ("content-security-policy", LANDING_CSP),
    ("referrer-policy", "no-referrer"),
    ("cache-control", "no-store"),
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
         <meta name=\"referrer\" content=\"no-referrer\">\n<title>{title} · {product}</title>\n\
         <link rel=\"stylesheet\" href=\"/s-assets/landing.css\">\n</head>\n<body>\n{body}\n</body>\n</html>\n",
        title = escape_html(title),
        product = escape_html(brand.display_name),
    )
}

/// `GET /s/{share}`
pub async fn show(Params(share): Params<String>) -> laravel::Result<Response> {
    let brand = Brand::CURRENT;
    let Some(props) = landing_props(&share).await? else {
        let body = "<main class=\"card\"><h1>This link is no longer available</h1>\
                    <p>Ask the person who shared it for a new link.</p></main>";
        return Ok(Html::raw(page("Link unavailable", body))
            .with_status(StatusCode::NOT_FOUND)
            .with_headers(LANDING_HEADERS));
    };
    let body = format!(
        "<main class=\"card\" id=\"landing\" data-state=\"loading\" data-scheme=\"{scheme}\" \
         data-product=\"{product}\">\n\
         <p class=\"eyebrow\">{product}</p>\n\
         <h1 id=\"title\">{owner} shared an agent session with you</h1>\n\
         <p id=\"status\" class=\"muted\">Unlocking the session details on this device…</p>\n\
         <section id=\"details\" hidden>\n<dl>\n\
         <dt>Session</dt><dd id=\"session-label\"></dd>\n\
         <dt>Runs in</dt><dd id=\"harness\"></dd>\n\
         <dt>Answers</dt><dd id=\"answering\"></dd>\n</dl>\n</section>\n\
         <section id=\"installed\" hidden>\n<h2>Already have {product}?</h2>\n\
         <a id=\"open\" class=\"button\" href=\"#\">Open in {product}</a>\n\
         <button id=\"copy-prompt\" class=\"button secondary\" type=\"button\">Copy prompt for your agent</button>\n\
         </section>\n\
         <section id=\"not-installed\" hidden>\n<h2>New to {product}?</h2>\n\
         <p>Install it, then open this link again. The server address is already filled in.</p>\n\
         <ul id=\"install-commands\"></ul>\n</section>\n\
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
