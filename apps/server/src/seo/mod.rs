//! First-party SEO, crawlability, dual-host canonicalization, and public page registry.
//!
//! Single source of truth for indexable public pages (`registry::PUBLIC_PAGES`), auto-generated
//! `/robots.txt`, `/sitemap.xml`, `/llms.txt`, `/favicon.ico`, JSON-LD structured data, and the
//! global `SeoHostMiddleware` that keeps legacy vanity domains (`AGENTCHAT_EXTRA_TRUSTED_HOSTS`)
//! operational for existing agents while preventing duplicate-content indexing.

pub mod crawlers;
pub mod middleware;
pub mod pages;
pub mod registry;
pub mod schema;

pub use middleware::SeoHostMiddleware;
pub use registry::{BANNED_FLUFF_WORDS, HOME_PAGE, INSTALL_PAGE, PUBLIC_PAGES, PublicPageSpec};

/// Escapes HTML text and attribute values safely.
#[must_use]
pub fn escape_html(raw: &str) -> String {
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

/// Escapes XML text values safely for `sitemap.xml`.
#[must_use]
pub fn escape_xml(raw: &str) -> String {
    escape_html(raw).replace("&#39;", "&apos;")
}

/// Serializes JSON safely for embedding inside `<script type="application/ld+json">` or
/// `<script type="application/json">` without any risk of closing the script tag.
///
/// # Errors
///
/// Returns a serialization error only if `value` fails `serde_json::to_string`.
pub fn embed_json(value: &impl serde::Serialize) -> Result<String, serde_json::Error> {
    Ok(serde_json::to_string(value)?
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026"))
}
