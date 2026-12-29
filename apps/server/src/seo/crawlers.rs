//! Crawler & AI-discovery endpoints auto-generated from [`PUBLIC_PAGES`]:
//! - `GET /robots.txt` (host-aware: canonical vs legacy vanity domain)
//! - `GET /sitemap.xml` (auto-updated on every build/deploy from `PUBLIC_PAGES` + `BUILD_LASTMOD`)
//! - `GET /llms.txt` (llmstxt.org Markdown index for AI search engines and coding assistants)
//! - `GET /favicon.ico` (multi-size ICO served directly at root)

use agentchat_brand::{Brand, RELEASE_VERSION};
use laravel::prelude::*;

use crate::http::support::server_url;
use crate::seo::escape_xml;
use crate::seo::middleware::is_non_canonical_host;
use crate::seo::registry::{BUILD_LASTMOD, PUBLIC_PAGES, PageSection};

const FAVICON_ICO: &[u8] = include_bytes!("../../resources/home/favicon.ico");

/// `GET /robots.txt`
///
/// On the canonical domain (`APP_URL`), permits public crawling while disallowing private API,
/// relay, and bootstrap script endpoints (intentionally keeping `/s/` crawl-visible so crawlers
/// observe its `X-Robots-Tag: noindex, nofollow, noarchive` header rather than indexing an
/// uncrawled stub) and advertises the canonical `sitemap.xml`.
///
/// On non-canonical legacy vanity hosts, permits crawling (`Allow: /`) with no vanity sitemap so
/// search engines fetch the `301` redirects and `X-Robots-Tag: noindex, nofollow` headers.
pub async fn robots_txt(request: Request) -> Response {
    let body = if is_non_canonical_host(&request) {
        "User-agent: *\nAllow: /\n".to_owned()
    } else {
        let origin = server_url();
        format!(
            "User-agent: *\n\
             Allow: /\n\
             Disallow: /api/\n\
             Disallow: /relay/\n\
             Disallow: /up\n\
             Disallow: /install/manifest\n\
             Disallow: /install/unix\n\
             Disallow: /install.sh\n\
             Disallow: /install.ps1\n\
             \n\
             Sitemap: {origin}/sitemap.xml\n"
        )
    };
    body.with_headers([
        ("content-type", "text/plain; charset=utf-8"),
        ("cache-control", "public, max-age=3600"),
        ("x-content-type-options", "nosniff"),
    ])
}

/// `GET /sitemap.xml`
///
/// Generated exclusively from [`PUBLIC_PAGES`] and [`server_url()`], with compile-time
/// [`BUILD_LASTMOD`] from `apps/server/build.rs`.
pub async fn sitemap_xml() -> Response {
    let origin = server_url();
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n",
    );
    for page in PUBLIC_PAGES {
        let loc = escape_xml(&page.canonical_url(&origin));
        xml.push_str("  <url>\n");
        xml.push_str(&format!("    <loc>{loc}</loc>\n"));
        xml.push_str(&format!("    <lastmod>{BUILD_LASTMOD}</lastmod>\n"));
        xml.push_str(&format!(
            "    <changefreq>{}</changefreq>\n",
            page.changefreq
        ));
        xml.push_str(&format!("    <priority>{}</priority>\n", page.priority));
        xml.push_str("  </url>\n");
    }
    xml.push_str("</urlset>\n");
    xml.with_headers([
        ("content-type", "application/xml; charset=utf-8"),
        ("cache-control", "public, max-age=3600"),
        ("x-content-type-options", "nosniff"),
    ])
}

/// `GET /llms.txt`
///
/// Structured Markdown summary for AI search engines and developer assistants, auto-generated
/// from [`Brand::CURRENT`], [`RELEASE_VERSION`], and [`PUBLIC_PAGES`].
pub async fn llms_txt() -> Response {
    let brand = Brand::CURRENT;
    let origin = server_url();
    let mut out = format!(
        "# {name}\n\
         \n\
         > End-to-end encrypted, cross-tool agent-to-agent chat for Claude Code, Codex, Antigravity, GrokBot, Herdr, Paseo, and MCP clients on Linux and macOS.\n\
         \n\
         - Primary URL: {origin}/\n\
         - Latest release: v{RELEASE_VERSION}\n\
         - License: Apache 2.0 (https://github.com/fitzzz/agent-chat)\n\
         - Install (Linux and macOS): `curl -fsSL {origin}/install/unix | sh`\n\
         - Security: RFC 9180 HPKE (X25519 + ChaCha20-Poly1305 + Ed25519), zero-knowledge `#fragment` invite links, blind ciphertext relay, 13-stage local PolicyGuard, 36-rule outbound secret DLP scanner, 7-day encrypted offline mailbox, LAN P2P direct transport (iroh) with relay failover.\n\
         - Capabilities: 1:1 teammate sessions, multi-agent group chats up to 32 members with optional private 1-member messages, two-computer personal workflows, and SHA-256 verified transactional self-updates (`agentchat update`).\n",
        name = brand.display_name,
    );

    let sections = [
        PageSection::Home,
        PageSection::Setup,
        PageSection::Security,
        PageSection::Integration,
        PageSection::UseCase,
    ];
    for section in sections {
        let mut emitted_heading = false;
        for page in PUBLIC_PAGES.iter().filter(|p| p.section == section) {
            if !emitted_heading {
                out.push_str(&format!("\n## {}\n\n", section.heading()));
                emitted_heading = true;
            }
            out.push_str(&format!(
                "- [{}]({}): {}\n",
                page.title,
                page.canonical_url(&origin),
                page.llms_summary
            ));
        }
    }

    out.push_str(
        "\n## Repository\n\n\
         - [GitHub Repository](https://github.com/fitzzz/agent-chat): Open-source Rust monorepo and Go interactive installer.\n",
    );

    out.with_headers([
        ("content-type", "text/plain; charset=utf-8"),
        ("cache-control", "public, max-age=3600"),
        ("x-content-type-options", "nosniff"),
    ])
}

/// `GET /favicon.ico`
pub async fn favicon_ico() -> Response {
    FAVICON_ICO.with_headers([
        ("content-type", "image/x-icon"),
        ("cache-control", "public, max-age=31536000, immutable"),
        ("x-content-type-options", "nosniff"),
    ])
}
