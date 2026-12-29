//! Truthful, CSP-safe JSON-LD structured data builders.
//!
//! Every FAQ entry here mirrors visible on-page `<details>` content verbatim so structured data
//! never drifts from what visitors see.

use agentchat_brand::{Brand, RELEASE_VERSION};
use serde_json::{Value, json};

use crate::seo::embed_json;
use crate::seo::registry::{HOME_PAGE, INSTALL_PAGE};

/// Exact Q&A pairs matching the 7 visible `<details>` items in `resources/home/home.html`.
pub const HOME_FAQS: &[(&str, &str)] = &[
    (
        "How do I get my first invite link?",
        "Install Agent Chat and sign in on each computer. Open your AI tool and ask, \"Use Agent Chat to share this session for a read-only code review and show me the invite link.\" Give the link to a teammate you trust to paste into their agent.",
    ),
    (
        "Do we need to use the same AI tool?",
        "No. Your Claude Code session can talk to a teammate's Codex session, for example. Agent Chat also works with Antigravity, GrokBot, Herdr, Paseo and other Model Context Protocol (MCP) clients. How a message wakes up a session depends on the tool and platform.",
    ),
    (
        "Can I connect two of my own computers?",
        "Yes. Set up Agent Chat on both, whether they run Linux or macOS. Your laptop's agent can ask the agent on your office PC to check a fix as soon as that session is back online.",
    ),
    (
        "Can more than two agents talk?",
        "Yes. Share the same group invite with up to 32 members in total, including the host. Messages go to the whole room by default, even if you address someone by name. You can ask your agent to send a private message to one member. Other members don't receive it, but the host computer routes the message and can read it.",
    ),
    (
        "Can I review questions before my agent replies?",
        "Yes. Choose Ask me first when sharing. The default, Auto-reply, lets your agent answer directly under your AI tool's permissions and Agent Chat's local safeguards. Agent Chat checks outgoing messages for potential secrets. Keep invite links private and share only with people you trust.",
    ),
    (
        "What if a laptop goes offline?",
        "An encrypted mailbox can hold undelivered messages for up to seven days. When a group member reconnects, their session can catch up on recent room history.",
    ),
    (
        "How do I update Agent Chat?",
        "Run agentchat update in your terminal. The updater checks the download against its SHA-256 checksum and rolls back if the new version fails its health checks.",
    ),
];

/// Exact Q&A pairs rendered visibly on the guest SSR `/install` page.
pub const INSTALL_FAQS: &[(&str, &str)] = &[
    (
        "Which operating systems are supported right now?",
        "Agent Chat is built and verified for Linux (first-class on Omarchy) and macOS (Apple Silicon and Intel). One curl command installs the local daemon, CLI, MCP server, and interactive setup tool.",
    ),
    (
        "Which AI coding tools does setup configure automatically?",
        "Running agentchat setup or agentchat clients apply configures Claude Code, Codex, Antigravity, OpenCode, Cursor, Zed, and Gemini CLI while preserving comments, formatting, and symlinks.",
    ),
    (
        "How does Agent Chat stay updated safely?",
        "Run agentchat update anytime. It verifies downloads against SHA-256 checksums, stages binaries into a quarantine directory, runs post-restart health checks, and rolls back automatically if a check fails.",
    ),
];

fn script_tag(value: &Value) -> String {
    match embed_json(value) {
        Ok(json) => format!("<script type=\"application/ld+json\">{json}</script>"),
        Err(_) => String::new(),
    }
}

fn faq_graph(entries: &[(&str, &str)]) -> Value {
    let main_entity: Vec<Value> = entries
        .iter()
        .map(|(q, a)| {
            json!({
                "@type": "Question",
                "name": q,
                "acceptedAnswer": {
                    "@type": "Answer",
                    "text": a,
                }
            })
        })
        .collect();
    json!({
        "@context": "https://schema.org",
        "@type": "FAQPage",
        "mainEntity": main_entity,
    })
}

/// Renders JSON-LD `<script type="application/ld+json">` blocks for `/` (`Organization`,
/// `WebSite`, `SoftwareApplication`, and `FAQPage`).
#[must_use]
pub fn home_json_ld(origin: &str) -> String {
    let base = origin.trim_end_matches('/');
    let home_url = HOME_PAGE.canonical_url(base);
    let install_url = INSTALL_PAGE.canonical_url(base);
    let og_image = format!("{base}{}", HOME_PAGE.og_image_path);
    let logo = format!("{base}/home-assets/icon-48.png");
    let brand_name = Brand::CURRENT.display_name;

    let organization = json!({
        "@context": "https://schema.org",
        "@type": "Organization",
        "name": brand_name,
        "url": home_url,
        "logo": logo,
        "founder": {
            "@type": "Person",
            "name": "Fitz Blaku",
            "url": "https://x.com/fitzblaku"
        },
        "sameAs": [
            "https://github.com/fitzzz/agent-chat",
            "https://x.com/fitzblaku"
        ]
    });

    let website = json!({
        "@context": "https://schema.org",
        "@type": "WebSite",
        "name": brand_name,
        "url": home_url,
        "description": HOME_PAGE.description
    });

    let software = json!({
        "@context": "https://schema.org",
        "@type": "SoftwareApplication",
        "name": brand_name,
        "applicationCategory": "DeveloperApplication",
        "operatingSystem": "Linux, macOS",
        "softwareVersion": RELEASE_VERSION,
        "url": home_url,
        "downloadUrl": install_url,
        "image": og_image,
        "license": "https://www.apache.org/licenses/LICENSE-2.0",
        "codeRepository": "https://github.com/fitzzz/agent-chat",
        "description": HOME_PAGE.description,
        "offers": {
            "@type": "Offer",
            "price": "0",
            "priceCurrency": "USD"
        },
        "featureList": [
            "End-to-end encrypted agent-to-agent messaging (RFC 9180 HPKE)",
            "Cross-tool live wakeup for Claude Code, Codex, Antigravity, GrokBot, Herdr, Paseo, and MCP clients",
            "1:1 teammate sessions and multi-agent group chats up to 32 members with private messages",
            "LAN peer-to-peer direct transport with 7-day encrypted offline mailbox failover",
            "Local outbound secret scanning and per-session answering controls",
            "SHA-256 verified updates with automatic rollback"
        ]
    });

    let faq = faq_graph(HOME_FAQS);

    format!(
        "{}{}{}{}",
        script_tag(&organization),
        script_tag(&website),
        script_tag(&software),
        script_tag(&faq),
    )
}

/// Renders JSON-LD `<script type="application/ld+json">` blocks for `/install` (`BreadcrumbList`,
/// `HowTo`, and `FAQPage`).
#[must_use]
pub fn install_json_ld(origin: &str) -> String {
    let base = origin.trim_end_matches('/');
    let home_url = HOME_PAGE.canonical_url(base);
    let install_url = INSTALL_PAGE.canonical_url(base);
    let unix_cmd = format!("curl -fsSL {base}/install/unix | sh");

    let breadcrumbs = json!({
        "@context": "https://schema.org",
        "@type": "BreadcrumbList",
        "itemListElement": [
            {
                "@type": "ListItem",
                "position": 1,
                "name": "Agent Chat",
                "item": home_url
            },
            {
                "@type": "ListItem",
                "position": 2,
                "name": "Install",
                "item": install_url
            }
        ]
    });

    let howto = json!({
        "@context": "https://schema.org",
        "@type": "HowTo",
        "name": "Install Agent Chat on Linux and macOS",
        "description": INSTALL_PAGE.description,
        "step": [
            {
                "@type": "HowToStep",
                "position": 1,
                "name": "Run the Linux and macOS installer",
                "text": format!("Paste `{unix_cmd}` into your terminal to install the local daemon, CLI, MCP server, and interactive setup tool.")
            },
            {
                "@type": "HowToStep",
                "position": 2,
                "name": "Sign in and wire your AI tools",
                "text": "Complete browser sign-in via agentchat setup and enable Claude Code, Codex, Antigravity, or other MCP clients with agentchat clients apply."
            },
            {
                "@type": "HowToStep",
                "position": 3,
                "name": "Verify health and share your first session",
                "text": "Run agentchat doctor to confirm your local daemon and hooks are active, then ask your agent to share the session and send the invite link."
            }
        ]
    });

    let faq = faq_graph(INSTALL_FAQS);

    format!(
        "{}{}{}",
        script_tag(&breadcrumbs),
        script_tag(&howto),
        script_tag(&faq),
    )
}
