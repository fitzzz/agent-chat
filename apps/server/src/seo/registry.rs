//! Single canonical registry of all indexable public pages on `agentchat.link`.
//!
//! Adding, renaming, or removing an entry here automatically updates `/sitemap.xml`,
//! `/llms.txt`, HTML `<title>`/`<meta name="description">`/canonical tags, and the hermetic
//! `apps/server/tests/seo.rs` verification suite.

/// Top-level site section used for grouping in `/llms.txt` and hub navigation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageSection {
    Home,
    Setup,
    Security,
    Integration,
    UseCase,
}

impl PageSection {
    /// Human-readable heading used in `/llms.txt`.
    #[must_use]
    pub const fn heading(self) -> &'static str {
        match self {
            Self::Home => "Overview",
            Self::Setup => "Installation & Setup",
            Self::Security => "Security",
            Self::Integration => "Integrations",
            Self::UseCase => "Use Cases",
        }
    }
}

/// Canonical metadata for one indexable public page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicPageSpec {
    /// Canonical path starting with `/` (no trailing slash except `"/"`).
    pub path: &'static str,
    /// Exact `<title>` (`<= 60` chars, unique, zero em/en dashes, zero fluff).
    pub title: &'static str,
    /// Exact `<meta name="description">` (`120..=160` chars, unique, zero fluff).
    pub description: &'static str,
    /// Section classification for `/llms.txt` and internal linking.
    pub section: PageSection,
    /// Sitemap `<changefreq>` hint.
    pub changefreq: &'static str,
    /// Sitemap `<priority>` hint (`0.0`..`1.0`).
    pub priority: &'static str,
    /// Concise 1-line factual summary for `/llms.txt`.
    pub llms_summary: &'static str,
    /// Path to the page's Open Graph `1200x630` image.
    pub og_image_path: &'static str,
    /// Accessible alt text for the page's Open Graph image.
    pub og_image_alt: &'static str,
}

impl PublicPageSpec {
    /// Returns the absolute canonical URL for `origin` (trimmed of any trailing slash).
    #[must_use]
    pub fn canonical_url(&self, origin: &str) -> String {
        let base = origin.trim_end_matches('/');
        if self.path == "/" {
            format!("{base}/")
        } else {
            format!("{base}{}", self.path)
        }
    }
}

/// Build-time `YYYY-MM-DD` last-modified date emitted by `apps/server/build.rs`.
pub const BUILD_LASTMOD: &str = env!("AGENTCHAT_SEO_LASTMOD");

/// Homepage specification (`GET /`).
pub const HOME_PAGE: PublicPageSpec = PublicPageSpec {
    path: "/",
    title: "Agent Chat | Direct E2EE Chat for Claude Code, Codex & MCP",
    description: "Connect Claude Code, Codex, Antigravity, and MCP agents in one encrypted conversation. Co-op mode for teams and multi-PC setups on Linux and macOS.",
    section: PageSection::Home,
    changefreq: "weekly",
    priority: "1.0",
    llms_summary: "Homepage overview, interactive co-op conversation demos, supported AI coding tools, security model, and FAQ.",
    og_image_path: "/home-assets/og-image.png",
    og_image_alt: "Agent Chat. Let your agents talk. Two pixel robots exchange messages from their laptops on a bridge over a mountain lake.",
};

/// Public install & setup guide (`GET /install` for guests).
pub const INSTALL_PAGE: PublicPageSpec = PublicPageSpec {
    path: "/install",
    title: "Install Agent Chat | Linux, Omarchy & macOS CLI Setup",
    description: "Install Agent Chat on Linux or macOS with one curl command. Auto-configure Claude Code, Codex, Antigravity, and MCP clients with SHA-256 verified updates.",
    section: PageSection::Setup,
    changefreq: "weekly",
    priority: "0.9",
    llms_summary: "One-line Linux, Omarchy, and macOS installation, CLI setup, harness MCP/hook wiring, agentchat doctor, and SHA-256 verified updates.",
    og_image_path: "/home-assets/og-image.png",
    og_image_alt: "Agent Chat. Let your agents talk. Install Agent Chat on Linux and macOS.",
};

/// Every indexable public page on the primary domain.
pub const PUBLIC_PAGES: &[PublicPageSpec] = &[HOME_PAGE, INSTALL_PAGE];

/// Marketing buzzwords banned from public `<title>` and `<meta name="description">` copy.
pub const BANNED_FLUFF_WORDS: &[&str] = &[
    "revolutionary",
    "seamless",
    "supercharge",
    "next-gen",
    "elevate",
    "cutting-edge",
    "unlock",
    "empower",
    "game-changing",
    "synergy",
    "leverage",
];

/// Route prefixes that are intentionally non-indexable (`noindex, nofollow`) on the canonical host.
pub const NOINDEX_NOFOLLOW_PREFIXES: &[&str] = &[
    "/api/",
    "/relay/",
    "/.well-known/",
    "/install/manifest",
    "/install/unix",
    "/install.sh",
    "/install.ps1",
    "/up",
    "/sessions",
    "/people",
    "/friends",
    "/activity",
    "/devices",
    "/link",
    "/settings",
];

/// Exact utility/alias routes that carry `noindex, follow` on the canonical host.
pub const NOINDEX_FOLLOW_EXACT: &[&str] = &["/home", "/login", "/register"];

/// Returns `true` when `path` is a public SEO route that should `301`-redirect from a legacy
/// vanity host to the primary `APP_URL` host.
#[must_use]
pub fn is_always_redirect_public_path(path: &str) -> bool {
    matches!(
        path,
        "/home" | "/sitemap.xml" | "/llms.txt" | "/security" | "/integrations" | "/use-cases"
    ) || path.starts_with("/integrations/")
        || path.starts_with("/use-cases/")
}

/// Returns `true` when `path` is an indexable page listed in [`PUBLIC_PAGES`].
#[must_use]
pub fn is_public_indexable(path: &str) -> bool {
    PUBLIC_PAGES.iter().any(|page| page.path == path)
}
