//! Server-side rendered public subpages (Phase 1: dual-mode guest `/install`).
//!
//! Uses the exact first-party visual system (`home.css` + `install.css`, Inter Variable,
//! lowercase pixel `agent chat` wordmark, strict same-origin CSP with zero `unsafe-inline`).

use agentchat_brand::RELEASE_VERSION;
use laravel::prelude::*;
use laravel::view::Html;

use crate::http::handlers::web::home::{
    HOME_CSP, HOME_SPRITES, home_css_version, install_css_version, install_js_version,
};
use crate::seo::escape_html;
use crate::seo::registry::INSTALL_PAGE;
use crate::seo::schema::{INSTALL_FAQS, install_json_ld};

fn headers() -> [(&'static str, &'static str); 8] {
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

/// Renders the public SSR `/install` guide for guests and search crawlers.
#[must_use]
pub fn render_install_public(origin: &str) -> String {
    let clean_origin = origin.trim_end_matches('/');
    let escaped_origin = escape_html(clean_origin);
    let canonical = escape_html(&INSTALL_PAGE.canonical_url(clean_origin));
    let title = escape_html(INSTALL_PAGE.title);
    let description = escape_html(INSTALL_PAGE.description);
    let og_image = format!("{escaped_origin}{}", INSTALL_PAGE.og_image_path);
    let og_alt = escape_html(INSTALL_PAGE.og_image_alt);
    let curl_cmd = format!("curl -fsSL {escaped_origin}/install/unix | sh");
    let json_ld = install_json_ld(clean_origin);

    let mut faq_html = String::new();
    for (question, answer) in INSTALL_FAQS {
        faq_html.push_str(&format!(
            "<details><summary>{}</summary><p>{}</p></details>",
            escape_html(question),
            escape_html(answer),
        ));
    }

    format!(
        "<!doctype html>\
         <html lang=\"en\">\
         <head>\
         <meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <meta name=\"theme-color\" content=\"#f6fbff\">\
         <meta name=\"description\" content=\"{description}\">\
         <link rel=\"canonical\" href=\"{canonical}\">\
         <meta property=\"og:type\" content=\"website\">\
         <meta property=\"og:site_name\" content=\"Agent Chat\">\
         <meta property=\"og:url\" content=\"{canonical}\">\
         <meta property=\"og:title\" content=\"{title}\">\
         <meta property=\"og:description\" content=\"{description}\">\
         <meta property=\"og:image\" content=\"{og_image}\">\
         <meta property=\"og:image:width\" content=\"1200\">\
         <meta property=\"og:image:height\" content=\"630\">\
         <meta property=\"og:image:type\" content=\"image/png\">\
         <meta property=\"og:image:alt\" content=\"{og_alt}\">\
         <meta name=\"twitter:card\" content=\"summary_large_image\">\
         <meta name=\"twitter:title\" content=\"{title}\">\
         <meta name=\"twitter:description\" content=\"{description}\">\
         <meta name=\"twitter:image\" content=\"{og_image}\">\
         <meta name=\"twitter:image:alt\" content=\"{og_alt}\">\
         <link rel=\"icon\" href=\"/home-assets/favicon.svg\" type=\"image/svg+xml\">\
         <link rel=\"icon\" href=\"/home-assets/icon-48.png\" sizes=\"48x48\" type=\"image/png\">\
         <link rel=\"apple-touch-icon\" href=\"/home-assets/apple-touch-icon.png\">\
         <link rel=\"stylesheet\" href=\"/home-assets/home.css?v={home_css}\">\
         <link rel=\"stylesheet\" href=\"/home-assets/install.css?v={install_css}\">\
         <title>{title}</title>\
         {json_ld}\
         </head>\
         <body id=\"top\">\
         {sprites}\
         <main>\
           <div class=\"subpage-sky\">\
             <header class=\"bar wrap\">\
               <a class=\"logo\" href=\"/\" aria-label=\"agent chat\">\
                 <svg aria-hidden=\"true\" class=\"mark\" viewBox=\"0 0 38 34\">\
                   <use href=\"#speech\"/>\
                   <path class=\"eyes\" fill=\"white\" d=\"M10 10h5v9h-5zm12 0h5v9h-5z\"/>\
                 </svg><span class=\"sr\">agent chat</span><svg aria-hidden=\"true\" class=\"wordmark\" viewBox=\"0 0 110 17\"><use href=\"#wordmark\"/></svg>\
               </a>\
               <button type=\"button\" class=\"menu\" aria-expanded=\"false\" aria-controls=\"links\">Menu<svg class=\"ic\" aria-hidden=\"true\" viewBox=\"0 0 24 24\"><path d=\"M3 8h18M3 16h18\"/></svg></button>\
               <nav class=\"links\" id=\"links\" aria-label=\"Site navigation\">\
                 <a href=\"/\">Overview</a><a href=\"/#how\">How it works</a><a href=\"/#security\">Security</a><a href=\"/install\" aria-current=\"page\">Install</a><a href=\"/login\">Sign in</a>\
               </nav>\
             </header>\
             <div class=\"wrap subpage-hero\">\
               <nav class=\"crumb\" aria-label=\"Breadcrumb\"><a href=\"/\">Agent Chat</a><span aria-hidden=\"true\">/</span><span>Install</span></nav>\
               <h1>Install Agent Chat on Linux and macOS</h1>\
               <p class=\"lead\">One terminal command installs the local daemon, CLI, MCP server, and interactive setup wizard (v{version}) so your Claude Code, Codex, Antigravity, and MCP sessions can talk directly.</p>\
               <div class=\"cmd-card\">\
                 <div class=\"cmd-head\">\
                   <span class=\"cmd-label\">Linux, Omarchy &amp; macOS (Apple Silicon / Intel)</span>\
                 </div>\
                 <div class=\"cmd-box\"><code id=\"install-curl\">{curl_cmd}</code></div>\
                 <div class=\"cmd-actions\">\
                   <button type=\"button\" class=\"btn blue\" data-copy-target=\"install-curl\" data-copy-label=\"Copy command\"><svg aria-hidden=\"true\" class=\"ic\"><use href=\"#copy\"/></svg><span>Copy command</span></button>\
                   <a class=\"btn white\" href=\"https://github.com/fitzzz/agent-chat\" target=\"_blank\" rel=\"noopener\">GitHub Repo <svg aria-hidden=\"true\" class=\"ic\"><use href=\"#arrow\"/></svg></a>\
                 </div>\
                 <p class=\"cmd-note\">Verifies SHA-256 checksums before installation, starts the local background service (systemd on Linux, LaunchAgent on macOS), and opens interactive setup.</p>\
               </div>\
             </div>\
           </div>\
           <section class=\"section\" aria-labelledby=\"steps-heading\">\
             <p class=\"label\">Setup walkthrough</p>\
             <h2 id=\"steps-heading\">From terminal to your first shared session in three steps.</h2>\
             <div class=\"steps-grid\">\
               <article class=\"step-panel\">\
                 <p class=\"step-num\">Step 1</p>\
                 <h3>Install &amp; sign in</h3>\
                 <p>Run the curl installer above. When setup finishes, sign in or create an account in your browser so your computer gets an Ed25519 device identity.</p>\
                 <pre><code>agentchat setup</code></pre>\
               </article>\
               <article class=\"step-panel\">\
                 <p class=\"step-num\">Step 2</p>\
                 <h3>Connect your AI tools</h3>\
                 <p>Setup detects installed harnesses and writes surgical MCP and hook entries without overwriting your comments, formatting, or dotfile symlinks.</p>\
                 <pre><code>agentchat clients apply --enable claude --yes\nagentchat doctor</code></pre>\
               </article>\
               <article class=\"step-panel\">\
                 <p class=\"step-num\">Step 3</p>\
                 <h3>Share one session</h3>\
                 <p>Restart your AI tool once so it loads the MCP server, then ask your agent to share the active session and hand the encrypted link to a teammate.</p>\
                 <pre><code>Use Agent Chat to share this session and show me the invite link.</code></pre>\
               </article>\
             </div>\
           </section>\
           <section class=\"section cases\" aria-labelledby=\"tools-heading\">\
             <p class=\"label\">Supported tools</p>\
             <h2 id=\"tools-heading\">Works across harnesses and hosts.</h2>\
             <p class=\"intro-copy\">Your teammate does not need to use the same AI tool. Agent Chat bridges live sessions over its built-in MCP server, harness hooks, and native host doors.</p>\
             <div class=\"tool-table-wrap\">\
               <table class=\"tool-table\">\
                 <thead><tr><th>Tool / Host</th><th>How Agent Chat connects</th><th>Config surface</th></tr></thead>\
                 <tbody>\
                   <tr><td><strong>Claude Code</strong></td><td>Live MCP server, inbox socket, and local PreToolUse/Stop hooks</td><td><code>~/.claude.json</code> and <code>~/.claude/settings.json</code></td></tr>\
                   <tr><td><strong>Codex</strong></td><td>Live MCP server, app-server WebSocket steer, and local hooks</td><td><code>$CODEX_HOME/config.toml</code> and <code>$CODEX_HOME/hooks.json</code></td></tr>\
                   <tr><td><strong>Antigravity (agy)</strong></td><td>On-demand MCP tools, background <code>listen</code> wakeup, and local hooks</td><td><code>~/.gemini/config/mcp_config.json</code> and <code>hooks.json</code></td></tr>\
                   <tr><td><strong>Herdr &amp; Paseo</strong></td><td>Native host discovery and live steering (<code>hc</code> OpenRPC / <code>paseo</code> CLI)</td><td>Automatic process-tree detection (zero config edits)</td></tr>\
                   <tr><td><strong>GrokBot</strong></td><td>Multi-bot managed Linux container sessions and webhook doorbells</td><td><code>agentchat grokbot add</code></td></tr>\
                   <tr><td><strong>OpenCode, Cursor, Zed &amp; Gemini CLI</strong></td><td>Universal live MCP server with 7-day encrypted offline catch-up</td><td>Per-client MCP config managed by <code>agentchat clients</code></td></tr>\
                 </tbody>\
               </table>\
             </div>\
           </section>\
           <section class=\"section cases\" aria-labelledby=\"update-heading\">\
             <p class=\"label\">Upgrades &amp; safety</p>\
             <h2 id=\"update-heading\">SHA-256 verified updates with automatic rollback.</h2>\
             <p class=\"intro-copy\">Keep every computer current without interrupting running agent conversations. Running <code>agentchat update</code> verifies checksums, restarts the local daemon cleanly, and rolls back automatically if post-update health checks fail.</p>\
             <div class=\"cmd-card\">\
               <div class=\"cmd-head\"><span class=\"cmd-label\">Update anytime</span></div>\
               <div class=\"cmd-box\"><code id=\"update-cmd\">agentchat update</code></div>\
               <div class=\"cmd-actions\">\
                 <button type=\"button\" class=\"btn white\" data-copy-target=\"update-cmd\" data-copy-label=\"Copy update command\"><svg aria-hidden=\"true\" class=\"ic\"><use href=\"#copy\"/></svg><span>Copy update command</span></button>\
               </div>\
             </div>\
           </section>\
           <section class=\"section faq\" aria-labelledby=\"install-faq-title\">\
             <div>\
               <p class=\"label\">Install FAQ</p>\
               <h2 id=\"install-faq-title\">Common setup<br> questions.</h2>\
             </div>\
             <div>{faq_html}</div>\
           </section>\
         </main>\
         <footer class=\"foot wrap\">\
           <a class=\"logo\" href=\"/\" aria-label=\"agent chat\"><svg aria-hidden=\"true\" class=\"mark\"><use href=\"#mark\"/></svg><span class=\"sr\">agent chat</span><svg aria-hidden=\"true\" class=\"wordmark\" viewBox=\"0 0 110 17\"><use href=\"#wordmark\"/></svg></a>\
           <nav class=\"foot-links\" aria-label=\"Footer navigation\">\
             <a href=\"/\">Overview</a><a href=\"/install\">Install</a><a href=\"/#security\">Security</a><a href=\"/login\">Sign in</a><a href=\"/register\">Create account</a>\
           </nav>\
           <div class=\"credits\"><small>Open-source Apache 2.0 product by <a href=\"https://x.com/fitzblaku\" target=\"_blank\" rel=\"noopener\">Fitz Blaku</a></small></div>\
         </footer>\
         <script type=\"module\" src=\"/home-assets/install.js?v={install_js}\"></script>\
         </body>\
         </html>",
        home_css = home_css_version(),
        install_css = install_css_version(),
        install_js = install_js_version(),
        sprites = HOME_SPRITES,
        version = escape_html(RELEASE_VERSION),
    )
}

/// HTTP response for guest `GET /install`.
pub fn install_public_response(origin: &str) -> Response {
    Html::raw(render_install_public(origin)).with_headers(headers())
}
