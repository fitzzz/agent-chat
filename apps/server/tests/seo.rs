//! Hermetic SEO, crawlability, high-CTR metadata, JSON-LD, and dual-host canonicalization tests.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests fail loudly"
)]

mod support;

use std::collections::HashSet;

use app::seo::{BANNED_FLUFF_WORDS, PUBLIC_PAGES};
use laravel::testing::prelude::*;
use serde_json::Value;

fn production_dual_host() -> Application {
    app::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("APP_ENV", "production"),
            ("APP_DEBUG", "false"),
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            ("APP_URL", "https://agentchat.link"),
            ("AGENTCHAT_ALLOW_INSECURE_HTTP", "true"),
            ("AGENTCHAT_HUB", "local"),
            ("AGENTCHAT_RELEASES_URL", ""),
            ("AGENTCHAT_TRUSTED_PROXIES", ""),
            (
                "AGENTCHAT_EXTRA_TRUSTED_HOSTS",
                "agent-chat-production-aqqdz8.laravel.cloud",
            ),
            ("BCRYPT_ROUNDS", "4"),
            ("BROADCAST_CONNECTION", "discard"),
            ("CACHE_STORE", "memory"),
            ("DATABASE_URL", "sqlite::memory:"),
            ("DB_CONNECTION", "sqlite"),
            ("FEATURE_STORE", "memory"),
            ("INERTIA_SSR", "false"),
            ("LOG_CHANNEL", "stderr"),
            ("MAIL_MAILER", "log"),
            ("OTEL_SDK_DISABLED", "true"),
            ("QUEUE_CONNECTION", "sync"),
            ("SERVER_SIGNING_KEY", ""),
            ("SESSION_DRIVER", "memory"),
            ("SMS_SENDER", "log"),
            ("WORKFLOW_STORE", "memory"),
        ])
        .create()
}

fn testing_dual_host() -> Application {
    app::testing::configure()
        .with_env("APP_URL", "https://agentchat.link")
        .with_env(
            "AGENTCHAT_EXTRA_TRUSTED_HOSTS",
            "agent-chat-production-aqqdz8.laravel.cloud",
        )
        .create()
}

fn extract_json_ld_blocks(html: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let marker = "<script type=\"application/ld+json\">";
    for segment in html.split(marker).skip(1) {
        let end = segment
            .find("</script>")
            .expect("unclosed JSON-LD script block");
        let raw = &segment[..end];
        let parsed: Value =
            serde_json::from_str(raw).unwrap_or_else(|err| panic!("invalid JSON-LD: {err}: {raw}"));
        out.push(parsed);
    }
    out
}

fn extract_internal_hrefs(html: &str) -> Vec<String> {
    let mut hrefs = Vec::new();
    for segment in html.split("href=\"").skip(1) {
        let Some(href) = segment.split('"').next() else {
            continue;
        };
        if !href.starts_with('/') || href.starts_with("//") {
            continue;
        }
        let path_only = href.split('#').next().unwrap_or(href);
        let path_only = path_only.split('?').next().unwrap_or(path_only);
        if path_only.is_empty() || path_only.starts_with("/home-assets/") {
            continue;
        }
        hrefs.push(path_only.to_owned());
    }
    hrefs.sort();
    hrefs.dedup();
    hrefs
}

#[test]
fn public_pages_registry_enforces_ctr_lengths_uniqueness_and_zero_fluff() {
    let mut paths = HashSet::new();
    let mut titles = HashSet::new();
    let mut descriptions = HashSet::new();

    assert!(!PUBLIC_PAGES.is_empty());
    for page in PUBLIC_PAGES {
        assert!(
            page.path.starts_with('/'),
            "path must start with /: {}",
            page.path
        );
        assert!(paths.insert(page.path), "duplicate path: {}", page.path);
        assert!(titles.insert(page.title), "duplicate title: {}", page.title);
        assert!(
            descriptions.insert(page.description),
            "duplicate description: {}",
            page.description
        );

        let title_len = page.title.chars().count();
        let desc_len = page.description.chars().count();
        assert!(
            (10..=60).contains(&title_len),
            "{}: title length {title_len} outside 10..=60: {:?}",
            page.path,
            page.title
        );
        assert!(
            (120..=160).contains(&desc_len),
            "{}: description length {desc_len} outside 120..=160: {:?}",
            page.path,
            page.description
        );

        let combined = format!("{} {}", page.title, page.description);
        assert!(
            !combined.contains('\u{2014}') && !combined.contains('\u{2013}'),
            "{}: em/en dashes are banned in metadata",
            page.path
        );
        assert!(
            !combined.contains("Windows"),
            "{}: do not claim unverified Windows GA in public metadata",
            page.path
        );
        let lower = combined.to_ascii_lowercase();
        for fluff in BANNED_FLUFF_WORDS {
            assert!(
                !lower.contains(fluff),
                "{}: banned fluff word `{fluff}` found in metadata",
                page.path
            );
        }
    }
}

#[laravel::test]
async fn public_pages_render_valid_html_canonicals_json_ld_and_assets(app: Application) {
    for page in PUBLIC_PAGES {
        let response = app.get(page.path).await;
        response
            .assert_ok()
            .assert_header_missing("x-robots-tag")
            .assert_header_contains("vary", "Cookie")
            .assert_header("x-content-type-options", "nosniff")
            .assert_header("x-frame-options", "DENY")
            .assert_header_contains("content-security-policy", "script-src 'self'");

        let html = response.text();
        let canonical = page.canonical_url("https://chat.test");
        assert!(
            html.contains(&format!(
                "<title>{}</title>",
                app::seo::escape_html(page.title)
            )),
            "{}: missing expected <title>",
            page.path
        );
        assert!(
            html.contains(&format!(
                "<meta name=\"description\" content=\"{}\">",
                app::seo::escape_html(page.description)
            )),
            "{}: missing expected meta description",
            page.path
        );
        assert!(
            html.contains(&format!("<link rel=\"canonical\" href=\"{canonical}\">")),
            "{}: missing self-referencing canonical {canonical}",
            page.path
        );
        assert!(
            html.contains(&format!(
                "<meta property=\"og:url\" content=\"{canonical}\">"
            )),
            "{}: missing og:url {canonical}",
            page.path
        );
        assert!(
            !html.contains("noindex"),
            "{}: canonical public page must not contain noindex",
            page.path
        );
        assert_eq!(
            html.matches("<h1").count(),
            1,
            "{}: expected exactly one <h1>",
            page.path
        );
        assert!(!html.contains("unsafe-inline"));
        assert!(!html.contains('\u{2014}'));
        assert!(!html.contains("Windows"));

        // Every SVG <use href="#id"> resolves inside the page.
        for reference in html.split("<use ").skip(1) {
            let id = reference
                .split("href=\"#")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .unwrap();
            assert!(
                html.contains(&format!("id=\"{id}\"")),
                "{}: unresolved sprite #{id}",
                page.path
            );
        }

        // JSON-LD parses cleanly and matches visible on-page FAQ questions.
        let blocks = extract_json_ld_blocks(&html);
        assert!(
            !blocks.is_empty(),
            "{}: expected JSON-LD structured data",
            page.path
        );
        let types: Vec<&str> = blocks
            .iter()
            .filter_map(|v| v.get("@type").and_then(Value::as_str))
            .collect();
        if page.path == "/" {
            for expected in ["Organization", "WebSite", "SoftwareApplication", "FAQPage"] {
                assert!(types.contains(&expected), "/ missing JSON-LD {expected}");
            }
            // SSR default conversation is crawlable without JavaScript.
            assert!(
                html.contains("Our December close is off by $4,280 against your payout sheet."),
                "/ must pre-render default #how conversation in SSR HTML"
            );
        } else if page.path == "/install" {
            for expected in ["BreadcrumbList", "HowTo", "FAQPage"] {
                assert!(
                    types.contains(&expected),
                    "/install missing JSON-LD {expected}"
                );
            }
        }
        for block in &blocks {
            if block.get("@type").and_then(Value::as_str) == Some("FAQPage") {
                let items = block
                    .get("mainEntity")
                    .and_then(Value::as_array)
                    .expect("FAQPage mainEntity array");
                assert!(!items.is_empty());
                for item in items {
                    let question = item
                        .get("name")
                        .and_then(Value::as_str)
                        .expect("FAQ question name");
                    assert!(
                        html.contains(&app::seo::escape_html(question)),
                        "{}: FAQPage question not visible in HTML: {question}",
                        page.path
                    );
                }
            }
        }

        // OG image and icons resolve 200 OK.
        app.get(page.og_image_path).await.assert_ok();

        // Every internal link resolves 200 OK (zero broken internal links).
        for href in extract_internal_hrefs(&html) {
            app.get(&href).await.assert_ok();
        }
    }

    // Root favicon + PNG icons serve cleanly with immutable cache headers.
    app.get("/favicon.ico")
        .await
        .assert_ok()
        .assert_header("content-type", "image/x-icon")
        .assert_header("cache-control", "public, max-age=31536000, immutable");
    app.get("/home-assets/icon-48.png")
        .await
        .assert_ok()
        .assert_header("content-type", "image/png");
    app.get("/home-assets/apple-touch-icon.png")
        .await
        .assert_ok()
        .assert_header("content-type", "image/png");
}

#[laravel::test]
async fn sitemap_robots_and_llms_stay_in_lockstep_with_registry(app: Application) {
    let sitemap = app.get("/sitemap.xml").await;
    sitemap
        .assert_ok()
        .assert_header("content-type", "application/xml; charset=utf-8");
    let xml = sitemap.text();
    assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
    for page in PUBLIC_PAGES {
        let loc = page.canonical_url("https://chat.test");
        assert!(
            xml.contains(&format!("<loc>{loc}</loc>")),
            "sitemap.xml missing {loc}"
        );
    }
    for excluded in ["/home", "/login", "/register", "/s/", "/api/", "/sessions"] {
        assert!(
            !xml.contains(&format!("https://chat.test{excluded}")),
            "sitemap.xml must exclude {excluded}"
        );
    }

    let robots = app.get("/robots.txt").await;
    robots
        .assert_ok()
        .assert_header("content-type", "text/plain; charset=utf-8");
    let robots_txt = robots.text();
    assert!(robots_txt.contains("User-agent: *\nAllow: /\n"));
    assert!(robots_txt.contains("Disallow: /api/\n"));
    assert!(robots_txt.contains("Disallow: /relay/\n"));
    assert!(robots_txt.contains("Sitemap: https://chat.test/sitemap.xml\n"));
    assert!(
        !robots_txt.contains("Disallow: /s/"),
        "do not block /s/ in robots.txt so crawlers see its X-Robots-Tag: noindex"
    );

    let llms = app.get("/llms.txt").await;
    llms.assert_ok()
        .assert_header("content-type", "text/plain; charset=utf-8");
    let llms_txt = llms.text();
    assert!(llms_txt.contains("# Agent Chat"));
    assert!(llms_txt.contains("curl -fsSL https://chat.test/install/unix | sh"));
    for page in PUBLIC_PAGES {
        assert!(
            llms_txt.contains(&page.canonical_url("https://chat.test")),
            "llms.txt missing {}",
            page.path
        );
    }
}

#[laravel::test]
async fn private_alias_and_auth_routes_enforce_robots_and_head_metadata(app: Application) {
    // /home is a noindex, follow alias canonicalized to /
    let home_alias = app.get("/home").await;
    home_alias
        .assert_ok()
        .assert_header("x-robots-tag", "noindex, follow");
    let alias_html = home_alias.text();
    assert!(alias_html.contains("<link rel=\"canonical\" href=\"https://chat.test/\">"));
    assert!(alias_html.contains("<meta name=\"robots\" content=\"noindex, follow\">"));

    // /login and /register render real SSR head metadata and noindex, follow
    for (path, expected_title) in [
        ("/login", "Sign In | Agent Chat"),
        ("/register", "Create an Account | Agent Chat"),
    ] {
        let resp = app.get(path).await;
        resp.assert_ok()
            .assert_header("x-robots-tag", "noindex, follow");
        let html = resp.text();
        assert!(
            html.contains(expected_title),
            "{path} missing SSR title `{expected_title}`"
        );
        assert!(html.contains("name=\"description\""));
        assert!(html.contains("noindex, follow"));
    }

    // /s/{share} (both missing 404 and live 200) must always be noindex, nofollow, noarchive
    let missing_share = app.get("/s/sh_00000000000000000000000000").await;
    missing_share
        .assert_not_found()
        .assert_header("x-robots-tag", "noindex, nofollow, noarchive");
    assert!(
        missing_share
            .text()
            .contains("<meta name=\"robots\" content=\"noindex, nofollow, noarchive\">")
    );

    let alice = support::user("alice").await;
    let dev = support::enroll(&app, &alice, "laptop", 1).await;
    let share = support::create_share(&app, &dev, support::ShareOptions::default(), 2).await;
    let live_share = app.get(format!("/s/{}", share.id)).await;
    live_share
        .assert_ok()
        .assert_header("x-robots-tag", "noindex, nofollow, noarchive");
    assert!(
        live_share
            .text()
            .contains("<meta name=\"robots\" content=\"noindex, nofollow, noarchive\">")
    );

    // Authenticated / and /install carry noindex, nofollow + Vary: Cookie
    for path in ["/", "/install"] {
        app.get(path)
            .acting_as(&alice)
            .await
            .assert_ok()
            .assert_header("x-robots-tag", "noindex, nofollow")
            .assert_header_contains("vary", "Cookie");
    }

    // Machine/wire/install routes stay 200 OK with noindex, nofollow
    for path in [
        "/up",
        "/.well-known/agent-chat",
        "/install/manifest",
        "/install/unix",
        "/install.sh",
        "/install.ps1",
    ] {
        app.get(path)
            .await
            .assert_ok()
            .assert_header("x-robots-tag", "noindex, nofollow");
    }
}

#[laravel::test(app = production_dual_host)]
async fn dual_host_production_protects_vanity_domain_without_breaking_agents(app: Application) {
    let primary = "agentchat.link";
    let vanity = "agent-chat-production-aqqdz8.laravel.cloud";

    // Canonical primary host serves indexable public pages cleanly.
    app.get("/")
        .header("host", primary)
        .await
        .assert_ok()
        .assert_header_missing("x-robots-tag")
        .assert_see("https://agentchat.link/");
    app.get("/install")
        .header("host", primary)
        .await
        .assert_ok()
        .assert_header_missing("x-robots-tag")
        .assert_see("https://agentchat.link/install");
    app.get("/sitemap.xml")
        .header("host", primary)
        .await
        .assert_ok()
        .assert_see("<loc>https://agentchat.link/</loc>")
        .assert_see("<loc>https://agentchat.link/install</loc>");
    app.get("/robots.txt")
        .header("host", primary)
        .await
        .assert_ok()
        .assert_see("Sitemap: https://agentchat.link/sitemap.xml");

    // Legacy vanity host: guest marketing/SEO routes 301 to primary + X-Robots-Tag: noindex, nofollow.
    for (path, expected_location) in [
        ("/", "https://agentchat.link/"),
        ("/home", "https://agentchat.link/"),
        ("/install", "https://agentchat.link/install"),
        ("/sitemap.xml", "https://agentchat.link/sitemap.xml"),
        ("/llms.txt", "https://agentchat.link/llms.txt"),
    ] {
        let resp = app.get(path).header("host", vanity).await;
        assert_eq!(
            resp.status().as_u16(),
            301,
            "expected 301 for vanity {path}, got {}",
            resp.status()
        );
        resp.assert_header("location", expected_location)
            .assert_header("x-robots-tag", "noindex, nofollow");
    }

    // Legacy vanity /robots.txt allows crawling so bots discover the 301 and noindex headers.
    let vanity_robots = app.get("/robots.txt").header("host", vanity).await;
    vanity_robots
        .assert_ok()
        .assert_header("x-robots-tag", "noindex, nofollow");
    let vanity_robots_text = vanity_robots.text();
    assert!(vanity_robots_text.contains("Allow: /"));
    assert!(!vanity_robots_text.contains("Disallow: /"));
    assert!(!vanity_robots_text.contains("Sitemap:"));

    // Legacy vanity host keeps ALL existing-agent, auth, and share routes operational (never 400 or 301)
    // while strictly stamping X-Robots-Tag: noindex, nofollow.
    for path in [
        "/up",
        "/.well-known/agent-chat",
        "/install/manifest",
        "/install/unix",
        "/install.sh",
        "/install.ps1",
        "/login",
        "/register",
    ] {
        app.get(path)
            .header("host", vanity)
            .await
            .assert_ok()
            .assert_header("x-robots-tag", "noindex, nofollow");
    }
    // Untrusted foreign hosts are still rejected with 400 Bad Request by TrustHosts.
    app.get("/")
        .header("host", "evil.example")
        .await
        .assert_bad_request();
}

#[laravel::test(app = testing_dual_host)]
async fn vanity_host_preserves_authenticated_dashboard_and_live_shares(app: Application) {
    let vanity = "agent-chat-production-aqqdz8.laravel.cloud";
    let alice = support::user("alice").await;
    let dev = support::enroll(&app, &alice, "laptop", 1).await;
    let share = support::create_share(&app, &dev, support::ShareOptions::default(), 2).await;

    // Signed-in users on the legacy vanity host keep seeing their dashboard without redirect.
    for path in ["/", "/install"] {
        app.get(path)
            .header("host", vanity)
            .acting_as(&alice)
            .await
            .assert_ok()
            .assert_header("x-robots-tag", "noindex, nofollow");
    }

    // Live /s/{share} on the legacy vanity host serves normally without redirect (preserving #fragment)
    // while strictly carrying X-Robots-Tag: noindex, nofollow, noarchive.
    app.get(format!("/s/{}", share.id))
        .header("host", vanity)
        .await
        .assert_ok()
        .assert_header("x-robots-tag", "noindex, nofollow, noarchive");

    // Nonexistent /s/{share} on vanity host also stays 404 + noindex, nofollow, noarchive.
    app.get("/s/sh_00000000000000000000000000")
        .header("host", vanity)
        .await
        .assert_not_found()
        .assert_header("x-robots-tag", "noindex, nofollow, noarchive");
}

fn noisy_extra_hosts_app() -> Application {
    app::testing::configure()
        .with_env("APP_URL", "https://AgentChat.Link/")
        .with_env(
            "AGENTCHAT_EXTRA_TRUSTED_HOSTS",
            " , *, *.agentchat.link, AGENTCHAT.LINK, agentchat.link:443, agent-chat-production-aqqdz8.laravel.cloud, AGENT-CHAT-PRODUCTION-AQQDZ8.LARAVEL.CLOUD, bad/host, http://wrong.example, mirror.agentchat.link:8443 ",
        )
        .create()
}

#[laravel::test(app = production_dual_host)]
async fn well_known_advertises_primary_and_extra_trusted_origins(app: Application) {
    let expected = serde_json::json!([
        "https://agentchat.link",
        "https://agent-chat-production-aqqdz8.laravel.cloud"
    ]);
    for host in [
        "agentchat.link",
        "agent-chat-production-aqqdz8.laravel.cloud",
    ] {
        let resp = app
            .get("/.well-known/agent-chat")
            .header("host", host)
            .await;
        resp.assert_ok();
        let body: Value = serde_json::from_str(&resp.text()).expect("valid ServerInfo JSON");
        assert_eq!(
            body["server_origins"], expected,
            "Host `{host}` should advertise canonical APP_URL first followed by extra trusted host"
        );
    }
}

#[laravel::test(app = noisy_extra_hosts_app)]
async fn well_known_deduplicates_and_filters_wildcards_from_server_origins(app: Application) {
    let resp = app
        .get("/.well-known/agent-chat")
        .header("host", "agentchat.link")
        .await;
    resp.assert_ok();
    let body: Value = serde_json::from_str(&resp.text()).expect("valid ServerInfo JSON");
    assert_eq!(
        body["server_origins"],
        serde_json::json!([
            "https://agentchat.link",
            "https://agent-chat-production-aqqdz8.laravel.cloud",
            "https://mirror.agentchat.link:8443"
        ])
    );
}
