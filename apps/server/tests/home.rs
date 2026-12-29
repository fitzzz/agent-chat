//! Public winner homepage routes and first-party asset headers.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests fail loudly"
)]

mod support;

use laravel::testing::prelude::*;

#[laravel::test]
async fn guest_root_and_home_render_dynamic_secure_landing(app: Application) {
    for path in ["/", "/home"] {
        let response = app.get(path).await;
        response
            .assert_ok()
            .assert_header("x-content-type-options", "nosniff")
            .assert_header("x-frame-options", "DENY")
            .assert_header_contains("content-security-policy", "default-src 'self'")
            .assert_header_contains("content-security-policy", "script-src 'self'")
            .assert_see("Connect your team's agents in the same conversation.")
            .assert_see("It's co-op mode for getting things done without copy-pasting messages between each other.")
            .assert_see("Built for")
            .assert_see("Omarchy")
            .assert_see_html("</a> Linux</span> and <span class=\"platform\"><svg class=\"apple\" aria-hidden=\"true\"><use href=\"#apple\"/></svg> macOS</span>")
            .assert_see("Works on Linux and macOS. Paste into Terminal and press Enter.")
            .assert_see("GitHub Repo")
            .assert_see("Fitz Blaku")
            .assert_see("https://chat.test/home-assets/og-image.png")
            .assert_see("curl -fsSL")
            .assert_see("/install/unix | sh");
        let html = response.text();
        assert!(!html.contains("Windows"));
        assert!(!html.contains("\u{2014}"));
        assert!(!html.contains("unsafe-inline"));
        // Every sprite reference resolves inside the page, so no icon renders blank.
        for reference in html.split("<use ").skip(1) {
            let id = reference
                .split("href=\"#")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .unwrap();
            assert!(
                html.contains(&format!("id=\"{id}\"")),
                "unresolved sprite #{id}"
            );
        }
    }
}

#[laravel::test]
async fn install_prompt_names_only_verified_platforms(app: Application) {
    let response = app.get("/home-assets/home.js").await;
    response
        .assert_ok()
        .assert_see("It works on Linux and macOS.")
        .assert_see("Works on Linux and macOS. Paste into Terminal and press Enter.");
    let script = response.text();
    assert!(!script.contains("Windows"));
    assert!(!script.contains("this Linux computer"));
    assert!(!script.contains("\u{2014}"));
}

#[laravel::test]
async fn homepage_links_immutable_css_and_js_by_content_hash(app: Application) {
    use sha2::{Digest as _, Sha256};

    let html = app.get("/home").await.text();
    for file in ["home.css", "home.js"] {
        let path = format!("/home-assets/{file}");
        let mut links = html.split(&path).skip(1);
        let version = links
            .next()
            .and_then(|rest| rest.strip_prefix("?v="))
            .and_then(|rest| rest.split('"').next())
            .unwrap_or_else(|| panic!("{file} is linked without a version"))
            .to_owned();
        assert!(links.next().is_none(), "{file} is linked more than once");

        let response = app.get(format!("{path}?v={version}")).await;
        response
            .assert_ok()
            .assert_header("cache-control", "public, max-age=31536000, immutable");
        let digest = hex::encode(Sha256::digest(response.text().as_bytes()));
        assert_eq!(
            version,
            digest[..16],
            "{file} version is not its content hash"
        );
    }
}

#[laravel::test]
async fn homepage_assets_are_first_party_and_cacheable(app: Application) {
    app.get("/home-assets/home.css")
        .await
        .assert_ok()
        .assert_header("content-type", "text/css; charset=utf-8")
        .assert_header("cache-control", "public, max-age=31536000, immutable")
        .assert_header("x-content-type-options", "nosniff");
    app.get("/home-assets/home.js")
        .await
        .assert_ok()
        .assert_header("content-type", "text/javascript; charset=utf-8")
        .assert_header("x-content-type-options", "nosniff");
    app.get("/home-assets/og-image.png")
        .await
        .assert_ok()
        .assert_header("content-type", "image/png")
        .assert_header("cache-control", "public, max-age=31536000, immutable");
    app.get("/home-assets/does-not-exist.png")
        .await
        .assert_not_found();
}
