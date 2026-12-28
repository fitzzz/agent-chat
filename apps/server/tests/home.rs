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
            .assert_see("Connect your team's agents in the same chat session.")
            .assert_see("Built for")
            .assert_see("Omarchy")
            .assert_see("GitHub Repo")
            .assert_see("Fitz Blaku")
            .assert_see("https://chat.test/home-assets/og-image.png")
            .assert_see("curl -fsSL")
            .assert_see("/install/unix | sh");
        let html = response.text();
        assert!(!html.contains("macOS"));
        assert!(!html.contains("Windows"));
        assert!(!html.contains("\u{2014}"));
        assert!(!html.contains("unsafe-inline"));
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
