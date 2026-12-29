//! Routes outside the `web` and `api` middleware groups.

use laravel::prelude::*;

use crate::http::handlers::api::account;
use crate::http::handlers::web::{home, install, landing};
use crate::relay::ws;
use crate::seo::crawlers;

pub fn routes(route: &mut Router) {
    route.get("/up", async || "ok");
    route.get("/robots.txt", crawlers::robots_txt);
    route.get("/sitemap.xml", crawlers::sitemap_xml);
    route.get("/llms.txt", crawlers::llms_txt);
    route.get("/favicon.ico", crawlers::favicon_ico);
    route.get("/.well-known/agent-chat", account::well_known);
    route.get("/relay/v1/ws", ws::upgrade);
    route.get("/s/{share}", landing::show);
    route.get("/s-assets/landing.js", landing::script);
    route.get("/s-assets/landing.css", landing::stylesheet);
    route.get("/s-assets/InterVariable.woff2", landing::inter_font);
    route.get("/install/manifest", install::manifest);
    route.get("/install.sh", install::shell_script);
    route.get("/install/unix", install::shell_script);
    route.get("/install.ps1", install::powershell_script);
    route.get("/home-assets/{file}", home::asset);
}
