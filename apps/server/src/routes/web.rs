//! Dashboard routes (sessions, CSRF, Inertia).

use laravel::auth::{Authenticate, RedirectIfAuthenticated};
use laravel::prelude::*;

use crate::http::handlers::web::dashboard;

pub fn routes(route: &mut Router) {
    route.middleware(RedirectIfAuthenticated).group(|route| {
        route.get("/login", dashboard::show_login);
        route.post("/login", dashboard::login);
    });

    route.middleware(Authenticate).group(|route| {
        route.post("/logout", dashboard::logout);
        route.get("/", dashboard::dashboard);
        route.get("/people", dashboard::people);
        route.get("/sessions", dashboard::sessions);
        route.post("/sessions/{id}/mode", dashboard::update_mode);
        route.post("/sessions/{id}/stop", dashboard::stop_session);
        route.post(
            "/sessions/{id}/action-policy",
            dashboard::update_session_action_policy,
        );
        route.get("/activity", dashboard::activity_page);
        route.get("/devices", dashboard::devices_page);
        route.post("/devices/{id}/revoke", dashboard::revoke_device);
        route.get("/link", dashboard::link_page);
        route.post("/link", dashboard::link_decide);
        route.get("/install", dashboard::install_page);
        route.get("/settings", dashboard::settings_page);
        route.post("/settings", dashboard::update_settings);
        route.post(
            "/settings/action-policy",
            dashboard::update_account_action_policy,
        );
    });
}
