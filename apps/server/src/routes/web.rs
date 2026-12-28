//! Dashboard routes (sessions, CSRF, Inertia).

use laravel::auth::{Authenticate, RedirectIfAuthenticated};
use laravel::prelude::*;

use crate::http::handlers::web::{dashboard, home};

pub fn routes(route: &mut Router) {
    route.middleware(RedirectIfAuthenticated).group(|route| {
        route.get("/login", dashboard::show_login);
        route.post("/login", dashboard::login);
        route.get("/register", dashboard::show_register);
        route.post("/register", dashboard::register);
    });

    route.middleware(Authenticate).group(|route| {
        route.post("/logout", dashboard::logout);
        route.get("/people", dashboard::people);
        route.get("/friends", dashboard::people);
        route.post("/friends/request", dashboard::send_friend_request);
        route.post("/friends/{handle}/accept", dashboard::accept_friend_request);
        route.post(
            "/friends/{handle}/decline",
            dashboard::decline_friend_request,
        );
        route.post("/friends/{handle}/remove", dashboard::remove_friend);
        route.get("/sessions", dashboard::sessions);
        route.post("/sessions/{id}/mode", dashboard::update_mode);
        route.post("/sessions/{id}/stop", dashboard::stop_session);
        route.post(
            "/sessions/{id}/members/{participant}/remove",
            dashboard::remove_group_member,
        );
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
        route.post("/settings/password", dashboard::update_password);
        route.post(
            "/settings/action-policy",
            dashboard::update_account_action_policy,
        );
    });

    route.get("/", home::show);
    route.get("/home", home::public);
}
