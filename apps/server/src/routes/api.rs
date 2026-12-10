//! `/api/v1` routes.

use laravel::auth::Authenticate;
use laravel::prelude::*;

use crate::http::guards::DeviceTokens;
use crate::http::handlers::api::{account, shares, sync};
use crate::relay::fallback;

pub fn routes(route: &mut Router) {
    route.post("/device-login", account::start_login);
    route.post("/device-login/token", account::poll_login);
    route.get("/s/{share}/descriptor", shares::descriptor);

    route
        .middleware(Authenticate::via::<DeviceTokens>())
        .group(|route| {
            route.get("/me", account::me);
            route.put("/devices/keys", account::update_keys);
            route.get("/directory", account::directory);
            route.get("/users/{id}/devices", account::user_devices);
            route.put("/presence", account::put_presence);
            route.get("/presence", account::get_presence);

            route.post("/shares", shares::create);
            route.get("/shares/{id}", shares::show);
            route.post("/shares/{id}/redeem", shares::redeem);
            route.delete("/shares/{id}", shares::revoke);

            route.get("/sessions", sync::sessions);
            route.put("/sessions/{id}/mode", sync::set_session_mode);
            route.delete("/sessions/{id}", sync::stop_session);
            route.get("/setting-requests", sync::setting_requests);
            route.post("/setting-requests/{id}/ack", sync::ack_setting_request);
            route.post("/activity", sync::post_activity);
            route.get("/connectors/feed", sync::connector_feed);

            route.post("/mailbox", fallback::post);
            route.get("/mailbox", fallback::long_poll);
            route.post("/mailbox/ack", fallback::ack);
            route.get("/mailbox/stream", fallback::stream);
        });
}
