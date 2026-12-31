//! `/api/v1` routes.

use laravel::auth::Authenticate;
use laravel::http::middleware::{LimitBody, Timeout};
use laravel::prelude::*;

use crate::domain::limits::BLOB_PART_MAX_BYTES;
use crate::http::guards::DeviceTokens;
use crate::http::handlers::api::{account, blobs, friends, policy, shares, sync};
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
            route.get("/people", account::people);
            route.get("/friends", friends::index);
            route.post("/friends", friends::request);
            route.post("/friends/{handle}/accept", friends::accept);
            route.post("/friends/{handle}/decline", friends::decline);
            route.delete("/friends/{handle}", friends::remove);
            route.get("/users/{id}/devices", account::user_devices);
            route.put("/presence", account::put_presence);
            route.get("/presence", account::get_presence);

            route.post("/shares", shares::create);
            route.get("/shares/{id}", shares::show);
            route.post("/shares/{id}/redeem", shares::redeem);
            route.delete("/shares/{id}", shares::revoke);
            route.get("/grants", shares::list_grants);
            route.delete("/grants/{grant}", shares::revoke_grant);
            route.post("/grants/{grant}/connect", shares::connect);

            route.get("/sessions", sync::sessions);
            route.put("/sessions/{id}/mode", sync::set_session_mode);
            route.put(
                "/sessions/{id}/action-policy",
                policy::set_session_action_policy,
            );
            route.delete("/sessions/{id}", sync::stop_session);
            route.get("/setting-requests", sync::setting_requests);
            route.post("/setting-requests/{id}/ack", sync::ack_setting_request);
            route.get("/settings", policy::settings);
            route.put("/settings/action-policy", policy::set_account_action_policy);
            route.post("/activity", sync::post_activity);
            route.post("/activity/batch", sync::post_activity_batch);
            route.get("/connectors/feed", sync::connector_feed);

            route.post("/mailbox", fallback::post);
            route.get("/mailbox", fallback::long_poll);
            route.post("/mailbox/ack", fallback::ack);
            route.get("/mailbox/stream", fallback::stream);

            route.post("/blobs", blobs::create);
            route
                .put("/blobs/{id}/parts/{n}", blobs::put_part)
                .middleware((
                    LimitBody::bytes(BLOB_PART_MAX_BYTES),
                    Timeout::after(10.minutes()),
                ));
            route
                .post("/blobs/{id}/complete", blobs::complete)
                .middleware(Timeout::after(5.minutes()));
            route.get("/blobs/{id}", blobs::show);
            route
                .get("/blobs/{id}/parts/{n}", blobs::get_part)
                .middleware(Timeout::after(10.minutes()));
            route.post("/blobs/{id}/ack", blobs::ack);
            route.delete("/blobs/{id}", blobs::delete);
        });
}
