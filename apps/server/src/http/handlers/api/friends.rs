//! `/api/v1/friends`: opt-in friend list and friend-request lifecycle (P-17/T-53).

use agentchat_server_contract::{FriendRequestDto, FriendsListResponse};
use laravel::auth::Authenticated;
use laravel::container::Inject;
use laravel::http::NoContent;
use laravel::prelude::*;
use laravel::rate_limit::{self, Limit};
use serde::{Deserialize, Serialize};

use crate::domain::limits::{
    FRIEND_REQUESTS_PER_MINUTE_PER_IP, FRIEND_REQUESTS_PER_MINUTE_PER_USER,
};
use crate::domain::{is_valid_handle, to_ts};
use crate::http::guards::DeviceUser;
use crate::http::support::{directory_entries, notify_users_bulk};
use crate::relay::hub::Hub;
use crate::store::friends::FriendRequestOutcome;
use crate::store::{friends, users};

/// Builds the caller's accepted friends + incoming/outgoing pending requests in constant queries.
pub async fn load_friends_overview(
    user_id: i64,
) -> laravel::Result<(Vec<i64>, Vec<FriendRequestDto>, Vec<FriendRequestDto>)> {
    let rows = friends::list_for_user(user_id).await?;
    let mut accepted_ids = Vec::new();
    let mut pending_other_ids = Vec::new();
    for row in &rows {
        let other = row.other_user_id(user_id);
        if row.status == friends::ACCEPTED {
            accepted_ids.push(other);
        } else if row.status == friends::PENDING {
            pending_other_ids.push(other);
        }
    }
    accepted_ids.sort_unstable();
    accepted_ids.dedup();
    pending_other_ids.sort_unstable();
    pending_other_ids.dedup();

    let pending_users = users::find_many(&pending_other_ids).await?;
    let mut incoming = Vec::new();
    let mut outgoing = Vec::new();
    for row in rows {
        if row.status != friends::PENDING {
            continue;
        }
        let other_id = row.other_user_id(user_id);
        let Some(other) = pending_users.get(&other_id) else {
            continue;
        };
        let dto = FriendRequestDto {
            id: other.participant()?,
            handle: other.handle.clone(),
            display_name: other.name.clone(),
            created_at: to_ts(row.created_at),
        };
        if row.addressee_id == user_id {
            incoming.push(dto);
        } else {
            outgoing.push(dto);
        }
    }
    Ok((accepted_ids, incoming, outgoing))
}

/// Checks per-user and per-IP rate limits on exact-handle friend requests.
pub async fn check_friend_request_throttle(user_id: i64, ip: &str) -> laravel::Result<()> {
    let user_key = format!("friend-req:user:{user_id}");
    if rate_limit::attempt(
        &user_key,
        Limit::per_minute(FRIEND_REQUESTS_PER_MINUTE_PER_USER),
    )
    .await?
    .is_err()
    {
        return Err(laravel::abort_with(
            429,
            "too many friend requests; wait a minute and try again",
        ));
    }
    let ip_key = format!("friend-req:ip:{ip}");
    if rate_limit::attempt(
        &ip_key,
        Limit::per_minute(FRIEND_REQUESTS_PER_MINUTE_PER_IP),
    )
    .await?
    .is_err()
    {
        return Err(laravel::abort_with(
            429,
            "too many friend requests from this network; wait a minute",
        ));
    }
    Ok(())
}

/// Normalizes a typed handle (trims whitespace, strips a leading `@`, lowercases).
#[must_use]
pub fn normalize_handle_input(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('@')
        .trim()
        .to_ascii_lowercase()
}

/// `GET /api/v1/friends`
pub async fn index(
    Authenticated(me): Authenticated<DeviceUser>,
) -> laravel::Result<Json<FriendsListResponse>> {
    let (accepted_ids, incoming_requests, outgoing_requests) =
        load_friends_overview(me.user_pk()).await?;
    let users_by_id = users::find_many(&accepted_ids).await?;
    let mut friend_rows: Vec<_> = users_by_id.into_values().collect();
    friend_rows.sort_by(|a, b| a.handle.cmp(&b.handle));
    let friend_entries = directory_entries(&friend_rows).await?;
    Ok(Json(FriendsListResponse {
        friends: friend_entries,
        incoming_requests,
        outgoing_requests,
    }))
}

#[derive(Debug, Deserialize)]
pub struct CreateFriendRequest {
    pub handle: String,
}

#[derive(Debug, Serialize)]
pub struct FriendActionResponse {
    pub status: &'static str,
    pub handle: String,
}

/// `POST /api/v1/friends`: send a friend request by exact handle.
pub async fn request(
    Authenticated(me): Authenticated<DeviceUser>,
    hub: Inject<Hub>,
    request: Request,
) -> laravel::Result<Json<FriendActionResponse>> {
    let ip = request.ip().to_string();
    check_friend_request_throttle(me.user_pk(), &ip).await?;
    let bytes = laravel::axum::body::to_bytes(
        request.into_http().into_body(),
        crate::http::extract::MAX_JSON_BODY_BYTES,
    )
    .await
    .map_err(|_| laravel::abort_with(413, "the request body is too large"))?;
    let body: CreateFriendRequest = serde_json::from_slice(&bytes)
        .map_err(|error| laravel::abort_with(422, format!("invalid request body: {error}")))?;
    let handle = normalize_handle_input(&body.handle);
    if !is_valid_handle(&handle) {
        return Err(laravel::abort_with(
            422,
            "handles use a-z, 0-9, '.', '-' and '_'",
        ));
    }
    let Some(target) = users::find_by_handle(&handle).await? else {
        return Err(laravel::abort_with(404, "no user found with that handle"));
    };
    let outcome = friends::send_request(me.user_pk(), target.id).await?;
    let status = match outcome {
        FriendRequestOutcome::Sent => "pending",
        FriendRequestOutcome::AcceptedMutual => {
            notify_users_bulk(&hub, &[me.user_pk(), target.id], "directory").await?;
            "accepted"
        }
        FriendRequestOutcome::AlreadyFriends => "accepted",
        FriendRequestOutcome::AlreadyPending => "pending",
    };
    Ok(Json(FriendActionResponse {
        status,
        handle: target.handle,
    }))
}

/// `POST /api/v1/friends/{handle}/accept`
pub async fn accept(
    Authenticated(me): Authenticated<DeviceUser>,
    hub: Inject<Hub>,
    Params(raw_handle): Params<String>,
) -> laravel::Result<Json<FriendActionResponse>> {
    let handle = normalize_handle_input(&raw_handle);
    let Some(other) = users::find_by_handle(&handle).await? else {
        return Err(laravel::abort_with(404, "friend request not found"));
    };
    if !friends::accept(me.user_pk(), other.id).await? {
        return Err(laravel::abort_with(404, "friend request not found"));
    }
    notify_users_bulk(&hub, &[me.user_pk(), other.id], "directory").await?;
    Ok(Json(FriendActionResponse {
        status: "accepted",
        handle: other.handle,
    }))
}

/// `POST /api/v1/friends/{handle}/decline`
pub async fn decline(
    Authenticated(me): Authenticated<DeviceUser>,
    Params(raw_handle): Params<String>,
) -> laravel::Result<NoContent> {
    let handle = normalize_handle_input(&raw_handle);
    let Some(other) = users::find_by_handle(&handle).await? else {
        return Err(laravel::abort_with(404, "friend request not found"));
    };
    if !friends::decline_or_cancel(me.user_pk(), other.id).await? {
        return Err(laravel::abort_with(404, "friend request not found"));
    }
    Ok(NoContent)
}

/// `DELETE /api/v1/friends/{handle}`
pub async fn remove(
    Authenticated(me): Authenticated<DeviceUser>,
    hub: Inject<Hub>,
    Params(raw_handle): Params<String>,
) -> laravel::Result<NoContent> {
    let handle = normalize_handle_input(&raw_handle);
    let Some(other) = users::find_by_handle(&handle).await? else {
        return Err(laravel::abort_with(404, "friend not found"));
    };
    if !friends::remove(me.user_pk(), other.id).await? {
        return Err(laravel::abort_with(404, "friend not found"));
    }
    notify_users_bulk(&hub, &[me.user_pk(), other.id], "directory").await?;
    Ok(NoContent)
}
