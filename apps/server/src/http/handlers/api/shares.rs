//! Explicit single-session share links and their redemption.
//!
//! The server receives only the AES-256-GCM sealed descriptor and `SHA-256(t_redeem)`. The
//! `#fragment` secret `k` (and everything derived from it except that verifier) stays on the
//! devices and in the browser.

use agentchat_server_contract::{
    ActiveDeviceGrantDto, ConnectGrantRequest, CreateShareRequest, RedeemShareRequest,
    RedeemShareResponse, ShareDescriptorResponse, ShareRecord,
};
use laravel::auth::Authenticated;
use laravel::container::Inject;
use laravel::http::{Created, NoContent};
use laravel::prelude::*;
use laravel::rate_limit::{self, Limit};

use crate::domain::limits::{
    DESCRIPTOR_FETCHES_PER_MINUTE, MAX_SEALED_DESCRIPTOR_BYTES, MAX_SHORT_LABEL_CHARS,
};
use crate::domain::{
    clean_label, clean_label_max, from_ts, new_grant_id, new_share_id, now_ms, secrets, to_ts,
};
use crate::http::extract::ApiJson;
use crate::http::guards::DeviceUser;
use crate::http::support::{notify_device, notify_users_bulk};
use crate::relay::hub::Hub;
use crate::store::shares::{self, GranteeSession, NewShare, ShareRow};
use crate::store::{devices, users};

/// Share links may live at most 30 days.
pub const MAX_SHARE_LIFETIME_MS: i64 = 30 * 86_400_000;
/// Redemption cap per link (`0` in a request means single-use).
pub const MAX_REDEMPTIONS: u32 = 100;

/// Security headers for responses that carry share material.
pub const NO_STORE_HEADERS: [(&str, &str); 2] = [
    ("cache-control", "no-store"),
    ("referrer-policy", "no-referrer"),
];

async fn owner_user_of(share: &ShareRow) -> laravel::Result<i64> {
    Ok(devices::find(share.owner_device_id)
        .await?
        .ok_or_else(|| laravel::abort_with(500, "share owner device vanished"))?
        .user_id)
}

/// Private shim for ICR `WP6-002`: the device seals the descriptor with HKDF salt and AAD bound
/// to the share id *before* creating the share, so it must be able to mint that id itself
/// (exactly like shared-session ids). The frozen `CreateShareRequest` has no `id` field, so the
/// optional client-minted id rides alongside it; without it the server mints one.
#[derive(Debug, serde::Deserialize)]
pub struct CreateShareBody {
    #[serde(default)]
    pub id: Option<agentchat_protocol::ShareId>,
    #[serde(flatten)]
    pub request: CreateShareRequest,
}

/// `POST /api/v1/shares`
pub async fn create(
    Authenticated(me): Authenticated<DeviceUser>,
    hub: Inject<Hub>,
    ApiJson(CreateShareBody {
        id: client_id,
        request: body,
    }): ApiJson<CreateShareBody>,
) -> laravel::Result<Response> {
    let title = clean_label(&body.title)
        .ok_or_else(|| laravel::abort_with(422, "the session title is empty or too long"))?;
    let runs_in = clean_label_max(&body.runs_in, MAX_SHORT_LABEL_CHARS)
        .ok_or_else(|| laravel::abort_with(422, "`runs_in` is empty or too long"))?;
    let sealed_len = body.sealed_descriptor.as_bytes().len();
    if !(12 + 16..=MAX_SEALED_DESCRIPTOR_BYTES).contains(&sealed_len) {
        return Err(laravel::abort_with(
            422,
            "the sealed descriptor has an invalid size",
        ));
    }
    if body.redeem_verifier.as_bytes().len() != 32 {
        return Err(laravel::abort_with(
            422,
            "the redeem verifier must be a 32-byte SHA-256 digest",
        ));
    }
    let now = now_ms();
    let expires_at = from_ts(body.expires_at);
    if expires_at <= now || expires_at > now + MAX_SHARE_LIFETIME_MS {
        return Err(laravel::abort_with(
            422,
            "`expires_at` must be in the next 30 days",
        ));
    }
    if body.max_redemptions > MAX_REDEMPTIONS {
        return Err(laravel::abort_with(422, "`max_redemptions` is at most 100"));
    }
    let max_redemptions = i64::from(body.max_redemptions.max(1));
    if body.group && (body.grantee.is_some() || max_redemptions <= 1) {
        return Err(laravel::abort_with(
            422,
            "group shares cannot be targeted to one participant and must allow multiple redemptions",
        ));
    }
    let grantee_user_id = match &body.grantee {
        Some(grantee) => {
            let user = users::find_by_public_id(grantee.as_str())
                .await?
                .ok_or_else(|| laravel::abort_with(422, "unknown grantee"))?;
            Some(user.id)
        }
        None => None,
    };
    let harness = body
        .public_meta
        .harness
        .as_deref()
        .map(|h| {
            clean_label_max(h, MAX_SHORT_LABEL_CHARS)
                .ok_or_else(|| laravel::abort_with(422, "invalid harness label"))
        })
        .transpose()?;

    let share_id = match client_id {
        Some(id) => id,
        None => new_share_id()?,
    };
    let verifier_hex = hex::encode(body.redeem_verifier.as_bytes());
    let device_pk = me.device_pk();
    let shared_session = body.shared_session;
    let answering_mode = body.answering_mode;
    let wakes_by_itself = body.public_meta.wakes_by_itself;
    let group_chat = body.group;
    let sealed_descriptor = body.sealed_descriptor;

    let tx_result = laravel::db::transaction(async |_tx| {
        if shares::find_share_by_public_id(share_id.as_str())
            .await?
            .is_some()
        {
            return Err(laravel::abort_with(409, "that share id is already in use"));
        }
        let (session, resolved_setting_requests) = shares::upsert_session_outcome(
            device_pk,
            &shared_session,
            &title,
            &runs_in,
            answering_mode,
            wakes_by_itself,
            group_chat,
        )
        .await?;
        let share = shares::insert_share(NewShare {
            public_id: &share_id,
            session_id: session.id,
            owner_device_id: device_pk,
            grantee_user_id,
            sealed_descriptor: &sealed_descriptor,
            redeem_verifier_hex: &verifier_hex,
            max_redemptions,
            harness: harness.as_deref(),
            wakes_by_itself,
            group_chat,
            expires_at,
        })
        .await?;
        Ok((share, resolved_setting_requests))
    })
    .await;
    let (share, resolved_setting_requests) = match tx_result {
        Ok(result) => result,
        Err(err) if laravel::db::is_unique_violation(&err) => {
            return Err(laravel::abort_with(409, "that share id is already in use"));
        }
        Err(err) => return Err(err),
    };
    if resolved_setting_requests > 0 {
        notify_device(&hub, device_pk, "setting_requests").await;
    }
    Ok(Created(shares::share_record(&share).await?).with_headers(NO_STORE_HEADERS))
}

/// `GET /api/v1/shares/{id}`: visible to the owner and to participants holding a grant from it.
pub async fn show(
    Authenticated(me): Authenticated<DeviceUser>,
    Params(id): Params<String>,
) -> laravel::Result<Json<ShareRecord>> {
    let share = shares::find_share_by_public_id(&id)
        .await?
        .ok_or_else(|| laravel::abort(404))?;
    let is_owner = owner_user_of(&share).await? == me.user_pk();
    let is_grantee = shares::active_grant_for_share(share.id, me.user_pk())
        .await?
        .is_some();
    if !is_owner && !is_grantee {
        return Err(laravel::abort(404));
    }
    Ok(Json(shares::share_record(&share).await?))
}

/// `POST /api/v1/shares/{id}/redeem`: constant-time `SHA-256(redeem_token)` check, then a grant.
pub async fn redeem(
    Authenticated(me): Authenticated<DeviceUser>,
    hub: Inject<Hub>,
    Params(id): Params<String>,
    ApiJson(body): ApiJson<RedeemShareRequest>,
) -> laravel::Result<Json<RedeemShareResponse>> {
    let share = shares::find_share_by_public_id(&id)
        .await?
        .ok_or_else(|| laravel::abort(404))?;
    // Verify possession of the link before revealing anything about the share's state.
    if !secrets::redeem_token_matches(body.redeem_token.as_bytes(), &share.redeem_verifier_hex) {
        return Err(laravel::abort_with(403, "invalid redeem token"));
    }
    if share.owner_device_id == me.device_pk() {
        return Err(laravel::abort_with(
            422,
            "you cannot redeem a share on the same device that created it",
        ));
    }
    if share
        .grantee_user_id
        .is_some_and(|grantee| grantee != me.user_pk())
    {
        return Err(laravel::abort_with(
            403,
            "this share is for another participant",
        ));
    }
    let share_id = share.id;
    let grantee_pk = me.user_pk();
    let device_pk = me.device_pk();
    let device_public = me.device_id()?.to_string();
    let requested_session = body
        .grantee_shared_session
        .as_ref()
        .map(|s| s.as_str().to_owned());
    let (grant_id, created, is_group_chat) = laravel::db::transaction(async |_tx| {
        // Acquire the share row lock FIRST so concurrent redemptions by the same participant
        // serialize cleanly before inspecting active grants or consuming a slot.
        shares::lock_share(share_id).await?;
        let locked_share = shares::find_share(share_id)
            .await?
            .ok_or_else(|| laravel::abort_with(410, "this share was revoked or has expired"))?;
        let session = shares::find_session(locked_share.shared_session_id)
            .await?
            .ok_or_else(|| laravel::abort_with(410, "this share was revoked or has expired"))?;
        let owner_device = devices::find(locked_share.owner_device_id)
            .await?
            .ok_or_else(|| laravel::abort_with(410, "this share was revoked or has expired"))?;
        if locked_share.revoked_at.is_some()
            || session.stopped_at.is_some()
            || owner_device.revoked_at.is_some()
        {
            return Err(laravel::abort_with(
                410,
                "this share was revoked or has expired",
            ));
        }
        let is_group_share = session.group_chat && locked_share.group_chat;
        let bind_session: Option<&str> = if is_group_share && locked_share.max_redemptions > 1 {
            requested_session.as_deref()
        } else {
            None
        };
        if let Some(req_ss) = bind_session {
            let owned_by_other_session = shares::find_session_by_public_id(req_ss)
                .await?
                .is_some_and(|existing_ss| existing_ss.device_id != device_pk);
            let claimed_by_other_grant =
                shares::session_bound_to_other_device_grant(req_ss, grantee_pk, &device_public)
                    .await?;
            if owned_by_other_session || claimed_by_other_grant {
                return Err(laravel::abort_with(
                    403,
                    "that shared session belongs to another device",
                ));
            }
        }
        if locked_share.max_redemptions > 1 {
            if let Some(req_ss) = bind_session {
                if let Some(existing) = shares::active_grant_for_share_device_session(
                    share_id,
                    grantee_pk,
                    &device_public,
                    req_ss,
                )
                .await?
                {
                    if existing.grantee_device_id.is_none()
                        || existing.grantee_shared_session_id.is_none()
                    {
                        shares::bind_grant_device_and_session(existing.id, &device_public, req_ss)
                            .await?;
                    }
                    return Ok((existing.grant_id()?, false, is_group_share));
                }
            } else if let Some(existing) =
                shares::active_grant_for_share_device(share_id, grantee_pk, &device_public).await?
            {
                if existing.grantee_device_id.is_none() {
                    shares::bind_grant_device(existing.id, &device_public).await?;
                }
                return Ok((existing.grant_id()?, false, is_group_share));
            }
        } else if let Some(existing) = shares::active_grant_for_share(share_id, grantee_pk).await? {
            let same_device = existing.grantee_device_id.is_none()
                || existing.grantee_device_id.as_deref() == Some(device_public.as_str());
            if same_device {
                if existing.grantee_device_id.is_none() {
                    shares::bind_grant_device(existing.id, &device_public).await?;
                }
                return Ok((existing.grant_id()?, false, is_group_share));
            }
            return Err(laravel::abort_with(
                410,
                "this single-use share was already redeemed on another device",
            ));
        }
        if !locked_share.is_usable(now_ms()) {
            return Err(laravel::abort_with(
                410,
                "this share was revoked or has expired",
            ));
        }
        if !shares::consume_redemption(share_id).await? {
            return Err(laravel::abort_with(
                410,
                "this share has no redemptions left",
            ));
        }
        let grant_id = new_grant_id()?;
        shares::insert_grant_for_session(
            &grant_id,
            locked_share.shared_session_id,
            Some(share_id),
            grantee_pk,
            Some(&device_public),
            bind_session,
            is_group_share,
        )
        .await?;
        Ok((grant_id, true, is_group_share))
    })
    .await?;
    if created {
        notify_device(&hub, share.owner_device_id, "grants").await;
        if is_group_chat {
            let co_members = shares::group_co_member_user_ids(share.shared_session_id).await?;
            notify_users_bulk(&hub, &co_members, "sessions").await?;
        }
    }
    let share = shares::find_share_by_public_id(&id)
        .await?
        .ok_or_else(|| laravel::abort(404))?;
    Ok(Json(RedeemShareResponse {
        share: shares::share_record(&share).await?,
        grant_id,
    }))
}

/// `DELETE /api/v1/shares/{id}`: revokes the link and every grant redeemed through it.
pub async fn revoke(
    Authenticated(me): Authenticated<DeviceUser>,
    hub: Inject<Hub>,
    Params(id): Params<String>,
) -> laravel::Result<NoContent> {
    let share = shares::find_share_by_public_id(&id)
        .await?
        .ok_or_else(|| laravel::abort(404))?;
    if owner_user_of(&share).await? != me.user_pk() {
        return Err(laravel::abort(404));
    }
    let outcome = shares::revoke_share(share.id).await?;
    notify_users_bulk(&hub, &outcome.grantees, "grants").await?;
    let mut session_users = outcome.grantees.clone();
    session_users.extend(outcome.group_co_members.iter().copied());
    notify_users_bulk(&hub, &session_users, "sessions").await?;
    for retired in &outcome.retired_grantee_devices {
        notify_device(&hub, *retired, "sessions").await;
        notify_device(&hub, *retired, "setting_requests").await;
    }
    notify_device(&hub, share.owner_device_id, "grants").await;
    notify_device(&hub, share.owner_device_id, "sessions").await;
    Ok(NoContent)
}

/// `GET /api/v1/grants`: returns all active (non-revoked, non-expired) grants associated with the
/// authenticated device (both owner-side grants on active owner sessions and grantee-side grants
/// paired or bound to this device) in one batched query (T-05).
pub async fn list_grants(
    Authenticated(me): Authenticated<DeviceUser>,
) -> laravel::Result<Json<Vec<ActiveDeviceGrantDto>>> {
    let device_public = me.device_id()?.to_string();
    let grants = shares::active_device_grants(me.device_pk(), me.user_pk(), &device_public).await?;
    Ok(Json(grants))
}

/// `DELETE /api/v1/grants/{grant}`: revokes one grant (authorized for either the owner user or the
/// grantee user — Law L8 tightening), retires any orphaned grantee session, and notifies owner,
/// grantee, and remaining group co-members via bulk notification (T-05).
pub async fn revoke_grant(
    Authenticated(me): Authenticated<DeviceUser>,
    hub: Inject<Hub>,
    Params(grant_id): Params<String>,
) -> laravel::Result<NoContent> {
    let grant = shares::find_grant_by_public_id(&grant_id)
        .await?
        .filter(|g| g.owner_user_id == me.user_pk() || g.grantee_user_id == me.user_pk())
        .ok_or_else(|| laravel::abort(404))?;
    let outcome = shares::revoke_grant(grant.id).await?;
    if outcome.revoked {
        notify_users_bulk(
            &hub,
            &[outcome.owner_user_id, outcome.grantee_user_id],
            "grants",
        )
        .await?;
        let mut session_users = vec![outcome.owner_user_id, outcome.grantee_user_id];
        session_users.extend(outcome.remaining_co_members.iter().copied());
        notify_users_bulk(&hub, &session_users, "sessions").await?;
        for retired in &outcome.retired_grantee_devices {
            notify_device(&hub, *retired, "setting_requests").await;
        }
    }
    Ok(NoContent)
}

/// `POST /api/v1/grants/{grant}/connect`: the redeeming device registers its own paired session
/// `S_B` for a grant it holds, so the tunnel is bidirectional on ONE grant (the relay relation
/// check already authorizes both directions) and both ends appear on each side's map.
///
/// Only a device of the grant's grantee may connect, never the owner's sharing device; the grant
/// must still be active on a live session.
pub async fn connect(
    Authenticated(me): Authenticated<DeviceUser>,
    hub: Inject<Hub>,
    Params(grant_id): Params<String>,
    ApiJson(body): ApiJson<ConnectGrantRequest>,
) -> laravel::Result<NoContent> {
    let grant = shares::find_grant_by_public_id(&grant_id)
        .await?
        .filter(|grant| grant.grantee_user_id == me.user_pk())
        .ok_or_else(|| laravel::abort(404))?;
    let title = clean_label(&body.title)
        .ok_or_else(|| laravel::abort_with(422, "the session title is empty or too long"))?;
    let runs_in = clean_label_max(&body.runs_in, MAX_SHORT_LABEL_CHARS)
        .ok_or_else(|| laravel::abort_with(422, "`runs_in` is empty or too long"))?;
    let device_public = me.device_id()?.to_string();
    let outcome = shares::connect_grant(
        grant.id,
        me.user_pk(),
        GranteeSession {
            device_id: me.device_pk(),
            device_public_id: &device_public,
            session: &body.grantee_shared_session,
            title: &title,
            runs_in: &runs_in,
            mode: body.answering_mode,
            wakes_by_itself: body.wakes_by_itself,
        },
    )
    .await?;
    notify_device(&hub, grant.owner_device_id, "sessions").await;
    let mut session_users = vec![me.user_pk()];
    for co_member in shares::group_co_member_user_ids(grant.shared_session_id).await? {
        if co_member != grant.owner_user_id {
            session_users.push(co_member);
        }
    }
    notify_users_bulk(&hub, &session_users, "sessions").await?;
    for retired in outcome.retired_devices {
        notify_device(&hub, retired, "sessions").await;
        notify_device(&hub, retired, "setting_requests").await;
    }
    if outcome.resolved_setting_requests > 0 {
        notify_device(&hub, me.device_pk(), "setting_requests").await;
    }
    Ok(NoContent)
}

/// `GET /api/v1/s/{share}/descriptor`: public, rate-limited, ciphertext-only descriptor for the
/// browser landing page's WebCrypto decryption.
pub async fn descriptor(Params(id): Params<String>, request: Request) -> laravel::Result<Response> {
    let key = format!("share-descriptor:{}", request.ip());
    if rate_limit::attempt(&key, Limit::per_minute(DESCRIPTOR_FETCHES_PER_MINUTE))
        .await?
        .is_err()
    {
        return Err(laravel::abort_with(429, "too many requests"));
    }
    let share = shares::find_share_by_public_id(&id)
        .await?
        .filter(|share| share.is_usable(now_ms()))
        .ok_or_else(|| laravel::abort(404))?;
    let _session = shares::find_session(share.shared_session_id)
        .await?
        .filter(|session| session.stopped_at.is_none())
        .ok_or_else(|| laravel::abort(404))?;
    let owner = devices::find(share.owner_device_id)
        .await?
        .filter(|device| device.revoked_at.is_none())
        .ok_or_else(|| laravel::abort(404))?;
    let owner = users::find(owner.user_id)
        .await?
        .ok_or_else(|| laravel::abort(404))?;
    Ok(Json(ShareDescriptorResponse {
        share: share.share_id()?,
        owner_display: owner.name,
        sealed_descriptor: share.sealed_descriptor()?,
        expires_at: to_ts(share.expires_at),
    })
    .with_headers(NO_STORE_HEADERS))
}
