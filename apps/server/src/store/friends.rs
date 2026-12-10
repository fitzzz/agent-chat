//! Opt-in friendships (`friends`) and session-scoped participant visibility (P-17/T-53).
//!
//! On the public network, users can only see:
//! 1. People they currently share an active session grant with, and
//! 2. People in their `friends` list (accepted friends + incoming/outgoing pending requests).

use laravel::db;

use super::shares;
use crate::domain::now_ms;

pub const PENDING: &str = "pending";
pub const ACCEPTED: &str = "accepted";

#[derive(Clone, Debug, db::FromRow)]
pub struct FriendRow {
    pub id: i64,
    pub user_low_id: i64,
    pub user_high_id: i64,
    pub requester_id: i64,
    pub addressee_id: i64,
    pub status: String,
    pub created_at: i64,
    pub updated_at: i64,
}

impl FriendRow {
    /// Returns the other participant's primary key relative to `viewer_id`.
    #[must_use]
    pub const fn other_user_id(&self, viewer_id: i64) -> i64 {
        if self.requester_id == viewer_id {
            self.addressee_id
        } else {
            self.requester_id
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FriendRequestOutcome {
    /// A new pending request was created.
    Sent,
    /// The other user already had a pending request to us, so both sides are now accepted friends.
    AcceptedMutual,
    /// Both users are already accepted friends.
    AlreadyFriends,
    /// We already sent a pending request to this user.
    AlreadyPending,
}

const fn ordered_pair(a: i64, b: i64) -> (i64, i64) {
    if a < b { (a, b) } else { (b, a) }
}

/// Finds the friendship row between `a` and `b`, if any.
pub async fn find_pair(a: i64, b: i64) -> laravel::Result<Option<FriendRow>> {
    let (low, high) = ordered_pair(a, b);
    db::query!(
        "SELECT id, user_low_id, user_high_id, requester_id, addressee_id, status, \
         created_at, updated_at FROM friends \
         WHERE user_low_id = {low} AND user_high_id = {high}"
    )
    .select_one_as()
    .await
}

/// Sends a friend request from `requester_id` to `addressee_id`.
///
/// If `addressee_id` already sent a pending request to `requester_id`, it is automatically
/// accepted so both users become friends. Self-requests are rejected with `422`.
pub async fn send_request(
    requester_id: i64,
    addressee_id: i64,
) -> laravel::Result<FriendRequestOutcome> {
    if requester_id == addressee_id {
        return Err(laravel::abort_with(
            422,
            "you cannot send a friend request to yourself",
        ));
    }
    let (low, high) = ordered_pair(requester_id, addressee_id);
    let now = now_ms();
    laravel::db::transaction(async |_tx| {
        if let Some(existing) = find_pair(requester_id, addressee_id).await? {
            if existing.status == ACCEPTED {
                return Ok(FriendRequestOutcome::AlreadyFriends);
            }
            if existing.requester_id == addressee_id && existing.addressee_id == requester_id {
                let id = existing.id;
                let accepted = ACCEPTED;
                db::query!(
                    "UPDATE friends SET status = {accepted}, updated_at = {now} WHERE id = {id}"
                )
                .update()
                .await?;
                return Ok(FriendRequestOutcome::AcceptedMutual);
            }
            return Ok(FriendRequestOutcome::AlreadyPending);
        }
        let pending = PENDING;
        let result = db::query!(
            "INSERT INTO friends (user_low_id, user_high_id, requester_id, addressee_id, \
             status, created_at, updated_at) \
             VALUES ({low}, {high}, {requester_id}, {addressee_id}, {pending}, {now}, {now})"
        )
        .insert()
        .await;
        match result {
            Ok(_) => Ok(FriendRequestOutcome::Sent),
            Err(err) if db::is_unique_violation(&err) => {
                // Concurrent request raced with us; inspect the winning row.
                match find_pair(requester_id, addressee_id).await? {
                    Some(row) if row.status == ACCEPTED => Ok(FriendRequestOutcome::AlreadyFriends),
                    Some(row) if row.requester_id == addressee_id => {
                        let id = row.id;
                        let accepted = ACCEPTED;
                        db::query!(
                            "UPDATE friends SET status = {accepted}, updated_at = {now} \
                             WHERE id = {id}"
                        )
                        .update()
                        .await?;
                        Ok(FriendRequestOutcome::AcceptedMutual)
                    }
                    _ => Ok(FriendRequestOutcome::AlreadyPending),
                }
            }
            Err(err) => Err(err),
        }
    })
    .await
}

/// Accepts an incoming pending friend request sent by `requester_id` to `addressee_id`.
///
/// Only the addressee may accept. Returns `true` if a pending request was accepted.
pub async fn accept(addressee_id: i64, requester_id: i64) -> laravel::Result<bool> {
    let now = now_ms();
    let pending = PENDING;
    let accepted = ACCEPTED;
    let changed = db::query!(
        "UPDATE friends SET status = {accepted}, updated_at = {now} \
         WHERE requester_id = {requester_id} AND addressee_id = {addressee_id} \
           AND status = {pending}"
    )
    .update()
    .await?;
    Ok(changed == 1)
}

/// Declines an incoming pending request or cancels an outgoing pending request between two users.
pub async fn decline_or_cancel(user_id: i64, other_id: i64) -> laravel::Result<bool> {
    let (low, high) = ordered_pair(user_id, other_id);
    let pending = PENDING;
    let deleted = db::query!(
        "DELETE FROM friends \
         WHERE user_low_id = {low} AND user_high_id = {high} AND status = {pending}"
    )
    .delete()
    .await?;
    Ok(deleted > 0)
}

/// Removes any friendship (accepted or pending) between `user_id` and `other_id`.
pub async fn remove(user_id: i64, other_id: i64) -> laravel::Result<bool> {
    let (low, high) = ordered_pair(user_id, other_id);
    let deleted =
        db::query!("DELETE FROM friends WHERE user_low_id = {low} AND user_high_id = {high}")
            .delete()
            .await?;
    Ok(deleted > 0)
}

/// All friendship rows (accepted and pending) involving `user_id`.
pub async fn list_for_user(user_id: i64) -> laravel::Result<Vec<FriendRow>> {
    db::query!(
        "SELECT id, user_low_id, user_high_id, requester_id, addressee_id, status, \
         created_at, updated_at FROM friends \
         WHERE user_low_id = {user_id} OR user_high_id = {user_id} \
         ORDER BY updated_at DESC, id DESC"
    )
    .select_as()
    .await
}

/// Primary keys of all accepted friends of `user_id`.
pub async fn accepted_friend_ids(user_id: i64) -> laravel::Result<Vec<i64>> {
    let accepted = ACCEPTED;
    db::query!(
        "SELECT addressee_id AS peer_id FROM friends \
         WHERE requester_id = {user_id} AND status = {accepted} \
         UNION \
         SELECT requester_id AS peer_id FROM friends \
         WHERE addressee_id = {user_id} AND status = {accepted}"
    )
    .select_as::<i64>()
    .await
}

/// All other participants visible to `user_id`: active session grant peers plus accepted friends
/// (deduplicated, sorted, excluding `user_id` itself).
pub async fn visible_peer_ids(user_id: i64) -> laravel::Result<Vec<i64>> {
    let mut ids = shares::related_user_ids(user_id).await?;
    ids.extend(accepted_friend_ids(user_id).await?);
    ids.retain(|id| *id != user_id);
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

/// Whether `viewer_id` is allowed to inspect `target_id` (self, active session peer, or accepted
/// friend).
pub async fn can_see_participant(viewer_id: i64, target_id: i64) -> laravel::Result<bool> {
    if viewer_id == target_id {
        return Ok(true);
    }
    let visible = visible_peer_ids(viewer_id).await?;
    Ok(visible.binary_search(&target_id).is_ok())
}
