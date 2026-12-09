//! The ciphertext mailbox: source of truth for every relayed envelope.

use agentchat_protocol::SealedEnvelope;
use agentchat_server_contract::{MailboxEnvelopeItem, MailboxPage};
use laravel::db;

use crate::domain::limits::MAILBOX_PAGE_LIMIT;
use crate::domain::now_ms;

#[derive(Clone, Debug, db::FromRow)]
pub struct MailboxRow {
    pub id: i64,
    pub from_device_id: i64,
    pub sealed_json: String,
}

/// The outcome of an idempotent mailbox insert.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inserted {
    /// A new row with this cursor.
    New(i64),
    /// The same sender already stored this envelope id (a retry); nothing changed.
    Duplicate(i64),
    /// Another sender already used this envelope id.
    Conflict,
}

#[derive(Debug)]
pub struct NewItem<'a> {
    pub envelope_id: &'a str,
    pub to_device_id: i64,
    pub from_device_id: i64,
    pub grant_id: i64,
    pub sealed: &'a SealedEnvelope,
    pub size_bytes: i64,
    pub expires_at: i64,
}

/// Inserts an envelope, idempotently by envelope id.
pub async fn insert(item: NewItem<'_>) -> laravel::Result<Inserted> {
    let envelope_id = item.envelope_id;
    let to = item.to_device_id;
    let from = item.from_device_id;
    let grant = item.grant_id;
    let sealed = serde_json::to_string(item.sealed)?;
    let size = item.size_bytes;
    let expires_at = item.expires_at;
    let now = now_ms();
    let result = db::query!(
        "INSERT INTO mailbox (envelope_id, to_device_id, from_device_id, grant_id, sealed_json, \
         size_bytes, expires_at, created_at) VALUES ({envelope_id}, {to}, {from}, {grant}, \
         {sealed}, {size}, {expires_at}, {now}) RETURNING id"
    )
    .insert_returning_id()
    .await;
    match result {
        Ok(Some(id)) => Ok(Inserted::New(id)),
        Ok(None) => Err(laravel::abort_with(500, "mailbox insert returned no id")),
        Err(error) if db::is_unique_violation(&error) => {
            let existing = db::query!(
                "SELECT id, from_device_id, sealed_json FROM mailbox WHERE envelope_id = {envelope_id}"
            )
            .select_one_as::<MailboxRow>()
            .await?;
            Ok(match existing {
                Some(row) if row.from_device_id == from => Inserted::Duplicate(row.id),
                // Acknowledged (deleted) already, or another sender's id: either way not stored.
                Some(_) => Inserted::Conflict,
                None => Inserted::Duplicate(0),
            })
        }
        Err(error) => Err(error),
    }
}

fn to_u64(id: i64) -> u64 {
    u64::try_from(id).unwrap_or(0)
}

/// Returns pending envelopes for a device after `after`, plus any undelivered rows below it, and
/// marks them delivered.
pub async fn page(to_device_id: i64, after: u64) -> laravel::Result<MailboxPage> {
    let after = i64::try_from(after).unwrap_or(i64::MAX);
    let now = now_ms();
    let limit = MAILBOX_PAGE_LIMIT + 1;
    let mut rows = db::query!(
        "SELECT id, from_device_id, sealed_json FROM mailbox WHERE to_device_id = {to_device_id} \
         AND expires_at > {now} AND (id > {after} OR delivered_at IS NULL) ORDER BY id LIMIT {limit}"
    )
    .select_as::<MailboxRow>()
    .await?;
    let has_more = rows.len() > usize::try_from(MAILBOX_PAGE_LIMIT).unwrap_or(usize::MAX);
    rows.truncate(usize::try_from(MAILBOX_PAGE_LIMIT).unwrap_or(usize::MAX));

    let mut items = Vec::with_capacity(rows.len());
    for row in &rows {
        let envelope: SealedEnvelope = serde_json::from_str(&row.sealed_json)
            .map_err(|_| super::corrupt("mailbox envelope"))?;
        items.push(MailboxEnvelopeItem {
            cursor: to_u64(row.id),
            envelope,
        });
    }
    if !rows.is_empty() {
        let ids: Vec<i64> = rows.iter().map(|row| row.id).collect();
        db::query!(
            "UPDATE mailbox SET delivered_at = {now} WHERE to_device_id = {to_device_id} \
             AND delivered_at IS NULL AND id IN ({...ids})"
        )
        .update()
        .await?;
    }
    let head = items
        .iter()
        .map(|item| item.cursor)
        .max()
        .unwrap_or(to_u64(after))
        .max(to_u64(after));
    Ok(MailboxPage {
        items,
        head,
        has_more,
    })
}

/// Marks one live-delivered row as delivered (WebSocket and SSE pushes).
pub async fn mark_delivered(to_device_id: i64, id: i64) -> laravel::Result<()> {
    let now = now_ms();
    db::query!(
        "UPDATE mailbox SET delivered_at = {now} WHERE id = {id} AND to_device_id = {to_device_id} \
         AND delivered_at IS NULL"
    )
    .update()
    .await?;
    Ok(())
}

/// Highest unexpired pending cursor for a device (0 when empty).
pub async fn head(to_device_id: i64) -> laravel::Result<u64> {
    let now = now_ms();
    let max = db::query!(
        "SELECT MAX(id) FROM mailbox WHERE to_device_id = {to_device_id} AND expires_at > {now}"
    )
    .scalar::<Option<i64>>()
    .await?
    .flatten()
    .unwrap_or(0);
    Ok(to_u64(max))
}

/// Durable recipient ACK: permanently deletes every delivered row up to `cursor`.
pub async fn ack(to_device_id: i64, cursor: u64) -> laravel::Result<u64> {
    let cursor = i64::try_from(cursor).unwrap_or(i64::MAX);
    db::query!(
        "DELETE FROM mailbox WHERE to_device_id = {to_device_id} AND id <= {cursor} \
         AND delivered_at IS NOT NULL"
    )
    .delete()
    .await
}

/// Hard-deletes every row whose TTL has passed. Returns the number of rows removed.
pub async fn prune_expired(now: i64) -> laravel::Result<u64> {
    db::query!("DELETE FROM mailbox WHERE expires_at <= {now}")
        .delete()
        .await
}
