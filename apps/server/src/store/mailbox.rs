//! The ciphertext mailbox: source of truth for every relayed envelope.

use agentchat_protocol::{ReasonCode, SealedEnvelope};
use agentchat_server_contract::{MailboxEnvelopeItem, MailboxPage};
use laravel::db;

use crate::domain::limits::{
    MAILBOX_MAX_BYTES_PER_GRANT, MAILBOX_MAX_BYTES_PER_RECIPIENT, MAILBOX_MAX_ROWS_PER_RECIPIENT,
    MAILBOX_PAGE_LIMIT,
};
use crate::domain::now_ms;
use crate::domain::relation::{Party, check_relation};
use crate::store::{devices, shares};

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
    /// Per-recipient or per-grant mailbox quota would be exceeded.
    QuotaExceeded,
    /// Authorization or expiry changed before the insert committed.
    Denied(ReasonCode),
}

#[derive(Debug)]
pub struct NewItem<'a> {
    pub envelope_id: &'a str,
    pub to_device_id: i64,
    pub from_device_id: i64,
    pub grant_id: i64,
    pub sealed_json: &'a str,
    pub size_bytes: i64,
    pub expires_at: i64,
}

async fn find_by_envelope_id(envelope_id: &str) -> laravel::Result<Option<MailboxRow>> {
    db::query!(
        "SELECT id, from_device_id, sealed_json FROM mailbox WHERE envelope_id = {envelope_id}"
    )
    .select_one_as::<MailboxRow>()
    .await
}

/// Fast-path idempotency lookup so retries of already-accepted envelopes bypass rate limits and
/// quotas without consuming additional budget.
pub async fn find_existing(
    envelope_id: &str,
    from_device_id: i64,
) -> laravel::Result<Option<Inserted>> {
    Ok(find_by_envelope_id(envelope_id).await?.map(|existing| {
        if existing.from_device_id == from_device_id {
            Inserted::Duplicate(existing.id)
        } else {
            Inserted::Conflict
        }
    }))
}

/// Inserts an envelope, idempotently by envelope id, while atomically re-verifying sender,
/// recipient, grant, and session authorization AND enforcing per-recipient and per-grant active
/// mailbox quotas under consistently ordered locks.
pub async fn insert(item: NewItem<'_>) -> laravel::Result<Inserted> {
    let envelope_id = item.envelope_id;
    let to = item.to_device_id;
    let from = item.from_device_id;
    let grant = item.grant_id;
    let sealed = item.sealed_json;
    let size = item.size_bytes.max(0);
    let expires_at = item.expires_at;

    // Fast-path idempotency check: duplicate retries bypass quota completely.
    if let Some(existing) = find_existing(envelope_id, from).await? {
        return Ok(existing);
    }

    let max_rows = MAILBOX_MAX_ROWS_PER_RECIPIENT;
    let max_recipient_bytes = MAILBOX_MAX_BYTES_PER_RECIPIENT;
    let max_grant_bytes = MAILBOX_MAX_BYTES_PER_GRANT;

    let result = db::transaction(async |_tx| {
        // Lock devices in ascending primary-key order (preventing bidirectional deadlocks), then
        // lock the grant row, across SQLite and PostgreSQL without dialect-specific SQL.
        let (first_dev, second_dev) = if from <= to { (from, to) } else { (to, from) };
        db::query!("UPDATE devices SET last_seen_at = last_seen_at WHERE id = {first_dev}")
            .update()
            .await?;
        if second_dev != first_dev {
            db::query!("UPDATE devices SET last_seen_at = last_seen_at WHERE id = {second_dev}")
                .update()
                .await?;
        }
        db::query!("UPDATE grants SET muted = muted WHERE id = {grant}")
            .update()
            .await?;

        if let Some(existing) = find_by_envelope_id(envelope_id).await? {
            return Ok(if existing.from_device_id == from {
                Inserted::Duplicate(existing.id)
            } else {
                Inserted::Conflict
            });
        }

        // Re-read authoritative sender, recipient, and grant state under the locks so a concurrent
        // revocation, mute, or session stop cannot be raced by an in-flight submission.
        let now = now_ms();
        if expires_at <= now {
            return Ok(Inserted::Denied(ReasonCode::Expired));
        }
        let Some(sender_dev) = devices::find(from).await? else {
            return Ok(Inserted::Denied(ReasonCode::NotAuthorized));
        };
        let Some(recipient_dev) = devices::find(to).await? else {
            return Ok(Inserted::Denied(ReasonCode::NotAuthorized));
        };
        let grant_row = shares::find_grant(grant).await?;
        if let Err(code) = check_relation(
            Party {
                device: sender_dev.id,
                user: sender_dev.user_id,
                device_revoked: sender_dev.revoked_at.is_some(),
            },
            Party {
                device: recipient_dev.id,
                user: recipient_dev.user_id,
                device_revoked: recipient_dev.revoked_at.is_some(),
            },
            grant_row.as_ref().map(|g| g.facts(now)),
        ) {
            return Ok(Inserted::Denied(code));
        }

        let inserted_id = db::query!(
            "INSERT INTO mailbox (envelope_id, to_device_id, from_device_id, grant_id, \
             sealed_json, size_bytes, expires_at, created_at) \
             SELECT {envelope_id}, {to}, {from}, {grant}, {sealed}, {size}, {expires_at}, {now} \
             WHERE (SELECT COUNT(*) FROM mailbox WHERE to_device_id = {to} AND expires_at > {now}) < {max_rows} \
             AND (SELECT COALESCE(SUM(size_bytes), 0) FROM mailbox WHERE to_device_id = {to} AND expires_at > {now}) + {size} <= {max_recipient_bytes} \
             AND (SELECT COALESCE(SUM(size_bytes), 0) FROM mailbox WHERE grant_id = {grant} AND expires_at > {now}) + {size} <= {max_grant_bytes} \
             RETURNING id"
        )
        .insert_returning_id()
        .await?;

        Ok(match inserted_id {
            Some(id) => Inserted::New(id),
            None => Inserted::QuotaExceeded,
        })
    })
    .await;

    match result {
        Ok(outcome) => Ok(outcome),
        Err(error) if db::is_unique_violation(&error) => {
            Ok(match find_by_envelope_id(envelope_id).await? {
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

/// Durable recipient ACK: permanently deletes only the single delivered row at `cursor`.
pub async fn ack(to_device_id: i64, cursor: u64) -> laravel::Result<u64> {
    let cursor = i64::try_from(cursor).unwrap_or(i64::MAX);
    db::query!(
        "DELETE FROM mailbox WHERE to_device_id = {to_device_id} AND id = {cursor} \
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
