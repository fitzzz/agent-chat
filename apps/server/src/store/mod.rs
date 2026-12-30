//! Portable (SQLite + PostgreSQL) persistence over raw `db::query!` SQL.
//!
//! Every table stores ciphertext, public keys, hashes, and coarse metadata only (Law L7). Rows
//! never carry bearer tokens, device codes, `#fragment` secrets, or message plaintext; the
//! `tests/server_blindness.rs` schema reflection and canary tests enforce it.

pub mod activity;
pub mod blobs;
pub mod devices;
pub mod friends;
pub mod logins;
pub mod mailbox;
pub mod settings;
pub mod shares;
pub mod users;

/// A stored value that should have been valid when it was written but no longer parses.
pub(crate) fn corrupt(what: &str) -> laravel::Error {
    laravel::abort_with(500, format!("stored {what} is malformed"))
}
