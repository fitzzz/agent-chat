//! The ciphertext relay: hub fan-out, the shared intake pipeline, the raw WebSocket protocol, and
//! the SSE / long-poll fallbacks. The `mailbox` table is always the source of truth.

pub mod fallback;
pub mod hub;
pub mod session;
pub mod submit;
pub mod ws;
