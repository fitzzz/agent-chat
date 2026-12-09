//! Route files: `api` (stateless device API under `/api/v1`), `web` (dashboard sessions + CSRF +
//! Inertia), and `bare` (well-known discovery, the raw WebSocket relay, and the zero-knowledge
//! `/s/{share}` landing page, which must not set cookies).

pub mod api;
pub mod bare;
pub mod web;
