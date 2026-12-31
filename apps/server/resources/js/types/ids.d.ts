// Global aliases for the prefixed-ULID and scalar newtypes that the generated `contracts.d.ts`
// references but does not declare (`#[ts(type = "string")]` / `#[ts(type = "number")]` in
// `agentchat-protocol`). Tracked by ICR WP6-003 in `docs/architecture/server.md`;
// delete this file once `cargo xtask contracts` emits the aliases itself.

type ParticipantId = string;
type DeviceId = string;
type SharedSessionId = string;
type GrantId = string;
type ShareId = string;
type ThreadId = string;
type TaskId = string;
type EnvelopeId = string;
type HoldId = string;
type NoteId = string;
type KemKeyId = string;
type AttachmentId = string;
type BlobId = string;
type BlobSecret = string;
type Timestamp = number;
type B64 = string;
