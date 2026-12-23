//! Compile-time proof that a message may reach the whole group (`ICR ROOM-PRIVATE-001`).
//!
//! Everything that shows content to members beyond its sender and recipient (fan-out, bystander
//! settlement, and `agentchat/room-history`) takes a [`RoomWide`]. The token has a private field,
//! so it exists only when a constructor below saw a public tag, ticket, bridge, or pending close.
//! A private message has no `RoomWide`, so passing one to a group-wide path does not compile.

use agentchat_protocol::RoomTag;

use super::model::{RoomRelayBridge, RoomTicketMeta};
use crate::engine::PendingTerminalClose;

/// Unforgeable proof that the message being handled is visible to the whole group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RoomWide(());

impl RoomWide {
    /// `None` when `tag` marks a private 1-member message.
    pub(crate) fn from_public_tag(tag: &RoomTag) -> Option<Self> {
        tag.private.is_none().then_some(Self(()))
    }

    /// `None` for private tickets and for ordinary 1:1 tickets.
    pub(crate) fn from_public_ticket(meta: &RoomTicketMeta) -> Option<Self> {
        (meta.private_room.is_none() && meta.room_session.is_some()).then_some(Self(()))
    }

    /// `None` when `bridge` relays a private member-to-member message.
    pub(crate) fn from_public_bridge(bridge: &RoomRelayBridge) -> Option<Self> {
        (!bridge.private).then_some(Self(()))
    }

    /// `None` unless `close` settles a public host-directed ask (private asks never set
    /// `host_directed_room`).
    pub(crate) fn from_public_close(close: &PendingTerminalClose) -> Option<Self> {
        close.host_directed_room.is_some().then_some(Self(()))
    }

    /// For posts this daemon originates on a public path (`everyone`, a subset, or a directed ask
    /// without the `private:` selector) and for tag-less `v0.121..v0.127` guest traffic, which
    /// predates private messages.
    pub(crate) fn for_public_send() -> Self {
        Self(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::room::PrivateRoomRef;
    use agentchat_protocol::{DeviceAddr, DeviceId, ParticipantId, RoomPrivate, SharedSessionId};

    #[test]
    fn private_messages_never_yield_a_room_wide_proof() {
        let session = SharedSessionId::from_timestamp_and_random(1, [1; 10]);
        let peer = SharedSessionId::from_timestamp_and_random(1, [2; 10]);
        let mut tag: RoomTag =
            serde_json::from_value(serde_json::json!({ "session": session })).unwrap();
        assert!(RoomWide::from_public_tag(&tag).is_some());
        tag.private = Some(RoomPrivate { peer: peer.clone() });
        assert!(RoomWide::from_public_tag(&tag).is_none());

        let one_to_one = RoomTicketMeta::default();
        assert!(RoomWide::from_public_ticket(&one_to_one).is_none());
        let mut meta = RoomTicketMeta {
            room_session: Some(session.clone()),
            ..RoomTicketMeta::default()
        };
        assert!(RoomWide::from_public_ticket(&meta).is_some());
        // Even a (never produced) ticket carrying both references is treated as private.
        meta.private_room = Some(PrivateRoomRef {
            host: DeviceAddr {
                participant: ParticipantId::from_timestamp_and_random(1, [3; 10]),
                device: DeviceId::from_timestamp_and_random(1, [4; 10]),
            },
            session,
            peer_session: peer,
            self_session: None,
        });
        assert!(RoomWide::from_public_ticket(&meta).is_none());
    }
}
