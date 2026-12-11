//! The relay's anti-abuse relation check (pure, exhaustively tested truth table).
//!
//! The server only checks *coarse* metadata visible in the signed envelope header: who sends to
//! whom, under which grant. The authoritative 13-stage Policy Guard always runs again on the
//! recipient device (Law L7), so this check exists to stop spam and unrelated-device delivery,
//! never to authorize content. Denials use deliberately coarse [`ReasonCode`]s so that a caller
//! cannot probe which grants or devices exist.

use agentchat_protocol::ReasonCode;

/// A device taking part in a relayed exchange, as the server's tables describe it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Party {
    pub device: i64,
    pub user: i64,
    pub device_revoked: bool,
}

/// The server's view of the grant an envelope header names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantFacts {
    /// The device that owns the shared session the grant was issued for.
    pub owner_device: i64,
    /// The participant who owns that device.
    pub owner_user: i64,
    /// The participant the grant was issued to.
    pub grantee_user: i64,
    pub revoked: bool,
    pub expired: bool,
    /// The owner muted this grantee: grantee requests stop, owner notices still flow.
    pub muted: bool,
    /// The owner stopped sharing the session: grantee requests stop, owner notices still flow.
    pub session_stopped: bool,
}

/// Which way an allowed envelope travels along its grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    GranteeToOwner,
    OwnerToGrantee,
}

/// Decides whether `sender` may relay an envelope to `recipient` under `grant`.
///
/// # Errors
///
/// Returns the coarse [`ReasonCode`] the relay reports back to the sender.
pub fn check_relation(
    sender: Party,
    recipient: Party,
    grant: Option<GrantFacts>,
) -> Result<Direction, ReasonCode> {
    let Some(grant) = grant else {
        return Err(ReasonCode::NotAuthorized);
    };
    if sender.device_revoked || recipient.device_revoked || sender.device == recipient.device {
        return Err(ReasonCode::NotAuthorized);
    }
    // Same-user cross-device grants are allowed (e.g. one person's desktop <-> laptop): the
    // sharing device (`owner_device`) is the owner side, and any other device of `grantee_user`
    // (`device != owner_device`) is the grantee side. Same-device self-loops are blocked above.
    let grantee_to_owner = sender.user == grant.grantee_user
        && sender.device != grant.owner_device
        && recipient.device == grant.owner_device
        && recipient.user == grant.owner_user;
    let owner_to_grantee = sender.device == grant.owner_device
        && sender.user == grant.owner_user
        && recipient.user == grant.grantee_user
        && recipient.device != grant.owner_device;

    if grantee_to_owner {
        if grant.session_stopped {
            return Err(ReasonCode::Unavailable);
        }
        if grant.revoked {
            return Err(ReasonCode::NotAuthorized);
        }
        if grant.expired {
            return Err(ReasonCode::Expired);
        }
        if grant.muted {
            return Err(ReasonCode::PolicyDenied);
        }
        return Ok(Direction::GranteeToOwner);
    }
    if owner_to_grantee {
        // Revoked and expired grants close both directions; already-queued closing notices
        // committed before revocation remain deliverable from the mailbox.
        if grant.revoked {
            return Err(ReasonCode::NotAuthorized);
        }
        if grant.expired {
            return Err(ReasonCode::Expired);
        }
        return Ok(Direction::OwnerToGrantee);
    }
    Err(ReasonCode::NotAuthorized)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER_DEVICE: i64 = 10;
    const OWNER_USER: i64 = 1;
    const OWNER_OTHER_DEVICE: i64 = 11;
    const GRANTEE_DEVICE: i64 = 20;
    const GRANTEE_USER: i64 = 2;
    const STRANGER_DEVICE: i64 = 30;
    const STRANGER_USER: i64 = 3;

    fn party(device: i64, user: i64) -> Party {
        Party {
            device,
            user,
            device_revoked: false,
        }
    }

    fn grant() -> GrantFacts {
        GrantFacts {
            owner_device: OWNER_DEVICE,
            owner_user: OWNER_USER,
            grantee_user: GRANTEE_USER,
            revoked: false,
            expired: false,
            muted: false,
            session_stopped: false,
        }
    }

    type Case = (
        &'static str,
        Party,
        Party,
        Option<GrantFacts>,
        Result<Direction, ReasonCode>,
    );

    #[test]
    fn relation_truth_table() {
        let owner = party(OWNER_DEVICE, OWNER_USER);
        let owner_other = party(OWNER_OTHER_DEVICE, OWNER_USER);
        let grantee = party(GRANTEE_DEVICE, GRANTEE_USER);
        let grantee_second_device = party(21, GRANTEE_USER);
        let stranger = party(STRANGER_DEVICE, STRANGER_USER);
        let revoked_grantee = Party {
            device_revoked: true,
            ..grantee
        };

        let g = grant();
        let cases: Vec<Case> = vec![
            (
                "grantee -> owner",
                grantee,
                owner,
                Some(g),
                Ok(Direction::GranteeToOwner),
            ),
            (
                "owner -> grantee",
                owner,
                grantee,
                Some(g),
                Ok(Direction::OwnerToGrantee),
            ),
            (
                "owner -> grantee's second device",
                owner,
                grantee_second_device,
                Some(g),
                Ok(Direction::OwnerToGrantee),
            ),
            (
                "grantee's second device -> owner",
                grantee_second_device,
                owner,
                Some(g),
                Ok(Direction::GranteeToOwner),
            ),
            (
                "no grant",
                grantee,
                owner,
                None,
                Err(ReasonCode::NotAuthorized),
            ),
            (
                "stranger -> owner",
                stranger,
                owner,
                Some(g),
                Err(ReasonCode::NotAuthorized),
            ),
            (
                "owner -> stranger",
                owner,
                stranger,
                Some(g),
                Err(ReasonCode::NotAuthorized),
            ),
            (
                "grantee -> owner's other device",
                grantee,
                owner_other,
                Some(g),
                Err(ReasonCode::NotAuthorized),
            ),
            (
                "owner's other device -> grantee",
                owner_other,
                grantee,
                Some(g),
                Err(ReasonCode::NotAuthorized),
            ),
            (
                "self loop",
                owner,
                owner,
                Some(g),
                Err(ReasonCode::NotAuthorized),
            ),
            (
                "grantee -> grantee device",
                grantee,
                grantee_second_device,
                Some(g),
                Err(ReasonCode::NotAuthorized),
            ),
            (
                "revoked sender device",
                revoked_grantee,
                owner,
                Some(g),
                Err(ReasonCode::NotAuthorized),
            ),
            (
                "revoked recipient device",
                owner,
                revoked_grantee,
                Some(g),
                Err(ReasonCode::NotAuthorized),
            ),
            (
                "revoked grant",
                grantee,
                owner,
                Some(GrantFacts { revoked: true, ..g }),
                Err(ReasonCode::NotAuthorized),
            ),
            (
                "revoked grant, owner side is also denied",
                owner,
                grantee,
                Some(GrantFacts { revoked: true, ..g }),
                Err(ReasonCode::NotAuthorized),
            ),
            (
                "revoked and expired grant, owner side",
                owner,
                grantee,
                Some(GrantFacts {
                    revoked: true,
                    expired: true,
                    ..g
                }),
                Err(ReasonCode::NotAuthorized),
            ),
            (
                "expired grant",
                grantee,
                owner,
                Some(GrantFacts { expired: true, ..g }),
                Err(ReasonCode::Expired),
            ),
            (
                "expired grant, owner side",
                owner,
                grantee,
                Some(GrantFacts { expired: true, ..g }),
                Err(ReasonCode::Expired),
            ),
            (
                "muted grantee",
                grantee,
                owner,
                Some(GrantFacts { muted: true, ..g }),
                Err(ReasonCode::PolicyDenied),
            ),
            (
                "muted grant still lets owner notify",
                owner,
                grantee,
                Some(GrantFacts { muted: true, ..g }),
                Ok(Direction::OwnerToGrantee),
            ),
            (
                "stopped session",
                grantee,
                owner,
                Some(GrantFacts {
                    session_stopped: true,
                    ..g
                }),
                Err(ReasonCode::Unavailable),
            ),
            (
                "stopped session still lets owner notify",
                owner,
                grantee,
                Some(GrantFacts {
                    session_stopped: true,
                    ..g
                }),
                Ok(Direction::OwnerToGrantee),
            ),
            (
                "same-user second device -> owner device under self grant",
                owner_other,
                owner,
                Some(GrantFacts {
                    grantee_user: OWNER_USER,
                    ..g
                }),
                Ok(Direction::GranteeToOwner),
            ),
            (
                "owner device -> same-user second device under self grant",
                owner,
                owner_other,
                Some(GrantFacts {
                    grantee_user: OWNER_USER,
                    ..g
                }),
                Ok(Direction::OwnerToGrantee),
            ),
            (
                "same-device self loop even under self grant",
                owner,
                owner,
                Some(GrantFacts {
                    grantee_user: OWNER_USER,
                    ..g
                }),
                Err(ReasonCode::NotAuthorized),
            ),
        ];

        for (name, sender, recipient, grant, expected) in cases {
            assert_eq!(check_relation(sender, recipient, grant), expected, "{name}");
        }
    }
}
