//! Ring-0 policy tests for private 1-member group messages (`ICR ROOM-PRIVATE-001`): which
//! `EnvelopeBody.target` a grant accepts, and what older hosts do with the nil target.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test code"
)]

mod common;

use agentchat_policy::{HoldReason, InboundVerdict, evaluate_inbound, grant_covers_target};
use agentchat_protocol::{
    AnsweringMode, BodyKind, EnvelopeBody, Intent, ReasonCode, Request, RoomPrivate, RoomTag,
    SharedSessionId, StatusUpdate, TaskState,
};
use common::{Ctx, NOW, World, body, session};

fn other_session() -> SharedSessionId {
    SharedSessionId::from_timestamp_and_random(NOW.0, [0x66; 10])
}

/// What a guest seals for its host: a nil target and nil addressees.
fn guest_private(room: SharedSessionId) -> EnvelopeBody {
    let mut b = body(BodyKind::Request(Request {
        intent: Intent::Ask,
        text: "between us".into(),
        refs: Vec::new(),
        turn_budget: None,
        room: Some(RoomTag {
            session: room,
            seq: 0,
            author: None,
            to: vec![RoomTag::unroutable_private_participant()],
            reply_expected: true,
            quiet: false,
            auto: false,
            in_reply_to: None,
            to_sessions: vec![RoomTag::unroutable_private_session()],
            auto_paused_notice: false,
            private: Some(RoomPrivate {
                peer: other_session(),
            }),
        }),
        attachments: Vec::new(),
    }));
    b.target = Some(RoomTag::unroutable_private_session());
    b
}

fn tag(b: &mut EnvelopeBody) -> &mut RoomTag {
    match &mut b.kind {
        BodyKind::Request(r) => r.room.as_mut().unwrap(),
        _ => unreachable!(),
    }
}

fn refused(b: &EnvelopeBody) -> bool {
    let w = World::new();
    matches!(
        evaluate_inbound(&w.open(b), b, &Ctx::new(&w).ctx()),
        InboundVerdict::Reject {
            code: ReasonCode::NotAuthorized,
            ..
        }
    )
}

#[test]
fn nil_target_is_delivered_to_the_grants_session() {
    let w = World::new();
    let b = guest_private(session());
    let InboundVerdict::Deliver(d) = evaluate_inbound(&w.open(&b), &b, &Ctx::new(&w).ctx()) else {
        panic!("a private tag for this grant's own room must pass");
    };
    // Rewritten on the policy-owned copy only: G0 compared the signed body as it was.
    assert_eq!(d.get().body.target, Some(session()));
    assert_eq!(b.target, Some(RoomTag::unroutable_private_session()));

    let mut ctx = Ctx::new(&w);
    ctx.grant.as_mut().unwrap().mode = AnsweringMode::AskMeFirst;
    let InboundVerdict::Hold(h) = evaluate_inbound(&w.open(&b), &b, &ctx.ctx()) else {
        panic!("AskMeFirst must hold");
    };
    assert_eq!(h.get().reason, HoldReason::AskMeFirstMode);
    assert_eq!(h.get().body.target, Some(session()));
    ctx.owner_paused = true;
    let InboundVerdict::Hold(h) = evaluate_inbound(&w.open(&b), &b, &ctx.ctx()) else {
        panic!("paused must hold");
    };
    assert_eq!(h.get().body.target, Some(session()));
}

#[test]
fn nil_target_is_refused_everywhere_else() {
    let mut public = guest_private(session());
    tag(&mut public).private = None;
    assert!(refused(&public), "public tag");

    assert!(refused(&guest_private(other_session())), "another room");

    let mut no_room = guest_private(session());
    let BodyKind::Request(r) = &mut no_room.kind else {
        unreachable!()
    };
    r.room = None;
    assert!(refused(&no_room), "1:1 request");

    let mut wrong_target = guest_private(session());
    wrong_target.target = Some(other_session());
    assert!(refused(&wrong_target), "a real but different session");

    let mut status = guest_private(session());
    status.kind = BodyKind::Status(StatusUpdate {
        state: TaskState::Rejected,
        reason: None,
    });
    assert!(!grant_covers_target(&session(), &status));
}

#[test]
fn ordinary_targets_are_unchanged() {
    let mut b = guest_private(session());
    for target in [None, Some(session())] {
        b.target = target.clone();
        assert!(grant_covers_target(&session(), &b));
        let w = World::new();
        let InboundVerdict::Deliver(d) = evaluate_inbound(&w.open(&b), &b, &Ctx::new(&w).ctx())
        else {
            panic!("{target:?}");
        };
        assert_eq!(d.get().body.target, target);
    }
}
