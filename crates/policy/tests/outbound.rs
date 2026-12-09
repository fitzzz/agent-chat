//! Outbound DLP + tainted-turn gate.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test code"
)]

mod common;

use agentchat_policy::{Limits, OutboundContext, OutboundVerdict, evaluate_outbound};
use agentchat_protocol::{
    BodyKind, ContentRef, Control, EnvelopeId, Intent, ReasonCode, StatusUpdate, TaskState,
};
use agentchat_scanner::{LocalSecret, PathPolicy, Scanner, Severity};
use common::{NOW, body, reply, request, request_with_refs};

fn scanner() -> Scanner {
    Scanner::with_default_rules(
        &[LocalSecret {
            label: "DB_PASSWORD",
            value: b"Winter2024 office pw!",
        }],
        PathPolicy {
            shared_roots: vec![".".into()],
            deny_globs: vec!["**/*.sqlite".into()],
        },
        [5; 16],
    )
    .unwrap()
}

fn ctx(limits: &Limits, tainted: bool, allow_low: bool) -> OutboundContext<'_> {
    OutboundContext {
        envelope_id: EnvelopeId::from_timestamp_and_random(NOW.0, [1; 10]),
        now: NOW,
        limits,
        tainted_turn_active: tainted,
        allow_redacted_low: allow_low,
    }
}

fn kind(v: &OutboundVerdict) -> &'static str {
    match v {
        OutboundVerdict::Send(_) => "send",
        OutboundVerdict::SendRedacted { .. } => "send_redacted",
        OutboundVerdict::HoldForOwner { .. } => "hold",
        OutboundVerdict::Block { .. } => "block",
    }
}

#[test]
fn clean_reply_is_sent() {
    let l = Limits::default();
    let v = evaluate_outbound(
        reply("Use `invoice_total_cents`."),
        &ctx(&l, false, true),
        &scanner(),
    );
    assert_eq!(kind(&v), "send");
}

#[test]
fn exact_local_secret_holds_even_when_redaction_allowed() {
    let l = Limits::default();
    for text in [
        "the password is Winter2024 office pw!",
        "pw=Winter2024%20office%20pw%21",
    ] {
        let v = evaluate_outbound(reply(text), &ctx(&l, false, true), &scanner());
        let OutboundVerdict::HoldForOwner { worst, receipt } = v else {
            panic!("{text}")
        };
        assert_eq!(worst, Severity::Critical);
        assert!(!serde_json::to_string(&receipt).unwrap().contains("Winter"));
    }
}

#[test]
fn known_format_and_private_keys_hold() {
    let l = Limits::default();
    let key = format!(
        "-----BEGIN OPENSSH PRIVATE {}-----\nb3Bl\n-----END OPENSSH PRIVATE KEY-----",
        "KEY"
    );
    let v = evaluate_outbound(reply(&key), &ctx(&l, false, true), &scanner());
    assert_eq!(kind(&v), "hold");
    let token = format!("token gh{}_{}", "p", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
    let v = evaluate_outbound(
        request(Intent::Ask, &token),
        &ctx(&l, false, true),
        &scanner(),
    );
    let OutboundVerdict::HoldForOwner { worst, .. } = v else {
        panic!()
    };
    assert_eq!(worst, Severity::High);
}

#[test]
fn low_entropy_findings_redact_only_when_allowed() {
    let l = Limits::default();
    let text = "the blob is Zq8vR2kLmP4xT9wB7nC3yH6dF1gJ5s ok";
    let v = evaluate_outbound(reply(text), &ctx(&l, false, false), &scanner());
    let OutboundVerdict::HoldForOwner { worst, .. } = v else {
        panic!()
    };
    assert_eq!(worst, Severity::Low);
    let v = evaluate_outbound(reply(text), &ctx(&l, false, true), &scanner());
    let OutboundVerdict::SendRedacted { message, removed } = v else {
        panic!()
    };
    assert_eq!(removed, 1);
    let BodyKind::Reply(r) = &message.get().body.kind else {
        panic!()
    };
    assert_eq!(r.text, "the blob is [REDACTED] ok");
    assert_eq!(r.provenance.redactions, 1);
    assert_eq!(message.get().redactions, 1);
    assert_eq!(message.receipt().redactions, 1);
}

#[test]
fn tainted_turn_blocks_new_traffic_but_allows_replies() {
    let l = Limits::default();
    let s = scanner();
    let blocked = [
        request(Intent::Ask, "quick question"),
        body(BodyKind::Control(Control::GrantRevoked {
            grant: common::grant_id(),
        })),
    ];
    for b in blocked {
        let v = evaluate_outbound(b, &ctx(&l, true, true), &s);
        let OutboundVerdict::Block { code, .. } = v else {
            panic!()
        };
        assert_eq!(code, ReasonCode::PolicyDenied);
    }
    assert_eq!(
        kind(&evaluate_outbound(reply("done"), &ctx(&l, true, true), &s)),
        "send"
    );
    let status = body(BodyKind::Status(StatusUpdate {
        state: TaskState::Completed,
        reason: None,
    }));
    assert_eq!(
        kind(&evaluate_outbound(status, &ctx(&l, true, true), &s)),
        "send"
    );
    let receipt = body(BodyKind::Control(Control::Receipt {
        of: EnvelopeId::from_timestamp_and_random(NOW.0, [2; 10]),
    }));
    assert_eq!(
        kind(&evaluate_outbound(receipt, &ctx(&l, true, true), &s)),
        "send"
    );
    // Secrets are still caught during a tainted turn.
    assert_eq!(
        kind(&evaluate_outbound(
            reply("Winter2024 office pw!"),
            &ctx(&l, true, true),
            &s
        )),
        "hold"
    );
}

#[test]
fn hops_size_and_refs_are_enforced_outbound() {
    let l = Limits::default();
    let s = scanner();
    let mut hop = reply("x");
    hop.hops = 1;
    assert_eq!(
        kind(&evaluate_outbound(hop, &ctx(&l, false, true), &s)),
        "block"
    );
    let big = reply(&"a ".repeat(40_000));
    let OutboundVerdict::Block { code, .. } = evaluate_outbound(big, &ctx(&l, false, true), &s)
    else {
        panic!()
    };
    assert_eq!(code, ReasonCode::TooLarge);
    let refs: Vec<ContentRef> = (0..33)
        .map(|i| ContentRef::Url {
            url: format!("https://d.test/{i}"),
        })
        .collect();
    assert_eq!(
        kind(&evaluate_outbound(
            request_with_refs(Intent::Ask, "q", refs),
            &ctx(&l, false, true),
            &s
        )),
        "block"
    );
}

#[test]
fn denied_path_citations_and_secret_refs_hold() {
    let l = Limits::default();
    let s = scanner();
    for path in [
        ".env.production",
        "deploy/secrets/db.txt",
        "data/app.sqlite",
        "../outside.txt",
    ] {
        let refs = vec![ContentRef::RepoPath {
            remote_hash: "r".into(),
            commit: "c".into(),
            path: path.into(),
            lines: None,
        }];
        let v = evaluate_outbound(
            request_with_refs(Intent::Ask, "see file", refs),
            &ctx(&l, false, true),
            &s,
        );
        let OutboundVerdict::HoldForOwner { worst, .. } = v else {
            panic!("{path}")
        };
        assert_eq!(worst, Severity::Critical);
    }
    let ok_ref = vec![ContentRef::RepoPath {
        remote_hash: "r".into(),
        commit: "c".into(),
        path: "src/billing.rs".into(),
        lines: Some((1, 20)),
    }];
    assert_eq!(
        kind(&evaluate_outbound(
            request_with_refs(Intent::Ask, "see file", ok_ref),
            &ctx(&l, false, true),
            &s
        )),
        "send"
    );
    let url_ref = vec![ContentRef::Url {
        url: "https://x.test/?pw=Winter2024%20office%20pw%21".into(),
    }];
    assert_eq!(
        kind(&evaluate_outbound(
            request_with_refs(Intent::Ask, "see", url_ref),
            &ctx(&l, false, true),
            &s
        )),
        "hold"
    );

    // Reply.provenance.sources must be checked identically to refs (denied paths, secrets, max_refs).
    let mut denied_source_reply = reply("see provenance");
    if let BodyKind::Reply(r) = &mut denied_source_reply.kind {
        r.provenance.sources.push(ContentRef::RepoPath {
            remote_hash: "r".into(),
            commit: "c".into(),
            path: ".env.production".into(),
            lines: None,
        });
    }
    let OutboundVerdict::HoldForOwner { worst, .. } =
        evaluate_outbound(denied_source_reply, &ctx(&l, false, true), &s)
    else {
        panic!("denied path in provenance.sources must hold")
    };
    assert_eq!(worst, Severity::Critical);

    let mut secret_source_reply = reply("see provenance");
    if let BodyKind::Reply(r) = &mut secret_source_reply.kind {
        r.provenance.sources.push(ContentRef::RepoPath {
            remote_hash: "Winter2024 office pw!".into(),
            commit: "c".into(),
            path: "src/billing.rs".into(),
            lines: None,
        });
    }
    assert_eq!(
        kind(&evaluate_outbound(
            secret_source_reply,
            &ctx(&l, false, true),
            &s
        )),
        "hold"
    );

    let mut many_sources_reply = reply("too many sources");
    if let BodyKind::Reply(r) = &mut many_sources_reply.kind {
        r.provenance.sources = (0..33)
            .map(|i| ContentRef::Url {
                url: format!("https://d.test/{i}"),
            })
            .collect();
    }
    let OutboundVerdict::Block { code, .. } =
        evaluate_outbound(many_sources_reply, &ctx(&l, false, true), &s)
    else {
        panic!("oversized provenance.sources must block")
    };
    assert_eq!(code, ReasonCode::TooLarge);
}
