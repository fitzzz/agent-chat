//! Ring-0 Law L6 custody, inbound G7/G10 attachment validation, and zero-attachment-field
//! Doorbell/QuietNote tests (ICR ATTACH-001).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test code"
)]

mod common;

use agentchat_crypto::{BLOB_PART_PLAIN_BYTES_DEFAULT, padded_len};
use agentchat_policy::{
    ARCHIVE_BLOCKED_MESSAGE, AttachScope, AttachVerdict, InboundVerdict, Limits,
    OutboundAttachmentInput, OutboundContext, OutboundVerdict, QuietNoteKind, build_doorbell,
    build_quiet_note, clear_outbound_attachment, evaluate_inbound, evaluate_outbound,
    evaluate_outbound_with_attachments,
};
use agentchat_protocol::{
    AttachmentId, AttachmentKind, AttachmentOutboundPolicy, AttachmentRef, B64, BlobId, BlobSecret,
    BodyKind, EnvelopeId, Intent, ReasonCode, Request, Timestamp,
};
use agentchat_scanner::{PathPolicy, Scanner, sniff_bytes};
use common::{Ctx, NOW, World, body};

fn sample_att_ref(size: u64, sha: [u8; 32], name: &str, caption: Option<&str>) -> AttachmentRef {
    AttachmentRef {
        id: AttachmentId::from_timestamp_and_random(NOW.0, [1; 10]),
        blob: BlobId::from_timestamp_and_random(NOW.0, [2; 10]),
        secret: BlobSecret::from_bytes([0xAB; 32]),
        name: name.to_string(),
        mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document".to_string(),
        kind: AttachmentKind::Office,
        size,
        padded_size: padded_len(size),
        part_size: BLOB_PART_PLAIN_BYTES_DEFAULT,
        sha256: B64(sha.to_vec()),
        sealed_sha256: B64(vec![0xCD; 32]),
        expires_at: Timestamp(NOW.0 + 604_800_000),
        dims: None,
        line_count: None,
        caption: caption.map(str::to_string),
    }
}

#[test]
fn outbound_blocks_uncleared_attachments_and_accepts_cleared_or_hub_relay() {
    let w = World::new();
    let limits = Limits::default();
    let scanner = Scanner::with_default_rules(&[], PathPolicy::default(), [0; 16]).unwrap();
    let env_id = EnvelopeId::from_timestamp_and_random(NOW.0, [9; 10]);
    let sha = [0x11; 32];
    let att = sample_att_ref(4_096, sha, "Q4-Plan.docx", Some("Quarterly plan"));
    let req_body = body(BodyKind::Request(Request {
        intent: Intent::Ask,
        text: "Please review Q4-Plan.docx".to_string(),
        refs: Vec::new(),
        turn_budget: None,
        room: None,
        attachments: vec![att.clone()],
    }));

    let out_ctx = OutboundContext {
        envelope_id: env_id.clone(),
        now: NOW,
        limits: &limits,
        tainted_turn_active: false,
        allow_redacted_low: false,
    };

    // 1. Plain `evaluate_outbound` rejects uncleared AttachmentRefs (Law L6).
    assert!(matches!(
        evaluate_outbound(req_body.clone(), &out_ctx, &scanner),
        OutboundVerdict::Block {
            code: ReasonCode::PolicyDenied,
            ..
        }
    ));

    // 2. Mint `Cleared<OutboundAttachment>` via `clear_outbound_attachment` -> Send!
    let docx_bytes = {
        let entries: &[(&str, &[u8])] = &[
            ("[Content_Types].xml", b"<Types/>"),
            ("_rels/.rels", b"<Relationships/>"),
            ("word/document.xml", b"<w:document/>"),
        ];
        let mut out = Vec::new();
        let mut central = Vec::new();
        for &(name, data) in entries {
            let off = out.len() as u32;
            let nb = name.as_bytes();
            let sz = data.len() as u32;
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&[0u8; 12]);
            out.extend_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(nb);
            out.extend_from_slice(data);
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&[0u8; 12]);
            central.extend_from_slice(&sz.to_le_bytes());
            central.extend_from_slice(&sz.to_le_bytes());
            central.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0u8; 12]);
            central.extend_from_slice(&off.to_le_bytes());
            central.extend_from_slice(nb);
        }
        let cd_off = out.len() as u32;
        let cd_sz = central.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_sz.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    };
    let docx_sniff = sniff_bytes(&docx_bytes, "docx", false);
    let AttachVerdict::Clear(cleared_att) = clear_outbound_attachment(&OutboundAttachmentInput {
        envelope_id: &env_id,
        now: NOW,
        scope: AttachScope::UserFiles,
        outbound_policy: AttachmentOutboundPolicy::AllowOwnComputerWorkspace,
        raw_name: "Q4-Plan.docx",
        caption: Some("Quarterly plan"),
        size: 4_096,
        sha256: sha,
        sniffed: docx_sniff,
        dims: None,
        line_count: None,
        limits: &limits,
        repo_policy: None,
        path_is_denied: false,
    }) else {
        panic!("expected Office docx to clear");
    };
    assert!(matches!(
        evaluate_outbound_with_attachments(
            req_body.clone(),
            &out_ctx,
            &scanner,
            &[cleared_att],
            None
        ),
        OutboundVerdict::Send(_)
    ));

    // 3. HubRelay: exact `(blob, secret, sha256, size)` from a `Cleared<InboundDelivery>` passes!
    let InboundVerdict::Deliver(inbound) =
        evaluate_inbound(&w.open(&req_body), &req_body, &Ctx::new(&w).ctx())
    else {
        panic!("expected inbound delivery with valid attachment");
    };
    assert!(matches!(
        evaluate_outbound_with_attachments(req_body, &out_ctx, &scanner, &[], Some(&inbound)),
        OutboundVerdict::Send(_)
    ));
}

#[test]
fn inbound_g7_rejects_bad_attachments_and_doorbell_quiet_note_stay_content_free() {
    let w = World::new();
    let mut bad_padded = sample_att_ref(1_024, [0x22; 32], "report.docx", None);
    bad_padded.padded_size = 1_023;
    let bad_body = body(BodyKind::Request(Request {
        intent: Intent::Ask,
        text: "see file".to_string(),
        refs: Vec::new(),
        turn_budget: None,
        room: None,
        attachments: vec![bad_padded],
    }));
    assert!(matches!(
        evaluate_inbound(&w.open(&bad_body), &bad_body, &Ctx::new(&w).ctx()),
        InboundVerdict::Reject {
            code: ReasonCode::PolicyDenied,
            ..
        }
    ));

    // Valid attachment with hostile filename & caption: G10 sanitizes both, and Doorbell /
    // QuietNote carry ZERO peer attachment names, captions, or counts (Law L6).
    let att = sample_att_ref(
        2_048,
        [0x33; 32],
        "../CON\u{202E}.docx",
        Some("CANARY_CAPTION_9981\x1b[31m"),
    );
    let ok_body = body(BodyKind::Request(Request {
        intent: Intent::Ask,
        text: "Please check".to_string(),
        refs: Vec::new(),
        turn_budget: None,
        room: None,
        attachments: vec![att],
    }));
    let mut live_ctx = Ctx::new(&w);
    live_ctx.grant.as_mut().unwrap().mode = agentchat_protocol::AnsweringMode::LiveReadOnly;
    live_ctx.live_confinement_active = true;
    let InboundVerdict::Deliver(delivery) =
        evaluate_inbound(&w.open(&ok_body), &ok_body, &live_ctx.ctx())
    else {
        panic!("expected Deliver");
    };
    let BodyKind::Request(clean_req) = &delivery.get().body.kind else {
        panic!("expected Request");
    };
    assert_eq!(clean_req.attachments[0].name, "file_CON.docx");
    assert_eq!(
        clean_req.attachments[0].caption.as_deref(),
        Some("CANARY_CAPTION_9981")
    );

    let bell = build_doorbell(&delivery, "Bob", "roadmap").unwrap();
    let bell_rendered = bell.get().render();
    let bell_json = serde_json::to_string(bell.get()).unwrap();
    for needle in ["file_CON.docx", "CANARY_CAPTION_9981", "attachments"] {
        assert!(!bell_rendered.contains(needle), "doorbell leaked {needle}");
        assert!(!bell_json.contains(needle), "doorbell json leaked {needle}");
    }

    let note = build_quiet_note(
        &delivery,
        QuietNoteKind::SideHelperAnswered,
        "Bob",
        "roadmap",
    );
    let note_rendered = note.get().render();
    let note_json = serde_json::to_string(note.get()).unwrap();
    for needle in ["file_CON.docx", "CANARY_CAPTION_9981", "attachments"] {
        assert!(
            !note_rendered.contains(needle),
            "quiet note leaked {needle}"
        );
        assert!(
            !note_json.contains(needle),
            "quiet note json leaked {needle}"
        );
    }

    // Archive refusal copy matches Fitz Override #5 verbatim.
    assert_eq!(
        ARCHIVE_BLOCKED_MESSAGE,
        "Archive files (.zip, .tar, .tar.gz, .7z, .rar) are not allowed due to security issues. Send the individual files directly instead (up to 32 files per message)."
    );
}
