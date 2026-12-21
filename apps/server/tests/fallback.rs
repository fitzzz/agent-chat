//! HTTPS fallbacks: long-poll `GET /api/v1/mailbox` and native SSE `GET /api/v1/mailbox/stream`,
//! both reading the same mailbox table as the WebSocket relay, plus ACK semantics.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail loudly"
)]

mod support;

use std::time::Duration;

use laravel::testing::prelude::*;
use serde_json::json;
use support::{pair, post_envelope, seal};

#[laravel::test]
async fn long_poll_returns_pending_mail_and_acks_delete_it(app: Application) {
    let p = pair(&app).await;
    let (first_id, first) = seal(&p.bob, &p.alice, &p.grant, b"one", 3_600, 90);
    let (second_id, second) = seal(&p.bob, &p.alice, &p.grant, b"two", 3_600, 91);
    post_envelope(&app, &p.bob, &first).await;
    post_envelope(&app, &p.bob, &second).await;

    let page = app
        .get("/api/v1/mailbox?after=0")
        .token(&p.alice.token)
        .await;
    page.assert_ok()
        .assert_json_count_at("items", 2)
        .assert_json_path("has_more", false);
    let page = page.json();
    assert_eq!(page["items"][0]["envelope"], json!(first));
    let first_cursor = page["items"][0]["cursor"].as_u64().unwrap();
    let head = page["head"].as_u64().unwrap();
    assert_eq!(head, page["items"][1]["cursor"].as_u64().unwrap());

    // Bob cannot read Alice's mailbox: each device only ever sees its own rows.
    app.get("/api/v1/mailbox?after=0")
        .token(&p.bob.token)
        .await
        .assert_json_count_at("items", 0);

    // Resume after the first cursor.
    app.get(format!("/api/v1/mailbox?after={first_cursor}"))
        .token(&p.alice.token)
        .await
        .assert_json_count_at("items", 1);

    // ACK up to the first cursor deletes only that row.
    app.post("/api/v1/mailbox/ack")
        .token(&p.alice.token)
        .json(json!({ "cursor": first_cursor }))
        .await
        .assert_no_content();
    app.assert_database_missing("mailbox", json!({ "envelope_id": first_id.as_str() }))
        .await;
    app.assert_database_has("mailbox", json!({ "envelope_id": second_id.as_str() }))
        .await;
    app.post("/api/v1/mailbox/ack")
        .token(&p.alice.token)
        .json(json!({ "cursor": head }))
        .await
        .assert_no_content();
    app.assert_database_empty("mailbox").await;
}

#[laravel::test]
async fn acks_never_delete_rows_the_device_was_not_sent(app: Application) {
    let p = pair(&app).await;
    let (_, first) = seal(&p.bob, &p.alice, &p.grant, b"one", 3_600, 92);
    post_envelope(&app, &p.bob, &first).await;
    // A cursor far ahead of anything delivered deletes nothing undelivered.
    app.post("/api/v1/mailbox/ack")
        .token(&p.alice.token)
        .json(json!({ "cursor": 1_000_000 }))
        .await
        .assert_no_content();
    app.assert_database_count("mailbox", 1).await;
    // A row below the client's cursor that was never delivered is still served.
    app.get("/api/v1/mailbox?after=999999")
        .token(&p.alice.token)
        .await
        .assert_json_count_at("items", 1);
}

#[laravel::test]
async fn ack_deletes_only_the_acknowledged_cursor_leaving_earlier_delivered_rows_pending(
    app: Application,
) {
    let p = pair(&app).await;
    let (first_id, first) = seal(&p.bob, &p.alice, &p.grant, b"first", 3_600, 97);
    let (second_id, second) = seal(&p.bob, &p.alice, &p.grant, b"second", 3_600, 98);
    post_envelope(&app, &p.bob, &first).await;
    post_envelope(&app, &p.bob, &second).await;

    // Both rows are delivered to Alice.
    let page = app
        .get("/api/v1/mailbox?after=0")
        .token(&p.alice.token)
        .await;
    page.assert_ok().assert_json_count_at("items", 2);
    let page = page.json();
    let cursor1 = page["items"][0]["cursor"].as_u64().unwrap();
    let cursor2 = page["items"][1]["cursor"].as_u64().unwrap();
    assert!(cursor2 > cursor1);

    // ACKing cursor 2 deletes ONLY cursor 2; cursor 1 must remain pending.
    app.post("/api/v1/mailbox/ack")
        .token(&p.alice.token)
        .json(json!({ "cursor": cursor2 }))
        .await
        .assert_no_content();
    app.assert_database_missing("mailbox", json!({ "envelope_id": second_id.as_str() }))
        .await;
    app.assert_database_has("mailbox", json!({ "envelope_id": first_id.as_str() }))
        .await;
    app.get("/api/v1/mailbox?after=0")
        .token(&p.alice.token)
        .await
        .assert_ok()
        .assert_json_count_at("items", 1)
        .assert_json_path("items.0.cursor", cursor1);

    // ACKing cursor 1 now empties the mailbox.
    app.post("/api/v1/mailbox/ack")
        .token(&p.alice.token)
        .json(json!({ "cursor": cursor1 }))
        .await
        .assert_no_content();
    app.assert_database_empty("mailbox").await;
}

#[laravel::test]
async fn long_poll_waits_for_new_mail(app: Application) {
    let p = pair(&app).await;
    let empty = app
        .get("/api/v1/mailbox?after=0&wait=0")
        .token(&p.alice.token)
        .await;
    empty.assert_ok().assert_json_count_at("items", 0);

    let (id, sealed) = seal(&p.bob, &p.alice, &p.grant, b"wake", 3_600, 93);
    let poll = app
        .get("/api/v1/mailbox?after=0&wait=10")
        .token(&p.alice.token);
    let send = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        post_envelope(&app, &p.bob, &sealed).await
    };
    let (page, _) = tokio::join!(poll, send);
    page.assert_ok().assert_json_count_at("items", 1);
    assert_eq!(
        page.json()["items"][0]["envelope"]["hdr"],
        json!(sealed.hdr)
    );
    let _ = id;
}

#[laravel::test]
async fn sse_streams_the_backlog_then_live_mail(app: Application) {
    let p = pair(&app).await;
    let (_, backlog) = seal(&p.bob, &p.alice, &p.grant, b"backlog", 3_600, 94);
    post_envelope(&app, &p.bob, &backlog).await;

    // `max_s=0`: backlog only, then the stream ends.
    let response = app
        .get("/api/v1/mailbox/stream?after=0&max_s=0")
        .token(&p.alice.token)
        .await;
    response
        .assert_ok()
        .assert_header("content-type", "text/event-stream");
    let text = response.text();
    assert!(text.contains("event: deliver"), "{text}");
    assert!(
        text.contains(&serde_json::to_string(&backlog.hdr).unwrap()),
        "{text}"
    );
    assert!(text.contains("event: available"), "{text}");

    // Live: a send while the stream is open is pushed before it closes.
    let (_, live) = seal(&p.bob, &p.alice, &p.grant, b"live", 3_600, 95);
    let after = app::store::mailbox::head(p.alice.device_pk).await.unwrap();
    let stream = app
        .get(format!("/api/v1/mailbox/stream?after={after}&max_s=1"))
        .token(&p.alice.token);
    let send = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        post_envelope(&app, &p.bob, &live).await
    };
    let (response, _) = tokio::join!(stream, send);
    let text = response.text();
    assert!(
        text.contains(&serde_json::to_string(&live.hdr).unwrap()),
        "{text}"
    );
    assert!(
        !text.contains(&serde_json::to_string(&backlog.hdr).unwrap()),
        "{text}"
    );
}

#[laravel::test]
async fn long_poll_aborts_when_device_is_revoked_mid_wait(app: Application) {
    let p = pair(&app).await;
    let alice_user = app::store::users::find(p.alice.user_pk)
        .await
        .unwrap()
        .unwrap();
    let poll = app
        .get("/api/v1/mailbox?after=0&wait=10")
        .token(&p.alice.token);
    let revoke = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        app.post(format!("/devices/{}/revoke", p.alice.id))
            .acting_as(&alice_user)
            .await
            .assert_redirect();
    };
    let (response, _) = tokio::join!(poll, revoke);
    response.assert_unauthorized();
}

#[laravel::test]
async fn sse_drains_multi_page_backlog(app: Application) {
    let p = pair(&app).await;
    let grant = app::store::shares::find_grant_by_public_id(p.grant.as_str())
        .await
        .unwrap()
        .unwrap();
    let (_, template) = seal(&p.bob, &p.alice, &p.grant, b"page", 3_600, 96);
    let template_json = serde_json::to_string(&template).unwrap();
    let expires_at = i64::try_from(support::now_ms()).unwrap() + 3_600_000;
    let total = usize::try_from(app::domain::limits::MAILBOX_PAGE_LIMIT).unwrap() + 5;
    for i in 0..total {
        let env_id = format!("ev_{i:026}");
        app::store::mailbox::insert(app::store::mailbox::NewItem {
            envelope_id: &env_id,
            to_device_id: p.alice.device_pk,
            from_device_id: p.bob.device_pk,
            grant_id: grant.id,
            sealed_json: &template_json,
            size_bytes: 512,
            expires_at,
        })
        .await
        .unwrap();
    }

    let response = app
        .get("/api/v1/mailbox/stream?after=0&max_s=0")
        .token(&p.alice.token)
        .await;
    response.assert_ok();
    let delivered = response
        .text()
        .lines()
        .filter(|line| *line == "event: deliver")
        .count();
    assert_eq!(delivered, total);
    assert!(response.text().contains("event: available"));
}

#[laravel::test]
async fn sse_stream_sets_unbuffered_headers_and_activity_batch_records_events(app: Application) {
    let p = pair(&app).await;
    let response = app
        .get("/api/v1/mailbox/stream?after=0&max_s=0")
        .token(&p.alice.token)
        .await;
    response
        .assert_ok()
        .assert_header("content-type", "text/event-stream")
        .assert_header("x-accel-buffering", "no");

    // Additive POST /api/v1/activity/batch accepts multiple content-free activity events.
    let now = agentchat_protocol::Timestamp(support::now_ms());
    let batch = vec![
        agentchat_server_contract::ActivityEventDto {
            kind: agentchat_server_contract::ActivityEventKind::RequestSent,
            peer: Some(p.bob.participant.clone()),
            shared_session: Some(p.share.session.clone()),
            answering_mode: Some(agentchat_protocol::AnsweringMode::LiveReadOnly),
            outcome: "request_sent".to_string(),
            redactions: 0,
            duration_ms: 0,
            at: now,
        },
        agentchat_server_contract::ActivityEventDto {
            kind: agentchat_server_contract::ActivityEventKind::RequestReceived,
            peer: Some(p.bob.participant.clone()),
            shared_session: Some(p.share.session.clone()),
            answering_mode: Some(agentchat_protocol::AnsweringMode::LiveReadOnly),
            outcome: "request_received".to_string(),
            redactions: 0,
            duration_ms: 0,
            at: now,
        },
    ];
    app.post("/api/v1/activity/batch")
        .token(&p.alice.token)
        .json(batch)
        .await
        .assert_no_content();
}
