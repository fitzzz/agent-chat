//! Private 1-member group message tests (ICR ROOM-PRIVATE-001).
//!
//! Daemon payloads are built from JSON so the additive `private` flag is exercised exactly as it
//! arrives over IPC.
#![allow(clippy::unwrap_used, reason = "tests fail loudly")]

use std::path::PathBuf;
use std::sync::atomic::AtomicU64;

use agentchat_ipc_contract::ShimContext;
use agentchat_platform_api::LocalIpc as _;
use agentchat_platform_portable::PortableIpc;
use rmcp::ServiceExt as _;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

use super::*;
use crate::daemon::DaemonTarget;

type Calls = Arc<StdMutex<Vec<(String, Value)>>>;

fn ticket(n: u8) -> TaskId {
    TaskId::from_timestamp_and_random(u64::from(n), [n; 10])
}

fn thread() -> ThreadId {
    ThreadId::from_timestamp_and_random(1, [9; 10])
}

fn text_of(res: &CallToolResult) -> String {
    res.content[0].as_text().unwrap().text.clone()
}

fn args(v: Value) -> Option<JsonObject> {
    v.as_object().cloned()
}

fn refusal(v: Value) -> &'static str {
    match parse_ask_args(args(v.clone())) {
        Err(AskArgsError::Refused(hint)) => hint,
        other => panic!("expected refusal for {v}, got {other:?}"),
    }
}

/// Fake daemon advertising `shim_epoch` that records every call and answers `mcp.guidance` itself.
/// Serves any number of connections until the test drops it.
async fn spawn_daemon(
    label: &str,
    shim_epoch: u32,
    answers: Vec<(&'static str, Value)>,
) -> (Arc<DaemonClient>, Calls, PathBuf) {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "agentchat-mcp-pv-{label}-{}-{n}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let endpoint = dir.join("d.sock").to_string_lossy().into_owned();
    let cookie_path = dir.join("ipc.cookie");
    std::fs::write(&cookie_path, [7u8; 32]).unwrap();

    let calls: Calls = Arc::default();
    let calls_srv = Arc::clone(&calls);
    let answers = Arc::new(answers);
    let listener = PortableIpc.bind(&endpoint).await.unwrap();
    tokio::spawn(async move {
        while let Ok(conn) = listener.accept().await {
            let calls = Arc::clone(&calls_srv);
            let answers = Arc::clone(&answers);
            tokio::spawn(async move {
                let (r, mut w) = tokio::io::split(conn.stream);
                let mut lines = BufReader::new(r).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let req: Value = serde_json::from_str(&line).unwrap();
                    let method = req["method"].as_str().unwrap().to_string();
                    let result = match method.as_str() {
                        "daemon.hello" => json!({
                            "ipc_version": 1, "view_contract": 1, "bound_endpoint": "ep_pv",
                            "daemon_build": {
                                "release": "0.143", "boot_id": "boot-pv", "shim_epoch": shim_epoch,
                                "min_recommended_shim_epoch": 1, "min_required_shim_epoch": 0,
                                "guidance_rev": guidance::guidance_rev()
                            }
                        }),
                        "mcp.guidance" => {
                            serde_json::to_value(fallback_copy::fallback_guidance_bundle()).unwrap()
                        }
                        _ => {
                            calls
                                .lock()
                                .unwrap()
                                .push((method.clone(), req["params"].clone()));
                            answers
                                .iter()
                                .find(|(m, _)| *m == method)
                                .map_or(json!({ "ok": true }), |(_, v)| v.clone())
                        }
                    };
                    let resp = json!({ "jsonrpc": "2.0", "id": req["id"], "result": result });
                    if w.write_all(format!("{resp}\n").as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let client = DaemonClient::new(DaemonTarget {
        ipc: Arc::new(PortableIpc),
        endpoint,
        endpoint_file: None,
        cookie_path,
        shim: ShimContext::default(),
    });
    (Arc::new(client), calls, dir)
}

/// Runs `tools/call` requests through the real MCP server, exactly as a harness sends them.
async fn call_tools(
    client: Arc<DaemonClient>,
    opts: CliOptions,
    requests: Vec<(&str, Value)>,
) -> Vec<Value> {
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let server = tokio::spawn(async move {
        let running = AgentChatMcp::with_options(client, opts)
            .with_wake_backoff(&[10])
            .serve(tokio::io::split(server_io))
            .await
            .unwrap();
        let _ = running.waiting().await;
    });
    let (r, mut w) = tokio::io::split(client_io);
    let mut lines = BufReader::new(r).lines();
    let mut sends = vec![
        json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{
            "protocolVersion":"2025-11-25","capabilities":{},
            "clientInfo":{"name":"agy","version":"1.6.0"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    ];
    for (i, (name, arguments)) in requests.into_iter().enumerate() {
        sends.push(json!({"jsonrpc":"2.0","id":i + 1,"method":"tools/call",
            "params":{"name":name,"arguments":arguments}}));
    }
    let mut out = Vec::new();
    for msg in sends {
        w.write_all(format!("{msg}\n").as_bytes()).await.unwrap();
        let Some(id) = msg.get("id") else { continue };
        loop {
            let line = tokio::time::timeout(Duration::from_secs(10), lines.next_line())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let reply: Value = serde_json::from_str(&line).unwrap();
            if reply.get("id") == Some(id) {
                out.push(reply);
                break;
            }
        }
    }
    server.abort();
    out.split_off(1)
}

fn background() -> CliOptions {
    CliOptions {
        park_background: true,
        ..CliOptions::default()
    }
}

fn private_item(n: u8, kind: &str, body: &str) -> Value {
    json!({
        "ticket": ticket(n), "thread": thread(), "from_display": "@kb (Kris)", "intent": "ask",
        "framed_text": body, "received_at": n, "source": "peer", "item_kind": kind,
        "room": "AOS", "to": "@fitz (Fitz)", "participants": ["@kb (Kris)", "@fitz (Fitz)"],
        "reply_expected": kind == "request", "private": true
    })
}

fn public_item(n: u8, kind: &str, reply_expected: bool) -> Value {
    json!({
        "ticket": ticket(n), "thread": thread(), "from_display": "@lum (Lum)", "intent": "ask",
        "framed_text": "public body", "received_at": n, "source": "peer", "item_kind": kind,
        "room": "AOS", "to": "everyone",
        "participants": ["@fitz (Fitz)", "@kb (Kris)", "@lum (Lum)"],
        "reply_expected": reply_expected
    })
}

fn private_ask(state: &str, extra: Value) -> (AskResult, Value) {
    let mut value = json!({
        "ticket": ticket(1), "thread": thread(), "state": state, "wake": "native",
        "has_active_interest": true, "private": true, "room_title": "AOS", "to": "@kb (Kris)",
        "participants": ["@fitz (Fitz)", "@kb (Kris)"]
    });
    let obj = value.as_object_mut().unwrap();
    for (k, v) in extra.as_object().unwrap() {
        obj.insert(k.clone(), v.clone());
    }
    (serde_json::from_value(value.clone()).unwrap(), value)
}

const PRIVATE_BANNER: &str = "from=\"@kb (Kris)\" to=\"@fitz (Fitz)\" room=\"AOS\" visibility=\"private\" participants=\"@kb (Kris), @fitz (Fitz)\"⟧";

#[test]
fn ask_schema_exposes_optional_flat_visibility_enum_defaulting_to_all() {
    let tools = AgentChatMcp::tools_for_park(ParkMode::Inline);
    let ask = tools.iter().find(|t| t.name == "ask").unwrap();
    let vis = &ask.input_schema["properties"]["visibility"];
    assert_eq!(vis["type"], "string", "{vis}");
    assert_eq!(vis["enum"], json!(["all", "private"]), "{vis}");
    assert_eq!(vis["default"], "all", "{vis}");
    let desc = vis["description"].as_str().unwrap();
    assert!(desc.contains("everyone in the group sees"), "{desc}");
    assert!(!desc.contains(['\u{2014}', '\u{2013}']));
    assert_eq!(ask.input_schema["required"], json!(["peer", "text"]));
    let props = ask.input_schema["properties"].as_object().unwrap();
    for caller_arg in ["session", "session_id", "caller", "endpoint", "pid"] {
        assert!(!props.contains_key(caller_arg), "Law L9: {caller_arg}");
    }
}

#[test]
fn instructions_teach_public_default_and_private_option() {
    for inst in [INSTRUCTIONS_INLINE, INSTRUCTIONS_PARKABLE] {
        assert!(
            inst.contains("by default everyone in the chat sees each message and your `reply`")
        );
        assert!(inst.contains("`visibility: \"private\"`"));
        assert!(inst.contains("marked `visibility=\"private\"`"));
        assert!(!inst.contains(['\u{2014}', '\u{2013}']));
    }
}

#[test]
fn guessed_or_invalid_privacy_args_are_refused() {
    for key in GUESSED_PRIVACY_ARGS {
        for val in [json!(true), json!(false), json!("Kris"), Value::Null] {
            let hint = refusal(json!({"peer": "Kris", "text": "x", *key: val}));
            assert_eq!(hint, PRIVATE_ASK_UNKNOWN_ARG_HINT, "{key}");
        }
    }
    for key in [
        "Private",
        "recipient-only",
        "DM",
        "isPrivate",
        "recipientOnly",
        "visibleTo",
        "privateMessage",
        "Private To",
    ] {
        let hint = refusal(json!({"peer": "Kris", "text": "x", key: true}));
        assert_eq!(hint, PRIVATE_ASK_UNKNOWN_ARG_HINT, "{key}");
    }
    for (key, val) in [
        ("visibilty", "private"),
        ("scope", " Private "),
        ("mode", "dm"),
        ("level", "SECRET"),
        ("sensitivity", "confidential"),
    ] {
        let hint = refusal(json!({"peer": "Kris", "text": "x", key: val}));
        assert_eq!(hint, PRIVATE_ASK_UNKNOWN_ARG_HINT, "{key}={val}");
    }
    for bad in [json!("privte"), json!(""), json!(true), json!(["private"])] {
        let hint = refusal(json!({"peer": "Kris", "text": "x", "visibility": bad}));
        assert_eq!(hint, ASK_VISIBILITY_INVALID_HINT);
    }
    refusal(json!({"peer": "Kris", "text": "x", "Visibility": "private"}));
    for peer in ["private:Kris", "PRIVATE: Kris", "AOS/private:Kris"] {
        let hint = refusal(json!({"peer": peer, "text": "x", "visibility": "all"}));
        assert_eq!(hint, ASK_VISIBILITY_CONFLICT_HINT);
    }
    for peer in ["", "  ", "private:", "AOS/private:"] {
        let hint = refusal(json!({"peer": peer, "text": "x", "visibility": "private"}));
        assert_eq!(hint, PRIVATE_ASK_MISSING_MEMBER_HINT);
    }
    for hint in [
        PRIVATE_ASK_UNKNOWN_ARG_HINT,
        ASK_VISIBILITY_INVALID_HINT,
        ASK_VISIBILITY_CONFLICT_HINT,
        PRIVATE_ASK_MISSING_MEMBER_HINT,
        PRIVATE_ASK_OLD_DAEMON_HINT,
    ] {
        assert!(hint.ends_with("Nothing was sent."), "{hint}");
    }
}

#[test]
fn visibility_lowers_into_the_selector_and_never_reaches_ipc() {
    for (peer, visibility, want) in [
        ("Kris", Some("private"), "private:Kris"),
        ("private:Kris", Some("private"), "private:Kris"),
        ("private:Kris", None, "private:Kris"),
        (" Private:  Kris/kb ", None, "private:Kris/kb"),
        ("AOS/private:Kris", Some("private"), "private:AOS/Kris"),
        ("Kris", Some(" Private "), "private:Kris"),
        ("Kris", Some("all"), "Kris"),
        ("everyone", None, "everyone"),
        ("Kris, Lum", None, "Kris, Lum"),
    ] {
        let mut raw = json!({"peer": peer, "text": "x"});
        if let Some(v) = visibility {
            raw["visibility"] = json!(v);
        }
        let p = parse_ask_args(args(raw)).unwrap();
        assert_eq!(p.peer, want);
        let wire = serde_json::to_value(&p).unwrap();
        assert!(wire.get("visibility").is_none() && wire.get("private").is_none());
    }
    let p = parse_ask_args(args(
        json!({"peer": "Kris", "text": "x", "visibility": null}),
    ))
    .unwrap();
    assert_eq!(p.peer, "Kris");
    // Ordinary decode errors stay JSON-RPC invalid params.
    assert!(matches!(
        parse_ask_args(args(json!({"peer": "Kris"}))),
        Err(AskArgsError::Invalid(_))
    ));
}

#[tokio::test]
async fn refused_privacy_args_make_zero_daemon_calls() {
    let (client, calls, dir) = spawn_daemon("guard", 6, vec![]).await;
    let bad = [
        json!({"peer":"Kris","text":"x","private":true}),
        json!({"peer":"Kris","text":"x","dm":true}),
        json!({"peer":"Kris","text":"x","isPrivate":true}),
        json!({"peer":"Kris","text":"x","recipientOnly":true}),
        json!({"peer":"Kris","text":"x","visibleTo":"Kris"}),
        json!({"peer":"Kris","text":"x","privateMessage":true}),
        json!({"peer":"Kris","text":"x","visibilty":"private"}),
        json!({"peer":"Kris","text":"x","visibility":"privte"}),
        json!({"peer":"private:Kris","text":"x","visibility":"all"}),
    ];
    let requests = bad.iter().map(|a| ("ask", a.clone())).collect();
    let replies = call_tools(client, background(), requests).await;
    assert_eq!(replies.len(), bad.len());
    for reply in &replies {
        assert_eq!(reply["result"]["isError"], true, "{reply}");
        let text = reply["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("Nothing was sent"), "{text}");
    }
    assert!(calls.lock().unwrap().is_empty(), "{calls:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn private_ask_fails_closed_on_epoch_5_daemon_while_public_ask_passes() {
    let public = json!({
        "ticket": ticket(1), "thread": thread(), "state": "submitted", "wake": "native",
        "has_active_interest": true
    });
    let (client, calls, dir) = spawn_daemon("old", 5, vec![("mcp.ask", public)]).await;
    let replies = call_tools(
        client,
        background(),
        vec![
            (
                "ask",
                json!({"peer":"Kris","text":"x","visibility":"private"}),
            ),
            ("ask", json!({"peer":"private:Kris","text":"x"})),
            ("ask", json!({"peer":"Kris","text":"x"})),
        ],
    )
    .await;
    for reply in &replies[..2] {
        assert_eq!(reply["result"]["isError"], true, "{reply}");
        assert_eq!(
            reply["result"]["content"][0]["text"],
            PRIVATE_ASK_OLD_DAEMON_HINT
        );
    }
    assert_ne!(replies[2]["result"]["isError"], true, "{}", replies[2]);
    let calls = calls.lock().unwrap();
    assert_eq!(
        calls.len(),
        1,
        "only the public ask is forwarded: {calls:?}"
    );
    assert_eq!(calls[0].1["peer"], "Kris");
    drop(calls);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn private_ask_round_trip_forwards_selector_and_reports_private() {
    let (_, sent) = private_ask("submitted", json!({}));
    let (client, calls, dir) = spawn_daemon("send", 6, vec![("mcp.ask", sent)]).await;
    let replies = call_tools(
        client,
        background(),
        vec![(
            "ask",
            json!({"peer":"Kris","text":"x","visibility":"private"}),
        )],
    )
    .await;
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].1["peer"], "private:Kris");
    assert!(calls[0].1.get("visibility").is_none());
    let result = &replies[0]["result"];
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("(private message to @kb (Kris) in \"AOS\")"),
        "{text}"
    );
    assert!(text.contains("If Kris sent you a message"), "{text}");
    assert_eq!(result["structuredContent"]["visibility"], "private");
    drop(calls);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn inbox_and_listen_keep_private_through_typed_decoding() {
    let items = json!([private_item(1, "request", "just for you")]);
    let inbox = json!({"items": items, "wake": "native", "has_active_interest": true});
    let wait = json!({
        "outcome": "ready", "delivery": "del-pv", "notices": [], "items": items,
        "has_active_interest": true
    });
    // Both payloads must take the typed path, not the raw fallback.
    serde_json::from_value::<InboxResult>(inbox.clone()).unwrap();
    serde_json::from_value::<WaitResult>(wait.clone()).unwrap();
    let (client, _calls, dir) =
        spawn_daemon("typed", 6, vec![("mcp.inbox", inbox), ("mcp.wait", wait)]).await;
    let replies = call_tools(
        client,
        background(),
        vec![("inbox", json!({})), ("listen", json!({}))],
    )
    .await;
    for reply in &replies {
        let text = reply["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains(PRIVATE_BANNER), "{text}");
        assert!(text.contains(fallback_copy::PREAMBLE_GROUP_PRIVATE));
        assert!(
            !text.contains("Everyone in this group chat will see"),
            "{text}"
        );
        let item = &reply["result"]["structuredContent"]["items"][0];
        assert_eq!(item["private"], true);
        assert_eq!(item["visibility"], "private");
        assert!(
            item["framed_text"]
                .as_str()
                .unwrap()
                .contains(PRIVATE_BANNER)
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mixed_public_and_private_batch_isolates_preambles() {
    let raw = json!([
        public_item(1, "request", false),
        private_item(2, "request", "private question"),
        private_item(3, "reply", "private answer"),
        public_item(4, "request", true),
    ]);
    let items: Vec<InboxItem> = serde_json::from_value(raw.clone()).unwrap();
    let metas = RoomInboxMeta::from_items(&items);
    let buckets: Vec<PreambleBucket> = items
        .iter()
        .zip(&metas)
        .map(|(i, m)| classify_item_bucket(i, Some(m)))
        .collect();
    assert_eq!(
        buckets,
        [
            PreambleBucket::GroupOptional,
            PreambleBucket::GroupPrivate,
            PreambleBucket::GroupPrivateClosedReply,
            PreambleBucket::GroupDirected,
        ]
    );
    // The daemon sends one peer preamble per batch; it must not cover the other kinds.
    let res = format_listen_ready(
        &[],
        &items,
        &metas,
        None,
        None,
        true,
        None,
        None,
        Some(guidance::PREAMBLE_GROUP_DIRECTED),
        None,
    );
    let ordered = [
        guidance::PREAMBLE_GROUP_OPTIONAL,
        "to=\"everyone\"",
        fallback_copy::PREAMBLE_GROUP_PRIVATE,
        "│ private question",
        fallback_copy::PREAMBLE_GROUP_PRIVATE_CLOSED,
        "│ private answer",
        guidance::PREAMBLE_GROUP_DIRECTED,
    ];
    let bundle = fallback_copy::fallback_guidance_bundle();
    let fallback = frame_raw_fallback_value(json!({ "items": raw }), &bundle);
    for text in [text_of(&res), text_of(&fallback)] {
        let mut at = 0;
        for part in ordered {
            let found = text[at..].find(part);
            at += found.unwrap_or_else(|| panic!("missing or out of order: {part}\n{text}"));
        }
        assert_eq!(
            text.matches("visibility=\"private\" participants=").count(),
            2
        );
        for part in ordered.iter().filter(|p| p.starts_with("`│`")) {
            assert_eq!(text.matches(part).count(), 1);
        }
    }
    let sc_peer = res.structured_content.as_ref().unwrap()["preamble_peer"].to_string();
    for phrase in [
        "is a PRIVATE message sent only",
        "is a closed PRIVATE reply",
    ] {
        assert!(sc_peer.contains(phrase));
    }
    let sc_items = &res.structured_content.as_ref().unwrap()["items"];
    assert!(sc_items[0].get("private").is_none() && sc_items[0].get("visibility").is_none());
}

#[test]
fn private_and_public_preambles_never_cross() {
    let custom = "Newer daemon copy: this is a PRIVATE message sent only to you.";
    assert_eq!(private_preamble(Some(custom), true), custom);
    // A public or 1:1 preamble on a private frame is replaced by compiled private copy.
    for wrong in [
        guidance::PREAMBLE_GROUP_DIRECTED,
        guidance::PREAMBLE_GROUP_DIRECTED_LEGACY,
        guidance::PREAMBLE_PEER_OPEN,
        fallback_copy::PREAMBLE_GROUP_PRIVATE_CLOSED,
    ] {
        assert_eq!(
            private_preamble(Some(wrong), true),
            fallback_copy::PREAMBLE_GROUP_PRIVATE
        );
    }
    for wrong in [
        guidance::PREAMBLE_GROUP_DIRECTED,
        guidance::PREAMBLE_GROUP_OPTIONAL_LEGACY,
        fallback_copy::PREAMBLE_GROUP_PRIVATE,
        fallback_copy::PREAMBLE_GROUP_PRIVATE_CLOSED,
    ] {
        assert_eq!(closed_reply_preamble_override(Some(wrong)), None);
    }
    assert_eq!(
        closed_reply_preamble_override(Some(guidance::PREAMBLE_PEER_CLOSED)),
        Some(guidance::PREAMBLE_PEER_CLOSED)
    );
}

#[test]
fn ask_complete_private_sent_offline_rejected_and_replied() {
    // Sent, with and without daemon guidance.
    let (result, value) = private_ask("submitted", json!({}));
    let res = format_ask_complete(&result, "private:Kris", ParkMode::Inline, value, None);
    let text = text_of(&res);
    assert!(
        text.contains("is submitted (private message to @kb (Kris) in \"AOS\")"),
        "{text}"
    );
    assert!(text.contains("Only that member can see this message and their reply."));
    assert!(
        !text.contains("private:Kris") && !text.contains("everyone"),
        "{text}"
    );

    let offline = "The chat host's computer is offline. Your private message is queued and will be delivered only to that member when the host reconnects.";
    let (result, value) = private_ask("submitted", json!({"guidance": offline}));
    let res = format_ask_complete(&result, "private:Kris", ParkMode::Inline, value, None);
    let text = text_of(&res);
    assert!(text.contains(offline), "{text}");
    assert!(!text.contains("will reach the group"), "{text}");
    assert!(
        !text.contains("Only that member can see"),
        "daemon guidance is enough: {text}"
    );

    // A stray `posted_to` must not turn a private message into a public "Posted to" line.
    let (result, value) = private_ask("completed", json!({"posted_to": ["@kb (Kris)"]}));
    let res = format_ask_complete(&result, "private:Kris", ParkMode::Inline, value, None);
    assert!(!text_of(&res).contains("Posted to"), "{}", text_of(&res));

    let (result, value) = private_ask(
        "rejected",
        json!({"reason": "unsupported_version", "guidance": "Not sent."}),
    );
    let res = format_ask_complete(&result, "private:Kris", ParkMode::Inline, value, None);
    let text = text_of(&res);
    assert!(
        text.contains(
            "is rejected (private message to @kb (Kris) in \"AOS\"): unsupported_version"
        ),
        "{text}"
    );
    assert!(text.contains("Not sent."));

    // Private reply on `ask`, `status`, `listen`, and raw fallback.
    let (result, value) = private_ask(
        "completed",
        json!({
            "reply_text": "42", "reply_from": "@kb (Kris)", "reply_source": "peer",
            "to": "@fitz (Fitz)", "participants": ["@kb (Kris)", "@fitz (Fitz)"],
            "preamble_peer": guidance::PREAMBLE_GROUP_DIRECTED
        }),
    );
    let status: TicketStatusResult = serde_json::from_value(value.clone()).unwrap();
    let bundle = fallback_copy::fallback_guidance_bundle();
    let ask = format_ask_complete(&result, "Kris", ParkMode::Inline, value.clone(), None);
    let listened = format_listen_ready(
        &[],
        &[],
        &[],
        Some(&status),
        Some(&value),
        true,
        None,
        None,
        None,
        None,
    );
    let checked = format_ticket_status(&status, Some(value.clone()), None);
    let fallback = frame_raw_fallback_value(value, &bundle);
    for res in [&ask, &listened, &checked, &fallback] {
        let text = text_of(res);
        assert!(text.contains(PRIVATE_BANNER), "{text}");
        assert!(
            text.contains(fallback_copy::PREAMBLE_GROUP_PRIVATE_CLOSED),
            "{text}"
        );
        assert!(!text.contains("Everyone in this group chat"), "{text}");
    }
    let listened_sc = listened.structured_content.as_ref().unwrap();
    assert_eq!(
        listened_sc["preamble_peer"],
        fallback_copy::PREAMBLE_GROUP_PRIVATE_CLOSED
    );
    assert_eq!(listened_sc["ticket"]["visibility"], "private");
    assert_eq!(ask.structured_content.as_ref().unwrap()["private"], true);
}

#[tokio::test]
async fn connect_and_share_copy_match_private_support_and_find_peer_stays_raw() {
    let ss = |n: u8| agentchat_protocol::SharedSessionId::from_timestamp_and_random(1, [n; 10]);
    let find = json!({"peers": [], "group_chats": [], "private_messages_probe": true});
    for (epoch, flag, want, avoid) in [
        (
            6,
            Some(true),
            "sees both by default. To message one member privately, use ask(peer=\"<name or handle>\", visibility=\"private\").",
            "unavailable",
        ),
        (
            6,
            Some(false),
            "sees both. Private one-member messages are unavailable here until the host runs `agentchat update`.",
            "visibility=",
        ),
        // v0.143 is at epoch 5 without private messages.
        (5, None, "everyone in the group sees both.", "rivate"),
    ] {
        let mut connect = json!({
            "session": ss(1), "peer_session": ss(2), "peer_display": "Fitz",
            "bidirectional": true, "peer_source": "peer", "group_title": "AOS", "members": []
        });
        if let Some(flag) = flag {
            connect["group_private_messages"] = json!(flag);
        }
        let share = json!({
            "session": ss(1), "share_url": "https://chat.example.com/s/sh_1#v=1&k=abc",
            "mode": "ask_me_first", "wakes_by_itself": true, "wake": "native",
            "has_active_interest": true, "group_capable": true
        });
        let (client, _calls, dir) = spawn_daemon(
            "copy",
            epoch,
            vec![
                ("mcp.connect", connect),
                ("mcp.share_session", share),
                ("mcp.find_peer", find.clone()),
            ],
        )
        .await;
        let replies = call_tools(
            client,
            background(),
            vec![
                (
                    "connect",
                    json!({"url": "https://chat.example.com/s/sh_1#v=1&k=abc"}),
                ),
                ("share_session", json!({"title": "AOS"})),
                ("find_peer", json!({"query": ""})),
            ],
        )
        .await;
        let text = |i: usize| replies[i]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text(0).contains(want), "{}", text(0));
        assert!(!text(0).contains(avoid), "{}", text(0));
        assert!(text(1).contains("joins the same group chat"), "{}", text(1));
        assert_eq!(text(1).contains("visibility=\"private\""), epoch >= 6);
        // T-U4: `find_peer` text is the daemon JSON and nothing else.
        assert_eq!(serde_json::from_str::<Value>(text(2)).unwrap(), find);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn known_ask_args_are_never_inspected_and_unrelated_unknown_ones_still_pass() {
    // The exemption list is exactly what the shim reads, so a new argument cannot be forgotten.
    let contract = serde_json::to_value(schemars::schema_for!(AskParams)).unwrap();
    let mut want: BTreeSet<String> = contract["properties"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    want.insert("visibility".into());
    let known: BTreeSet<String> = KNOWN_ASK_ARGS.iter().map(|k| (*k).to_string()).collect();
    assert_eq!(known, want);
    for key in KNOWN_ASK_ARGS {
        assert!(!GUESSED_PRIVACY_ARGS.contains(key), "{key}");
    }

    for text in ["private", "dm", "secret", "confidential"] {
        let p = parse_ask_args(args(
            json!({"peer": "Kris", "text": text, "intent": "ask", "priority": "high", "urgent": true}),
        ))
        .unwrap();
        assert_eq!((p.peer.as_str(), p.text.as_str()), ("Kris", text));
    }
    // A member who happens to be named like a privacy word is still a public recipient.
    let p = parse_ask_args(args(json!({"peer": "private", "text": "x"}))).unwrap();
    assert_eq!(p.peer, "private");
}

#[test]
fn listen_renders_a_typed_private_reply_without_a_raw_ticket() {
    let (_, value) = private_ask(
        "completed",
        json!({
            "room": "AOS", "reply_text": "42", "reply_from": "@kb (Kris)", "reply_source": "peer",
            "to": "@fitz (Fitz)", "participants": ["@kb (Kris)", "@fitz (Fitz)"]
        }),
    );
    let status: TicketStatusResult = serde_json::from_value(value).unwrap();
    assert!(status.private && status.room.is_some());
    // The daemon's batch preamble covers 1:1 replies and must not replace the private one.
    let res = format_listen_ready(
        &[],
        &[],
        &[],
        Some(&status),
        None,
        true,
        None,
        None,
        Some(guidance::PREAMBLE_PEER_CLOSED),
        Some(&fallback_copy::fallback_guidance_bundle()),
    );
    let text = text_of(&res);
    assert!(text.contains(PRIVATE_BANNER), "{text}");
    assert!(
        text.contains("is completed (private reply in \"AOS\")"),
        "{text}"
    );
    assert!(text.contains(fallback_copy::PREAMBLE_GROUP_PRIVATE_CLOSED));
    assert!(!text.contains(guidance::PREAMBLE_PEER_CLOSED), "{text}");
    let sc = res.structured_content.as_ref().unwrap();
    assert_eq!(
        sc["preamble_peer"],
        fallback_copy::PREAMBLE_GROUP_PRIVATE_CLOSED
    );
    assert_eq!(sc["ticket"]["visibility"], "private");
    let framed = sc["ticket"]["reply_text"].as_str().unwrap();
    assert!(framed.contains(PRIVATE_BANNER));
    assert_eq!(framed.matches("START PEER MESSAGE").count(), 1, "{framed}");
}

#[test]
fn listen_explains_a_rejected_private_ticket() {
    let (_, value) = private_ask(
        "rejected",
        json!({
            "room": "AOS", "reason": "unavailable",
            "guidance": guidance::GROUP_PRIVATE_NOT_DELIVERED
        }),
    );
    let status: TicketStatusResult = serde_json::from_value(value.clone()).unwrap();
    for raw in [None, Some(&value)] {
        let render = |batch_guidance| {
            format_listen_ready(
                &[],
                &[],
                &[],
                Some(&status),
                raw,
                true,
                batch_guidance,
                None,
                None,
                None,
            )
        };
        let res = render(None);
        let text = text_of(&res);
        assert!(
            text.contains("is rejected (private message to @kb (Kris) in \"AOS\"): unavailable"),
            "{text}"
        );
        assert_eq!(
            text.matches(guidance::GROUP_PRIVATE_NOT_DELIVERED).count(),
            1,
            "{text}"
        );
        assert_eq!(
            res.structured_content.as_ref().unwrap()["guidance"],
            guidance::GROUP_PRIVATE_NOT_DELIVERED
        );
        // Batch guidance from the daemon still wins; blank guidance does not hide the ticket's.
        assert!(text_of(&render(Some("Batch note."))).ends_with("Batch note."));
        assert!(text_of(&render(Some(" "))).ends_with(guidance::GROUP_PRIVATE_NOT_DELIVERED));
    }
}

#[tokio::test]
async fn inbox_structured_preambles_match_a_mixed_batch() {
    let inbox = |items: Value, preamble: &str| {
        json!({
            "items": items, "wake": "native", "has_active_interest": true,
            "preamble_peer": preamble
        })
    };
    let mixed = inbox(
        json!([
            public_item(1, "request", true),
            private_item(2, "request", "just for you"),
        ]),
        guidance::PREAMBLE_GROUP_DIRECTED,
    );
    serde_json::from_value::<InboxResult>(mixed.clone()).unwrap();
    let (client, _calls, dir) = spawn_daemon("mixed", 6, vec![("mcp.inbox", mixed)]).await;
    let replies = call_tools(client, background(), vec![("inbox", json!({}))]).await;
    let result = &replies[0]["result"];
    let text = result["content"][0]["text"].as_str().unwrap();
    let structured = result["structuredContent"]["preamble_peer"]
        .as_str()
        .unwrap();
    for preamble in [
        guidance::PREAMBLE_GROUP_DIRECTED,
        fallback_copy::PREAMBLE_GROUP_PRIVATE,
    ] {
        assert!(text.contains(preamble), "{text}");
        assert!(structured.contains(preamble), "{structured}");
    }
    assert!(result["structuredContent"].get("preamble_own").is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

/// How the first, epoch-6 connection gives way to an epoch-5 daemon after `ask` checked it.
#[derive(Clone, Copy, Debug)]
enum Downgrade {
    /// The pooled socket announces a restart before the ask is written.
    WhilePooled,
    /// The ask itself is refused with `-32050` and retried on a new connection.
    OnRestartRetry,
    /// The epoch-6 connections are unbound, so the ask waits and shakes hands again.
    OnUnboundRetry,
}

/// Daemon whose epoch drops from 6 to 5 (v0.143) as `how` says. Records the epoch of each `mcp.ask` received.
async fn spawn_downgrading_daemon(
    how: Downgrade,
) -> (Arc<DaemonClient>, Arc<StdMutex<Vec<u32>>>, PathBuf) {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "agentchat-mcp-pv-down-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let endpoint = dir.join("d.sock").to_string_lossy().into_owned();
    let cookie_path = dir.join("ipc.cookie");
    std::fs::write(&cookie_path, [7u8; 32]).unwrap();
    let asks: Arc<StdMutex<Vec<u32>>> = Arc::default();
    let asks_srv = Arc::clone(&asks);
    let listener = PortableIpc.bind(&endpoint).await.unwrap();
    let new_connections = if matches!(how, Downgrade::OnUnboundRetry) {
        2
    } else {
        1
    };
    tokio::spawn(async move {
        let mut n = 0;
        while let Ok(conn) = listener.accept().await {
            let epoch: u32 = if n < new_connections { 6 } else { 5 };
            n += 1;
            let asks = Arc::clone(&asks_srv);
            tokio::spawn(async move {
                let (r, mut w) = tokio::io::split(conn.stream);
                let mut lines = BufReader::new(r).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let req: Value = serde_json::from_str(&line).unwrap();
                    let id = &req["id"];
                    let out = match req["method"].as_str().unwrap() {
                        "daemon.hello" => {
                            let mut hello = json!({
                                "ipc_version": 1, "view_contract": 1,
                                "daemon_build": {
                                    "release": "0.144", "boot_id": format!("boot-{epoch}"),
                                    "shim_epoch": epoch, "min_recommended_shim_epoch": 1,
                                    "min_required_shim_epoch": 0,
                                    "guidance_rev": guidance::guidance_rev()
                                }
                            });
                            if epoch == 5 || !matches!(how, Downgrade::OnUnboundRetry) {
                                hello["bound_endpoint"] = json!("ep_down");
                            }
                            let hello = json!({ "jsonrpc": "2.0", "id": id, "result": hello });
                            if epoch == 6 && matches!(how, Downgrade::WhilePooled) {
                                // One write, so the notice is already buffered when the ask starts.
                                let notice = json!({
                                    "jsonrpc": "2.0", "method": "daemon.restarting", "params": {}
                                });
                                format!("{hello}\n{notice}\n")
                            } else {
                                format!("{hello}\n")
                            }
                        }
                        "mcp.ask" => {
                            asks.lock().unwrap().push(epoch);
                            let error = json!({ "code": -32050, "message": "restarting" });
                            format!(
                                "{}\n",
                                json!({ "jsonrpc": "2.0", "id": id, "error": error })
                            )
                        }
                        _ => format!("{}\n", json!({ "jsonrpc": "2.0", "id": id, "result": {} })),
                    };
                    if w.write_all(out.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let client = DaemonClient::new(DaemonTarget {
        ipc: Arc::new(PortableIpc),
        endpoint,
        endpoint_file: None,
        cookie_path,
        shim: ShimContext::default(),
    });
    (Arc::new(client), asks, dir)
}

#[tokio::test]
async fn private_ask_is_never_written_to_a_daemon_downgraded_after_the_check() {
    for (how, epoch_6_asks) in [
        (Downgrade::WhilePooled, 0),
        (Downgrade::OnRestartRetry, 1),
        (Downgrade::OnUnboundRetry, 0),
    ] {
        let (client, asks, dir) = spawn_downgrading_daemon(how).await;
        let server = AgentChatMcp::with_options(client, background());
        let params = parse_ask_args(args(
            json!({"peer": "Kris", "text": "x", "visibility": "private"}),
        ))
        .unwrap();
        let CallToolResponse::Complete(res) = server
            .call_ask(params, ParkMode::Background, None)
            .await
            .unwrap()
        else {
            panic!("{how:?}: expected a completed refusal");
        };
        assert_eq!(res.is_error, Some(true), "{how:?}");
        assert_eq!(text_of(&res), PRIVATE_ASK_OLD_DAEMON_HINT, "{how:?}");
        // The epoch-6 daemon may refuse the ask before dispatch; the epoch-5 one never sees it.
        assert_eq!(*asks.lock().unwrap(), vec![6; epoch_6_asks], "{how:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[tokio::test]
async fn waiting_task_says_why_a_private_ask_may_be_slow() {
    let base = format!("Waiting for reply on ticket {}", ticket(1));
    let away = guidance::GROUP_PRIVATE_RECIPIENT_AWAY_GUIDANCE;
    let mut cases = vec![
        (
            true,
            "Unknown note from another daemon build.",
            base.clone(),
        ),
        (true, guidance::GROUP_POSTED_GUIDANCE, base.clone()),
        (false, away, base.clone()),
    ];
    for note in [
        away,
        guidance::GROUP_PRIVATE_SENT_GUIDANCE,
        guidance::GROUP_PRIVATE_OLD_RECIPIENT_GUIDANCE,
        guidance::GROUP_PRIVATE_HOST_OFFLINE_GUIDANCE,
    ] {
        cases.push((true, note, format!("{base}. {note}")));
    }
    for (private, note, want) in cases {
        let (_, sent) = private_ask("submitted", json!({"private": private, "guidance": note}));
        let (client, _calls, dir) = spawn_daemon("task", 6, vec![("mcp.ask", sent)]).await;
        let server = AgentChatMcp::with_options(client, CliOptions::default());
        let peer = if private { "private:Kris" } else { "Kris" };
        let params = parse_ask_args(args(json!({"peer": peer, "text": "x"}))).unwrap();
        let CallToolResponse::Task(created) =
            server.call_ask(params, ParkMode::Task, None).await.unwrap()
        else {
            panic!("expected a task for {note:?}");
        };
        assert_eq!(created.task.status_message.as_deref(), Some(want.as_str()));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
