//! End-to-end CLI integration tests for group-chat commands (`agentchat who [--json]`,
//! `agentchat ask`, and `agentchat inbox`) against a local IPC test server.
#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration test helpers fail loudly"
)]

use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use agentchat_ipc_contract::{HelloResult, IPC_VERSION, JsonRpcRequest, JsonRpcResponse};
use agentchat_platform_api::LocalIpc as _;
use agentchat_platform_portable::PortableIpc;
use agentchat_protocol::{ParticipantId, SharedSessionId, TaskId, ThreadId};
use agentchat_shell::client::read_frame;
use agentchat_viewmodel::VIEW_CONTRACT_VERSION;
use serde_json::{Value, json};
use tokio::io::{AsyncWriteExt as _, BufReader};

const COOKIE: &str = "6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";

fn temp_endpoint(label: &str) -> (std::path::PathBuf, String) {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "agentchat-cli-group-it-{label}-{}-{n}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let ep = dir.join("d.sock").to_string_lossy().into_owned();
    (dir, ep)
}

async fn write_response<W: tokio::io::AsyncWrite + Unpin>(writer: &mut W, id: u64, result: Value) {
    let resp = JsonRpcResponse {
        jsonrpc: "2.0".into(),
        id,
        result: Some(result),
        error: None,
    };
    let mut line = serde_json::to_string(&resp).unwrap();
    line.push('\n');
    writer.write_all(line.as_bytes()).await.unwrap();
    writer.flush().await.unwrap();
}

async fn read_request<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> JsonRpcRequest {
    let mut buf = Vec::new();
    assert!(read_frame(reader, &mut buf, 1 << 20).await.unwrap());
    serde_json::from_slice(&buf).unwrap()
}

fn run_cli(endpoint: &str, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_agentchat"))
        .arg("--endpoint")
        .arg(endpoint)
        .args(args)
        .env("AGENTCHAT_IPC_COOKIE", COOKIE)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap()
}

#[tokio::test]
async fn cli_who_human_and_json_render_group_chats_and_one_to_one_sessions() {
    let (dir, endpoint) = temp_endpoint("who");
    let listener = PortableIpc.bind(&endpoint).await.unwrap();
    let ss_grp = SharedSessionId::from_timestamp_and_random(1, [1; 10]);
    let ss_dm = SharedSessionId::from_timestamp_and_random(2, [2; 10]);
    let pt_fitz = ParticipantId::from_timestamp_and_random(1, [1; 10]);
    let pt_kris = ParticipantId::from_timestamp_and_random(2, [2; 10]);
    let pt_lum = ParticipantId::from_timestamp_and_random(3, [3; 10]);
    let pt_sam = ParticipantId::from_timestamp_and_random(4, [4; 10]);

    let payload = json!({
        "group_chats": [{
            "session": ss_grp,
            "title": "Business Automation Plan",
            "host_display": "@fitz (Fitz)",
            "members": [
                {
                    "participant": pt_fitz,
                    "handle": "fitz",
                    "display_name": "Fitz",
                    "device": "office-pc",
                    "session_title": "Business Automation Plan",
                    "host": true,
                    "is_self": true,
                    "online": true,
                    "legacy": false
                },
                {
                    "participant": pt_kris,
                    "handle": "kb",
                    "display_name": "Kris",
                    "device": "kris-laptop",
                    "session_title": "automation-ops",
                    "host": false,
                    "is_self": false,
                    "online": true,
                    "legacy": false
                },
                {
                    "participant": pt_lum,
                    "handle": "lum",
                    "display_name": "Lum",
                    "device": "lum-xps",
                    "session_title": null,
                    "host": false,
                    "is_self": false,
                    "online": false,
                    "legacy": true
                }
            ]
        }],
        "peers": [
            {
                "participant": pt_sam,
                "handle": "sam",
                "display_name": "Sam",
                "online": true,
                "devices": [],
                "shared_sessions": [{
                    "title": "billing-api",
                    "device": "sam-mac",
                    "session": ss_dm
                }]
            }
        ]
    });
    let payload_srv = payload.clone();

    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let conn = listener.accept().await.unwrap();
            let (r, mut w) = tokio::io::split(conn.stream);
            let mut r = BufReader::new(r);

            let hello = read_request(&mut r).await;
            assert_eq!(hello.method, "daemon.hello");
            write_response(
                &mut w,
                hello.id,
                serde_json::to_value(HelloResult {
                    ipc_version: IPC_VERSION,
                    view_contract: VIEW_CONTRACT_VERSION,
                    bound_endpoint: None,
                    daemon_build: None,
                })
                .unwrap(),
            )
            .await;

            let req = read_request(&mut r).await;
            assert_eq!(req.method, "mcp.find_peer");
            assert_eq!(req.params["query"], "");
            write_response(&mut w, req.id, payload_srv.clone()).await;
        }
    });

    let ep1 = endpoint.clone();
    let human = tokio::task::spawn_blocking(move || run_cli(&ep1, &["who"]))
        .await
        .unwrap();
    assert_eq!(
        human.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&human.stderr)
    );
    let human_stdout = String::from_utf8(human.stdout).unwrap();
    assert!(human_stdout.contains("Business Automation Plan (host: @fitz (Fitz), 3 people)"));
    assert!(human_stdout.contains("@kb (Kris) · kris-laptop · automation-ops · ONLINE"));
    assert!(human_stdout.contains("@lum (Lum) · lum-xps · OFFLINE (needs update)"));
    assert!(human_stdout.contains("@sam (Sam) · billing-api · sam-mac · ONLINE"));

    let ep2 = endpoint.clone();
    let raw_json = tokio::task::spawn_blocking(move || run_cli(&ep2, &["who", "--json"]))
        .await
        .unwrap();
    assert_eq!(
        raw_json.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&raw_json.stderr)
    );
    let parsed: Value = serde_json::from_slice(&raw_json.stdout).unwrap();
    assert_eq!(parsed, payload);

    server.await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cli_ask_and_inbox_render_group_posted_to_and_room_headers() {
    let (dir, endpoint) = temp_endpoint("ask-inbox");
    let listener = PortableIpc.bind(&endpoint).await.unwrap();
    let tk = TaskId::from_timestamp_and_random(5, [5; 10]);
    let th = ThreadId::from_timestamp_and_random(6, [6; 10]);
    let tk_srv = tk.clone();
    let th_srv = th.clone();

    let server = tokio::spawn(async move {
        // 1. agentchat ask everyone "Let's plan"
        let conn1 = listener.accept().await.unwrap();
        let (r1, mut w1) = tokio::io::split(conn1.stream);
        let mut r1 = BufReader::new(r1);
        let h1 = read_request(&mut r1).await;
        write_response(
            &mut w1,
            h1.id,
            serde_json::to_value(HelloResult {
                ipc_version: IPC_VERSION,
                view_contract: VIEW_CONTRACT_VERSION,
                bound_endpoint: None,
                daemon_build: None,
            })
            .unwrap(),
        )
        .await;
        let ask = read_request(&mut r1).await;
        assert_eq!(ask.method, "mcp.ask");
        assert_eq!(ask.params["peer"], "everyone");
        assert_eq!(ask.params["text"], "Let's plan");
        write_response(
            &mut w1,
            ask.id,
            json!({
                "ticket": tk_srv,
                "thread": th_srv,
                "state": "completed",
                "posted_to": ["@kb (Kris)", "@lum (Lum)"],
                "room_title": "Business Automation Plan"
            }),
        )
        .await;

        // 2. agentchat inbox
        let conn2 = listener.accept().await.unwrap();
        let (r2, mut w2) = tokio::io::split(conn2.stream);
        let mut r2 = BufReader::new(r2);
        let h2 = read_request(&mut r2).await;
        write_response(
            &mut w2,
            h2.id,
            serde_json::to_value(HelloResult {
                ipc_version: IPC_VERSION,
                view_contract: VIEW_CONTRACT_VERSION,
                bound_endpoint: None,
                daemon_build: None,
            })
            .unwrap(),
        )
        .await;
        let inbox = read_request(&mut r2).await;
        assert_eq!(inbox.method, "mcp.inbox");
        write_response(
            &mut w2,
            inbox.id,
            json!({
                "items": [{
                    "ticket": tk_srv,
                    "thread": th_srv,
                    "from_display": "@fitz (Fitz)",
                    "intent": "ask",
                    "framed_text": "Top 3 workflows to automate?",
                    "received_at": 123,
                    "room": "Business Automation Plan",
                    "to": "everyone"
                }]
            }),
        )
        .await;
    });

    let ep1 = endpoint.clone();
    let ask_out =
        tokio::task::spawn_blocking(move || run_cli(&ep1, &["ask", "everyone", "Let's plan"]))
            .await
            .unwrap();
    assert_eq!(
        ask_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&ask_out.stderr)
    );
    assert_eq!(
        String::from_utf8(ask_out.stdout).unwrap().trim(),
        "Posted to Business Automation Plan: @kb (Kris), @lum (Lum)"
    );

    let ep2 = endpoint.clone();
    let inbox_out = tokio::task::spawn_blocking(move || run_cli(&ep2, &["inbox"]))
        .await
        .unwrap();
    assert_eq!(
        inbox_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&inbox_out.stderr)
    );
    let inbox_stdout = String::from_utf8(inbox_out.stdout).unwrap();
    assert!(inbox_stdout.contains(&format!(
        "[Business Automation Plan] @fitz (Fitz) -> everyone: ({tk})"
    )));
    assert!(inbox_stdout.contains("  │ Top 3 workflows to automate?"));

    server.await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Runs `agentchat ask` against a daemon of the given epoch; returns the output and the `peer` of
/// every `mcp.ask` that daemon received.
async fn ask_against_epoch(
    epoch: Option<u32>,
    args: &[&str],
) -> (std::process::Output, Vec<Value>) {
    let (dir, endpoint) = temp_endpoint("ask-private");
    let listener = PortableIpc.bind(&endpoint).await.unwrap();
    let server = tokio::spawn(async move {
        let conn = listener.accept().await.unwrap();
        let (r, mut w) = tokio::io::split(conn.stream);
        let mut r = BufReader::new(r);
        let mut peers = Vec::new();
        let mut buf = Vec::new();
        while read_frame(&mut r, &mut buf, 1 << 20).await.unwrap_or(false) {
            let req: JsonRpcRequest = serde_json::from_slice(&buf).unwrap();
            buf.clear();
            let result = if req.method == "daemon.hello" {
                json!({
                    "ipc_version": IPC_VERSION,
                    "view_contract": VIEW_CONTRACT_VERSION,
                    "daemon_build": epoch.map(|epoch| json!({
                        "release": "0.143",
                        "boot_id": "boot",
                        "shim_epoch": epoch,
                        "min_recommended_shim_epoch": 1,
                        "min_required_shim_epoch": 0,
                        "guidance_rev": "rev"
                    }))
                })
            } else {
                assert_eq!(req.method, "mcp.ask");
                peers.push(req.params["peer"].clone());
                json!({
                    "ticket": TaskId::from_timestamp_and_random(5, [5; 10]),
                    "thread": ThreadId::from_timestamp_and_random(6, [6; 10]),
                    "state": "submitted",
                    "private": true,
                    "room_title": "AOS",
                    "to": "@kb (Kris)"
                })
            };
            write_response(&mut w, req.id, result).await;
        }
        peers
    });
    let args: Vec<String> = args.iter().map(ToString::to_string).collect();
    let output = tokio::task::spawn_blocking(move || {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        run_cli(&endpoint, &args)
    })
    .await
    .unwrap();
    let peers = server.await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    (output, peers)
}

#[tokio::test]
async fn cli_ask_private_reaches_one_member_or_nobody() {
    for args in [
        ["ask", "--private", "Kris", "hi"].as_slice(),
        &["ask", "private:Kris", "hi"],
    ] {
        let (output, peers) = ask_against_epoch(Some(6), args).await;
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(peers, [json!("private:Kris")]);
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            stdout.starts_with("Sent privately to @kb (Kris) in AOS ("),
            "{stdout}"
        );

        for old in [None, Some(4), Some(5)] {
            let (output, peers) = ask_against_epoch(old, args).await;
            assert!(!output.status.success(), "{output:?}");
            assert!(peers.is_empty(), "{old:?}: {peers:?}");
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert!(stderr.contains("`agentchat update`"), "{stderr}");
            assert!(stderr.contains("Nothing was sent."), "{stderr}");
        }
    }

    let (output, peers) = ask_against_epoch(Some(5), &["ask", "--all", "Kris", "hi"]).await;
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(peers, [json!("Kris")]);
}

#[test]
fn cli_ask_refuses_contradictory_or_empty_private_recipients_before_connecting() {
    let (dir, endpoint) = temp_endpoint("ask-conflict");
    for args in [
        ["ask", "--all", "--private", "Kris", "hi"].as_slice(),
        &["ask", "--all", "private:Kris", "hi"],
    ] {
        let output = run_cli(&endpoint, args);
        assert!(!output.status.success());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("--all"), "{stderr}");
        assert!(!stderr.contains("agentchatd"), "{stderr}");
    }
    for args in [
        ["ask", "--private", "", "hi"].as_slice(),
        &["ask", "--private", "AOS/", "hi"],
        &["ask", "private:", "hi"],
        &["ask", "AOS/private:", "hi"],
    ] {
        let output = run_cli(&endpoint, args);
        assert!(!output.status.success());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("exactly one group member"), "{stderr}");
        assert!(stderr.contains("Nothing was sent."), "{stderr}");
        assert!(!stderr.contains("agentchatd"), "{stderr}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
