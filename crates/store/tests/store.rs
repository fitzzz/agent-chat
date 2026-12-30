//! Integration tests for `agentchat-store` (`SqliteStore`).

#![cfg(test)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agentchat_crypto::DeviceSecret;
use agentchat_policy::{
    Cleared, GrantSnapshot, HeldRecord, Limits, OutboundContext, OutboundMessage, OutboundVerdict,
    Receipt, Stage, StageOutcome, evaluate_outbound,
};
use agentchat_ports::{
    Accepted, EndpointId, OutboxState, PinnedPeerDevice, ReceivedShareRecord, RingAttemptStatus,
    SharedNote, SharedSessionRecord, Store, StoreError,
};
use agentchat_protocol::{
    AnsweringMode, B64, BodyKind, CipherSuite, DeviceAddr, DeviceId, DevicePublicKeys,
    EnvelopeBody, EnvelopeHeader, EnvelopeId, GrantId, HoldId, Intent, KemKeyId, NoteId,
    ParticipantId, ReasonCode, Request, SealedEnvelope, ShareId, SharedSessionId, TaskId,
    TaskState, ThreadId, Timestamp, TrustLevel,
};
use agentchat_scanner::{PathPolicy, Scanner};
use agentchat_store::{PrunePolicy, SCHEMA_VERSION, SqliteStore};

const KEY: [u8; 32] = [0x42; 32];
const NOW: Timestamp = Timestamp(1_765_000_000_000);

fn rand10(seed: u8) -> [u8; 10] {
    [seed; 10]
}

fn addr(seed: u8) -> DeviceAddr {
    DeviceAddr {
        participant: ParticipantId::from_timestamp_and_random(NOW.0, rand10(seed)),
        device: DeviceId::from_timestamp_and_random(NOW.0, rand10(seed.wrapping_add(100))),
    }
}

fn env_id(seed: u8) -> EnvelopeId {
    EnvelopeId::from_timestamp_and_random(NOW.0, rand10(seed))
}

fn db_path(dir: &tempfile::TempDir) -> PathBuf {
    dir.path().join("agentchat.db")
}

fn open(path: &Path) -> SqliteStore {
    SqliteStore::open(path, KEY).expect("open store")
}

fn sealed_for(id: &EnvelopeId, to: &DeviceAddr) -> SealedEnvelope {
    let header = EnvelopeHeader {
        v: 1,
        id: id.clone(),
        from: addr(1),
        to: to.clone(),
        to_kem_key: KemKeyId::from_timestamp_and_random(NOW.0, rand10(9)),
        grant: GrantId::from_timestamp_and_random(NOW.0, rand10(8)),
        sent_at: NOW,
        ttl_s: 3_600,
        suite: CipherSuite::X25519ChaCha20,
    };
    SealedEnvelope {
        hdr: B64(serde_json::to_vec(&header).unwrap()),
        enc: B64(vec![7; 32]),
        ct: B64(vec![9; 64]),
        sig: B64(vec![3; 64]),
    }
}

fn body(text: &str) -> EnvelopeBody {
    EnvelopeBody {
        thread: ThreadId::from_timestamp_and_random(NOW.0, rand10(30)),
        task: TaskId::from_timestamp_and_random(NOW.0, rand10(31)),
        seq: 1,
        hops: 0,
        target: None,
        binding_generation: 0,
        kind: BodyKind::Request(Request {
            intent: Intent::Ask,
            text: text.to_owned(),
            refs: Vec::new(),
            turn_budget: None,
            room: None,
            attachments: Vec::new(),
        }),
    }
}

fn cleared(id: &EnvelopeId, text: &str) -> Cleared<OutboundMessage> {
    let scanner = Scanner::with_default_rules(&[], PathPolicy::default(), [0; 16]).unwrap();
    let limits = Limits::default();
    let ctx = OutboundContext {
        envelope_id: id.clone(),
        now: NOW,
        limits: &limits,
        tainted_turn_active: false,
        allow_redacted_low: false,
    };
    match evaluate_outbound(body(text), &ctx, &scanner) {
        OutboundVerdict::Send(msg) => msg,
        other => panic!("unexpected outbound verdict: {other:?}"),
    }
}

fn receipt(n: u8) -> Receipt {
    Receipt {
        envelope_id: env_id(n),
        evaluated_at: Timestamp(NOW.0 + u64::from(n)),
        stages: vec![StageOutcome {
            stage: Stage::Route,
            passed: true,
            note: None,
        }],
        redactions: u32::from(n),
    }
}

fn session(id_seed: u8, title: &str) -> SharedSessionRecord {
    SharedSessionRecord {
        id: SharedSessionId::from_timestamp_and_random(NOW.0, rand10(id_seed)),
        endpoint: EndpointId("ep-herdr-1".into()),
        title: title.into(),
        runs_in: "Herdr".into(),
        mode: AnsweringMode::AskMeFirst,
        binding_generation: 0,
        shared_paths: vec!["src/".into()],
        repo_root: None,
        stopped: false,
        action_policy: None,
        is_grantee: false,
    }
}

fn grant_for(session: &SharedSessionId, seed: u8) -> GrantSnapshot {
    GrantSnapshot {
        id: GrantId::from_timestamp_and_random(NOW.0, rand10(seed)),
        session: session.clone(),
        grantee_devices: vec![addr(2)],
        intents: BTreeSet::from([Intent::Ask, Intent::Inform]),
        mode: AnsweringMode::AskMeFirst,
        expires_at: None,
        revoked: false,
        muted: false,
        action_policy: None,
    }
}

fn raw(path: &Path) -> rusqlite::Connection {
    rusqlite::Connection::open(path).unwrap()
}

fn file_bytes(path: &Path) -> Vec<u8> {
    let mut out = std::fs::read(path).unwrap_or_default();
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    out.extend(std::fs::read(PathBuf::from(wal)).unwrap_or_default());
    out
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

#[tokio::test]
async fn migration_creates_wal_schema_and_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    {
        let store = open(&path);
        assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
    }
    let store = open(&path);
    assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
    drop(store);

    let conn = raw(&path);
    let mode: String = conn
        .pragma_query_value(None, "journal_mode", |r| r.get(0))
        .unwrap();
    assert_eq!(mode.to_ascii_lowercase(), "wal");
    let mut tables: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    tables.sort();
    for expected in [
        "audit",
        "compat_feed",
        "connector_state",
        "counters",
        "grants",
        "holds",
        "identity",
        "inbox",
        "leases",
        "messages",
        "meta",
        "notes",
        "outbox",
        "pinned_devices",
        "received_shares",
        "ring_attempts",
        "seen_envelopes",
        "shared_files",
        "shared_sessions",
        "tasks",
        "threads",
    ] {
        assert!(
            tables.iter().any(|t| t == expected),
            "missing table {expected}"
        );
    }
}

#[tokio::test]
async fn newer_schema_and_wrong_key_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    drop(open(&path));
    let err = SqliteStore::open(&path, [0x01; 32]).unwrap_err();
    assert!(matches!(err, StoreError::Integrity(_)), "{err:?}");

    raw(&path)
        .pragma_update(None, "user_version", SCHEMA_VERSION + 1)
        .unwrap();
    let err = SqliteStore::open(&path, KEY).unwrap_err();
    assert!(matches!(err, StoreError::Integrity(_)), "{err:?}");
}

#[tokio::test]
async fn inbox_accept_deduplicates_atomically_and_durably() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let me = addr(5);
    let id = env_id(11);
    let sealed = sealed_for(&id, &me);
    {
        let store = open(&path);
        assert_eq!(
            store.inbox_accept(&sealed, &id, NOW).await.unwrap(),
            Accepted::New
        );
        assert_eq!(
            store.inbox_accept(&sealed, &id, NOW).await.unwrap(),
            Accepted::Duplicate
        );
        assert_eq!(store.inbox_get(&id).unwrap(), Some(sealed.clone()));
    }
    // Crash boundary 3: after restart the relay re-delivers; it must stay a duplicate.
    let store = Arc::new(open(&path));
    assert_eq!(
        store.inbox_accept(&sealed, &id, NOW).await.unwrap(),
        Accepted::Duplicate
    );

    // Racing accepts of a fresh envelope across threads yield exactly one `New`.
    let fresh = env_id(12);
    let fresh_sealed = sealed_for(&fresh, &me);
    let mut handles = Vec::new();
    for _ in 0..8 {
        let store = Arc::clone(&store);
        let sealed = fresh_sealed.clone();
        let fresh = fresh.clone();
        handles.push(std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            rt.block_on(store.inbox_accept(&sealed, &fresh, NOW))
                .unwrap()
        }));
    }
    let results: Vec<Accepted> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|a| **a == Accepted::New).count(), 1);

    // Envelope id must match the sealed header.
    let err = store
        .inbox_accept(&sealed_for(&env_id(13), &me), &env_id(14), NOW)
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::Integrity(_)));
}

#[tokio::test]
async fn at_rest_encryption_leaves_no_plaintext_in_db_or_wal_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = open(&path);
    let canaries = [
        "canary outbound ask marker alpha",
        "CANARY-NOTE-TITLE-9c1e",
        "CANARY-NOTE-BODY-2b8d",
        "CANARY-REPLY-TEXT-55aa",
        "CANARY-SESSION-TITLE-31ce",
        "CANARY-PEER-NAME-0d0d",
        "CANARY-HOLD-PAYLOAD-e4e4",
        "CANARY-SHARE-TITLE-7777",
    ];

    let to = addr(2);
    let id = env_id(20);
    store
        .outbox_reserve(
            cleared(&id, canaries[0]),
            &to,
            &sealed_for(&id, &to),
            NOW,
            NOW.saturating_add_secs(60),
        )
        .await
        .unwrap();
    let sess = session(40, canaries[4]);
    store.put_shared_session(&sess).await.unwrap();
    store
        .publish_note(&SharedNote {
            id: NoteId::from_timestamp_and_random(NOW.0, rand10(41)),
            session: sess.id.clone(),
            title: canaries[1].into(),
            body: canaries[2].into(),
            created_at: NOW,
        })
        .await
        .unwrap();
    let task = TaskId::from_timestamp_and_random(NOW.0, rand10(42));
    store
        .task_set(&task, TaskState::Completed, None, Some(canaries[3]))
        .await
        .unwrap();
    store
        .put_pinned_device(&PinnedPeerDevice {
            addr: addr(3),
            keys: device_keys(),
            trust: TrustLevel::VerifiedByLink,
            display_name: canaries[5].into(),
            revoked: false,
        })
        .await
        .unwrap();
    let hold = HoldId::from_timestamp_and_random(NOW.0, rand10(43));
    store
        .hold_put(
            &hold,
            &HeldRecord {
                payload_json: format!("{{\"text\":\"{}\"}}", canaries[6]),
                receipt_json: "{}".into(),
                mac: [1; 32],
            },
        )
        .await
        .unwrap();
    store
        .put_received_share(&ReceivedShareRecord {
            share: ShareId::from_timestamp_and_random(NOW.0, rand10(44)),
            grant: GrantId::from_timestamp_and_random(NOW.0, rand10(45)),
            session: sess.id.clone(),
            owner: addr(4),
            owner_display: "Owner".into(),
            title: canaries[7].into(),
            created_at: NOW,
            peer_device_name: String::new(),
            local_endpoint: None,
        })
        .await
        .unwrap();

    // Before checkpoint (data lives in the -wal file) and after (data in the main file).
    let before = file_bytes(&path);
    assert!(!before.is_empty());
    for canary in canaries {
        assert!(
            !contains(&before, canary),
            "plaintext `{canary}` leaked (pre-checkpoint)"
        );
    }
    store.checkpoint().unwrap();
    let after = file_bytes(&path);
    for canary in canaries {
        assert!(
            !contains(&after, canary),
            "plaintext `{canary}` leaked (post-checkpoint)"
        );
    }

    // ... yet everything decrypts back through the port.
    assert_eq!(
        store.outbound_message(&id).unwrap().unwrap().body,
        body(canaries[0])
    );
    let notes = store.notes_for_share(&sess.id).await.unwrap();
    assert_eq!(notes[0].title, canaries[1]);
    assert_eq!(notes[0].body, canaries[2]);
    assert_eq!(
        store.task_get(&task).await.unwrap(),
        Some((TaskState::Completed, None, Some(canaries[3].to_owned())))
    );
    assert_eq!(
        store
            .get_shared_session(&sess.id)
            .await
            .unwrap()
            .unwrap()
            .title,
        canaries[4]
    );
}

fn device_keys() -> DevicePublicKeys {
    DevicePublicKeys {
        sign: B64(vec![1; 32]),
        kem_key_id: KemKeyId::from_timestamp_and_random(NOW.0, rand10(50)),
        agree: B64(vec![2; 32]),
        suite: CipherSuite::X25519ChaCha20,
        kem_cert_sig: B64(vec![3; 64]),
        kem_not_after: NOW.saturating_add_secs(86_400),
    }
}

#[tokio::test]
async fn ring_attempt_ledger_survives_crash_for_delivery_uncertain_reconciliation() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let task_a = TaskId::from_timestamp_and_random(NOW.0, rand10(60));
    let task_b = TaskId::from_timestamp_and_random(NOW.0, rand10(61));
    let endpoint = EndpointId("ep-claude-7".into());
    let (stuck, done) = {
        let store = open(&path);
        let stuck = store
            .begin_ring_attempt(&task_a, &endpoint, NOW)
            .await
            .unwrap();
        let done = store
            .begin_ring_attempt(&task_b, &endpoint, NOW)
            .await
            .unwrap();
        assert_ne!(stuck, done);
        store
            .finish_ring_attempt(&done, RingAttemptStatus::Delivered)
            .await
            .unwrap();
        (stuck, done)
        // Simulated crash: `Connector::ring` for `stuck` never returned.
    };

    let store = open(&path);
    let incomplete = store.incomplete_ring_attempts().await.unwrap();
    assert_eq!(incomplete.len(), 1);
    assert_eq!(incomplete[0].id, stuck);
    assert_eq!(incomplete[0].task, task_a);
    assert_eq!(incomplete[0].endpoint, endpoint);
    assert_eq!(incomplete[0].status, RingAttemptStatus::Dispatching);
    assert_eq!(incomplete[0].started_at, NOW);

    // Engine reconciles to DeliveryUncertain (never auto-retrying another rung).
    store
        .finish_ring_attempt(&stuck, RingAttemptStatus::Uncertain)
        .await
        .unwrap();
    store
        .task_set(&task_a, TaskState::DeliveryUncertain, None, None)
        .await
        .unwrap();
    assert!(store.incomplete_ring_attempts().await.unwrap().is_empty());
    assert_eq!(
        store.task_get(&task_a).await.unwrap(),
        Some((TaskState::DeliveryUncertain, None, None))
    );
    let missing = agentchat_ports::RingAttemptId("ra_missing".into());
    assert!(matches!(
        store
            .finish_ring_attempt(&missing, RingAttemptStatus::Refused)
            .await,
        Err(StoreError::NotFound(_))
    ));
    let _ = done;
}

#[tokio::test]
async fn audit_chain_verifies_and_detects_modification_reordering_and_truncation() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = open(&path);
    assert_eq!(store.verify_audit_chain().await.unwrap(), 0);
    let mut hashes = Vec::new();
    for n in 1..=5 {
        hashes.push(store.audit_append(&receipt(n)).await.unwrap());
    }
    assert_eq!(hashes.iter().collect::<BTreeSet<_>>().len(), 5);
    assert_eq!(store.verify_audit_chain().await.unwrap(), 5);
    drop(store);

    // 1. Modify a record in place.
    let conn = raw(&path);
    let original: Vec<u8> = conn
        .query_row("SELECT record FROM audit WHERE seq = 3", [], |r| r.get(0))
        .unwrap();
    let forged = serde_json::to_vec(&receipt(99)).unwrap();
    conn.execute("UPDATE audit SET record = ?1 WHERE seq = 3", [&forged])
        .unwrap();
    let store = open(&path);
    assert_eq!(
        store.verify_audit_chain().await.unwrap_err(),
        StoreError::AuditTampered { seq: 3 }
    );
    conn.execute("UPDATE audit SET record = ?1 WHERE seq = 3", [&original])
        .unwrap();
    assert_eq!(store.verify_audit_chain().await.unwrap(), 5);

    // 2. Truncate the tail (chain alone stays valid; sealed head catches it).
    conn.execute("DELETE FROM audit WHERE seq = 5", []).unwrap();
    assert_eq!(
        store.verify_audit_chain().await.unwrap_err(),
        StoreError::AuditTampered { seq: 5 }
    );

    // 3. Delete from the middle.
    conn.execute("DELETE FROM audit WHERE seq = 2", []).unwrap();
    assert_eq!(
        store.verify_audit_chain().await.unwrap_err(),
        StoreError::AuditTampered { seq: 2 }
    );
}

#[tokio::test]
async fn audit_chain_detects_unkeyed_rechaining() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = open(&path);
    for n in 1..=2 {
        store.audit_append(&receipt(n)).await.unwrap();
    }
    // Attacker appends a correctly chained row but cannot re-seal the head.
    let conn = raw(&path);
    let last: Vec<u8> = conn
        .query_row("SELECT hash FROM audit WHERE seq = 2", [], |r| r.get(0))
        .unwrap();
    let prev: [u8; 32] = last.try_into().unwrap();
    let rec = serde_json::to_vec(&receipt(3)).unwrap();
    let next = agentchat_crypto::audit_chain_next(&prev, &rec);
    conn.execute(
        "INSERT INTO audit (seq, record, hash) VALUES (3, ?1, ?2)",
        rusqlite::params![rec, next.to_vec()],
    )
    .unwrap();
    assert_eq!(
        store.verify_audit_chain().await.unwrap_err(),
        StoreError::AuditTampered { seq: 3 }
    );
    // Subsequent appends must refuse to launder the tampered chain by overwriting the sealed head.
    assert_eq!(
        store.audit_append(&receipt(4)).await.unwrap_err(),
        StoreError::AuditTampered { seq: 3 }
    );
    // Even if the attacker wipes the audit table completely, append still catches the mismatch.
    conn.execute("DELETE FROM audit", []).unwrap();
    assert_eq!(
        store.audit_append(&receipt(5)).await.unwrap_err(),
        StoreError::AuditTampered { seq: 1 }
    );
    assert_eq!(
        store.verify_audit_chain().await.unwrap_err(),
        StoreError::AuditTampered { seq: 1 }
    );
}

#[tokio::test]
async fn outbox_reserve_is_idempotent_and_due_scheduling_honours_retry_and_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = open(&path);
    let to = addr(2);
    let a = env_id(70);
    let b = env_id(71);
    let sealed_a = sealed_for(&a, &to);
    store
        .outbox_reserve(
            cleared(&a, "first"),
            &to,
            &sealed_a,
            NOW,
            NOW.saturating_add_secs(600),
        )
        .await
        .unwrap();
    // Crash boundary 1: re-reserve after restart with the identical id keeps the first row.
    store
        .outbox_reserve(
            cleared(&a, "second attempt"),
            &to,
            &sealed_a,
            NOW.saturating_add_secs(5),
            NOW.saturating_add_secs(900),
        )
        .await
        .unwrap();
    store
        .outbox_reserve(
            cleared(&b, "short lived"),
            &to,
            &sealed_for(&b, &to),
            NOW,
            NOW.saturating_add_secs(1),
        )
        .await
        .unwrap();

    let due = store.outbox_due(NOW).await.unwrap();
    assert_eq!(due.len(), 2);
    let rec_a = due.iter().find(|r| r.envelope_id == a).unwrap();
    assert_eq!(rec_a.state, OutboxState::Reserved);
    assert_eq!(rec_a.to, to);
    assert_eq!(rec_a.sealed, sealed_a);
    assert_eq!(rec_a.expires_at, NOW.saturating_add_secs(600));
    assert_eq!(
        store.outbound_message(&a).unwrap().unwrap().body,
        body("first")
    );

    store
        .outbox_set(&a, OutboxState::Sent, 1, NOW.saturating_add_secs(30))
        .await
        .unwrap();
    let later = NOW.saturating_add_secs(10);
    // `a` is waiting for its retry; `b` is expired and swept atomically to `Failed`.
    assert!(store.outbox_due(later).await.unwrap().is_empty());
    assert_eq!(store.outbox_state(&b).unwrap(), Some(OutboxState::Failed));
    let retry = store.outbox_due(NOW.saturating_add_secs(30)).await.unwrap();
    assert_eq!(retry.len(), 1);
    assert_eq!(retry[0].state, OutboxState::Sent);
    assert_eq!(retry[0].attempts, 1);

    store
        .outbox_set(&a, OutboxState::Acknowledged, 1, NOW)
        .await
        .unwrap();
    // Terminal state guard: a late `Sent`/`Reserved`/`Failed` update (e.g. fast LAN receipt race)
    // must never regress an already-`Acknowledged` outbox row back into the due set.
    store
        .outbox_set(&a, OutboxState::Sent, 2, NOW)
        .await
        .unwrap();
    store
        .outbox_set(&a, OutboxState::Reserved, 3, NOW)
        .await
        .unwrap();
    assert!(
        store
            .outbox_due(NOW.saturating_add_secs(60))
            .await
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        store
            .outbox_set(&env_id(72), OutboxState::Sent, 1, NOW)
            .await,
        Err(StoreError::NotFound(_))
    ));

    // The sealed header must match the policy receipt and destination.
    let c = env_id(73);
    let err = store
        .outbox_reserve(
            cleared(&c, "x"),
            &to,
            &sealed_for(&env_id(74), &to),
            NOW,
            NOW,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::Integrity(_)));
    let err = store
        .outbox_reserve(cleared(&c, "x"), &addr(9), &sealed_for(&c, &to), NOW, NOW)
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::Integrity(_)));
}

#[tokio::test]
async fn holds_roundtrip_and_tampered_or_swapped_rows_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = open(&path);
    let h1 = HoldId::from_timestamp_and_random(NOW.0, rand10(80));
    let h2 = HoldId::from_timestamp_and_random(NOW.0, rand10(81));
    let rec = |n: u8| HeldRecord {
        payload_json: format!("{{\"n\":{n}}}"),
        receipt_json: "{}".into(),
        mac: [n; 32],
    };
    store.hold_put(&h1, &rec(1)).await.unwrap();
    store.hold_put(&h2, &rec(2)).await.unwrap();
    let listed = store.hold_list().await.unwrap();
    assert_eq!(listed, vec![(h1.clone(), rec(1)), (h2.clone(), rec(2))]);

    // Swap h2's ciphertext into h1's row: AAD binds ciphertext to its row id.
    let conn = raw(&path);
    let (ct, nonce): (Vec<u8>, Vec<u8>) = conn
        .query_row(
            "SELECT record_ct, record_nonce FROM holds WHERE id = ?1",
            [h2.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    conn.execute(
        "UPDATE holds SET record_ct = ?1, record_nonce = ?2 WHERE id = ?3",
        rusqlite::params![ct, nonce, h1.as_str()],
    )
    .unwrap();
    assert!(matches!(
        store.hold_take(&h1).await,
        Err(StoreError::Integrity(_))
    ));
    // Tampered row was not consumed.
    let count: i64 = conn
        .query_row("SELECT count(*) FROM holds", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 2);

    assert_eq!(store.hold_take(&h2).await.unwrap(), Some(rec(2)));
    assert_eq!(store.hold_take(&h2).await.unwrap(), None);
}

#[tokio::test]
async fn sessions_grants_mode_changes_and_shares_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = open(&path);
    let sess = session(90, "billing-api");
    store.put_shared_session(&sess).await.unwrap();
    let g1 = grant_for(&sess.id, 91);
    let g2 = grant_for(&sess.id, 92);
    let other = session(93, "web");
    let g3 = grant_for(&other.id, 94);
    store.put_shared_session(&other).await.unwrap();
    for g in [&g1, &g2, &g3] {
        store.put_grant(g).await.unwrap();
    }

    let generation = store
        .set_mode(&sess.id, AnsweringMode::SharedContextOnly)
        .await
        .unwrap();
    assert_eq!(generation, 1);
    let generation = store
        .set_mode(&sess.id, AnsweringMode::ReadOnlySideHelper)
        .await
        .unwrap();
    assert_eq!(generation, 2);
    let reloaded = store.get_shared_session(&sess.id).await.unwrap().unwrap();
    assert_eq!(reloaded.mode, AnsweringMode::ReadOnlySideHelper);
    assert_eq!(reloaded.binding_generation, 2);
    assert_eq!(
        store.grant(&g1.id).await.unwrap().unwrap().mode,
        AnsweringMode::ReadOnlySideHelper
    );
    assert_eq!(
        store.grant(&g3.id).await.unwrap().unwrap().mode,
        AnsweringMode::AskMeFirst
    );
    assert!(matches!(
        store
            .set_mode(
                &SharedSessionId::from_timestamp_and_random(NOW.0, rand10(99)),
                AnsweringMode::AskMeFirst
            )
            .await,
        Err(StoreError::NotFound(_))
    ));

    store.revoke_grant(&g2.id).await.unwrap();
    assert!(store.grant(&g2.id).await.unwrap().unwrap().revoked);
    assert!(!store.grant(&g1.id).await.unwrap().unwrap().revoked);
    assert_eq!(store.list_shared_sessions().await.unwrap().len(), 2);

    let share = ReceivedShareRecord {
        share: ShareId::from_timestamp_and_random(NOW.0, rand10(95)),
        grant: g1.id.clone(),
        session: sess.id.clone(),
        owner: addr(4),
        owner_display: "Fitz".into(),
        title: "billing-api".into(),
        created_at: NOW,
        peer_device_name: String::new(),
        local_endpoint: None,
    };
    store.put_received_share(&share).await.unwrap();
    store.put_received_share(&share).await.unwrap();
    assert_eq!(store.list_received_shares().await.unwrap(), vec![share]);

    let peer = PinnedPeerDevice {
        addr: addr(3),
        keys: device_keys(),
        trust: TrustLevel::VerifiedByLink,
        display_name: "Bob".into(),
        revoked: false,
    };
    store.put_pinned_device(&peer).await.unwrap();
    assert_eq!(
        store.get_pinned_device(&peer.addr).await.unwrap(),
        Some(peer)
    );
    assert_eq!(store.get_pinned_device(&addr(77)).await.unwrap(), None);

    let task = TaskId::from_timestamp_and_random(NOW.0, rand10(96));
    store
        .task_set(
            &task,
            TaskState::Rejected,
            Some(ReasonCode::NotAuthorized),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        store.task_get(&task).await.unwrap(),
        Some((TaskState::Rejected, Some(ReasonCode::NotAuthorized), None))
    );
}

#[tokio::test]
async fn expired_reserved_and_sent_outbox_rows_sweep_atomically_to_failed() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = open(&path);
    let to = addr(2);

    let reserved_expired = env_id(101);
    let sent_expired_future_retry = env_id(102);
    let acked = env_id(103);
    let live = env_id(104);

    for (id, exp_s) in [
        (&reserved_expired, 5u64),
        (&sent_expired_future_retry, 5u64),
        (&acked, 5u64),
        (&live, 300u64),
    ] {
        store
            .outbox_reserve(
                cleared(id, "msg"),
                &to,
                &sealed_for(id, &to),
                NOW,
                NOW.saturating_add_secs(exp_s),
            )
            .await
            .unwrap();
    }
    // `sent_expired_future_retry` has a backoff retry scheduled AFTER its expiry.
    store
        .outbox_set(
            &sent_expired_future_retry,
            OutboxState::Sent,
            2,
            NOW.saturating_add_secs(120),
        )
        .await
        .unwrap();
    store
        .outbox_set(&acked, OutboxState::Acknowledged, 1, NOW)
        .await
        .unwrap();

    // At NOW + 10s, both expired active rows must transition to Failed; acked stays Acknowledged;
    // live remains Reserved and is returned as due.
    let due = store.outbox_due(NOW.saturating_add_secs(10)).await.unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].envelope_id, live);
    assert_eq!(
        store.outbox_state(&reserved_expired).unwrap(),
        Some(OutboxState::Failed)
    );
    assert_eq!(
        store.outbox_state(&sent_expired_future_retry).unwrap(),
        Some(OutboxState::Failed)
    );
    assert_eq!(
        store.outbox_state(&acked).unwrap(),
        Some(OutboxState::Acknowledged)
    );
    assert_eq!(
        store.outbox_state(&live).unwrap(),
        Some(OutboxState::Reserved)
    );
}

#[tokio::test]
async fn housekeeping_prunes_inbox_seen_envelopes_and_old_terminal_outbox_and_messages() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = open(&path);
    let me = addr(5);
    let to = addr(6);

    // 1. Accept two inbound envelopes: mark one processed, leave one unprocessed.
    let in_processed = env_id(110);
    let in_unprocessed = env_id(111);
    store
        .inbox_accept(&sealed_for(&in_processed, &me), &in_processed, NOW)
        .await
        .unwrap();
    store
        .inbox_accept(&sealed_for(&in_unprocessed, &me), &in_unprocessed, NOW)
        .await
        .unwrap();
    assert!(
        store
            .inbox_mark_processed(&in_processed, NOW.saturating_add_secs(1))
            .await
            .unwrap()
    );
    assert!(
        !store
            .inbox_mark_processed(&env_id(199), NOW.saturating_add_secs(1))
            .await
            .unwrap()
    );

    // 2. Reserve three outbound envelopes: one acknowledged, one expiring soon, one long-lived active.
    let out_acked = env_id(112);
    let out_expiring = env_id(113);
    let out_active = env_id(114);
    store
        .outbox_reserve(
            cleared(&out_acked, "acked"),
            &to,
            &sealed_for(&out_acked, &to),
            NOW,
            NOW.saturating_add_secs(600),
        )
        .await
        .unwrap();
    store
        .outbox_set(&out_acked, OutboxState::Acknowledged, 1, NOW)
        .await
        .unwrap();
    store
        .outbox_reserve(
            cleared(&out_expiring, "expiring"),
            &to,
            &sealed_for(&out_expiring, &to),
            NOW,
            NOW.saturating_add_secs(30),
        )
        .await
        .unwrap();
    store
        .outbox_reserve(
            cleared(&out_active, "active"),
            &to,
            &sealed_for(&out_active, &to),
            NOW,
            NOW.saturating_add_secs(40 * 86_400),
        )
        .await
        .unwrap();

    // Append an audit entry to verify pruning never touches the audit chain.
    store.audit_append(&receipt(1)).await.unwrap();

    let policy = PrunePolicy::default();
    // Pass 1: 60s later -> processed inbox row pruned, expiring outbox swept to Failed,
    // seen_envelopes & unprocessed inbox & terminal outbox & messages all kept.
    let rep1 = store
        .prune(NOW.saturating_add_secs(60), &policy)
        .await
        .unwrap();
    assert_eq!(rep1.inbox_pruned, 1);
    assert_eq!(rep1.outbox_expired, 1);
    assert_eq!(rep1.seen_envelopes_pruned, 0);
    assert_eq!(rep1.outbox_pruned, 0);
    assert_eq!(rep1.messages_pruned, 0);
    assert!(store.inbox_get(&in_processed).unwrap().is_none());
    assert!(store.inbox_get(&in_unprocessed).unwrap().is_some());
    assert_eq!(
        store.outbox_state(&out_expiring).unwrap(),
        Some(OutboxState::Failed)
    );
    // Replay protection stays intact within the freshness window even after inbox row is pruned.
    assert_eq!(
        store
            .inbox_accept(
                &sealed_for(&in_processed, &me),
                &in_processed,
                NOW.saturating_add_secs(65)
            )
            .await
            .unwrap(),
        Accepted::Duplicate
    );

    // Pass 1b: 4 days later (< 7d + 2*skew) -> unprocessed inbox & seen_envelopes are still kept.
    let rep_mid = store
        .prune(NOW.saturating_add_secs(4 * 86_400), &policy)
        .await
        .unwrap();
    assert_eq!(rep_mid.inbox_pruned, 0);
    assert_eq!(rep_mid.seen_envelopes_pruned, 0);
    assert_eq!(rep_mid.outbox_pruned, 0);
    assert_eq!(rep_mid.messages_pruned, 0);
    assert!(store.inbox_get(&in_unprocessed).unwrap().is_some());

    // Pass 2: 8 days later (> 7d + 2*skew and > 7d terminal outbox retention) -> unprocessed inbox,
    // seen_envelopes, and terminal outbox rows pruned; 30d messages retained.
    let rep2 = store
        .prune(NOW.saturating_add_secs(8 * 86_400), &policy)
        .await
        .unwrap();
    assert_eq!(rep2.inbox_pruned, 1);
    assert_eq!(rep2.seen_envelopes_pruned, 2);
    assert_eq!(rep2.outbox_pruned, 2);
    assert_eq!(rep2.messages_pruned, 0);
    assert!(store.inbox_get(&in_unprocessed).unwrap().is_none());
    assert!(store.outbox_state(&out_acked).unwrap().is_none());
    assert!(store.outbox_state(&out_expiring).unwrap().is_none());

    // Pass 3: 31 days later -> unreferenced messages pruned, while `out_active` (still Reserved,
    // expires in 40d) and its outbound message remain intact.
    let rep3 = store
        .prune(NOW.saturating_add_secs(31 * 86_400), &policy)
        .await
        .unwrap();
    assert_eq!(rep3.outbox_pruned, 0);
    assert_eq!(rep3.messages_pruned, 2);
    assert!(store.outbox_state(&out_acked).unwrap().is_none());
    assert!(store.outbox_state(&out_expiring).unwrap().is_none());
    assert!(store.outbound_message(&out_acked).unwrap().is_none());
    assert!(store.outbound_message(&out_expiring).unwrap().is_none());
    assert_eq!(
        store.outbox_state(&out_active).unwrap(),
        Some(OutboxState::Reserved)
    );
    assert!(store.outbound_message(&out_active).unwrap().is_some());
    assert_eq!(store.verify_audit_chain().await.unwrap(), 1);
}

#[tokio::test]
async fn keyed_audit_chain_verifies_and_fails_closed_on_tampering_or_missing_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let secret = DeviceSecret::from_bytes([0xAB; 32]);
    let store_key = *secret.derive_store_key();
    let audit_key = *secret.derive_audit_key();
    let wrong_audit_key = *DeviceSecret::from_bytes([0xCD; 32]).derive_audit_key();

    {
        let store = SqliteStore::open_with_audit_key(&path, store_key, audit_key).unwrap();
        assert_eq!(store.verify_audit_chain().await.unwrap(), 0);
        for n in 1..=3 {
            store.audit_append(&receipt(n)).await.unwrap();
        }
        assert_eq!(store.verify_audit_chain().await.unwrap(), 3);
        assert_eq!(
            store.verify_audit_chain_with_key(&audit_key).await.unwrap(),
            3
        );
        assert_eq!(
            store
                .verify_audit_chain_with_key(&wrong_audit_key)
                .await
                .unwrap_err(),
            StoreError::AuditTampered { seq: 1 }
        );
    }

    // Opening without audit_key fails closed on both verify and append, while explicit
    // `verify_audit_chain_with_key` succeeds with the real key.
    {
        let unkeyed = SqliteStore::open(&path, store_key).unwrap();
        assert_eq!(
            unkeyed.verify_audit_chain().await.unwrap_err(),
            StoreError::AuditTampered { seq: 1 }
        );
        assert_eq!(
            unkeyed.audit_append(&receipt(4)).await.unwrap_err(),
            StoreError::AuditTampered { seq: 1 }
        );
        assert_eq!(
            unkeyed
                .verify_audit_chain_with_key(&audit_key)
                .await
                .unwrap(),
            3
        );
    }

    // Tampering with `audit_head_mac` is detected even when all row hashes & sealed head match.
    let conn = raw(&path);
    let orig_mac: Vec<u8> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'audit_head_mac'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let mut bad_mac = orig_mac.clone();
    bad_mac[0] ^= 0xFF;
    conn.execute(
        "UPDATE meta SET value = ?1 WHERE key = 'audit_head_mac'",
        [&bad_mac],
    )
    .unwrap();
    let keyed = SqliteStore::open_with_audit_key(&path, store_key, audit_key).unwrap();
    assert_eq!(
        keyed.verify_audit_chain().await.unwrap_err(),
        StoreError::AuditTampered { seq: 3 }
    );
    assert_eq!(
        keyed.audit_append(&receipt(4)).await.unwrap_err(),
        StoreError::AuditTampered { seq: 3 }
    );

    // Deleting `audit_head_mac` is also detected (no downgrade to unkeyed).
    conn.execute("DELETE FROM meta WHERE key = 'audit_head_mac'", [])
        .unwrap();
    assert_eq!(
        keyed.verify_audit_chain().await.unwrap_err(),
        StoreError::AuditTampered { seq: 3 }
    );

    // Restore original MAC -> verifies cleanly again.
    conn.execute(
        "INSERT INTO meta (key, value) VALUES ('audit_head_mac', ?1)",
        [&orig_mac],
    )
    .unwrap();
    assert_eq!(keyed.verify_audit_chain().await.unwrap(), 3);
}

#[tokio::test]
async fn audit_append_rejects_modified_interior_record_and_interior_gap() {
    // TC-10: audit_append must fail closed when an earlier record was altered or deleted even if
    // the tip row's seq and hash still match the sealed head.
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = open(&path);
    for n in 1..=3 {
        store.audit_append(&receipt(n)).await.unwrap();
    }
    let conn = raw(&path);
    let original: Vec<u8> = conn
        .query_row("SELECT record FROM audit WHERE seq = 1", [], |r| r.get(0))
        .unwrap();
    let forged = serde_json::to_vec(&receipt(88)).unwrap();
    conn.execute("UPDATE audit SET record = ?1 WHERE seq = 1", [&forged])
        .unwrap();
    assert_eq!(
        store.audit_append(&receipt(4)).await.unwrap_err(),
        StoreError::AuditTampered { seq: 1 }
    );
    conn.execute("UPDATE audit SET record = ?1 WHERE seq = 1", [&original])
        .unwrap();
    // Now delete an interior row (seq 2) while leaving tip (seq 3) intact.
    conn.execute("DELETE FROM audit WHERE seq = 2", []).unwrap();
    assert_eq!(
        store.audit_append(&receipt(4)).await.unwrap_err(),
        StoreError::AuditTampered { seq: 2 }
    );
}

#[tokio::test]
async fn local_settings_are_authenticated_against_plaintext_tampering_and_deletion() {
    // TC-06: modifying, deleting, or injecting plaintext local_settings rows fails closed.
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = open(&path);
    store
        .put_local_setting("account_allow_own_computer_actions", "false")
        .await
        .unwrap();
    store
        .put_local_setting("account_restrict_reads_to_workspace", "true")
        .await
        .unwrap();
    assert_eq!(
        store
            .get_local_setting("account_allow_own_computer_actions")
            .await
            .unwrap()
            .as_deref(),
        Some("false")
    );

    let conn = raw(&path);
    // 1. Overwriting with bare plaintext "true" fails closed.
    conn.execute(
        "UPDATE local_settings SET value = 'true' WHERE key = 'account_allow_own_computer_actions'",
        [],
    )
    .unwrap();
    assert!(matches!(
        store
            .get_local_setting("account_allow_own_computer_actions")
            .await,
        Err(StoreError::Integrity(_))
    ));

    // 2. Deleting a restrictive setting row fails closed because the manifest still records it.
    conn.execute(
        "DELETE FROM local_settings WHERE key = 'account_restrict_reads_to_workspace'",
        [],
    )
    .unwrap();
    assert!(matches!(
        store
            .get_local_setting("account_restrict_reads_to_workspace")
            .await,
        Err(StoreError::Integrity(_))
    ));

    // 3. Injecting an unauthenticated key fails closed.
    conn.execute(
        "INSERT INTO local_settings (key, value) VALUES ('injected', 'true')",
        [],
    )
    .unwrap();
    assert!(matches!(
        store.get_local_setting("injected").await,
        Err(StoreError::Integrity(_))
    ));
}

#[tokio::test]
async fn notes_aad_authenticates_session_membership() {
    // TC-09: mutating plaintext notes.session cannot move a note into another session's scope.
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = open(&path);
    let s1 = session(10, "alpha");
    let s2 = session(11, "beta");
    store.put_shared_session(&s1).await.unwrap();
    store.put_shared_session(&s2).await.unwrap();
    let note_id = NoteId::from_timestamp_and_random(NOW.0, rand10(12));
    store
        .publish_note(&SharedNote {
            id: note_id.clone(),
            session: s1.id.clone(),
            title: "Alpha Secret".into(),
            body: "Only for alpha".into(),
            created_at: NOW,
        })
        .await
        .unwrap();
    assert_eq!(store.notes_for_share(&s1.id).await.unwrap().len(), 1);
    assert!(store.notes_for_share(&s2.id).await.unwrap().is_empty());

    let conn = raw(&path);
    conn.execute(
        "UPDATE notes SET session = ?1 WHERE id = ?2",
        rusqlite::params![s2.id.as_str(), note_id.as_str()],
    )
    .unwrap();
    assert!(matches!(
        store.notes_for_share(&s2.id).await,
        Err(StoreError::Integrity(_))
    ));
}

#[tokio::test]
async fn one_corrupt_hold_does_not_hide_valid_holds_and_reports_tamper_count() {
    // TC-07: hold_list / hold_list_checked preserve valid holds while reporting tampered rows.
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = open(&path);
    let h1 = HoldId::from_timestamp_and_random(NOW.0, rand10(110));
    let h2 = HoldId::from_timestamp_and_random(NOW.0, rand10(111));
    let rec = |n: u8| HeldRecord {
        payload_json: format!("{{\"n\":{n}}}"),
        receipt_json: "{}".into(),
        mac: [n; 32],
    };
    store.hold_put(&h1, &rec(1)).await.unwrap();
    store.hold_put(&h2, &rec(2)).await.unwrap();

    let conn = raw(&path);
    conn.execute(
        "UPDATE holds SET record_ct = X'deadbeef' WHERE id = ?1",
        [h1.as_str()],
    )
    .unwrap();

    let (valid, tampered) = store.hold_list_checked().await.unwrap();
    assert_eq!(valid, vec![(h2.clone(), rec(2))]);
    assert_eq!(tampered, 1);
    assert_eq!(store.hold_list().await.unwrap(), vec![(h2, rec(2))]);
    assert!(matches!(
        store.hold_take(&h1).await,
        Err(StoreError::Integrity(_))
    ));
}

#[tokio::test]
async fn sqlite_list_grants_returns_all_persisted_grants() {
    // TC-08: SqliteStore implements list_grants directly from authenticated SQLite rows.
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = open(&path);
    let s = session(120, "api");
    store.put_shared_session(&s).await.unwrap();
    let g1 = grant_for(&s.id, 121);
    let g2 = grant_for(&s.id, 122);
    store.put_grant(&g1).await.unwrap();
    store.put_grant(&g2).await.unwrap();

    let mut listed = store.list_grants().await.unwrap();
    listed.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));
    assert_eq!(listed, vec![g1, g2]);
}

#[tokio::test]
async fn set_session_action_policy_is_transactional_and_rejects_stopped_sessions() {
    // TC-05: updating action_policy on a stopped session fails closed instead of reviving it.
    use agentchat_protocol::ActionPolicy;
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = open(&path);
    let mut s = session(130, "billing");
    store.put_shared_session(&s).await.unwrap();
    store
        .set_mode(&s.id, AnsweringMode::LiveReadOnly)
        .await
        .unwrap();
    store
        .set_session_action_policy(&s.id, Some(ActionPolicy::AllowOwnComputers))
        .await
        .unwrap();
    let after = store.get_shared_session(&s.id).await.unwrap().unwrap();
    assert_eq!(after.mode, AnsweringMode::LiveReadOnly);
    assert_eq!(after.binding_generation, 1);
    assert_eq!(after.action_policy, Some(ActionPolicy::AllowOwnComputers));

    s = after;
    s.stopped = true;
    store.put_shared_session(&s).await.unwrap();
    assert!(matches!(
        store
            .set_session_action_policy(&s.id, Some(ActionPolicy::AllowEveryoneHere))
            .await,
        Err(StoreError::Integrity(_))
    ));
    let reloaded = store.get_shared_session(&s.id).await.unwrap().unwrap();
    assert!(reloaded.stopped);
    assert_eq!(
        reloaded.action_policy,
        Some(ActionPolicy::AllowOwnComputers)
    );
}

#[tokio::test]
async fn outbox_failed_cannot_regress_and_corrupt_due_row_is_quarantined() {
    // TC-30 & TC-32: Failed rows cannot be revived to Reserved/Sent, and a malformed due row
    // is quarantined without stalling healthy rows or rolling back expiry sweeps.
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = open(&path);
    let to = addr(2);
    let good = env_id(140);
    let bad = env_id(141);
    let expired = env_id(142);

    store
        .outbox_reserve(
            cleared(&good, "healthy"),
            &to,
            &sealed_for(&good, &to),
            NOW,
            NOW.saturating_add_secs(600),
        )
        .await
        .unwrap();
    store
        .outbox_reserve(
            cleared(&bad, "will corrupt"),
            &to,
            &sealed_for(&bad, &to),
            NOW,
            NOW.saturating_add_secs(600),
        )
        .await
        .unwrap();
    store
        .outbox_reserve(
            cleared(&expired, "expired"),
            &to,
            &sealed_for(&expired, &to),
            NOW,
            NOW.saturating_add_secs(1),
        )
        .await
        .unwrap();

    // Corrupt `bad`'s sealed_json in SQLite.
    let conn = raw(&path);
    conn.execute(
        "UPDATE outbox SET sealed_json = '{not valid json' WHERE envelope_id = ?1",
        [bad.as_str()],
    )
    .unwrap();

    let due = store.outbox_due(NOW.saturating_add_secs(10)).await.unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].envelope_id, good);
    assert_eq!(store.outbox_state(&bad).unwrap(), Some(OutboxState::Failed));
    assert_eq!(
        store.outbox_state(&expired).unwrap(),
        Some(OutboxState::Failed)
    );

    // Attempting to revive a Failed row back to Sent or Reserved must leave it Failed.
    store
        .outbox_set(&expired, OutboxState::Sent, 2, NOW)
        .await
        .unwrap();
    store
        .outbox_set(&expired, OutboxState::Reserved, 3, NOW)
        .await
        .unwrap();
    assert_eq!(
        store.outbox_state(&expired).unwrap(),
        Some(OutboxState::Failed)
    );
}

#[tokio::test]
async fn inbox_pending_enumeration_and_processed_state() {
    // TC-01 store support: pending inbox envelopes remain enumerable until marked processed.
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = open(&path);
    let me = addr(5);
    let id1 = env_id(150);
    let id2 = env_id(151);
    let s1 = sealed_for(&id1, &me);
    let s2 = sealed_for(&id2, &me);

    assert_eq!(
        store.inbox_accept(&s1, &id1, NOW).await.unwrap(),
        Accepted::New
    );
    assert_eq!(
        store
            .inbox_accept(&s2, &id2, NOW.saturating_add_secs(1))
            .await
            .unwrap(),
        Accepted::New
    );
    assert_eq!(store.inbox_is_processed(&id1).await.unwrap(), Some(false));
    let pending = store.inbox_list_pending().await.unwrap();
    assert_eq!(pending.len(), 2);
    assert_eq!(pending[0].0, id1);
    assert_eq!(pending[1].0, id2);

    assert!(store.inbox_mark_processed(&id1, NOW).await.unwrap());
    assert_eq!(store.inbox_is_processed(&id1).await.unwrap(), Some(true));
    let pending = store.inbox_list_pending().await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].0, id2);
}

#[tokio::test]
async fn is_envelope_seen_persists_after_processed_inbox_row_is_pruned() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let store = open(&path);
    let me = addr(5);
    let id1 = env_id(152);
    let id2 = env_id(153);
    let s1 = sealed_for(&id1, &me);

    assert!(!Store::is_envelope_seen(&store, &id1).await.unwrap());
    assert!(!Store::is_envelope_seen(&store, &id2).await.unwrap());
    assert_eq!(
        store.inbox_accept(&s1, &id1, NOW).await.unwrap(),
        Accepted::New
    );
    assert!(store.inbox_mark_processed(&id1, NOW).await.unwrap());
    assert!(Store::is_envelope_seen(&store, &id1).await.unwrap());

    // Prune 11 minutes later: default policy deletes processed `inbox` rows immediately while
    // retaining `seen_envelopes` for the full 7-day freshness window (`F-08`).
    let later = NOW.saturating_add_secs(11 * 60);
    let report = store.prune(later, &PrunePolicy::default()).await.unwrap();
    assert_eq!(report.inbox_pruned, 1);
    assert_eq!(store.inbox_is_processed(&id1).await.unwrap(), None);
    assert!(
        Store::is_envelope_seen(&store, &id1).await.unwrap(),
        "is_envelope_seen must still return true after processed inbox row is pruned"
    );
    assert!(!Store::is_envelope_seen(&store, &id2).await.unwrap());
}
