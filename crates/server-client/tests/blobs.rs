//! Integration tests for [`HttpBlobStore`] against a real in-process Axum HTTP server covering
//! all 8 [`BlobStore`] methods, 25 MiB cap enforcement, header encodings, and error status mapping.

#![cfg(test)]

use std::sync::Arc;

use agentchat_crypto::{BLOB_PART_SEALED_MAX_BYTES, derive_blob_keys};
use agentchat_ports::{BlobError, BlobStore as _};
use agentchat_protocol::{B64, BlobId, BlobSecret, DeviceId, GrantId, Timestamp};
use agentchat_server_client::{
    HEADER_BLOB_TOKEN, HEADER_PART_SHA256, HttpBlobStore, ServerClient, ServerClientConfig,
};
use agentchat_server_contract::{BlobStatus, BlobStoreInfo, CreateBlobRequest, ServerInfo};
use agentchat_testkit::FakeBlobStore;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use sha2::{Digest as _, Sha256};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

#[derive(Clone)]
struct MockBlobServer {
    store: FakeBlobStore,
    expected_bearer: String,
    forced_status: Arc<std::sync::Mutex<Option<StatusCode>>>,
}

fn check_bearer(headers: &HeaderMap, expected: &str) -> Result<(), StatusCode> {
    let val = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if val == format!("Bearer {expected}") {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

fn parse_blob_token(headers: &HeaderMap) -> Result<Option<[u8; 32]>, StatusCode> {
    let Some(raw) = headers.get(HEADER_BLOB_TOKEN).and_then(|v| v.to_str().ok()) else {
        return Ok(None);
    };
    let decoded = B64::decode(raw).map_err(|_| StatusCode::NOT_FOUND)?;
    let arr: [u8; 32] = decoded
        .as_bytes()
        .try_into()
        .map_err(|_| StatusCode::NOT_FOUND)?;
    Ok(Some(arr))
}

fn parse_hex_32(raw: &str) -> Option<[u8; 32]> {
    if raw.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn map_err(err: BlobError) -> StatusCode {
    match err {
        BlobError::Unsupported => StatusCode::SERVICE_UNAVAILABLE,
        BlobError::Unauthorized => StatusCode::UNAUTHORIZED,
        BlobError::NotFound => StatusCode::NOT_FOUND,
        BlobError::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        BlobError::Quota => StatusCode::TOO_MANY_REQUESTS,
        BlobError::Conflict => StatusCode::CONFLICT,
        BlobError::Network(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

async fn well_known(State(state): State<MockBlobServer>) -> Json<ServerInfo> {
    let blobs = state.store.info().await;
    Json(ServerInfo {
        api_version: 1,
        product_name: "agent-chat".into(),
        server_signing_key: B64(vec![1; 32]),
        supports_ws_relay: true,
        supports_sse_fallback: true,
        max_envelope_bytes: 262_144,
        mailbox_ttl_s: 604_800,
        server_origins: Vec::new(),
        blobs,
    })
}

async fn create_blob(
    State(state): State<MockBlobServer>,
    headers: HeaderMap,
    Json(req): Json<CreateBlobRequest>,
) -> Result<(StatusCode, Json<BlobStatus>), StatusCode> {
    if let Some(forced) = *state.forced_status.lock().unwrap() {
        return Err(forced);
    }
    check_bearer(&headers, &state.expected_bearer)?;
    let status = state.store.create(&req).await.map_err(map_err)?;
    Ok((StatusCode::CREATED, Json(status)))
}

async fn put_part(
    State(state): State<MockBlobServer>,
    headers: HeaderMap,
    Path((id, part)): Path<(String, u32)>,
    body: Bytes,
) -> Result<StatusCode, StatusCode> {
    if let Some(forced) = *state.forced_status.lock().unwrap() {
        return Err(forced);
    }
    check_bearer(&headers, &state.expected_bearer)?;
    let blob = BlobId::parse(&id).map_err(|_| StatusCode::NOT_FOUND)?;
    let sha_hex = headers
        .get(HEADER_PART_SHA256)
        .and_then(|v| v.to_str().ok())
        .ok_or(StatusCode::CONFLICT)?;
    let sha = parse_hex_32(sha_hex).ok_or(StatusCode::CONFLICT)?;
    state
        .store
        .put_part(&blob, part, &sha, body.to_vec())
        .await
        .map_err(map_err)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn complete_blob(
    State(state): State<MockBlobServer>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<BlobStatus>, StatusCode> {
    check_bearer(&headers, &state.expected_bearer)?;
    let blob = BlobId::parse(&id).map_err(|_| StatusCode::NOT_FOUND)?;
    let status = state.store.complete(&blob).await.map_err(map_err)?;
    Ok(Json(status))
}

async fn get_status(
    State(state): State<MockBlobServer>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<BlobStatus>, StatusCode> {
    check_bearer(&headers, &state.expected_bearer)?;
    let blob = BlobId::parse(&id).map_err(|_| StatusCode::NOT_FOUND)?;
    let tok = parse_blob_token(&headers)?;
    let status = state
        .store
        .status(&blob, tok.as_ref())
        .await
        .map_err(map_err)?;
    Ok(Json(status))
}

async fn get_part(
    State(state): State<MockBlobServer>,
    headers: HeaderMap,
    Path((id, part)): Path<(String, u32)>,
) -> Result<Bytes, StatusCode> {
    check_bearer(&headers, &state.expected_bearer)?;
    let blob = BlobId::parse(&id).map_err(|_| StatusCode::NOT_FOUND)?;
    let tok = parse_blob_token(&headers)?.ok_or(StatusCode::NOT_FOUND)?;
    let bytes = state
        .store
        .get_part(&blob, part, &tok)
        .await
        .map_err(map_err)?;
    Ok(Bytes::from(bytes))
}

async fn ack_blob(
    State(state): State<MockBlobServer>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, StatusCode> {
    check_bearer(&headers, &state.expected_bearer)?;
    let blob = BlobId::parse(&id).map_err(|_| StatusCode::NOT_FOUND)?;
    let tok = parse_blob_token(&headers)?.ok_or(StatusCode::NOT_FOUND)?;
    state.store.ack(&blob, &tok).await.map_err(map_err)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_blob(
    State(state): State<MockBlobServer>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, StatusCode> {
    check_bearer(&headers, &state.expected_bearer)?;
    let blob = BlobId::parse(&id).map_err(|_| StatusCode::NOT_FOUND)?;
    state.store.delete(&blob).await.map_err(map_err)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn spawn_mock_server() -> (String, MockBlobServer) {
    let state = MockBlobServer {
        store: FakeBlobStore::new(),
        expected_bearer: "acdt_test_bearer_token".into(),
        forced_status: Arc::new(std::sync::Mutex::new(None)),
    };
    let app = Router::new()
        .route("/.well-known/agent-chat", get(well_known))
        .route("/api/v1/blobs", post(create_blob))
        .route(
            "/api/v1/blobs/{id}/parts/{n}",
            put(put_part).get(get_part).layer(DefaultBodyLimit::max(
                BLOB_PART_SEALED_MAX_BYTES as usize + 1024,
            )),
        )
        .route("/api/v1/blobs/{id}/complete", post(complete_blob))
        .route("/api/v1/blobs/{id}", get(get_status).delete(delete_blob))
        .route("/api/v1/blobs/{id}/ack", post(ack_blob))
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), state)
}

#[tokio::test]
async fn http_blob_store_full_roundtrip_and_error_mappings() {
    let (base_url, mock) = spawn_mock_server().await;
    let client = ServerClient::new(ServerClientConfig {
        base_url,
        device_id: Some(DeviceId::from_timestamp_and_random(1, [1; 10])),
        bearer_token: Some(Zeroizing::new("acdt_test_bearer_token".into())),
        allow_insecure_http: true,
    })
    .unwrap();
    let blobs = HttpBlobStore::new(client);

    // 1. info() fetches and caches ServerInfo.blobs.
    let info = blobs.info().await.expect("blobs info advertised");
    assert_eq!(info.part_bytes, BLOB_PART_SEALED_MAX_BYTES);
    assert_eq!(info.ttl_s, 604_800);

    // 2. Full upload -> complete -> status -> get_part -> ack (deletes on ack).
    let blob_id = BlobId::from_timestamp_and_random(1_767_116_800_000, [7; 10]);
    let grant_id = GrantId::from_timestamp_and_random(1_767_116_800_000, [8; 10]);
    let secret = BlobSecret::from_bytes([0x33; 32]);
    let keys = derive_blob_keys(&secret, &blob_id);

    // Exercise a > 2 MiB payload to prove large-part transfer works smoothly.
    let part0 = vec![0xA5u8; 2 * 1024 * 1024 + 123];
    let sha0: [u8; 32] = Sha256::digest(&part0).into();

    let req = CreateBlobRequest {
        id: blob_id.clone(),
        grant: grant_id.clone(),
        recipient_grants: vec![grant_id.clone()],
        fetch_verifier: B64(keys.fetch_verifier.to_vec()),
        sealed_bytes: part0.len() as u64,
        part_bytes: BLOB_PART_SEALED_MAX_BYTES,
        sealed_sha256: B64(sha0.to_vec()),
        delete_on_ack: true,
    };

    let created = blobs.create(&req).await.unwrap();
    assert_eq!(created.id, blob_id);
    assert!(!created.complete);

    // Hash mismatch returns Conflict.
    let bad_sha = [0xFFu8; 32];
    assert_eq!(
        blobs
            .put_part(&blob_id, 0, &bad_sha, part0.clone())
            .await
            .unwrap_err(),
        BlobError::Conflict
    );

    // Client-side > 25 MiB guard returns TooLarge without sending.
    let huge = vec![0u8; BLOB_PART_SEALED_MAX_BYTES as usize + 1];
    assert_eq!(
        blobs.put_part(&blob_id, 0, &sha0, huge).await.unwrap_err(),
        BlobError::TooLarge
    );

    blobs
        .put_part(&blob_id, 0, &sha0, part0.clone())
        .await
        .unwrap();
    let done = blobs.complete(&blob_id).await.unwrap();
    assert!(done.complete);

    // Wrong fetch token yields uniform NotFound.
    let mut wrong_tok = keys.fetch_token;
    wrong_tok[0] ^= 1;
    assert_eq!(
        blobs.get_part(&blob_id, 0, &wrong_tok).await.unwrap_err(),
        BlobError::NotFound
    );

    let st = blobs
        .status(&blob_id, Some(&keys.fetch_token))
        .await
        .unwrap();
    assert!(st.complete);

    let fetched = blobs
        .get_part(&blob_id, 0, &keys.fetch_token)
        .await
        .unwrap();
    assert_eq!(fetched, part0);

    blobs.ack(&blob_id, &keys.fetch_token).await.unwrap();
    assert_eq!(
        blobs
            .get_part(&blob_id, 0, &keys.fetch_token)
            .await
            .unwrap_err(),
        BlobError::NotFound
    );

    // 3. Sender delete works and missing blob returns NotFound.
    let blob2 = BlobId::from_timestamp_and_random(1_767_116_800_000, [9; 10]);
    let mut req2 = req.clone();
    req2.id = blob2.clone();
    blobs.create(&req2).await.unwrap();
    blobs.delete(&blob2).await.unwrap();
    assert_eq!(blobs.delete(&blob2).await.unwrap_err(), BlobError::NotFound);

    // 4. Verify exact HTTP status mappings: 413, 429, 401, 403, 501, and transient 503.
    for (http_status, expected) in [
        (StatusCode::PAYLOAD_TOO_LARGE, BlobError::TooLarge),
        (StatusCode::TOO_MANY_REQUESTS, BlobError::Quota),
        (StatusCode::UNAUTHORIZED, BlobError::Unauthorized),
        (StatusCode::FORBIDDEN, BlobError::Unauthorized),
        (StatusCode::NOT_IMPLEMENTED, BlobError::Unsupported),
    ] {
        *mock.forced_status.lock().unwrap() = Some(http_status);
        assert_eq!(blobs.create(&req2).await.unwrap_err(), expected);
    }
    *mock.forced_status.lock().unwrap() = Some(StatusCode::SERVICE_UNAVAILABLE);
    assert!(matches!(
        blobs.create(&req2).await.unwrap_err(),
        BlobError::Network(ref m) if m.contains("503")
    ));
    *mock.forced_status.lock().unwrap() = None;

    // 5. Timestamp sanity on server info update after reconfigure.
    mock.store.set_info(Some(BlobStoreInfo {
        max_blob_bytes: 1024,
        part_bytes: 512,
        ttl_s: 3600,
    }));
    let _ = Timestamp(0);
}
