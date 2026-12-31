//! HTTP blind encrypted blob store client (`BlobStore` over the pinned `ServerClient` origin,
//! ICR ATTACH-001).
//!
//! Supports up to 25 MiB (`BLOB_PART_SEALED_MAX_BYTES = 26_214_400`) encrypted parts with a
//! dedicated 300-second per-part transfer timeout (supporting slow uplinks, Opus P1-7), strict
//! response-size bounds, and coarse status code mapping (`401/403 -> Unauthorized`,
//! `404/410 -> NotFound`, `409 -> Conflict`, `413 -> TooLarge`, `429 -> Quota`,
//! `501 -> Unsupported`, `503 -> Network` transient retry).

use std::time::Duration;

use agentchat_crypto::BLOB_PART_SEALED_MAX_BYTES;
use agentchat_ports::{BlobError, BlobStore, Directory as _};
use agentchat_protocol::{B64, BlobId};
use agentchat_server_contract::{BlobStatus, BlobStoreInfo, CreateBlobRequest};
use async_trait::async_trait;
use reqwest::{Method, StatusCode};

use crate::{
    DEFAULT_REQUEST_TIMEOUT, DirectoryError, MAX_REST_JSON_BYTES, ServerClient, read_bounded_bytes,
    read_bounded_error_text, read_bounded_json, truncate,
};

/// HTTP header carrying the lowercase hex SHA-256 of a single uploaded encrypted blob part.
pub const HEADER_PART_SHA256: &str = "x-agentchat-part-sha256";

/// HTTP header carrying the unpadded base64url `fetch_token` derived via HKDF-SHA256.
pub const HEADER_BLOB_TOKEN: &str = "x-agentchat-blob-token";

/// Per-part transfer timeout for uploading or downloading up to 25 MiB encrypted parts (`T-163`,
/// raised to 5 minutes for slow uplinks — Opus P1-7).
pub const BLOB_PART_TRANSFER_TIMEOUT: Duration = Duration::from_secs(300);

const HEX: &[u8; 16] = b"0123456789abcdef";

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn encode_blob_token(token: &[u8; 32]) -> String {
    B64(token.to_vec()).encode()
}

fn map_dir_err(err: DirectoryError) -> BlobError {
    match err {
        DirectoryError::Unauthorized | DirectoryError::Forbidden(_) => BlobError::Unauthorized,
        DirectoryError::NotFound(_) => BlobError::NotFound,
        DirectoryError::Validation(msg) => BlobError::Network(msg),
        DirectoryError::Network(msg) => BlobError::Network(msg),
        DirectoryError::NotImplemented(_) => BlobError::Unsupported,
    }
}

fn map_blob_status(status: StatusCode, body: String) -> BlobError {
    let body = truncate(body);
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => BlobError::Unauthorized,
        StatusCode::NOT_FOUND | StatusCode::GONE => BlobError::NotFound,
        StatusCode::CONFLICT => BlobError::Conflict,
        StatusCode::PAYLOAD_TOO_LARGE => BlobError::TooLarge,
        StatusCode::TOO_MANY_REQUESTS => BlobError::Quota,
        StatusCode::NOT_IMPLEMENTED => BlobError::Unsupported,
        StatusCode::SERVICE_UNAVAILABLE => {
            BlobError::Network(format!("HTTP 503 Service Unavailable: {body}"))
        }
        other => BlobError::Network(format!("HTTP {other}: {body}")),
    }
}

/// Dedicated [`BlobStore`] wrapper around a pinned [`ServerClient`].
#[derive(Clone, Debug)]
pub struct HttpBlobStore {
    client: ServerClient,
}

impl HttpBlobStore {
    #[must_use]
    pub fn new(client: ServerClient) -> Self {
        Self { client }
    }

    #[must_use]
    pub fn client(&self) -> &ServerClient {
        &self.client
    }
}

#[async_trait]
impl BlobStore for HttpBlobStore {
    async fn info(&self) -> Option<BlobStoreInfo> {
        BlobStore::info(&self.client).await
    }

    async fn create(&self, req: &CreateBlobRequest) -> Result<BlobStatus, BlobError> {
        BlobStore::create(&self.client, req).await
    }

    async fn put_part(
        &self,
        blob: &BlobId,
        n: u32,
        sha256: &[u8; 32],
        bytes: Vec<u8>,
    ) -> Result<(), BlobError> {
        BlobStore::put_part(&self.client, blob, n, sha256, bytes).await
    }

    async fn complete(&self, blob: &BlobId) -> Result<BlobStatus, BlobError> {
        BlobStore::complete(&self.client, blob).await
    }

    async fn status(
        &self,
        blob: &BlobId,
        token: Option<&[u8; 32]>,
    ) -> Result<BlobStatus, BlobError> {
        BlobStore::status(&self.client, blob, token).await
    }

    async fn get_part(
        &self,
        blob: &BlobId,
        n: u32,
        token: &[u8; 32],
    ) -> Result<Vec<u8>, BlobError> {
        BlobStore::get_part(&self.client, blob, n, token).await
    }

    async fn ack(&self, blob: &BlobId, token: &[u8; 32]) -> Result<(), BlobError> {
        BlobStore::ack(&self.client, blob, token).await
    }

    async fn delete(&self, blob: &BlobId) -> Result<(), BlobError> {
        BlobStore::delete(&self.client, blob).await
    }
}

#[async_trait]
impl BlobStore for ServerClient {
    async fn info(&self) -> Option<BlobStoreInfo> {
        if let Some(cached) = self
            .inner
            .core
            .blobs_info
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return cached;
        }
        self.server_info().await.ok().and_then(|info| info.blobs)
    }

    async fn create(&self, req: &CreateBlobRequest) -> Result<BlobStatus, BlobError> {
        let core = &self.inner.core;
        let url = core
            .endpoint(&["api", "v1", "blobs"])
            .map_err(map_dir_err)?;
        let token = core.token().map_err(map_dir_err)?;
        let resp = core
            .http_client()
            .request(Method::POST, url)
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .bearer_auth(token.as_str())
            .json(req)
            .send()
            .await
            .map_err(|e| BlobError::Network(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(map_blob_status(status, read_bounded_error_text(resp).await));
        }
        read_bounded_json(resp, MAX_REST_JSON_BYTES)
            .await
            .map_err(map_dir_err)
    }

    async fn put_part(
        &self,
        blob: &BlobId,
        n: u32,
        sha256: &[u8; 32],
        bytes: Vec<u8>,
    ) -> Result<(), BlobError> {
        if bytes.len() > BLOB_PART_SEALED_MAX_BYTES as usize {
            return Err(BlobError::TooLarge);
        }
        let core = &self.inner.core;
        let part_seg = n.to_string();
        let url = core
            .endpoint(&["api", "v1", "blobs", blob.as_str(), "parts", &part_seg])
            .map_err(map_dir_err)?;
        let token = core.token().map_err(map_dir_err)?;
        let sha_hex = encode_hex(sha256);
        let resp = core
            .http_client()
            .request(Method::PUT, url)
            .timeout(BLOB_PART_TRANSFER_TIMEOUT)
            .bearer_auth(token.as_str())
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .header(HEADER_PART_SHA256, sha_hex)
            .body(bytes)
            .send()
            .await
            .map_err(|e| BlobError::Network(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(map_blob_status(status, read_bounded_error_text(resp).await));
        }
        Ok(())
    }

    async fn complete(&self, blob: &BlobId) -> Result<BlobStatus, BlobError> {
        let core = &self.inner.core;
        let url = core
            .endpoint(&["api", "v1", "blobs", blob.as_str(), "complete"])
            .map_err(map_dir_err)?;
        let token = core.token().map_err(map_dir_err)?;
        let resp = core
            .http_client()
            .request(Method::POST, url)
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .bearer_auth(token.as_str())
            .send()
            .await
            .map_err(|e| BlobError::Network(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(map_blob_status(status, read_bounded_error_text(resp).await));
        }
        read_bounded_json(resp, MAX_REST_JSON_BYTES)
            .await
            .map_err(map_dir_err)
    }

    async fn status(
        &self,
        blob: &BlobId,
        token: Option<&[u8; 32]>,
    ) -> Result<BlobStatus, BlobError> {
        let core = &self.inner.core;
        let url = core
            .endpoint(&["api", "v1", "blobs", blob.as_str()])
            .map_err(map_dir_err)?;
        let bearer = core.token().map_err(map_dir_err)?;
        let mut req = core
            .http_client()
            .request(Method::GET, url)
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .bearer_auth(bearer.as_str());
        if let Some(tok) = token {
            req = req.header(HEADER_BLOB_TOKEN, encode_blob_token(tok));
        }
        let resp = req
            .send()
            .await
            .map_err(|e| BlobError::Network(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(map_blob_status(status, read_bounded_error_text(resp).await));
        }
        read_bounded_json(resp, MAX_REST_JSON_BYTES)
            .await
            .map_err(map_dir_err)
    }

    async fn get_part(
        &self,
        blob: &BlobId,
        n: u32,
        token: &[u8; 32],
    ) -> Result<Vec<u8>, BlobError> {
        let core = &self.inner.core;
        let part_seg = n.to_string();
        let url = core
            .endpoint(&["api", "v1", "blobs", blob.as_str(), "parts", &part_seg])
            .map_err(map_dir_err)?;
        let bearer = core.token().map_err(map_dir_err)?;
        let resp = core
            .http_client()
            .request(Method::GET, url)
            .timeout(BLOB_PART_TRANSFER_TIMEOUT)
            .bearer_auth(bearer.as_str())
            .header(HEADER_BLOB_TOKEN, encode_blob_token(token))
            .send()
            .await
            .map_err(|e| BlobError::Network(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(map_blob_status(status, read_bounded_error_text(resp).await));
        }
        if let Some(len) = resp.content_length()
            && len > u64::from(BLOB_PART_SEALED_MAX_BYTES)
        {
            return Err(BlobError::TooLarge);
        }
        read_bounded_bytes(resp, BLOB_PART_SEALED_MAX_BYTES as usize)
            .await
            .map_err(|err| match err {
                DirectoryError::Network(msg) if msg.contains("exceeds") => BlobError::TooLarge,
                other => map_dir_err(other),
            })
    }

    async fn ack(&self, blob: &BlobId, token: &[u8; 32]) -> Result<(), BlobError> {
        let core = &self.inner.core;
        let url = core
            .endpoint(&["api", "v1", "blobs", blob.as_str(), "ack"])
            .map_err(map_dir_err)?;
        let bearer = core.token().map_err(map_dir_err)?;
        let resp = core
            .http_client()
            .request(Method::POST, url)
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .bearer_auth(bearer.as_str())
            .header(HEADER_BLOB_TOKEN, encode_blob_token(token))
            .send()
            .await
            .map_err(|e| BlobError::Network(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(map_blob_status(status, read_bounded_error_text(resp).await));
        }
        Ok(())
    }

    async fn delete(&self, blob: &BlobId) -> Result<(), BlobError> {
        let core = &self.inner.core;
        let url = core
            .endpoint(&["api", "v1", "blobs", blob.as_str()])
            .map_err(map_dir_err)?;
        let bearer = core.token().map_err(map_dir_err)?;
        let resp = core
            .http_client()
            .request(Method::DELETE, url)
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .bearer_auth(bearer.as_str())
            .send()
            .await
            .map_err(|e| BlobError::Network(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(map_blob_status(status, read_bounded_error_text(resp).await));
        }
        Ok(())
    }
}
