//! Hermetic test doubles for ICR ATTACH-001 (`FakePrivateFs`, `FakeReceivedFiles`,
//! `FakeBlobStore`, and `MemVault`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use agentchat_crypto::{
    BLOB_PART_SEALED_MAX_BYTES, BLOB_TAG_LEN, BlobKeys, BlobLayout, blob_part_count,
    expected_part_plain_len, expected_sealed_len, open_blob_part, verify_blob_fetch_token,
};
use agentchat_platform_api::{PlatformError, PrivateFs, ReceivedFiles};
use agentchat_ports::{AttachmentVault, BlobError, BlobStore, Clock, StagedFile, VaultError};
use agentchat_protocol::{AttachmentId, BlobId, GrantId, Timestamp};
use agentchat_scanner::ViewExt;
use agentchat_server_contract::{BlobStatus, BlobStoreInfo, CreateBlobRequest};
use async_trait::async_trait;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

const DEFAULT_MAX_BLOB_BYTES: u64 = 80 * 1024 * 1024;
const DEFAULT_BLOB_TTL_S: u32 = 604_800;

fn check_lexical_safe(path: &Path) -> Result<(), PlatformError> {
    let raw = path.to_string_lossy();
    if raw.is_empty() || raw.contains('\0') || raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(PlatformError::PermissionDenied(format!(
            "unsafe path: {}",
            path.display()
        )));
    }
    Ok(())
}

/// Test-double [`PrivateFs`] operating on temp directories while rejecting symlinks & UNC paths.
#[derive(Clone, Debug, Default)]
pub struct FakePrivateFs {
    written: Arc<Mutex<Vec<(PathBuf, bool)>>>,
    removed: Arc<Mutex<Vec<PathBuf>>>,
}

impl FakePrivateFs {
    #[must_use]
    pub fn written_files(&self) -> Vec<(PathBuf, bool)> {
        self.written
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    #[must_use]
    pub fn removed_files(&self) -> Vec<PathBuf> {
        self.removed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl PrivateFs for FakePrivateFs {
    fn open_regular_nofollow(&self, path: &Path) -> Result<File, PlatformError> {
        check_lexical_safe(path)?;
        let meta = std::fs::symlink_metadata(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                PlatformError::NotFound(path.display().to_string())
            } else {
                PlatformError::Io(e.to_string())
            }
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(PlatformError::PermissionDenied(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        File::open(path).map_err(|e| PlatformError::Io(e.to_string()))
    }

    fn ensure_private_dir(&self, dir: &Path) -> Result<(), PlatformError> {
        check_lexical_safe(dir)?;
        if let Ok(meta) = std::fs::symlink_metadata(dir)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return Err(PlatformError::PermissionDenied(format!(
                "{} must be a real directory",
                dir.display()
            )));
        }
        std::fs::create_dir_all(dir).map_err(|e| PlatformError::Io(e.to_string()))
    }

    fn write_readonly_quarantine_file(
        &self,
        path: &Path,
        bytes: &[u8],
        mark_untrusted: bool,
    ) -> Result<(), PlatformError> {
        check_lexical_safe(path)?;
        if let Some(parent) = path.parent() {
            self.ensure_private_dir(parent)?;
        }
        let _ = self.remove_file_if_exists(path);
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| PlatformError::Io(e.to_string()))?;
        f.write_all(bytes)
            .map_err(|e| PlatformError::Io(e.to_string()))?;
        let mut perms = f
            .metadata()
            .map_err(|e| PlatformError::Io(e.to_string()))?
            .permissions();
        perms.set_readonly(true);
        f.set_permissions(perms)
            .map_err(|e| PlatformError::Io(e.to_string()))?;
        self.written
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((path.to_path_buf(), mark_untrusted));
        Ok(())
    }

    fn remove_file_if_exists(&self, path: &Path) -> Result<(), PlatformError> {
        check_lexical_safe(path)?;
        match std::fs::remove_file(path) {
            Ok(()) => {
                self.removed
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(path.to_path_buf());
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                if let Ok(meta) = std::fs::symlink_metadata(path) {
                    let mut perms = meta.permissions();
                    #[allow(
                        clippy::permissions_set_readonly_false,
                        reason = "test double removing readonly fixture file"
                    )]
                    perms.set_readonly(false);
                    let _ = std::fs::set_permissions(path, perms);
                }
                match std::fs::remove_file(path) {
                    Ok(()) => {
                        self.removed
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push(path.to_path_buf());
                        Ok(())
                    }
                    Err(e2) if e2.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(e2) => Err(PlatformError::Io(e2.to_string())),
                }
            }
            Err(e) => Err(PlatformError::Io(e.to_string())),
        }
    }
}

/// Recording test double for [`ReceivedFiles`].
#[derive(Clone, Debug, Default)]
pub struct FakeReceivedFiles {
    opened: Arc<Mutex<Vec<PathBuf>>>,
    revealed: Arc<Mutex<Vec<PathBuf>>>,
    marked_untrusted: Arc<Mutex<Vec<PathBuf>>>,
}

impl FakeReceivedFiles {
    #[must_use]
    pub fn opened(&self) -> Vec<PathBuf> {
        self.opened
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    #[must_use]
    pub fn revealed(&self) -> Vec<PathBuf> {
        self.revealed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    #[must_use]
    pub fn marked_untrusted(&self) -> Vec<PathBuf> {
        self.marked_untrusted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

#[async_trait]
impl ReceivedFiles for FakeReceivedFiles {
    async fn open_viewer(&self, path: &Path) -> Result<(), PlatformError> {
        check_lexical_safe(path)?;
        self.opened
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(path.to_path_buf());
        Ok(())
    }

    async fn reveal_in_folder(&self, path: &Path) -> Result<(), PlatformError> {
        check_lexical_safe(path)?;
        self.revealed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(path.to_path_buf());
        Ok(())
    }

    fn apply_untrusted_marker(&self, path: &Path) -> Result<(), PlatformError> {
        check_lexical_safe(path)?;
        self.marked_untrusted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(path.to_path_buf());
        Ok(())
    }
}

// --- FakeBlobStore ---

#[derive(Clone, Debug)]
struct StoredBlob {
    id: BlobId,
    grant: GrantId,
    recipient_grants: Vec<GrantId>,
    fetch_verifier: [u8; 32],
    sealed_bytes: u64,
    part_bytes: u32,
    parts_expected: u32,
    sealed_sha256: [u8; 32],
    delete_on_ack: bool,
    parts: BTreeMap<u32, ([u8; 32], Vec<u8>)>,
    complete: bool,
    fetched: bool,
    expires_at: Timestamp,
    remaining_acks: usize,
}

impl StoredBlob {
    fn status(&self) -> BlobStatus {
        BlobStatus {
            id: self.id.clone(),
            sealed_bytes: self.sealed_bytes,
            part_bytes: self.part_bytes,
            parts: self.parts_expected,
            uploaded_parts: self.parts.keys().copied().collect(),
            complete: self.complete,
            expires_at: self.expires_at,
            fetched: self.fetched,
        }
    }
}

#[derive(Debug)]
struct FakeBlobState {
    info: Option<BlobStoreInfo>,
    quota_bytes: Option<u64>,
    now: Timestamp,
    blobs: BTreeMap<BlobId, StoredBlob>,
    revoked_grants: BTreeSet<GrantId>,
    ack_calls: usize,
}

impl Default for FakeBlobState {
    fn default() -> Self {
        Self {
            info: Some(BlobStoreInfo {
                max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
                part_bytes: BLOB_PART_SEALED_MAX_BYTES,
                ttl_s: DEFAULT_BLOB_TTL_S,
            }),
            quota_bytes: None,
            now: Timestamp(1_767_116_800_000),
            blobs: BTreeMap::new(),
            revoked_grants: BTreeSet::new(),
            ack_calls: 0,
        }
    }
}

/// Faithful in-memory [`BlobStore`] test double enforcing constant-time fetch verifier checks,
/// idempotent create/put, hash verification, quotas, delete-on-ack, expiry, and uniform `NotFound`.
#[derive(Clone)]
pub struct FakeBlobStore {
    inner: Arc<Mutex<FakeBlobState>>,
    clock: Option<Arc<dyn Clock>>,
}

impl core::fmt::Debug for FakeBlobStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let count = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .blobs
            .len();
        f.debug_struct("FakeBlobStore")
            .field("blob_count", &count)
            .finish_non_exhaustive()
    }
}

impl Default for FakeBlobStore {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeBlobStore {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(FakeBlobState::default())),
            clock: None,
        }
    }

    #[must_use]
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(FakeBlobState::default())),
            clock: Some(clock),
        }
    }

    fn current_time(&self, state: &FakeBlobState) -> Timestamp {
        self.clock.as_ref().map_or(state.now, |c| c.now())
    }

    pub fn set_info(&self, info: Option<BlobStoreInfo>) {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).info = info;
    }

    pub fn set_quota_bytes(&self, quota_bytes: Option<u64>) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .quota_bytes = quota_bytes;
    }

    pub fn set_now(&self, now: Timestamp) {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).now = now;
    }

    pub fn revoke_grant(&self, grant: GrantId) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .revoked_grants
            .insert(grant);
    }

    #[must_use]
    pub fn contains_blob(&self, id: &BlobId) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .blobs
            .contains_key(id)
    }

    #[must_use]
    pub fn blob_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .blobs
            .len()
    }

    #[must_use]
    pub fn ack_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ack_calls
    }
}

#[async_trait]
impl BlobStore for FakeBlobStore {
    async fn info(&self) -> Option<BlobStoreInfo> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .info
            .clone()
    }

    async fn create(&self, req: &CreateBlobRequest) -> Result<BlobStatus, BlobError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(info) = guard.info.clone() else {
            return Err(BlobError::Unsupported);
        };
        if req.sealed_bytes == 0
            || req.sealed_bytes > info.max_blob_bytes
            || req.part_bytes == 0
            || req.part_bytes > info.part_bytes
        {
            return Err(BlobError::TooLarge);
        }
        let verifier: [u8; 32] = req
            .fetch_verifier
            .as_bytes()
            .try_into()
            .map_err(|_| BlobError::Conflict)?;
        let sealed_sha256: [u8; 32] = req
            .sealed_sha256
            .as_bytes()
            .try_into()
            .map_err(|_| BlobError::Conflict)?;

        if let Some(existing) = guard.blobs.get(&req.id) {
            let same = existing.grant == req.grant
                && existing.recipient_grants == req.recipient_grants
                && existing.fetch_verifier == verifier
                && existing.sealed_bytes == req.sealed_bytes
                && existing.part_bytes == req.part_bytes
                && existing.sealed_sha256 == sealed_sha256
                && existing.delete_on_ack == req.delete_on_ack;
            return if same {
                Ok(existing.status())
            } else {
                Err(BlobError::Conflict)
            };
        }

        if let Some(quota) = guard.quota_bytes {
            let used: u64 = guard.blobs.values().map(|b| b.sealed_bytes).sum();
            if used.saturating_add(req.sealed_bytes) > quota {
                return Err(BlobError::Quota);
            }
        }

        let parts_u64 = req.sealed_bytes.div_ceil(u64::from(req.part_bytes));
        let parts_expected = u32::try_from(parts_u64).map_err(|_| BlobError::TooLarge)?;
        let now = self.current_time(&guard);
        let expires_at = now.saturating_add_secs(u64::from(info.ttl_s));
        let remaining_acks = req.recipient_grants.len().max(1);
        let stored = StoredBlob {
            id: req.id.clone(),
            grant: req.grant.clone(),
            recipient_grants: req.recipient_grants.clone(),
            fetch_verifier: verifier,
            sealed_bytes: req.sealed_bytes,
            part_bytes: req.part_bytes,
            parts_expected,
            sealed_sha256,
            delete_on_ack: req.delete_on_ack,
            parts: BTreeMap::new(),
            complete: false,
            fetched: false,
            expires_at,
            remaining_acks,
        };
        let status = stored.status();
        guard.blobs.insert(req.id.clone(), stored);
        Ok(status)
    }

    async fn put_part(
        &self,
        blob: &BlobId,
        n: u32,
        sha256: &[u8; 32],
        bytes: Vec<u8>,
    ) -> Result<(), BlobError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(info) = guard.info.clone() else {
            return Err(BlobError::Unsupported);
        };
        if bytes.len() > info.part_bytes as usize {
            return Err(BlobError::TooLarge);
        }
        let Some(entry) = guard.blobs.get_mut(blob) else {
            return Err(BlobError::NotFound);
        };
        if entry.complete || n >= entry.parts_expected {
            return Err(BlobError::Conflict);
        }
        if bytes.len() > entry.part_bytes as usize {
            return Err(BlobError::TooLarge);
        }
        let actual: [u8; 32] = Sha256::digest(&bytes).into();
        if &actual != sha256 {
            return Err(BlobError::Conflict);
        }
        if let Some((prev_hash, _)) = entry.parts.get(&n) {
            return if prev_hash == sha256 {
                Ok(())
            } else {
                Err(BlobError::Conflict)
            };
        }
        entry.parts.insert(n, (*sha256, bytes));
        Ok(())
    }

    async fn complete(&self, blob: &BlobId) -> Result<BlobStatus, BlobError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.info.is_none() {
            return Err(BlobError::Unsupported);
        }
        let Some(entry) = guard.blobs.get_mut(blob) else {
            return Err(BlobError::NotFound);
        };
        if entry.complete {
            return Ok(entry.status());
        }
        if entry.parts.len() != entry.parts_expected as usize {
            return Err(BlobError::Conflict);
        }
        let mut hasher = Sha256::new();
        let mut total_bytes: u64 = 0;
        for idx in 0..entry.parts_expected {
            let Some((_, data)) = entry.parts.get(&idx) else {
                return Err(BlobError::Conflict);
            };
            total_bytes = total_bytes.saturating_add(data.len() as u64);
            hasher.update(data);
        }
        let digest: [u8; 32] = hasher.finalize().into();
        if total_bytes != entry.sealed_bytes || digest != entry.sealed_sha256 {
            return Err(BlobError::Conflict);
        }
        entry.complete = true;
        Ok(entry.status())
    }

    async fn status(
        &self,
        blob: &BlobId,
        token: Option<&[u8; 32]>,
    ) -> Result<BlobStatus, BlobError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.info.is_none() {
            return Err(BlobError::Unsupported);
        }
        let now = self.current_time(&guard);
        let Some(entry) = guard.blobs.get(blob) else {
            return Err(BlobError::NotFound);
        };
        if entry.expires_at <= now || guard.revoked_grants.contains(&entry.grant) {
            return Err(BlobError::NotFound);
        }
        if let Some(tok) = token
            && !verify_blob_fetch_token(&entry.fetch_verifier, tok)
        {
            return Err(BlobError::NotFound);
        }
        Ok(entry.status())
    }

    async fn get_part(
        &self,
        blob: &BlobId,
        n: u32,
        token: &[u8; 32],
    ) -> Result<Vec<u8>, BlobError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.info.is_none() {
            return Err(BlobError::Unsupported);
        }
        let now = self.current_time(&guard);
        let revoked = guard.revoked_grants.clone();
        let Some(entry) = guard.blobs.get_mut(blob) else {
            return Err(BlobError::NotFound);
        };
        if !entry.complete
            || entry.expires_at <= now
            || revoked.contains(&entry.grant)
            || !verify_blob_fetch_token(&entry.fetch_verifier, token)
        {
            return Err(BlobError::NotFound);
        }
        let Some((_, data)) = entry.parts.get(&n) else {
            return Err(BlobError::NotFound);
        };
        entry.fetched = true;
        Ok(data.clone())
    }

    async fn ack(&self, blob: &BlobId, token: &[u8; 32]) -> Result<(), BlobError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.info.is_none() {
            return Err(BlobError::Unsupported);
        }
        let now = self.current_time(&guard);
        let revoked = guard.revoked_grants.clone();
        let should_delete = {
            let Some(entry) = guard.blobs.get_mut(blob) else {
                return Err(BlobError::NotFound);
            };
            if !entry.complete
                || entry.expires_at <= now
                || revoked.contains(&entry.grant)
                || !verify_blob_fetch_token(&entry.fetch_verifier, token)
            {
                return Err(BlobError::NotFound);
            }
            entry.remaining_acks = entry.remaining_acks.saturating_sub(1);
            entry.delete_on_ack && entry.remaining_acks == 0
        };
        guard.ack_calls = guard.ack_calls.saturating_add(1);
        if should_delete {
            guard.blobs.remove(blob);
        }
        Ok(())
    }

    async fn delete(&self, blob: &BlobId) -> Result<(), BlobError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.info.is_none() {
            return Err(BlobError::Unsupported);
        }
        if guard.blobs.remove(blob).is_some() {
            Ok(())
        } else {
            Err(BlobError::NotFound)
        }
    }
}

// --- MemVault ---

#[derive(Debug)]
struct MemVaultEntry {
    bytes: Vec<u8>,
    created_at: Timestamp,
}

#[derive(Debug)]
struct MemVaultState {
    virtual_root: PathBuf,
    now: Timestamp,
    seeded_sources: BTreeMap<PathBuf, Vec<u8>>,
    outbound: BTreeMap<(BlobId, u32), MemVaultEntry>,
    received: BTreeMap<AttachmentId, MemVaultEntry>,
    views: BTreeMap<PathBuf, MemVaultEntry>,
    exported: BTreeMap<PathBuf, Vec<u8>>,
}

impl Default for MemVaultState {
    fn default() -> Self {
        Self {
            virtual_root: PathBuf::from("/mem-vault"),
            now: Timestamp(1_767_116_800_000),
            seeded_sources: BTreeMap::new(),
            outbound: BTreeMap::new(),
            received: BTreeMap::new(),
            views: BTreeMap::new(),
            exported: BTreeMap::new(),
        }
    }
}

/// Pure in-memory [`AttachmentVault`] for hermetic engine and unit tests.
#[derive(Clone, Debug, Default)]
pub struct MemVault {
    inner: Arc<Mutex<MemVaultState>>,
}

impl MemVault {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_now(&self, now: Timestamp) {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).now = now;
    }

    pub fn seed_source(&self, path: impl Into<PathBuf>, bytes: Vec<u8>) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .seeded_sources
            .insert(path.into(), bytes);
    }

    #[must_use]
    pub fn exported_bytes(&self, dest: &Path) -> Option<Vec<u8>> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .exported
            .get(dest)
            .cloned()
    }

    #[must_use]
    pub fn view_bytes(&self, path: &Path) -> Option<Vec<u8>> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .views
            .get(path)
            .map(|e| e.bytes.clone())
    }

    fn decrypt_part_from_slice(
        sealed: &[u8],
        keys: &BlobKeys,
        layout: &BlobLayout,
        part_index: u32,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let plain_len = expected_part_plain_len(layout, part_index)
            .ok_or_else(|| VaultError::Integrity("part index out of bounds".into()))?;
        let ct_len = plain_len
            .checked_add(BLOB_TAG_LEN)
            .ok_or_else(|| VaultError::Integrity("part len overflow".into()))?;
        let stride = usize::try_from(layout.part_size)
            .map_err(|_| VaultError::Integrity("part_size overflow".into()))?
            .checked_add(BLOB_TAG_LEN)
            .ok_or_else(|| VaultError::Integrity("stride overflow".into()))?;
        let start = usize::try_from(part_index)
            .map_err(|_| VaultError::Integrity("part index overflow".into()))?
            .checked_mul(stride)
            .ok_or_else(|| VaultError::Integrity("offset overflow".into()))?;
        let end = start
            .checked_add(ct_len)
            .ok_or_else(|| VaultError::Integrity("end overflow".into()))?;
        let ct = sealed
            .get(start..end)
            .ok_or_else(|| VaultError::Integrity("sealed blob truncated".into()))?;
        open_blob_part(keys, layout, part_index, ct)
            .map(Zeroizing::new)
            .map_err(|_| VaultError::Integrity("AEAD open failed".into()))
    }

    fn decrypt_all_from_slice(
        sealed: &[u8],
        keys: &BlobKeys,
        layout: &BlobLayout,
        plain_size: u64,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        if plain_size == 0 || plain_size > layout.padded_size {
            return Err(VaultError::Integrity("invalid plain_size".into()));
        }
        let expected = expected_sealed_len(layout)
            .ok_or_else(|| VaultError::Integrity("invalid layout".into()))?;
        if sealed.len() as u64 != expected {
            return Err(VaultError::Integrity("sealed len mismatch".into()));
        }
        let want = usize::try_from(plain_size)
            .map_err(|_| VaultError::Integrity("plain_size overflow".into()))?;
        let mut out = Zeroizing::new(Vec::with_capacity(want));
        for idx in 0..blob_part_count(layout) {
            let chunk = Self::decrypt_part_from_slice(sealed, keys, layout, idx)?;
            let rem = want.saturating_sub(out.len());
            if rem == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..rem.min(chunk.len())]);
        }
        if out.len() != want {
            return Err(VaultError::Integrity("decrypted len mismatch".into()));
        }
        Ok(out)
    }

    fn decrypt_window_from_slice(
        sealed: &[u8],
        keys: &BlobKeys,
        layout: &BlobLayout,
        start: u64,
        end: u64,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        if start >= end {
            return Ok(Zeroizing::new(Vec::new()));
        }
        let part_size = u64::from(layout.part_size);
        let first = u32::try_from(start / part_size)
            .map_err(|_| VaultError::Integrity("part overflow".into()))?;
        let last = u32::try_from((end - 1) / part_size)
            .map_err(|_| VaultError::Integrity("part overflow".into()))?;
        let mut out = Zeroizing::new(Vec::new());
        for idx in first..=last {
            let part = Self::decrypt_part_from_slice(sealed, keys, layout, idx)?;
            let base = u64::from(idx).saturating_mul(part_size);
            let s = usize::try_from(start.saturating_sub(base)).unwrap_or(0);
            let e = usize::try_from(end.saturating_sub(base))
                .unwrap_or(part.len())
                .min(part.len());
            if s < e {
                out.extend_from_slice(&part[s..e]);
            }
        }
        Ok(out)
    }
}

#[async_trait]
impl AttachmentVault for MemVault {
    async fn stage_source(
        &self,
        resolved: &Path,
        max_bytes: u64,
    ) -> Result<StagedFile, VaultError> {
        let raw = resolved.to_string_lossy();
        if raw.is_empty()
            || raw.contains('\0')
            || raw.starts_with(r"\\")
            || raw.starts_with("//")
            || raw.starts_with('~')
            || raw.starts_with('$')
            || raw.starts_with('%')
        {
            return Err(VaultError::InvalidPath(resolved.display().to_string()));
        }
        let bytes = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.seeded_sources.get(resolved).cloned()
        };
        let data = match bytes {
            Some(b) => b,
            None => std::fs::read(resolved).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    VaultError::NotFound(resolved.display().to_string())
                } else {
                    VaultError::Io(e.to_string())
                }
            })?,
        };
        if data.is_empty() {
            return Err(VaultError::EmptyFile);
        }
        if data.len() as u64 > max_bytes {
            return Err(VaultError::TooLarge { max_bytes });
        }
        let sha256: [u8; 32] = Sha256::digest(&data).into();
        Ok(StagedFile::in_memory(resolved.to_path_buf(), sha256, data))
    }

    async fn save_outbound_part(
        &self,
        blob: &BlobId,
        part: u32,
        sealed: &[u8],
    ) -> Result<(), VaultError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = guard.now;
        guard.outbound.insert(
            (blob.clone(), part),
            MemVaultEntry {
                bytes: sealed.to_vec(),
                created_at: now,
            },
        );
        Ok(())
    }

    async fn load_outbound_part(&self, blob: &BlobId, part: u32) -> Result<Vec<u8>, VaultError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .outbound
            .get(&(blob.clone(), part))
            .map(|e| e.bytes.clone())
            .ok_or_else(|| VaultError::NotFound(format!("{blob}:{part}")))
    }

    async fn delete_outbound_parts(&self, blob: &BlobId) -> Result<(), VaultError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.outbound.retain(|(b, _), _| b != blob);
        Ok(())
    }

    async fn store_received_sealed(
        &self,
        id: &AttachmentId,
        sealed_parts: &[Vec<u8>],
    ) -> Result<(), VaultError> {
        let total: usize = sealed_parts.iter().map(Vec::len).sum();
        if sealed_parts.is_empty() || total == 0 {
            return Err(VaultError::Integrity("empty sealed parts".into()));
        }
        let mut combined = Vec::with_capacity(total);
        for p in sealed_parts {
            combined.extend_from_slice(p);
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = guard.now;
        guard.received.insert(
            id.clone(),
            MemVaultEntry {
                bytes: combined,
                created_at: now,
            },
        );
        Ok(())
    }

    async fn copy_received_sealed(
        &self,
        from: &AttachmentId,
        to: &AttachmentId,
    ) -> Result<(), VaultError> {
        if from == to {
            return Ok(());
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let bytes = guard
            .received
            .get(from)
            .map(|e| e.bytes.clone())
            .ok_or_else(|| VaultError::NotFound(from.to_string()))?;
        let now = guard.now;
        guard.received.insert(
            to.clone(),
            MemVaultEntry {
                bytes,
                created_at: now,
            },
        );
        Ok(())
    }

    async fn read_received_plaintext(
        &self,
        id: &AttachmentId,
        keys: &BlobKeys,
        layout: &BlobLayout,
        plain_size: u64,
    ) -> Result<Vec<u8>, VaultError> {
        let sealed = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .received
                .get(id)
                .map(|e| e.bytes.clone())
                .ok_or_else(|| VaultError::NotFound(id.to_string()))?
        };
        if plain_size == 0 || plain_size > layout.padded_size {
            return Err(VaultError::Integrity("invalid plain_size".into()));
        }
        let expected = expected_sealed_len(layout)
            .ok_or_else(|| VaultError::Integrity("invalid layout".into()))?;
        if sealed.len() as u64 != expected {
            return Err(VaultError::Integrity("sealed len mismatch".into()));
        }
        Self::decrypt_window_from_slice(&sealed, keys, layout, 0, plain_size).map(|z| z.to_vec())
    }

    async fn read_text_page(
        &self,
        id: &AttachmentId,
        keys: &BlobKeys,
        layout: &BlobLayout,
        plain_size: u64,
        offset: u64,
        max_bytes: u32,
    ) -> Result<(String, Option<u64>, bool), VaultError> {
        let sealed = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .received
                .get(id)
                .map(|e| e.bytes.clone())
                .ok_or_else(|| VaultError::NotFound(id.to_string()))?
        };
        if plain_size == 0 || plain_size > layout.padded_size {
            return Err(VaultError::Integrity("invalid plain_size".into()));
        }
        let expected = expected_sealed_len(layout)
            .ok_or_else(|| VaultError::Integrity("invalid layout".into()))?;
        if sealed.len() as u64 != expected {
            return Err(VaultError::Integrity("sealed len mismatch".into()));
        }
        if offset >= plain_size {
            return Ok((String::new(), None, true));
        }
        if max_bytes == 0 {
            return Ok((String::new(), Some(offset), false));
        }
        let end = offset.saturating_add(u64::from(max_bytes)).min(plain_size);
        let window = Self::decrypt_window_from_slice(&sealed, keys, layout, offset, end)?;
        let (page, consumed) = match std::str::from_utf8(&window) {
            Ok(s) => (s.to_string(), window.len()),
            Err(err) if err.error_len().is_none() && end < plain_size => {
                if err.valid_up_to() > 0 {
                    let s = std::str::from_utf8(&window[..err.valid_up_to()])
                        .map_err(|_| VaultError::InvalidUtf8)?;
                    (s.to_string(), err.valid_up_to())
                } else {
                    let ext_end = offset.saturating_add(4).min(plain_size);
                    let ext =
                        Self::decrypt_window_from_slice(&sealed, keys, layout, offset, ext_end)?;
                    let ch = match std::str::from_utf8(&ext) {
                        Ok(s) => s.chars().next(),
                        Err(e2) if e2.valid_up_to() > 0 => {
                            std::str::from_utf8(&ext[..e2.valid_up_to()])
                                .ok()
                                .and_then(|s| s.chars().next())
                        }
                        Err(_) => None,
                    }
                    .ok_or(VaultError::InvalidUtf8)?;
                    let mut s = String::new();
                    s.push(ch);
                    let len = s.len();
                    (s, len)
                }
            }
            Err(_) => return Err(VaultError::InvalidUtf8),
        };
        let next_pos = offset.saturating_add(consumed as u64);
        let eof = next_pos >= plain_size;
        let next_offset = if eof { None } else { Some(next_pos) };
        Ok((page, next_offset, eof))
    }

    async fn materialize_view(
        &self,
        endpoint_hash: &str,
        id: &AttachmentId,
        ordinal: u8,
        ext: ViewExt,
        keys: &BlobKeys,
        layout: &BlobLayout,
        plain_size: u64,
    ) -> Result<PathBuf, VaultError> {
        if endpoint_hash.len() != 16
            || !endpoint_hash
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(VaultError::InvalidPath(endpoint_hash.to_string()));
        }
        if ordinal > 99 {
            return Err(VaultError::InvalidPath("ordinal > 99".into()));
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let sealed = guard
            .received
            .get(id)
            .map(|e| e.bytes.clone())
            .ok_or_else(|| VaultError::NotFound(id.to_string()))?;
        let plain = Self::decrypt_all_from_slice(&sealed, keys, layout, plain_size)?;
        let view_path = guard
            .virtual_root
            .join("attachments")
            .join("view")
            .join(endpoint_hash)
            .join(id.as_str())
            .join(format!("{ordinal:02}.{}", ext.as_str()));
        let now = guard.now;
        guard.views.insert(
            view_path.clone(),
            MemVaultEntry {
                bytes: plain.to_vec(),
                created_at: now,
            },
        );
        Ok(view_path)
    }

    async fn export_file(
        &self,
        id: &AttachmentId,
        keys: &BlobKeys,
        layout: &BlobLayout,
        plain_size: u64,
        dest: &Path,
        force: bool,
    ) -> Result<(), VaultError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !force && guard.exported.contains_key(dest) {
            return Err(VaultError::AlreadyExists(dest.display().to_string()));
        }
        let sealed = guard
            .received
            .get(id)
            .map(|e| e.bytes.clone())
            .ok_or_else(|| VaultError::NotFound(id.to_string()))?;
        let plain = Self::decrypt_all_from_slice(&sealed, keys, layout, plain_size)?;
        guard.exported.insert(dest.to_path_buf(), plain.to_vec());
        Ok(())
    }

    async fn remove_local(&self, id: &AttachmentId) -> Result<(), VaultError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.received.remove(id);
        let needle = format!("/{}/", id.as_str());
        guard
            .views
            .retain(|path, _| !path.to_string_lossy().contains(&needle));
        Ok(())
    }

    async fn remove_endpoint_views(&self, endpoint_hash: &str) -> Result<(), VaultError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let prefix = guard
            .virtual_root
            .join("attachments")
            .join("view")
            .join(endpoint_hash);
        guard.views.retain(|path, _| !path.starts_with(&prefix));
        Ok(())
    }

    async fn purge_staging_and_views(&self) -> Result<(), VaultError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.views.clear();
        Ok(())
    }

    async fn prune(
        &self,
        now: Timestamp,
        retention_s: u64,
        view_ttl_s: u64,
    ) -> Result<u64, VaultError> {
        let blob_cutoff = now
            .as_millis()
            .saturating_sub(retention_s.saturating_mul(1_000));
        let view_cutoff = now
            .as_millis()
            .saturating_sub(view_ttl_s.saturating_mul(1_000));
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut reclaimed = 0u64;
        guard.received.retain(|_, e| {
            if e.created_at.as_millis() <= blob_cutoff {
                reclaimed = reclaimed.saturating_add(e.bytes.len() as u64);
                false
            } else {
                true
            }
        });
        guard.outbound.retain(|_, e| {
            if e.created_at.as_millis() <= blob_cutoff {
                reclaimed = reclaimed.saturating_add(e.bytes.len() as u64);
                false
            } else {
                true
            }
        });
        guard.views.retain(|_, e| {
            if e.created_at.as_millis() <= view_cutoff {
                reclaimed = reclaimed.saturating_add(e.bytes.len() as u64);
                false
            } else {
                true
            }
        });
        Ok(reclaimed)
    }

    async fn usage_bytes(&self) -> Result<u64, VaultError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let total = guard
            .received
            .values()
            .chain(guard.outbound.values())
            .chain(guard.views.values())
            .fold(0u64, |acc, e| acc.saturating_add(e.bytes.len() as u64));
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use agentchat_crypto::{derive_blob_keys, padded_len, seal_blob_part};
    use agentchat_protocol::{B64, BlobSecret};

    use super::*;

    #[tokio::test]
    async fn fake_blob_store_enforces_idempotency_hash_quota_and_multi_recipient_ack() {
        let store = FakeBlobStore::new();
        let blob_id = BlobId::from_timestamp_and_random(1, [1; 10]);
        let g1 = GrantId::from_timestamp_and_random(1, [2; 10]);
        let g2 = GrantId::from_timestamp_and_random(1, [3; 10]);
        let secret = BlobSecret::from_bytes([0x11; 32]);
        let keys = derive_blob_keys(&secret, &blob_id);

        let part = b"ciphertext-part-0".to_vec();
        let sha: [u8; 32] = Sha256::digest(&part).into();
        let req = CreateBlobRequest {
            id: blob_id.clone(),
            grant: g1.clone(),
            recipient_grants: vec![g1.clone(), g2.clone()],
            fetch_verifier: B64(keys.fetch_verifier.to_vec()),
            sealed_bytes: part.len() as u64,
            part_bytes: 1024,
            sealed_sha256: B64(sha.to_vec()),
            delete_on_ack: true,
        };

        // Quota exceeded fails closed.
        store.set_quota_bytes(Some(4));
        assert_eq!(store.create(&req).await.unwrap_err(), BlobError::Quota);
        store.set_quota_bytes(Some(1024));

        // Create is idempotent for identical params and Conflict for divergent params.
        let s1 = store.create(&req).await.unwrap();
        let s2 = store.create(&req).await.unwrap();
        assert_eq!(s1, s2);
        let mut conflicting = req.clone();
        conflicting.sealed_bytes += 1;
        assert_eq!(
            store.create(&conflicting).await.unwrap_err(),
            BlobError::Conflict
        );

        // Wrong part hash -> Conflict; idempotent repeat -> Ok.
        assert_eq!(
            store
                .put_part(&blob_id, 0, &[0u8; 32], part.clone())
                .await
                .unwrap_err(),
            BlobError::Conflict
        );
        store
            .put_part(&blob_id, 0, &sha, part.clone())
            .await
            .unwrap();
        store
            .put_part(&blob_id, 0, &sha, part.clone())
            .await
            .unwrap();
        let done = store.complete(&blob_id).await.unwrap();
        assert!(done.complete);

        // Wrong token -> uniform NotFound.
        assert_eq!(
            store.get_part(&blob_id, 0, &[0x99; 32]).await.unwrap_err(),
            BlobError::NotFound
        );
        assert_eq!(
            store
                .get_part(&blob_id, 0, &keys.fetch_token)
                .await
                .unwrap(),
            part
        );

        // Group 2-recipient ack: first ack keeps blob, second ack deletes immediately!
        store.ack(&blob_id, &keys.fetch_token).await.unwrap();
        assert!(store.contains_blob(&blob_id));
        store.ack(&blob_id, &keys.fetch_token).await.unwrap();
        assert!(!store.contains_blob(&blob_id));
        assert_eq!(
            store
                .get_part(&blob_id, 0, &keys.fetch_token)
                .await
                .unwrap_err(),
            BlobError::NotFound
        );
    }

    #[tokio::test]
    async fn mem_vault_handles_staging_utf8_pagination_views_export_and_prune() {
        let vault = MemVault::new();
        vault.set_now(Timestamp(1_000_000));
        let src_path = Path::new("/virtual/notes.md");
        let text = "Hello 🌍 world — café!";
        vault.seed_source(src_path, text.as_bytes().to_vec());

        let staged = vault.stage_source(src_path, 1024).await.unwrap();
        assert_eq!(staged.size(), text.len() as u64);
        assert_eq!(staged.read_range(0, 5).unwrap(), b"Hello");

        let blob_id = BlobId::from_timestamp_and_random(1, [4; 10]);
        let at_id = AttachmentId::from_timestamp_and_random(1, [5; 10]);
        let secret = BlobSecret::from_bytes([0x22; 32]);
        let keys = derive_blob_keys(&secret, &blob_id);
        let padded_size = padded_len(text.len() as u64);
        let layout = BlobLayout {
            blob: blob_id,
            padded_size,
            part_size: 16,
        };
        let mut padded = text.as_bytes().to_vec();
        padded.resize(padded_size as usize, 0);
        let mut parts = Vec::new();
        let mut off = 0usize;
        for idx in 0..blob_part_count(&layout) {
            let len = expected_part_plain_len(&layout, idx).unwrap();
            parts.push(seal_blob_part(&keys, &layout, idx, &padded[off..off + len]).unwrap());
            off += len;
        }
        vault.store_received_sealed(&at_id, &parts).await.unwrap();

        let mut all = String::new();
        let mut cursor = 0u64;
        loop {
            let (page, next, eof) = vault
                .read_text_page(&at_id, &keys, &layout, text.len() as u64, cursor, 8)
                .await
                .unwrap();
            all.push_str(&page);
            if eof {
                break;
            }
            cursor = next.unwrap();
        }
        assert_eq!(all, text);

        let ep = "0123456789abcdef";
        let view = vault
            .materialize_view(
                ep,
                &at_id,
                0,
                ViewExt::Md,
                &keys,
                &layout,
                text.len() as u64,
            )
            .await
            .unwrap();
        assert_eq!(vault.view_bytes(&view).unwrap(), text.as_bytes());

        let dest = Path::new("/exports/notes.md");
        vault
            .export_file(&at_id, &keys, &layout, text.len() as u64, dest, false)
            .await
            .unwrap();
        assert_eq!(vault.exported_bytes(dest).unwrap(), text.as_bytes());
        assert!(matches!(
            vault
                .export_file(&at_id, &keys, &layout, text.len() as u64, dest, false)
                .await,
            Err(VaultError::AlreadyExists(_))
        ));

        let reclaimed = vault.prune(Timestamp(5_000_000_000), 60, 60).await.unwrap();
        assert!(reclaimed > 0);
        assert_eq!(vault.usage_bytes().await.unwrap(), 0);
    }
}
