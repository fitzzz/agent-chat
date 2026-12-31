//! Local encrypted-at-rest attachment vault (`FsAttachmentVault`, ICR ATTACH-001).
//!
//! Layout under `<data_dir>/attachments/` (zero SQLite schema bump; `SCHEMA_VERSION = 4` intact):
//! - `blobs/<at_ULID>.sealed`: concatenated `XChaCha20-Poly1305` parts (zero plaintext at rest)
//! - `staging/st_<ID>.tmp`: ephemeral `0600` outbound staging snapshots (RAII Drop + boot purge)
//! - `outbound/<bl_ULID>/part_<n>.sealed`: immutable pre-sealed parts for resumable upload
//! - `view/<endpoint_hash_16hex>/<at_ULID>/<02d-ordinal>.<closed_ext>`: lazy `0400` quarantined
//!   plaintext views isolated per endpoint with zero peer-controlled path bytes (`#913`)
//!
//! Zero file mutation (`T-161`) and zero content-byte secret DLP / PDF FlateDecode (`T-162`).
//! Zero OS-specific code: all nofollow opens, `0700`/`0400` permissions, and OS quarantine markers
//! delegate to Ring-1 `PrivateFs` and `ReceivedFiles` (Law L1).

use core::fmt;
use std::fs::OpenOptions;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use agentchat_crypto::{
    BLOB_TAG_LEN, BlobKeys, BlobLayout, blob_part_count, expected_part_plain_len,
    expected_sealed_len, open_blob_part,
};
use agentchat_platform_api::{PlatformError, PrivateFs, ReceivedFiles};
use agentchat_ports::{AttachmentVault, StagedFile, StagedSourceIdentity, VaultError};
use agentchat_protocol::{AttachmentId, BlobId, Timestamp};
use agentchat_scanner::ViewExt;
use async_trait::async_trait;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

const MAX_SOURCE_PATH_BYTES: usize = 4_096;
const STAGE_COPY_BUF_BYTES: usize = 64 * 1024;
const STAGE_HEAD_CAP_BYTES: usize = 64 * 1024;
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

static EXPORT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn map_platform_err(err: PlatformError) -> VaultError {
    match err {
        PlatformError::NotFound(msg) => VaultError::NotFound(msg),
        PlatformError::PermissionDenied(msg) => VaultError::PermissionDenied(msg),
        PlatformError::NotImplemented(op) => VaultError::NotImplemented(op),
        other => VaultError::Io(other.to_string()),
    }
}

fn validate_lexical_path(path: &Path) -> Result<(), VaultError> {
    let raw = path.to_string_lossy();
    if raw.is_empty() {
        return Err(VaultError::InvalidPath("path must not be empty".into()));
    }
    if raw.len() > MAX_SOURCE_PATH_BYTES {
        return Err(VaultError::InvalidPath(format!(
            "path exceeds {MAX_SOURCE_PATH_BYTES} bytes"
        )));
    }
    if raw.contains('\0') {
        return Err(VaultError::InvalidPath(
            "path must not contain NUL bytes".into(),
        ));
    }
    if raw.starts_with('~') || raw.starts_with('$') || raw.starts_with('%') {
        return Err(VaultError::InvalidPath(format!(
            "path contains unexpanded shell prefix: {}",
            path.display()
        )));
    }
    if raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(VaultError::InvalidPath(format!(
            "refusing UNC or device path: {}",
            path.display()
        )));
    }
    Ok(())
}

fn validate_endpoint_hash(endpoint_hash: &str) -> Result<(), VaultError> {
    if endpoint_hash.len() != 16
        || !endpoint_hash
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(VaultError::InvalidPath(format!(
            "endpoint hash must be 16 lowercase hex chars, got `{endpoint_hash}`"
        )));
    }
    Ok(())
}

fn random_stage_id() -> Result<String, VaultError> {
    let mut rand_bytes = [0u8; 16];
    getrandom::fill(&mut rand_bytes)
        .map_err(|e| VaultError::Io(format!("OS RNG unavailable: {e}")))?;
    let mut out = String::with_capacity(29);
    out.push_str("st_");
    let mut acc: u128 = u128::from_be_bytes(rand_bytes);
    for _ in 0..26 {
        let idx = (acc & 0x1f) as usize;
        out.push(char::from(CROCKFORD[idx]));
        acc >>= 5;
    }
    Ok(out)
}

fn unique_export_tmp(dest: &Path) -> PathBuf {
    let seq = EXPORT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let stem = dest.file_name().map_or_else(
        || "export".to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    let name = format!(".{stem}.ac-export.{}.{seq}", std::process::id());
    match dest.parent() {
        Some(parent) => parent.join(name),
        None => PathBuf::from(name),
    }
}

#[allow(
    clippy::disallowed_types,
    reason = "converting std::fs::Metadata::modified() mtime to epoch ms for comparison against injected Timestamp"
)]
fn mtime_millis(meta: &std::fs::Metadata) -> Option<u64> {
    let modified = meta.modified().ok()?;
    let dur = modified
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .ok()?;
    u64::try_from(dur.as_millis()).ok()
}

struct VaultInner {
    root: PathBuf,
    fs: Arc<dyn PrivateFs>,
    files: Arc<dyn ReceivedFiles>,
}

impl VaultInner {
    fn blobs_dir(&self) -> PathBuf {
        self.root.join("blobs")
    }

    fn staging_dir(&self) -> PathBuf {
        self.root.join("staging")
    }

    fn outbound_dir(&self) -> PathBuf {
        self.root.join("outbound")
    }

    fn view_dir(&self) -> PathBuf {
        self.root.join("view")
    }

    fn blob_file_path(&self, id: &AttachmentId) -> PathBuf {
        self.blobs_dir().join(format!("{}.sealed", id.as_str()))
    }

    fn outbound_blob_dir(&self, blob: &BlobId) -> PathBuf {
        self.outbound_dir().join(blob.as_str())
    }

    fn outbound_part_path(&self, blob: &BlobId, part: u32) -> PathBuf {
        self.outbound_blob_dir(blob)
            .join(format!("part_{part}.sealed"))
    }

    fn remove_tree_contents(&self, dir: &Path, remove_self: bool) -> Result<(), VaultError> {
        let entries = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(VaultError::Io(format!("read_dir {}: {e}", dir.display()))),
        };
        for entry in entries {
            let entry =
                entry.map_err(|e| VaultError::Io(format!("read_dir {}: {e}", dir.display())))?;
            let path = entry.path();
            let ft = entry
                .file_type()
                .map_err(|e| VaultError::Io(format!("file_type {}: {e}", path.display())))?;
            if ft.is_dir() && !ft.is_symlink() {
                self.remove_tree_contents(&path, true)?;
            } else {
                self.fs
                    .remove_file_if_exists(&path)
                    .map_err(map_platform_err)?;
            }
        }
        if remove_self {
            match std::fs::remove_dir(dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(VaultError::Io(format!("rmdir {}: {e}", dir.display()))),
            }
        }
        Ok(())
    }

    fn sum_dir_bytes(dir: &Path) -> Result<u64, VaultError> {
        let entries = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(VaultError::Io(format!("read_dir {}: {e}", dir.display()))),
        };
        let mut total: u64 = 0;
        for entry in entries {
            let entry =
                entry.map_err(|e| VaultError::Io(format!("read_dir {}: {e}", dir.display())))?;
            let path = entry.path();
            let ft = entry
                .file_type()
                .map_err(|e| VaultError::Io(format!("file_type {}: {e}", path.display())))?;
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                total = total.saturating_add(Self::sum_dir_bytes(&path)?);
            } else if ft.is_file() {
                let meta = entry
                    .metadata()
                    .map_err(|e| VaultError::Io(format!("stat {}: {e}", path.display())))?;
                total = total.saturating_add(meta.len());
            }
        }
        Ok(total)
    }

    fn prune_dir_by_cutoff(
        &self,
        dir: &Path,
        cutoff_ms: u64,
        remove_empty_dirs: bool,
    ) -> Result<u64, VaultError> {
        let entries = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(VaultError::Io(format!("read_dir {}: {e}", dir.display()))),
        };
        let mut reclaimed: u64 = 0;
        for entry in entries {
            let entry =
                entry.map_err(|e| VaultError::Io(format!("read_dir {}: {e}", dir.display())))?;
            let path = entry.path();
            let ft = entry
                .file_type()
                .map_err(|e| VaultError::Io(format!("file_type {}: {e}", path.display())))?;
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                reclaimed =
                    reclaimed.saturating_add(self.prune_dir_by_cutoff(&path, cutoff_ms, true)?);
                if remove_empty_dirs {
                    let _ = std::fs::remove_dir(&path);
                }
            } else if ft.is_file() {
                let meta = entry
                    .metadata()
                    .map_err(|e| VaultError::Io(format!("stat {}: {e}", path.display())))?;
                if mtime_millis(&meta).is_some_and(|m| m <= cutoff_ms) {
                    let len = meta.len();
                    self.fs
                        .remove_file_if_exists(&path)
                        .map_err(map_platform_err)?;
                    reclaimed = reclaimed.saturating_add(len);
                }
            }
        }
        Ok(reclaimed)
    }

    fn open_sealed_file_verified(
        &self,
        id: &AttachmentId,
        layout: &BlobLayout,
        plain_size: u64,
    ) -> Result<std::fs::File, VaultError> {
        if plain_size == 0 || plain_size > layout.padded_size {
            return Err(VaultError::Integrity(
                "attachment plain_size exceeds padded_size or is zero".into(),
            ));
        }
        let expected_len = expected_sealed_len(layout)
            .ok_or_else(|| VaultError::Integrity("invalid blob layout".into()))?;
        let path = self.blob_file_path(id);
        let file = self
            .fs
            .open_regular_nofollow(&path)
            .map_err(map_platform_err)?;
        let actual_len = file
            .metadata()
            .map_err(|e| VaultError::Io(format!("stat {}: {e}", path.display())))?
            .len();
        if actual_len != expected_len {
            return Err(VaultError::Integrity(format!(
                "sealed file length mismatch: got {actual_len}, expected {expected_len}"
            )));
        }
        Ok(file)
    }

    fn read_decrypted_part(
        file: &mut std::fs::File,
        keys: &BlobKeys,
        layout: &BlobLayout,
        part_index: u32,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let plain_len = expected_part_plain_len(layout, part_index)
            .ok_or_else(|| VaultError::Integrity("part index out of bounds".into()))?;
        let ct_len = plain_len
            .checked_add(BLOB_TAG_LEN)
            .ok_or_else(|| VaultError::Integrity("part length overflow".into()))?;
        let sealed_stride = u64::from(layout.part_size)
            .checked_add(BLOB_TAG_LEN as u64)
            .ok_or_else(|| VaultError::Integrity("sealed stride overflow".into()))?;
        let file_offset = u64::from(part_index)
            .checked_mul(sealed_stride)
            .ok_or_else(|| VaultError::Integrity("part offset overflow".into()))?;
        file.seek(SeekFrom::Start(file_offset))
            .map_err(|e| VaultError::Io(format!("seek sealed part {part_index}: {e}")))?;
        let mut ct = vec![0u8; ct_len];
        file.read_exact(&mut ct)
            .map_err(|e| VaultError::Io(format!("read sealed part {part_index}: {e}")))?;
        open_blob_part(keys, layout, part_index, &ct)
            .map(Zeroizing::new)
            .map_err(|_| {
                VaultError::Integrity(format!("part {part_index} failed AEAD authentication"))
            })
    }

    fn decrypt_all_plaintext(
        &self,
        id: &AttachmentId,
        keys: &BlobKeys,
        layout: &BlobLayout,
        plain_size: u64,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let mut file = self.open_sealed_file_verified(id, layout, plain_size)?;
        let total_plain = usize::try_from(plain_size)
            .map_err(|_| VaultError::Integrity("plain_size overflows usize".into()))?;
        let part_count = blob_part_count(layout);
        if part_count == 0 {
            return Err(VaultError::Integrity("zero-part blob layout".into()));
        }
        let mut out = Zeroizing::new(Vec::with_capacity(total_plain));
        for idx in 0..part_count {
            let chunk = Self::read_decrypted_part(&mut file, keys, layout, idx)?;
            let remaining = total_plain.saturating_sub(out.len());
            if remaining == 0 {
                break;
            }
            let take = remaining.min(chunk.len());
            out.extend_from_slice(&chunk[..take]);
        }
        if out.len() != total_plain {
            return Err(VaultError::Integrity(format!(
                "decrypted plaintext length mismatch: got {}, expected {total_plain}",
                out.len()
            )));
        }
        Ok(out)
    }

    fn read_plaintext_window(
        file: &mut std::fs::File,
        keys: &BlobKeys,
        layout: &BlobLayout,
        start: u64,
        end: u64,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        if start >= end {
            return Ok(Zeroizing::new(Vec::new()));
        }
        let part_size = u64::from(layout.part_size);
        let first_part = u32::try_from(start / part_size)
            .map_err(|_| VaultError::Integrity("part index overflow".into()))?;
        let last_part = u32::try_from((end - 1) / part_size)
            .map_err(|_| VaultError::Integrity("part index overflow".into()))?;
        let want_len = usize::try_from(end - start)
            .map_err(|_| VaultError::Integrity("page size overflow".into()))?;
        let mut buf = Zeroizing::new(Vec::with_capacity(want_len));
        for part_idx in first_part..=last_part {
            let part_plain = Self::read_decrypted_part(file, keys, layout, part_idx)?;
            let part_start = u64::from(part_idx).saturating_mul(part_size);
            let slice_start = usize::try_from(start.saturating_sub(part_start)).unwrap_or(0);
            let slice_end =
                usize::try_from(end.saturating_sub(part_start)).unwrap_or(part_plain.len());
            let clamped_end = slice_end.min(part_plain.len());
            if slice_start < clamped_end {
                buf.extend_from_slice(&part_plain[slice_start..clamped_end]);
            }
        }
        Ok(buf)
    }
}

/// Filesystem-backed encrypted-at-rest [`AttachmentVault`] stored under `<data_dir>/attachments/`.
#[derive(Clone)]
pub struct FsAttachmentVault {
    inner: Arc<VaultInner>,
}

impl fmt::Debug for FsAttachmentVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FsAttachmentVault")
            .field("root", &self.inner.root)
            .finish_non_exhaustive()
    }
}

impl FsAttachmentVault {
    /// Builds a vault rooted at `<data_dir>/attachments/`.
    #[must_use]
    pub fn new(data_dir: PathBuf, fs: Arc<dyn PrivateFs>, files: Arc<dyn ReceivedFiles>) -> Self {
        Self {
            inner: Arc::new(VaultInner {
                root: data_dir.join("attachments"),
                fs,
                files,
            }),
        }
    }

    /// Root directory (`<data_dir>/attachments`).
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.inner.root
    }

    async fn run_blocking<T, F>(&self, op: F) -> Result<T, VaultError>
    where
        T: Send + 'static,
        F: FnOnce(&VaultInner) -> Result<T, VaultError> + Send + 'static,
    {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || op(&inner))
            .await
            .map_err(|e| VaultError::Io(format!("vault blocking task failed: {e}")))?
    }
}

#[async_trait]
impl AttachmentVault for FsAttachmentVault {
    async fn stage_source(
        &self,
        resolved: &Path,
        max_bytes: u64,
    ) -> Result<StagedFile, VaultError> {
        let resolved = resolved.to_path_buf();
        self.run_blocking(move |inner| {
            validate_lexical_path(&resolved)?;
            let mut src = inner
                .fs
                .open_regular_nofollow(&resolved)
                .map_err(map_platform_err)?;
            let before = src
                .metadata()
                .map_err(|e| VaultError::Io(format!("stat {}: {e}", resolved.display())))?;
            if !before.file_type().is_file() {
                return Err(VaultError::InvalidPath(format!(
                    "{} is not a regular file",
                    resolved.display()
                )));
            }
            // Capture kernel-observed identity of the opened handle BEFORE copying any bytes
            // via Ring-1 `PrivateFs::opened_file_identity` so `outbound.rs` catches any concurrent
            // parent-directory symlink swap without OS-specific code in Ring 2 (Law L1 / Opus P1-1).
            let (real_path, dev_ino) = inner.fs.opened_file_identity(&src);
            let source_identity = StagedSourceIdentity { real_path, dev_ino };
            if before.len() == 0 {
                return Err(VaultError::EmptyFile);
            }
            if before.len() > max_bytes {
                return Err(VaultError::TooLarge { max_bytes });
            }

            let staging_dir = inner.staging_dir();
            inner
                .fs
                .ensure_private_dir(&staging_dir)
                .map_err(map_platform_err)?;
            let stage_name = format!("{}.tmp", random_stage_id()?);
            let staged_path = staging_dir.join(stage_name);
            let mut dst = inner
                .fs
                .create_private_file(&staged_path)
                .map_err(map_platform_err)?;

            let mut buf = vec![0u8; STAGE_COPY_BUF_BYTES];
            let mut hasher = Sha256::new();
            let mut head = Vec::new();
            let mut total: u64 = 0;

            let copy_res: Result<(), VaultError> = (|| {
                loop {
                    let n = src
                        .read(&mut buf)
                        .map_err(|e| VaultError::Io(format!("read {}: {e}", resolved.display())))?;
                    if n == 0 {
                        break;
                    }
                    total = total.saturating_add(n as u64);
                    if total > max_bytes {
                        return Err(VaultError::TooLarge { max_bytes });
                    }
                    let chunk = &buf[..n];
                    hasher.update(chunk);
                    if head.len() < STAGE_HEAD_CAP_BYTES {
                        let keep = (STAGE_HEAD_CAP_BYTES - head.len()).min(chunk.len());
                        head.extend_from_slice(&chunk[..keep]);
                    }
                    dst.write_all(chunk).map_err(|e| {
                        VaultError::Io(format!("write {}: {e}", staged_path.display()))
                    })?;
                }
                if total == 0 {
                    return Err(VaultError::EmptyFile);
                }
                dst.sync_all()
                    .map_err(|e| VaultError::Io(format!("sync {}: {e}", staged_path.display())))?;

                let after = src
                    .metadata()
                    .map_err(|e| VaultError::Io(format!("fstat {}: {e}", resolved.display())))?;
                if after.len() != before.len()
                    || after.len() != total
                    || mtime_millis(&after) != mtime_millis(&before)
                {
                    return Err(VaultError::Integrity(format!(
                        "source file {} changed while staging",
                        resolved.display()
                    )));
                }
                Ok(())
            })();

            drop(dst);
            if let Err(err) = copy_res {
                let _ = inner.fs.remove_file_if_exists(&staged_path);
                return Err(err);
            }

            let sha256: [u8; 32] = hasher.finalize().into();
            let reader_fs = Arc::clone(&inner.fs);
            let reader_path = staged_path.clone();
            let cleanup_fs = Arc::clone(&inner.fs);
            let cleanup_path = staged_path.clone();

            Ok(StagedFile::new(
                staged_path,
                total,
                sha256,
                head,
                move |offset, len| {
                    if offset >= total || len == 0 {
                        return Ok(Vec::new());
                    }
                    let remaining = total.saturating_sub(offset);
                    let to_read = usize::try_from(remaining.min(len as u64))
                        .map_err(|_| VaultError::Integrity("read length overflow".into()))?;
                    let mut file = reader_fs
                        .open_regular_nofollow(&reader_path)
                        .map_err(map_platform_err)?;
                    file.seek(SeekFrom::Start(offset))
                        .map_err(|e| VaultError::Io(format!("seek staged file: {e}")))?;
                    let mut out = vec![0u8; to_read];
                    file.read_exact(&mut out)
                        .map_err(|e| VaultError::Io(format!("read staged file: {e}")))?;
                    Ok(out)
                },
                move || {
                    let _ = cleanup_fs.remove_file_if_exists(&cleanup_path);
                },
            )
            .with_source_identity(source_identity))
        })
        .await
    }

    async fn save_outbound_part(
        &self,
        blob: &BlobId,
        part: u32,
        sealed: &[u8],
    ) -> Result<(), VaultError> {
        let blob = blob.clone();
        let sealed = sealed.to_vec();
        self.run_blocking(move |inner| {
            let dir = inner.outbound_blob_dir(&blob);
            inner
                .fs
                .ensure_private_dir(&dir)
                .map_err(map_platform_err)?;
            let path = inner.outbound_part_path(&blob, part);
            inner
                .fs
                .write_readonly_quarantine_file(&path, &sealed, false)
                .map_err(map_platform_err)
        })
        .await
    }

    async fn load_outbound_part(&self, blob: &BlobId, part: u32) -> Result<Vec<u8>, VaultError> {
        let blob = blob.clone();
        self.run_blocking(move |inner| {
            let path = inner.outbound_part_path(&blob, part);
            let mut file = inner
                .fs
                .open_regular_nofollow(&path)
                .map_err(map_platform_err)?;
            let mut out = Vec::new();
            file.read_to_end(&mut out)
                .map_err(|e| VaultError::Io(format!("read {}: {e}", path.display())))?;
            Ok(out)
        })
        .await
    }

    async fn delete_outbound_parts(&self, blob: &BlobId) -> Result<(), VaultError> {
        let blob = blob.clone();
        self.run_blocking(move |inner| {
            let dir = inner.outbound_blob_dir(&blob);
            inner.remove_tree_contents(&dir, true)
        })
        .await
    }

    async fn store_received_sealed(
        &self,
        id: &AttachmentId,
        sealed_parts: &[Vec<u8>],
    ) -> Result<(), VaultError> {
        let total_len: usize = sealed_parts.iter().map(Vec::len).sum();
        if sealed_parts.is_empty() || total_len == 0 {
            return Err(VaultError::Integrity(
                "cannot store empty sealed attachment".into(),
            ));
        }
        let mut combined = Vec::with_capacity(total_len);
        for part in sealed_parts {
            combined.extend_from_slice(part);
        }
        let id = id.clone();
        self.run_blocking(move |inner| {
            inner
                .fs
                .ensure_private_dir(&inner.blobs_dir())
                .map_err(map_platform_err)?;
            let path = inner.blob_file_path(&id);
            inner
                .fs
                .write_readonly_quarantine_file(&path, &combined, false)
                .map_err(map_platform_err)
        })
        .await
    }

    async fn copy_received_sealed(
        &self,
        from: &AttachmentId,
        to: &AttachmentId,
    ) -> Result<(), VaultError> {
        if from == to {
            return Ok(());
        }
        let from = from.clone();
        let to = to.clone();
        self.run_blocking(move |inner| {
            let src_path = inner.blob_file_path(&from);
            let mut src = inner
                .fs
                .open_regular_nofollow(&src_path)
                .map_err(map_platform_err)?;
            let mut bytes = Vec::new();
            src.read_to_end(&mut bytes)
                .map_err(|e| VaultError::Io(format!("read {}: {e}", src_path.display())))?;
            if bytes.is_empty() {
                return Err(VaultError::Integrity(
                    "cannot copy empty sealed attachment".into(),
                ));
            }
            inner
                .fs
                .ensure_private_dir(&inner.blobs_dir())
                .map_err(map_platform_err)?;
            let dst_path = inner.blob_file_path(&to);
            inner
                .fs
                .write_readonly_quarantine_file(&dst_path, &bytes, false)
                .map_err(map_platform_err)
        })
        .await
    }

    async fn read_received_plaintext(
        &self,
        id: &AttachmentId,
        keys: &BlobKeys,
        layout: &BlobLayout,
        plain_size: u64,
    ) -> Result<Vec<u8>, VaultError> {
        let id = id.clone();
        let keys = keys.clone();
        let layout = layout.clone();
        self.run_blocking(move |inner| {
            let plain = inner.decrypt_all_plaintext(&id, &keys, &layout, plain_size)?;
            Ok(plain.to_vec())
        })
        .await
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
        let id = id.clone();
        let keys = keys.clone();
        let layout = layout.clone();
        self.run_blocking(move |inner| {
            let mut file = inner.open_sealed_file_verified(&id, &layout, plain_size)?;
            if offset >= plain_size {
                return Ok((String::new(), None, true));
            }
            if max_bytes == 0 {
                return Ok((String::new(), Some(offset), false));
            }
            let end = offset.saturating_add(u64::from(max_bytes)).min(plain_size);
            let window = VaultInner::read_plaintext_window(&mut file, &keys, &layout, offset, end)?;
            let (page, consumed) = match std::str::from_utf8(&window) {
                Ok(text) => (text.to_string(), window.len()),
                Err(err) if err.error_len().is_none() && end < plain_size => {
                    if err.valid_up_to() > 0 {
                        let valid = std::str::from_utf8(&window[..err.valid_up_to()])
                            .map_err(|_| VaultError::InvalidUtf8)?;
                        (valid.to_string(), err.valid_up_to())
                    } else {
                        // Window was narrower than a single multi-byte UTF-8 character; extend by
                        // up to 3 bytes so pagination always makes forward progress.
                        let ext_end = offset.saturating_add(4).min(plain_size);
                        let ext = VaultInner::read_plaintext_window(
                            &mut file, &keys, &layout, offset, ext_end,
                        )?;
                        let first_char = match std::str::from_utf8(&ext) {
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
                        s.push(first_char);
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
        })
        .await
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
        validate_endpoint_hash(endpoint_hash)?;
        if ordinal > 99 {
            return Err(VaultError::InvalidPath(format!(
                "attachment ordinal {ordinal} exceeds 2-digit view path cap (0..=99)"
            )));
        }
        let endpoint_hash = endpoint_hash.to_string();
        let id = id.clone();
        let keys = keys.clone();
        let layout = layout.clone();
        self.run_blocking(move |inner| {
            let plain = inner.decrypt_all_plaintext(&id, &keys, &layout, plain_size)?;
            let dir = inner.view_dir().join(&endpoint_hash).join(id.as_str());
            inner
                .fs
                .ensure_private_dir(&dir)
                .map_err(map_platform_err)?;
            let view_path = dir.join(format!("{ordinal:02}.{}", ext.as_str()));
            inner
                .fs
                .write_readonly_quarantine_file(&view_path, &plain, true)
                .map_err(map_platform_err)?;
            Ok(view_path)
        })
        .await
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
        let id = id.clone();
        let keys = keys.clone();
        let layout = layout.clone();
        let dest = dest.to_path_buf();
        self.run_blocking(move |inner| {
            validate_lexical_path(&dest)?;
            if let Ok(meta) = std::fs::symlink_metadata(&dest) {
                if meta.file_type().is_symlink() {
                    return Err(VaultError::InvalidPath(format!(
                        "refusing to export onto symlink {}",
                        dest.display()
                    )));
                }
                if !force {
                    return Err(VaultError::AlreadyExists(dest.display().to_string()));
                }
            }
            let plain = inner.decrypt_all_plaintext(&id, &keys, &layout, plain_size)?;
            if let Some(parent) = dest.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)
                    .map_err(|e| VaultError::Io(format!("create {}: {e}", parent.display())))?;
            }
            if !force {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&dest)
                    .map_err(|e| {
                        if e.kind() == std::io::ErrorKind::AlreadyExists {
                            VaultError::AlreadyExists(dest.display().to_string())
                        } else {
                            VaultError::Io(format!("create {}: {e}", dest.display()))
                        }
                    })?;
                if let Err(e) = file.write_all(&plain).and_then(|()| file.sync_all()) {
                    drop(file);
                    let _ = std::fs::remove_file(&dest);
                    return Err(VaultError::Io(format!("write {}: {e}", dest.display())));
                }
                drop(file);
            } else {
                let tmp = unique_export_tmp(&dest);
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp)
                    .map_err(|e| VaultError::Io(format!("create {}: {e}", tmp.display())))?;
                if let Err(e) = file.write_all(&plain).and_then(|()| file.sync_all()) {
                    drop(file);
                    let _ = std::fs::remove_file(&tmp);
                    return Err(VaultError::Io(format!("write {}: {e}", tmp.display())));
                }
                drop(file);
                if let Err(e) = std::fs::rename(&tmp, &dest) {
                    let _ = inner.fs.remove_file_if_exists(&dest);
                    if let Err(e2) = std::fs::rename(&tmp, &dest) {
                        let _ = std::fs::remove_file(&tmp);
                        return Err(VaultError::Io(format!(
                            "replace {}: {e} / {e2}",
                            dest.display()
                        )));
                    }
                }
            }
            inner
                .files
                .apply_untrusted_marker(&dest)
                .map_err(map_platform_err)?;
            Ok(())
        })
        .await
    }

    async fn remove_local(&self, id: &AttachmentId) -> Result<(), VaultError> {
        let id = id.clone();
        self.run_blocking(move |inner| {
            let blob_path = inner.blob_file_path(&id);
            inner
                .fs
                .remove_file_if_exists(&blob_path)
                .map_err(map_platform_err)?;
            let view_root = inner.view_dir();
            if let Ok(entries) = std::fs::read_dir(&view_root) {
                for entry in entries.flatten() {
                    let ep_dir = entry.path();
                    let at_dir = ep_dir.join(id.as_str());
                    if at_dir.exists() {
                        inner.remove_tree_contents(&at_dir, true)?;
                        let _ = std::fs::remove_dir(&ep_dir);
                    }
                }
            }
            Ok(())
        })
        .await
    }

    async fn remove_endpoint_views(&self, endpoint_hash: &str) -> Result<(), VaultError> {
        validate_endpoint_hash(endpoint_hash)?;
        let endpoint_hash = endpoint_hash.to_string();
        self.run_blocking(move |inner| {
            let dir = inner.view_dir().join(&endpoint_hash);
            inner.remove_tree_contents(&dir, true)
        })
        .await
    }

    async fn purge_staging_and_views(&self) -> Result<(), VaultError> {
        self.run_blocking(move |inner| {
            inner.remove_tree_contents(&inner.staging_dir(), false)?;
            inner.remove_tree_contents(&inner.view_dir(), false)?;
            Ok(())
        })
        .await
    }

    async fn prune(
        &self,
        now: Timestamp,
        retention_s: u64,
        view_ttl_s: u64,
    ) -> Result<u64, VaultError> {
        self.run_blocking(move |inner| {
            let blob_cutoff = now
                .as_millis()
                .saturating_sub(retention_s.saturating_mul(1_000));
            let view_cutoff = now
                .as_millis()
                .saturating_sub(view_ttl_s.saturating_mul(1_000));
            let mut reclaimed = 0u64;
            reclaimed = reclaimed.saturating_add(inner.prune_dir_by_cutoff(
                &inner.blobs_dir(),
                blob_cutoff,
                false,
            )?);
            reclaimed = reclaimed.saturating_add(inner.prune_dir_by_cutoff(
                &inner.outbound_dir(),
                blob_cutoff,
                true,
            )?);
            reclaimed = reclaimed.saturating_add(inner.prune_dir_by_cutoff(
                &inner.view_dir(),
                view_cutoff,
                true,
            )?);
            reclaimed = reclaimed.saturating_add(inner.prune_dir_by_cutoff(
                &inner.staging_dir(),
                view_cutoff,
                false,
            )?);
            Ok(reclaimed)
        })
        .await
    }

    async fn usage_bytes(&self) -> Result<u64, VaultError> {
        self.run_blocking(|inner| VaultInner::sum_dir_bytes(&inner.root))
            .await
    }
}
