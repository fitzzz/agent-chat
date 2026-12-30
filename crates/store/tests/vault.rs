//! Integration tests for [`FsAttachmentVault`]: RAII staging Drop cleanup, oversized/empty/UNC/
//! symlink rejection, encrypted-at-rest storage (zero plaintext in `.sealed`), RAM-only UTF-8
//! char-boundary `read_text_page` pagination across multi-part blobs, zero-peer-byte `0400`
//! `materialize_view` + `remove_endpoint_views`, `export_file` `create_new` vs `force` +
//! untrusted quarantine marker, `purge_staging_and_views`, `prune`, and `usage_bytes`.

#![cfg(test)]

use std::path::Path;
use std::sync::Arc;

use agentchat_crypto::{
    BlobLayout, blob_part_count, derive_blob_keys, expected_part_plain_len, padded_len,
    seal_blob_part,
};
use agentchat_policy::is_attachment_view_path;
use agentchat_ports::{AttachmentVault as _, VaultError};
use agentchat_protocol::{AttachmentId, BlobId, BlobSecret, Timestamp};
use agentchat_scanner::ViewExt;
use agentchat_store::FsAttachmentVault;
use agentchat_testkit::{FakePrivateFs, FakeReceivedFiles};
use sha2::{Digest as _, Sha256};

fn seal_plaintext(
    blob: &BlobId,
    secret: &BlobSecret,
    part_size: u32,
    plain: &[u8],
) -> (agentchat_crypto::BlobKeys, BlobLayout, Vec<Vec<u8>>) {
    let keys = derive_blob_keys(secret, blob);
    let padded_size = padded_len(plain.len() as u64);
    let layout = BlobLayout {
        blob: blob.clone(),
        padded_size,
        part_size,
    };
    let mut padded = plain.to_vec();
    padded.resize(padded_size as usize, 0u8);
    let mut parts = Vec::new();
    let mut offset = 0usize;
    for idx in 0..blob_part_count(&layout) {
        let len = expected_part_plain_len(&layout, idx).unwrap();
        let ct = seal_blob_part(&keys, &layout, idx, &padded[offset..offset + len]).unwrap();
        parts.push(ct);
        offset += len;
    }
    (keys, layout, parts)
}

#[tokio::test]
async fn stage_source_is_exact_raii_drop_cleans_up_and_rejects_bad_inputs() {
    let root = tempfile::tempdir().unwrap();
    let fs = Arc::new(FakePrivateFs::default());
    let files = Arc::new(FakeReceivedFiles::default());
    let vault = FsAttachmentVault::new(root.path().to_path_buf(), fs, files);

    // Exact untouched bytes staged (T-161: zero EXIF/content mutation).
    let src_bytes = b"\x89PNG\r\n\x1a\nEXIF-UNTOUCHED-PAYLOAD-0123456789";
    let src = root.path().join("photo.png");
    std::fs::write(&src, src_bytes).unwrap();

    let staged = vault.stage_source(&src, 1024).await.unwrap();
    let staged_path = staged.path().to_path_buf();
    assert!(staged_path.exists());
    assert_eq!(staged.size(), src_bytes.len() as u64);
    assert_eq!(staged.head(), src_bytes);
    let expected_sha: [u8; 32] = Sha256::digest(src_bytes).into();
    assert_eq!(staged.sha256(), &expected_sha);
    assert_eq!(staged.read_range(0, 8).unwrap(), &src_bytes[..8]);
    assert_eq!(staged.read_range(8, 100).unwrap(), &src_bytes[8..]);

    // RAII Drop deletes the ephemeral staging file immediately.
    drop(staged);
    assert!(!staged_path.exists());

    // Empty file rejected, zero staging leftover.
    let empty = root.path().join("empty.txt");
    std::fs::write(&empty, b"").unwrap();
    assert_eq!(
        vault.stage_source(&empty, 1024).await.unwrap_err(),
        VaultError::EmptyFile
    );

    // Oversized file rejected, zero staging leftover.
    let big = root.path().join("big.bin");
    std::fs::write(&big, vec![0xAB; 200]).unwrap();
    assert_eq!(
        vault.stage_source(&big, 100).await.unwrap_err(),
        VaultError::TooLarge { max_bytes: 100 }
    );

    // UNC, NUL, and unexpanded tilde rejected before touching disk.
    assert!(matches!(
        vault
            .stage_source(Path::new(r"\\attacker\share\secret.txt"), 1024)
            .await,
        Err(VaultError::InvalidPath(_))
    ));
    assert!(matches!(
        vault
            .stage_source(Path::new("~/.ssh/id_ed25519"), 1024)
            .await,
        Err(VaultError::InvalidPath(_))
    ));
    assert!(matches!(
        vault.stage_source(Path::new("bad\0name"), 1024).await,
        Err(VaultError::InvalidPath(_))
    ));

    // Staging dir must have zero leftover temp files after failed stages.
    let staging_dir = vault.root().join("staging");
    if staging_dir.exists() {
        assert_eq!(std::fs::read_dir(&staging_dir).unwrap().count(), 0);
    }
}

#[tokio::test]
async fn encrypted_at_rest_ram_pagination_views_export_and_lifecycle() {
    let root = tempfile::tempdir().unwrap();
    let fs = Arc::new(FakePrivateFs::default());
    let files = Arc::new(FakeReceivedFiles::default());
    let vault = FsAttachmentVault::new(
        root.path().to_path_buf(),
        Arc::clone(&fs) as Arc<dyn agentchat_platform_api::PrivateFs>,
        Arc::clone(&files) as Arc<dyn agentchat_platform_api::ReceivedFiles>,
    );

    let at_id = AttachmentId::from_timestamp_and_random(1_767_116_800_000, [1; 10]);
    let blob_id = BlobId::from_timestamp_and_random(1_767_116_800_000, [2; 10]);
    let secret = BlobSecret::from_bytes([0x55; 32]);

    // Multi-byte UTF-8 text spanning multiple 32-byte encrypted parts.
    let text = "SECRET_CANARY_ALPHA 🚀 日本語 café — line 2 🔥 end!";
    let plain_bytes = text.as_bytes();
    let (keys, layout, parts) = seal_plaintext(&blob_id, &secret, 32, plain_bytes);
    assert!(parts.len() >= 2, "must exercise multi-part decryption");

    // Outbound part save / load / delete round-trip.
    for (idx, part) in parts.iter().enumerate() {
        vault
            .save_outbound_part(&blob_id, idx as u32, part)
            .await
            .unwrap();
        let loaded = vault
            .load_outbound_part(&blob_id, idx as u32)
            .await
            .unwrap();
        assert_eq!(&loaded, part);
    }
    vault.delete_outbound_parts(&blob_id).await.unwrap();
    assert!(matches!(
        vault.load_outbound_part(&blob_id, 0).await,
        Err(VaultError::NotFound(_))
    ));

    // Store received ciphertext parts: raw `.sealed` on disk MUST contain zero plaintext.
    vault.store_received_sealed(&at_id, &parts).await.unwrap();
    let sealed_path = vault
        .root()
        .join("blobs")
        .join(format!("{}.sealed", at_id.as_str()));
    let on_disk = std::fs::read(&sealed_path).unwrap();
    assert!(
        !on_disk
            .windows(b"SECRET_CANARY_ALPHA".len())
            .any(|w| w == b"SECRET_CANARY_ALPHA"),
        "raw .sealed file must never contain plaintext"
    );

    // RAM-only UTF-8 pagination with small 7-byte pages (splits multi-byte emoji/CJK!).
    let mut reconstructed = String::new();
    let mut offset = 0u64;
    let mut pages = 0u32;
    loop {
        let (page, next, eof) = vault
            .read_text_page(&at_id, &keys, &layout, plain_bytes.len() as u64, offset, 7)
            .await
            .unwrap();
        reconstructed.push_str(&page);
        pages += 1;
        if eof {
            assert!(next.is_none());
            break;
        }
        let next_off = next.expect("non-eof must return next offset");
        assert!(next_off > offset, "pagination must strictly advance");
        offset = next_off;
    }
    assert_eq!(reconstructed, text);
    assert!(pages > 4);
    // Reading text pages MUST NOT create any plaintext view files on disk.
    assert!(!vault.root().join("view").exists());

    // Materialize isolated views for two endpoints and verify zero-peer-byte path contract.
    let ep_a = "0123456789abcdef";
    let ep_b = "fedcba9876543210";
    let view_a = vault
        .materialize_view(
            ep_a,
            &at_id,
            0,
            ViewExt::Md,
            &keys,
            &layout,
            plain_bytes.len() as u64,
        )
        .await
        .unwrap();
    let view_b = vault
        .materialize_view(
            ep_b,
            &at_id,
            1,
            ViewExt::Txt,
            &keys,
            &layout,
            plain_bytes.len() as u64,
        )
        .await
        .unwrap();
    assert!(is_attachment_view_path(&view_a.to_string_lossy()));
    assert!(is_attachment_view_path(&view_b.to_string_lossy()));
    assert!(std::fs::metadata(&view_a).unwrap().permissions().readonly());
    assert_eq!(std::fs::read(&view_a).unwrap(), plain_bytes);

    // Invalid endpoint hashes & ordinal > 99 are rejected.
    assert!(matches!(
        vault
            .materialize_view(
                "../escape",
                &at_id,
                0,
                ViewExt::Txt,
                &keys,
                &layout,
                plain_bytes.len() as u64,
            )
            .await,
        Err(VaultError::InvalidPath(_))
    ));
    assert!(matches!(
        vault
            .materialize_view(
                ep_a,
                &at_id,
                100,
                ViewExt::Txt,
                &keys,
                &layout,
                plain_bytes.len() as u64,
            )
            .await,
        Err(VaultError::InvalidPath(_))
    ));

    // Removing endpoint A views leaves endpoint B intact.
    vault.remove_endpoint_views(ep_a).await.unwrap();
    assert!(!view_a.exists());
    assert!(view_b.exists());

    // Export file: create_new fails on existing unless force = true, and stamps untrusted marker.
    let export_dest = root.path().join("exports/digest.md");
    vault
        .export_file(
            &at_id,
            &keys,
            &layout,
            plain_bytes.len() as u64,
            &export_dest,
            false,
        )
        .await
        .unwrap();
    assert_eq!(std::fs::read(&export_dest).unwrap(), plain_bytes);
    assert_eq!(files.marked_untrusted(), vec![export_dest.clone()]);

    assert!(matches!(
        vault
            .export_file(
                &at_id,
                &keys,
                &layout,
                plain_bytes.len() as u64,
                &export_dest,
                false,
            )
            .await,
        Err(VaultError::AlreadyExists(_))
    ));
    vault
        .export_file(
            &at_id,
            &keys,
            &layout,
            plain_bytes.len() as u64,
            &export_dest,
            true,
        )
        .await
        .unwrap();
    assert_eq!(files.marked_untrusted().len(), 2);

    // usage_bytes counts blobs + remaining views.
    let usage_before_purge = vault.usage_bytes().await.unwrap();
    assert!(usage_before_purge >= on_disk.len() as u64 + plain_bytes.len() as u64);

    // purge_staging_and_views wipes views while preserving encrypted blobs.
    vault.purge_staging_and_views().await.unwrap();
    assert!(!view_b.exists());
    assert!(sealed_path.exists());
    assert_eq!(vault.usage_bytes().await.unwrap(), on_disk.len() as u64);

    // prune with a far-future timestamp reclaims the encrypted blob.
    let reclaimed = vault
        .prune(Timestamp(u64::MAX / 2), 30 * 86_400, 86_400)
        .await
        .unwrap();
    assert_eq!(reclaimed, on_disk.len() as u64);
    assert_eq!(vault.usage_bytes().await.unwrap(), 0);
}
