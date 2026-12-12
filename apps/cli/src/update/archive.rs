//! Hardened pure-Rust `.tar.gz` and `.zip` extractors (`miniz_oxide`).
//!
//! Defenses:
//! - Multi-member RFC 1952 gzip decompression with hard total output ceiling (512 MiB) and
//!   per-member CRC-32 + ISIZE verification.
//! - Byte-slice-safe PAX extended header parsing (cannot panic on multi-byte UTF-8 boundaries).
//! - ZIP64 sentinel rejection, LFH-vs-CD filename/flag/method/size/CRC reconciliation, Unix
//!   symlink/special-file rejection, and DOS/NTFS reparse-point (`0x0400`) rejection.
//! - Strict brand binary allowlist and required binary set validation.

use std::collections::{BTreeMap, BTreeSet};

use agentchat_brand::Brand;
use miniz_oxide::inflate::stream::{InflateState, inflate};
use miniz_oxide::{DataFormat, MZFlush, MZStatus};

use crate::CliError;
use crate::update::{ArchiveFormat, MAX_UNCOMPRESSED_BYTES, PlatformTarget};

/// Windows `FILE_ATTRIBUTE_REPARSE_POINT` bit in ZIP DOS/NTFS external attributes.
const DOS_ATTR_REPARSE_POINT: u32 = 0x0400;
/// Windows `FILE_ATTRIBUTE_DIRECTORY` bit in ZIP DOS external attributes.
const DOS_ATTR_DIRECTORY: u32 = 0x0010;
/// ZIP64 extra field header ID.
const ZIP64_EXTRA_HEADER_ID: u16 = 0x0001;

/// Computes IEEE 802.3 CRC-32 (used by both gzip trailers and ZIP entries).
#[must_use]
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Extracts and strictly validates all binaries from a verified `.tar.gz` or `.zip` release archive.
///
/// Enforces that EVERY required archive binary (`agentchat`, `agentchatd`, `agentchat-mcp`,
/// `agentchat-install` with platform suffix) is present.
///
/// # Errors
/// Rejects malformed archives, CRC errors, absolute paths, `..` traversal, symlinks/hardlinks,
/// DOS/NTFS reparse points, ZIP64 sentinels, LFH/CD mismatches, unexpected filenames, duplicate
/// binaries, decompression bombs, or archives missing any required binary.
pub fn extract_release_archive(
    archive_bytes: &[u8],
    platform: PlatformTarget,
    brand: &Brand,
) -> Result<Vec<(String, Vec<u8>)>, CliError> {
    extract_release_archive_with_limit(archive_bytes, platform, brand, MAX_UNCOMPRESSED_BYTES)
}

/// Same as [`extract_release_archive`], with an explicit uncompressed byte budget (for testing).
///
/// # Errors
/// See [`extract_release_archive`].
pub fn extract_release_archive_with_limit(
    archive_bytes: &[u8],
    platform: PlatformTarget,
    brand: &Brand,
    max_uncompressed_bytes: usize,
) -> Result<Vec<(String, Vec<u8>)>, CliError> {
    let allowed: BTreeSet<String> = platform.allowed_binaries(brand).into_iter().collect();
    let extracted = match platform.format {
        ArchiveFormat::TarGz => {
            let tar_bytes = gunzip_bounded(archive_bytes, max_uncompressed_bytes)?;
            extract_tar_safe(&tar_bytes, &allowed)?
        }
        ArchiveFormat::Zip => extract_zip_safe(archive_bytes, &allowed, max_uncompressed_bytes)?,
    };

    for required in platform.required_archive_binaries(brand) {
        if !extracted.contains_key(&required) {
            return Err(CliError::Io(format!(
                "release archive is missing required binary `{required}`"
            )));
        }
    }
    Ok(extracted.into_iter().collect())
}

/// Validates an archive entry path.
///
/// - Rejects empty paths, NUL bytes, leading `/` or `\`, any backslash `\`, Windows drive prefixes,
///   and any `..` traversal segment.
/// - For regular files, allows either flat `<bin>` or single-level `<safe-dir>/<bin>` where `<bin>`
///   is strictly in `allowed`.
pub(crate) fn validate_archive_entry_path(
    raw: &str,
    is_dir: bool,
    allowed: &BTreeSet<String>,
) -> Result<Option<String>, CliError> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(CliError::Io("archive contains empty or NUL path".into()));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(CliError::Io(format!(
            "archive contains unsafe absolute path `{raw}`"
        )));
    }
    if raw.contains('\\') {
        return Err(CliError::Io(format!(
            "archive contains unsafe backslash path `{raw}`"
        )));
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(CliError::Io(format!(
            "archive contains unsafe drive-prefixed path `{raw}`"
        )));
    }

    let trimmed = raw.trim_end_matches('/');
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(CliError::Io(format!(
                "archive contains unsafe path traversal `{raw}`"
            )));
        }
        parts.push(seg);
    }

    if is_dir {
        if parts.len() > 1 {
            return Err(CliError::Io(format!(
                "archive contains unexpected nested directory `{raw}`"
            )));
        }
        return Ok(None);
    }

    let bin_name = match parts.as_slice() {
        [name] => *name,
        [_, name] => *name,
        _ => {
            return Err(CliError::Io(format!(
                "archive contains unexpected path depth `{raw}`"
            )));
        }
    };

    if !allowed.contains(bin_name) {
        return Err(CliError::Io(format!(
            "archive contains unexpected file `{raw}` (only known Agent Chat binaries are allowed)"
        )));
    }
    Ok(Some(bin_name.to_string()))
}

/// Decompresses a single- or multi-member RFC 1952 gzip stream with a hard total output ceiling
/// (`max_bytes`) and per-member CRC-32 + ISIZE verification.
///
/// # Errors
/// Rejects malformed gzip headers, decompression bombs exceeding `max_bytes`, trailing garbage,
/// or CRC-32/ISIZE mismatches.
pub fn gunzip_bounded(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, CliError> {
    if raw.len() < 18 {
        return Err(CliError::Io("truncated gzip archive".into()));
    }

    let mut total_out = Vec::new();
    let mut pos = 0usize;
    let mut member_count = 0usize;

    while pos < raw.len() {
        member_count += 1;
        if member_count > 1024 {
            return Err(CliError::Io(
                "gzip archive contains too many concatenated members".into(),
            ));
        }
        if raw.len().saturating_sub(pos) < 18 {
            return Err(CliError::Io("truncated gzip member".into()));
        }
        if raw[pos] != 0x1f || raw[pos + 1] != 0x8b {
            return Err(CliError::Io("archive is not a valid gzip stream".into()));
        }
        if raw[pos + 2] != 8 {
            return Err(CliError::Io(format!(
                "unsupported gzip compression method {}",
                raw[pos + 2]
            )));
        }
        let flg = raw[pos + 3];
        if flg & 0xE0 != 0 {
            return Err(CliError::Io("invalid reserved gzip header flags".into()));
        }

        let member_start = pos;
        pos += 10;
        let limit = raw.len().saturating_sub(8);

        // FEXTRA
        if flg & 0x04 != 0 {
            if pos + 2 > limit {
                return Err(CliError::Io("truncated gzip FEXTRA header".into()));
            }
            let xlen = usize::from(u16::from_le_bytes([raw[pos], raw[pos + 1]]));
            pos = pos
                .checked_add(2 + xlen)
                .ok_or_else(|| CliError::Io("gzip FEXTRA overflow".into()))?;
            if pos > limit {
                return Err(CliError::Io("truncated gzip FEXTRA data".into()));
            }
        }
        // FNAME
        if flg & 0x08 != 0 {
            while pos < limit && raw[pos] != 0 {
                pos += 1;
            }
            if pos >= limit {
                return Err(CliError::Io("unterminated gzip FNAME header".into()));
            }
            pos += 1;
        }
        // FCOMMENT
        if flg & 0x10 != 0 {
            while pos < limit && raw[pos] != 0 {
                pos += 1;
            }
            if pos >= limit {
                return Err(CliError::Io("unterminated gzip FCOMMENT header".into()));
            }
            pos += 1;
        }
        // FHCRC
        if flg & 0x02 != 0 {
            if pos + 2 > limit {
                return Err(CliError::Io("truncated gzip FHCRC header".into()));
            }
            let expected_hcrc = u16::from_le_bytes([raw[pos], raw[pos + 1]]);
            let actual_hcrc = (crc32_ieee(&raw[member_start..pos]) & 0xFFFF) as u16;
            if actual_hcrc != expected_hcrc {
                return Err(CliError::Io("gzip FHCRC header mismatch".into()));
            }
            pos += 2;
        }

        // Stream-inflate this member so we know exact consumed input bytes and enforce total cap.
        let mut state = InflateState::new_boxed(DataFormat::Raw);
        let mut member_out = Vec::new();
        let mut chunk = [0u8; 32 * 1024];
        let mut in_pos = pos;
        loop {
            let res = inflate(&mut state, &raw[in_pos..], &mut chunk, MZFlush::None);
            in_pos = in_pos
                .checked_add(res.bytes_consumed)
                .ok_or_else(|| CliError::Io("gzip input cursor overflow".into()))?;
            if res.bytes_written > 0 {
                let new_total = total_out
                    .len()
                    .saturating_add(member_out.len())
                    .saturating_add(res.bytes_written);
                if new_total > max_bytes {
                    return Err(CliError::Io(format!(
                        "gzip decompression exceeded maximum uncompressed limit ({max_bytes} bytes)"
                    )));
                }
                member_out.extend_from_slice(&chunk[..res.bytes_written]);
            }
            match res.status {
                Ok(MZStatus::StreamEnd) => break,
                Ok(MZStatus::Ok) => {
                    if res.bytes_consumed == 0 && res.bytes_written == 0 {
                        return Err(CliError::Io(
                            "truncated or stalled gzip deflate stream".into(),
                        ));
                    }
                }
                Ok(MZStatus::NeedDict) => {
                    return Err(CliError::Io("unsupported gzip preset dictionary".into()));
                }
                Err(err) => {
                    return Err(CliError::Io(format!("gzip decompression failed: {err:?}")));
                }
            }
        }

        if in_pos.saturating_add(8) > raw.len() {
            return Err(CliError::Io("truncated gzip trailer".into()));
        }
        let expected_crc = u32::from_le_bytes([
            raw[in_pos],
            raw[in_pos + 1],
            raw[in_pos + 2],
            raw[in_pos + 3],
        ]);
        let expected_isize = u32::from_le_bytes([
            raw[in_pos + 4],
            raw[in_pos + 5],
            raw[in_pos + 6],
            raw[in_pos + 7],
        ]);
        let actual_crc = crc32_ieee(&member_out);
        if actual_crc != expected_crc {
            return Err(CliError::Io(format!(
                "gzip CRC-32 mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
            )));
        }
        let actual_isize = (member_out.len() & 0xFFFF_FFFF) as u32;
        if actual_isize != expected_isize {
            return Err(CliError::Io(format!(
                "gzip ISIZE mismatch: expected {expected_isize}, got {actual_isize}"
            )));
        }

        total_out.extend_from_slice(&member_out);
        pos = in_pos + 8;
    }

    Ok(total_out)
}

fn parse_tar_cstr(slice: &[u8]) -> Result<String, CliError> {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    std::str::from_utf8(&slice[..end])
        .map(str::to_string)
        .map_err(|_| CliError::Io("tar header contains non-UTF-8 text".into()))
}

fn parse_tar_octal(field: &[u8]) -> Result<u64, CliError> {
    // Support GNU/POSIX base-256 binary encoding when high bit is set.
    if let Some(&first) = field.first()
        && first & 0x80 != 0
    {
        let mut val = u64::from(first & 0x7F);
        for &b in &field[1..] {
            val = val
                .checked_shl(8)
                .and_then(|v| v.checked_add(u64::from(b)))
                .ok_or_else(|| CliError::Io("tar binary size overflow".into()))?;
        }
        return Ok(val);
    }
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let text = std::str::from_utf8(&field[..end])
        .map_err(|_| CliError::Io("tar header numeric field is not UTF-8".into()))?
        .trim();
    if text.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(text, 8)
        .map_err(|_| CliError::Io(format!("invalid tar octal field `{text}`")))
}

fn verify_tar_header_checksum(header: &[u8; 512]) -> Result<(), CliError> {
    let stored = parse_tar_octal(&header[148..156])?;
    let mut unsigned_sum: u64 = 0;
    for (idx, &b) in header.iter().enumerate() {
        let byte = if (148..156).contains(&idx) { b' ' } else { b };
        unsigned_sum += u64::from(byte);
    }
    if unsigned_sum != stored {
        return Err(CliError::Io(format!(
            "invalid tar header checksum (expected {stored}, got {unsigned_sum})"
        )));
    }
    Ok(())
}

/// Byte-slice-safe PAX extended header parser (`<byte_len> <key>=<value>\n`).
///
/// Operates strictly on `&[u8]` before UTF-8 decoding so a malformed `byte_len` landing inside a
/// multi-byte UTF-8 sequence returns an error instead of panicking.
///
/// # Errors
/// Returns `CliError::Io` on malformed length prefixes, out-of-bounds lengths, missing newlines,
/// or invalid UTF-8 records.
pub fn parse_pax_path(data: &[u8]) -> Result<Option<String>, CliError> {
    let mut rest = data;
    let mut found_path = None;
    while !rest.is_empty() {
        let Some(space_idx) = rest.iter().position(|&b| b == b' ') else {
            return Err(CliError::Io("malformed PAX header record".into()));
        };
        let len_bytes = &rest[..space_idx];
        if len_bytes.is_empty() || !len_bytes.iter().all(u8::is_ascii_digit) {
            return Err(CliError::Io("invalid PAX record length".into()));
        }
        let len_str = std::str::from_utf8(len_bytes)
            .map_err(|_| CliError::Io("invalid PAX record length".into()))?;
        let rec_len: usize = len_str
            .parse()
            .map_err(|_| CliError::Io("invalid PAX record length".into()))?;
        // Record must cover `<len> <kv>\n`.
        if rec_len < space_idx + 2 || rec_len > rest.len() {
            return Err(CliError::Io("PAX record length out of bounds".into()));
        }
        let record_bytes = &rest[..rec_len];
        rest = &rest[rec_len..];
        if !record_bytes.ends_with(b"\n") {
            return Err(CliError::Io(
                "malformed PAX header record missing trailing newline".into(),
            ));
        }
        let record = std::str::from_utf8(record_bytes)
            .map_err(|_| CliError::Io("PAX extended header record is not valid UTF-8".into()))?;
        if let Some((_, kv)) = record.split_once(' ') {
            let kv = kv.strip_suffix('\n').unwrap_or(kv);
            if let Some((k, v)) = kv.split_once('=')
                && k == "path"
            {
                found_path = Some(v.to_string());
            }
        }
    }
    Ok(found_path)
}

pub(crate) fn extract_tar_safe(
    tar: &[u8],
    allowed: &BTreeSet<String>,
) -> Result<BTreeMap<String, Vec<u8>>, CliError> {
    let mut out = BTreeMap::new();
    let mut pos = 0usize;
    let mut pending_long_path: Option<String> = None;

    while pos < tar.len() {
        if pos + 512 > tar.len() {
            return Err(CliError::Io("truncated tar header block".into()));
        }
        let header: &[u8; 512] = tar[pos..pos + 512]
            .try_into()
            .map_err(|_| CliError::Io("tar header slice error".into()))?;
        if header.iter().all(|&b| b == 0) {
            break;
        }
        verify_tar_header_checksum(header)?;

        let size_u64 = parse_tar_octal(&header[124..136])?;
        let size = usize::try_from(size_u64)
            .map_err(|_| CliError::Io("tar entry size exceeds addressable memory".into()))?;
        let data_start = pos + 512;
        let data_end = data_start
            .checked_add(size)
            .ok_or_else(|| CliError::Io("tar entry size overflow".into()))?;
        if data_end > tar.len() {
            return Err(CliError::Io("truncated tar entry payload".into()));
        }
        let padded = size
            .checked_add(511)
            .map(|n| (n / 512) * 512)
            .ok_or_else(|| CliError::Io("tar block padding overflow".into()))?;
        let next_pos = data_start
            .checked_add(padded)
            .ok_or_else(|| CliError::Io("tar cursor overflow".into()))?;
        if next_pos > tar.len() {
            return Err(CliError::Io("truncated tar padding block".into()));
        }

        let payload = &tar[data_start..data_end];
        let typeflag = header[156];

        match typeflag {
            b'x' => {
                pending_long_path = parse_pax_path(payload)?;
            }
            b'g' => {
                // Global PAX metadata header (still validate syntax safely, ignore values).
                let _ = parse_pax_path(payload)?;
            }
            b'L' => {
                let raw_name = parse_tar_cstr(payload)?;
                pending_long_path = Some(raw_name);
            }
            b'0' | b'\0' | b'5' => {
                let entry_path = if let Some(p) = pending_long_path.take() {
                    p
                } else {
                    let name = parse_tar_cstr(&header[0..100])?;
                    let prefix = parse_tar_cstr(&header[345..500])?;
                    if prefix.is_empty() {
                        name
                    } else {
                        format!("{prefix}/{name}")
                    }
                };
                let is_dir = typeflag == b'5' || entry_path.ends_with('/');
                if let Some(bin_name) = validate_archive_entry_path(&entry_path, is_dir, allowed)? {
                    if out.contains_key(&bin_name) {
                        return Err(CliError::Io(format!(
                            "release archive contains duplicate binary `{bin_name}`"
                        )));
                    }
                    out.insert(bin_name, payload.to_vec());
                }
            }
            b'1' | b'2' => {
                return Err(CliError::Io(
                    "release archive contains forbidden symlink or hardlink entry".into(),
                ));
            }
            other => {
                return Err(CliError::Io(format!(
                    "release archive contains unsupported tar entry type `{}`",
                    other as char
                )));
            }
        }
        pos = next_pos;
    }

    Ok(out)
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, CliError> {
    let slice = buf
        .get(off..off + 2)
        .ok_or_else(|| CliError::Io("truncated ZIP archive".into()))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, CliError> {
    let slice = buf
        .get(off..off + 4)
        .ok_or_else(|| CliError::Io("truncated ZIP archive".into()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn reject_zip64_extra_fields(extra: &[u8]) -> Result<(), CliError> {
    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let header_id = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
        let data_size = usize::from(u16::from_le_bytes([extra[pos + 2], extra[pos + 3]]));
        if header_id == ZIP64_EXTRA_HEADER_ID {
            return Err(CliError::Io("ZIP64 archives are not supported".into()));
        }
        pos = pos
            .checked_add(4)
            .and_then(|p| p.checked_add(data_size))
            .ok_or_else(|| CliError::Io("ZIP extra field overflow".into()))?;
        if pos > extra.len() {
            return Err(CliError::Io("truncated ZIP extra field".into()));
        }
    }
    Ok(())
}

pub(crate) fn extract_zip_safe(
    zip: &[u8],
    allowed: &BTreeSet<String>,
    max_total_bytes: usize,
) -> Result<BTreeMap<String, Vec<u8>>, CliError> {
    if zip.len() < 22 {
        return Err(CliError::Io("truncated ZIP archive".into()));
    }
    let search_start = zip.len().saturating_sub(22 + 65_535);
    let mut eocd_pos = None;
    for i in (search_start..=zip.len() - 22).rev() {
        if zip[i..i + 4] == [0x50, 0x4b, 0x05, 0x06] {
            let comment_len = usize::from(read_u16_le(zip, i + 20)?);
            if i + 22 + comment_len == zip.len() {
                eocd_pos = Some(i);
                break;
            }
        }
    }
    let eocd =
        eocd_pos.ok_or_else(|| CliError::Io("ZIP End-of-Central-Directory not found".into()))?;

    let disk_num = read_u16_le(zip, eocd + 4)?;
    let cd_disk = read_u16_le(zip, eocd + 6)?;
    let entries_on_disk = read_u16_le(zip, eocd + 8)?;
    let entry_count_u16 = read_u16_le(zip, eocd + 10)?;
    let cd_size_u32 = read_u32_le(zip, eocd + 12)?;
    let cd_offset_u32 = read_u32_le(zip, eocd + 16)?;

    // Reject ZIP64 sentinels unconditionally.
    if disk_num == 0xFFFF
        || cd_disk == 0xFFFF
        || entries_on_disk == 0xFFFF
        || entry_count_u16 == 0xFFFF
        || cd_size_u32 == 0xFFFF_FFFF
        || cd_offset_u32 == 0xFFFF_FFFF
    {
        return Err(CliError::Io(
            "ZIP64 archives are not supported (sentinel detected in EOCD)".into(),
        ));
    }
    if disk_num != 0 || cd_disk != 0 || entries_on_disk != entry_count_u16 {
        return Err(CliError::Io(
            "multi-disk ZIP archives are not supported".into(),
        ));
    }

    let entry_count = usize::from(entry_count_u16);
    let cd_size = usize::try_from(cd_size_u32)
        .map_err(|_| CliError::Io("ZIP central directory size overflow".into()))?;
    let cd_offset = usize::try_from(cd_offset_u32)
        .map_err(|_| CliError::Io("ZIP central directory offset overflow".into()))?;
    let cd_end = cd_offset
        .checked_add(cd_size)
        .ok_or_else(|| CliError::Io("ZIP central directory bounds overflow".into()))?;
    if cd_end > eocd {
        return Err(CliError::Io("ZIP central directory out of bounds".into()));
    }

    let mut out = BTreeMap::new();
    let mut pos = cd_offset;
    let mut total_extracted = 0usize;

    for _ in 0..entry_count {
        if pos + 46 > cd_end || zip[pos..pos + 4] != [0x50, 0x4b, 0x01, 0x02] {
            return Err(CliError::Io("invalid ZIP central directory entry".into()));
        }
        let version_made_by = read_u16_le(zip, pos + 4)?;
        let flags = read_u16_le(zip, pos + 8)?;
        if flags & 0x0001 != 0 {
            return Err(CliError::Io(
                "encrypted ZIP entries are not supported".into(),
            ));
        }
        let method = read_u16_le(zip, pos + 10)?;
        let expected_crc = read_u32_le(zip, pos + 16)?;
        let comp_size_u32 = read_u32_le(zip, pos + 20)?;
        let uncomp_size_u32 = read_u32_le(zip, pos + 24)?;
        let name_len = usize::from(read_u16_le(zip, pos + 28)?);
        let extra_len = usize::from(read_u16_le(zip, pos + 30)?);
        let comment_len = usize::from(read_u16_le(zip, pos + 32)?);
        let disk_start = read_u16_le(zip, pos + 34)?;
        let external_attr = read_u32_le(zip, pos + 38)?;
        let local_offset_u32 = read_u32_le(zip, pos + 42)?;

        if comp_size_u32 == 0xFFFF_FFFF
            || uncomp_size_u32 == 0xFFFF_FFFF
            || local_offset_u32 == 0xFFFF_FFFF
            || disk_start == 0xFFFF
        {
            return Err(CliError::Io(
                "ZIP64 archives are not supported (sentinel detected in central directory)".into(),
            ));
        }
        if disk_start != 0 {
            return Err(CliError::Io("multi-disk ZIP entry is not supported".into()));
        }

        let comp_size = usize::try_from(comp_size_u32)
            .map_err(|_| CliError::Io("ZIP compressed size overflow".into()))?;
        let uncomp_size = usize::try_from(uncomp_size_u32)
            .map_err(|_| CliError::Io("ZIP uncompressed size overflow".into()))?;
        let local_offset = usize::try_from(local_offset_u32)
            .map_err(|_| CliError::Io("ZIP local header offset overflow".into()))?;

        // Reject Windows/NTFS symlinks, junctions, and reparse points in DOS attributes.
        if (external_attr & DOS_ATTR_REPARSE_POINT) != 0 {
            return Err(CliError::Io(
                "release ZIP archive contains forbidden DOS/NTFS reparse point or symlink".into(),
            ));
        }

        // Reject Unix symlinks and special files (FIFO, device, socket) when created on Unix/macOS.
        let host_os = version_made_by >> 8;
        if host_os == 3 || host_os == 19 {
            let mode = external_attr >> 16;
            let file_type = mode & 0o170000;
            if file_type == 0o120000 {
                return Err(CliError::Io(
                    "release ZIP archive contains forbidden symlink entry".into(),
                ));
            }
            if file_type != 0 && file_type != 0o100000 && file_type != 0o040000 {
                return Err(CliError::Io(format!(
                    "release ZIP archive contains forbidden special file mode {mode:#o}"
                )));
            }
        }

        let name_start = pos + 46;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| CliError::Io("ZIP name length overflow".into()))?;
        let extra_end = name_end
            .checked_add(extra_len)
            .ok_or_else(|| CliError::Io("ZIP extra length overflow".into()))?;
        let next_cd = extra_end
            .checked_add(comment_len)
            .ok_or_else(|| CliError::Io("ZIP central directory cursor overflow".into()))?;
        if next_cd > cd_end {
            return Err(CliError::Io("ZIP entry metadata out of bounds".into()));
        }
        reject_zip64_extra_fields(&zip[name_end..extra_end])?;

        let cd_name_bytes = &zip[name_start..name_end];
        let entry_path = std::str::from_utf8(cd_name_bytes)
            .map_err(|_| CliError::Io("ZIP entry name is not valid UTF-8".into()))?;

        pos = next_cd;

        let is_dir = entry_path.ends_with('/') && uncomp_size == 0;
        if !is_dir && (external_attr & DOS_ATTR_DIRECTORY) != 0 && uncomp_size > 0 {
            return Err(CliError::Io(format!(
                "release ZIP entry `{entry_path}` has DOS directory attribute with non-empty payload"
            )));
        }

        // Reconcile Local File Header against Central Directory BEFORE skipping or extracting.
        if local_offset + 30 > zip.len()
            || zip[local_offset..local_offset + 4] != [0x50, 0x4b, 0x03, 0x04]
        {
            return Err(CliError::Io("invalid ZIP local file header".into()));
        }
        let lfh_flags = read_u16_le(zip, local_offset + 6)?;
        let lfh_method = read_u16_le(zip, local_offset + 8)?;
        let lfh_crc = read_u32_le(zip, local_offset + 14)?;
        let lfh_comp_size = read_u32_le(zip, local_offset + 18)?;
        let lfh_uncomp_size = read_u32_le(zip, local_offset + 22)?;
        let lfh_name_len = usize::from(read_u16_le(zip, local_offset + 26)?);
        let lfh_extra_len = usize::from(read_u16_le(zip, local_offset + 28)?);

        if lfh_comp_size == 0xFFFF_FFFF || lfh_uncomp_size == 0xFFFF_FFFF {
            return Err(CliError::Io(
                "ZIP64 archives are not supported (sentinel detected in local file header)".into(),
            ));
        }
        if lfh_flags != flags {
            return Err(CliError::Io(format!(
                "ZIP LFH/CD flags mismatch for `{entry_path}` (LFH {lfh_flags:#x} != CD {flags:#x})"
            )));
        }
        if lfh_method != method {
            return Err(CliError::Io(format!(
                "ZIP LFH/CD compression method mismatch for `{entry_path}` (LFH {lfh_method} != CD {method})"
            )));
        }
        let has_data_descriptor = (flags & 0x0008) != 0;
        if has_data_descriptor {
            if lfh_crc != 0 || lfh_comp_size != 0 || lfh_uncomp_size != 0 {
                return Err(CliError::Io(format!(
                    "ZIP LFH data-descriptor entry `{entry_path}` has non-zero LFH size/CRC fields"
                )));
            }
        } else if lfh_crc != expected_crc
            || lfh_comp_size != comp_size_u32
            || lfh_uncomp_size != uncomp_size_u32
        {
            return Err(CliError::Io(format!(
                "ZIP LFH/CD size or CRC mismatch for `{entry_path}`"
            )));
        }

        let lfh_name_start = local_offset + 30;
        let lfh_name_end = lfh_name_start
            .checked_add(lfh_name_len)
            .ok_or_else(|| CliError::Io("ZIP local filename overflow".into()))?;
        let data_start = lfh_name_end
            .checked_add(lfh_extra_len)
            .ok_or_else(|| CliError::Io("ZIP local header overflow".into()))?;
        if data_start > zip.len() {
            return Err(CliError::Io("ZIP local header out of bounds".into()));
        }
        if &zip[lfh_name_start..lfh_name_end] != cd_name_bytes {
            return Err(CliError::Io(format!(
                "ZIP LFH/CD filename mismatch for `{entry_path}`"
            )));
        }
        reject_zip64_extra_fields(&zip[lfh_name_end..data_start])?;

        let Some(bin_name) = validate_archive_entry_path(entry_path, is_dir, allowed)? else {
            continue;
        };
        if out.contains_key(&bin_name) {
            return Err(CliError::Io(format!(
                "release archive contains duplicate binary `{bin_name}`"
            )));
        }
        if total_extracted.saturating_add(uncomp_size) > max_total_bytes {
            return Err(CliError::Io(
                "release ZIP exceeds maximum uncompressed size".into(),
            ));
        }

        let data_end = data_start
            .checked_add(comp_size)
            .ok_or_else(|| CliError::Io("ZIP entry data overflow".into()))?;
        if data_end > cd_offset || data_end > zip.len() {
            return Err(CliError::Io("ZIP entry data out of bounds".into()));
        }
        // When GP flag bit 3 (data descriptor) is set, parse and strictly verify the trailing
        // data descriptor immediately following the compressed payload (`astra-18`).
        if has_data_descriptor {
            let has_sig = zip
                .get(data_end..data_end + 4)
                .is_some_and(|sig| sig == [0x50, 0x4b, 0x07, 0x08]);
            let dd_fields_start = if has_sig { data_end + 4 } else { data_end };
            let dd_end = dd_fields_start
                .checked_add(12)
                .ok_or_else(|| CliError::Io("ZIP data descriptor overflow".into()))?;
            if dd_end > cd_offset || dd_end > zip.len() {
                return Err(CliError::Io(format!(
                    "ZIP entry `{entry_path}` has truncated or missing data descriptor"
                )));
            }
            let dd_crc = read_u32_le(zip, dd_fields_start)?;
            let dd_comp = read_u32_le(zip, dd_fields_start + 4)?;
            let dd_uncomp = read_u32_le(zip, dd_fields_start + 8)?;
            if dd_crc != expected_crc || dd_comp != comp_size_u32 || dd_uncomp != uncomp_size_u32 {
                return Err(CliError::Io(format!(
                    "ZIP data descriptor mismatch against central directory for `{entry_path}`"
                )));
            }
        }
        let raw_data = &zip[data_start..data_end];
        let remaining = max_total_bytes - total_extracted;
        let data = match method {
            0 => {
                if comp_size != uncomp_size {
                    return Err(CliError::Io("stored ZIP entry size mismatch".into()));
                }
                raw_data.to_vec()
            }
            8 => {
                let inflated =
                    miniz_oxide::inflate::decompress_to_vec_with_limit(raw_data, remaining)
                        .map_err(|e| CliError::Io(format!("ZIP inflate failed: {e:?}")))?;
                if inflated.len() != uncomp_size {
                    return Err(CliError::Io("ZIP inflated size mismatch".into()));
                }
                inflated
            }
            other => {
                return Err(CliError::Io(format!(
                    "unsupported ZIP compression method {other}"
                )));
            }
        };
        let actual_crc = crc32_ieee(&data);
        if actual_crc != expected_crc {
            return Err(CliError::Io(format!(
                "ZIP CRC-32 mismatch for `{bin_name}`: expected {expected_crc:#010x}, got {actual_crc:#010x}"
            )));
        }
        total_extracted += data.len();
        out.insert(bin_name, data);
    }

    Ok(out)
}
