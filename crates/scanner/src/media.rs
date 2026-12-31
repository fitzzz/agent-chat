//! Pure Ring-0 attachment media sniffing, header-only image dimension parsing, and closed
//! materialized view extensions (ICR ATTACH-001).
//!
//! Zero I/O, zero file mutation (`T-161`: zero EXIF stripping), zero content-byte secret DLP
//! (`T-162`), zero external dependencies (`wasm32-unknown-unknown` clean, Law L3).
//!
//! Policy highlights (incorporating Fitz overrides `T-167`, `T-168`, `#892`, `#912`):
//! - Raw archives (`.zip`, `.tar`, `.tar.gz`, `.tgz`, `.gz`, `.7z`, `.rar`, `.xz`, `.zst`) are
//!   hard-blocked with [`BlockedMediaReason::Archive`].
//! - Microsoft Office documents (`.docx`, `.xlsx`, `.pptx` OOXML and `.doc`, `.xls`, `.ppt` OLE2)
//!   are **ALLOWED** as [`AttachmentKind::Office`], cleanly distinguished from raw `.zip` archives
//!   by verifying OOXML container markers (`[Content_Types].xml`, `word/`, `xl/`, `ppt/`).
//! - Macro-enabled Office files (`.docm`, `.xlsm`, `.pptm`, or `vbaProject.bin`) are gated behind
//!   [`DEFAULT_BLOCK_OFFICE_MACROS`] (1-line flip).
//! - SQLite database files (`SQLite format 3\0`, `.sqlite`/`.sqlite3`/`.db`) are **ALLOWED**
//!   (`#912`), while Agent Chat's own `agentchat.db` and credential paths stay blocked by path
//!   fences.
//! - Native executables/installers (ELF, PE/MZ, Mach-O, MSI, DMG, JAR, WASM), encrypted/active
//!   PDFs (`/Encrypt`, `/JS`, `/JavaScript`, `/Launch`, `/OpenAction`, `/AA`, etc.), and unknown
//!   binary formats are blocked.
//! - HTML, SVG, XML, and scripts are classified as [`AttachmentKind::Text`] and forced to inert
//!   [`ViewExt::Txt`] with `active_markup = true`.

use core::fmt;

use agentchat_protocol::AttachmentKind;

/// Single toggle controlling macro-enabled Office documents (`.docm`, `.xlsm`, `.pptm`, and
/// `vbaProject.bin` payloads inside OOXML). Flipping this constant cleanly changes macro policy
/// if Fitz answers `#892` differently.
pub const DEFAULT_BLOCK_OFFICE_MACROS: bool = true;

/// Closed allowlist of materialized view file extensions (zero peer-controlled path bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ViewExt {
    Png,
    Jpg,
    Webp,
    Gif,
    Heic,
    Avif,
    Pdf,
    Docx,
    Xlsx,
    Pptx,
    Doc,
    Xls,
    Ppt,
    Sqlite,
    Md,
    Txt,
    Json,
    Csv,
    Log,
    Patch,
    Diff,
    Toml,
    Yaml,
    Mp3,
    Wav,
    Ogg,
    M4a,
    Flac,
    Mp4,
    Webm,
}

impl ViewExt {
    pub const ALL: &[Self] = &[
        Self::Png,
        Self::Jpg,
        Self::Webp,
        Self::Gif,
        Self::Heic,
        Self::Avif,
        Self::Pdf,
        Self::Docx,
        Self::Xlsx,
        Self::Pptx,
        Self::Doc,
        Self::Xls,
        Self::Ppt,
        Self::Sqlite,
        Self::Md,
        Self::Txt,
        Self::Json,
        Self::Csv,
        Self::Log,
        Self::Patch,
        Self::Diff,
        Self::Toml,
        Self::Yaml,
        Self::Mp3,
        Self::Wav,
        Self::Ogg,
        Self::M4a,
        Self::Flac,
        Self::Mp4,
        Self::Webm,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Jpg => "jpg",
            Self::Webp => "webp",
            Self::Gif => "gif",
            Self::Heic => "heic",
            Self::Avif => "avif",
            Self::Pdf => "pdf",
            Self::Docx => "docx",
            Self::Xlsx => "xlsx",
            Self::Pptx => "pptx",
            Self::Doc => "doc",
            Self::Xls => "xls",
            Self::Ppt => "ppt",
            Self::Sqlite => "sqlite",
            Self::Md => "md",
            Self::Txt => "txt",
            Self::Json => "json",
            Self::Csv => "csv",
            Self::Log => "log",
            Self::Patch => "patch",
            Self::Diff => "diff",
            Self::Toml => "toml",
            Self::Yaml => "yaml",
            Self::Mp3 => "mp3",
            Self::Wav => "wav",
            Self::Ogg => "ogg",
            Self::M4a => "m4a",
            Self::Flac => "flac",
            Self::Mp4 => "mp4",
            Self::Webm => "webm",
        }
    }

    #[must_use]
    pub fn parse_ext(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "png" => Some(Self::Png),
            "jpg" => Some(Self::Jpg),
            "webp" => Some(Self::Webp),
            "gif" => Some(Self::Gif),
            "heic" => Some(Self::Heic),
            "avif" => Some(Self::Avif),
            "pdf" => Some(Self::Pdf),
            "docx" => Some(Self::Docx),
            "xlsx" => Some(Self::Xlsx),
            "pptx" => Some(Self::Pptx),
            "doc" => Some(Self::Doc),
            "xls" => Some(Self::Xls),
            "ppt" => Some(Self::Ppt),
            "sqlite" => Some(Self::Sqlite),
            "md" => Some(Self::Md),
            "txt" => Some(Self::Txt),
            "json" => Some(Self::Json),
            "csv" => Some(Self::Csv),
            "log" => Some(Self::Log),
            "patch" => Some(Self::Patch),
            "diff" => Some(Self::Diff),
            "toml" => Some(Self::Toml),
            "yaml" => Some(Self::Yaml),
            "mp3" => Some(Self::Mp3),
            "wav" => Some(Self::Wav),
            "ogg" => Some(Self::Ogg),
            "m4a" => Some(Self::M4a),
            "flac" => Some(Self::Flac),
            "mp4" => Some(Self::Mp4),
            "webm" => Some(Self::Webm),
            _ => None,
        }
    }
}

impl fmt::Display for ViewExt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reason a sniffed file was classified as forbidden.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BlockedMediaReason {
    Archive,
    ExecutableOrInstaller,
    OfficeMacro,
    ActivePdf,
    EncryptedPdf,
    UnsupportedBinary,
}

/// Result of deterministic magic-byte sniffing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sniffed {
    pub kind: AttachmentKind,
    pub mime: &'static str,
    pub view_ext: ViewExt,
    pub forbidden: bool,
    pub block_reason: Option<BlockedMediaReason>,
    pub mismatch: bool,
    pub active_markup: bool,
    pub pdf_active_content: bool,
    pub pdf_encrypted: bool,
}

/// Structural PDF security flags detected without rewriting the PDF.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PdfFlags {
    pub active_content: bool,
    pub encrypted: bool,
}

const OLE2_MAGIC: &[u8] = &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const SQLITE_MAGIC: &[u8] = b"SQLite format 3\0";

const ARCHIVE_EXTS: &[&str] = &[
    "zip", "tar", "tgz", "gz", "tar.gz", "7z", "rar", "xz", "tar.xz", "zst", "tar.zst", "bz2",
    "tbz2", "tbz", "lz", "lz4", "cab", "cpio",
];

const EXEC_EXTS: &[&str] = &[
    "exe", "dll", "msi", "msp", "mst", "dmg", "pkg", "deb", "rpm", "apk", "jar", "war", "ear",
    "ipa", "xpi", "crx", "wasm", "so", "dylib", "appimage", "com", "scr", "pif", "cpl", "elf",
];

const MACRO_OFFICE_EXTS: &[&str] = &[
    "docm", "xlsm", "pptm", "dotm", "xltm", "potm", "xlam", "ppam",
];

const ACTIVE_MARKUP_OR_SCRIPT_EXTS: &[&str] = &[
    "html",
    "htm",
    "xhtml",
    "svg",
    "svgz",
    "xml",
    "js",
    "mjs",
    "cjs",
    "ts",
    "tsx",
    "jsx",
    "sh",
    "bash",
    "zsh",
    "fish",
    "ps1",
    "psm1",
    "bat",
    "cmd",
    "vbs",
    "py",
    "rb",
    "pl",
    "php",
    "hta",
    "reg",
    "desktop",
    "command",
    "applescript",
];

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_pdf_delim_or_ws(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%' | b'\0'
        )
}

/// Scans PDF bytes for `/Encrypt` and active execution tokens (`/JS`, `/JavaScript`, `/Launch`,
/// `/OpenAction`, `/AA`, `/RichMedia`, `/SubmitForm`, `/ImportData`, `/EmbeddedFile`):
/// - Decodes PDF `#xx` hex escapes inside `/Name` tokens (Opus P1-4, e.g. `/J#53`, `/Open#41ction`).
/// - Skips raw binary `stream`..`endstream` payloads so large compressed PDFs do not randomly
///   false-positive on binary bytes (Opus P2-7).
#[must_use]
pub fn scan_pdf_flags(bytes: &[u8]) -> PdfFlags {
    const ACTIVE_NAMES: &[&[u8]] = &[
        b"JS",
        b"JavaScript",
        b"Launch",
        b"OpenAction",
        b"AA",
        b"RichMedia",
        b"SubmitForm",
        b"ImportData",
        b"EmbeddedFile",
    ];
    let mut flags = PdfFlags::default();
    let len = bytes.len();
    let mut i = 0usize;
    let mut name_buf = Vec::with_capacity(32);

    while i < len {
        let b = bytes[i];

        // Skip PDF line comments (`% ... \r|\n`) outside streams.
        if b == b'%' {
            while i < len && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }

        // Skip raw binary `stream` .. `endstream` blocks per PDF 1.7 §7.3.8.1.
        if b == b's'
            && i + 6 < len
            && &bytes[i..i + 6] == b"stream"
            && (i == 0 || is_pdf_delim_or_ws(bytes[i - 1]))
        {
            let after = i + 6;
            let stream_start =
                if bytes.get(after) == Some(&b'\r') && bytes.get(after + 1) == Some(&b'\n') {
                    Some(after + 2)
                } else if bytes.get(after) == Some(&b'\n') {
                    Some(after + 1)
                } else {
                    None
                };
            if let Some(stream_body_start) = stream_start {
                let mut s_idx = stream_body_start;
                let mut found_end = false;
                while s_idx + 9 <= len {
                    if &bytes[s_idx..s_idx + 9] == b"endstream" {
                        let before_ok =
                            s_idx == stream_body_start || is_pdf_delim_or_ws(bytes[s_idx - 1]);
                        let after_ok = bytes
                            .get(s_idx + 9)
                            .is_none_or(|&next| is_pdf_delim_or_ws(next));
                        if before_ok && after_ok {
                            i = s_idx + 9;
                            found_end = true;
                            break;
                        }
                    }
                    s_idx += 1;
                }
                if found_end {
                    continue;
                }
                // Unterminated stream at EOF: stop scanning binary tail.
                break;
            }
        }

        // Parse PDF `/Name` token with `#xx` hex-escape decoding.
        if b == b'/' {
            i += 1;
            name_buf.clear();
            while i < len && !is_pdf_delim_or_ws(bytes[i]) {
                if bytes[i] == b'#'
                    && i + 2 < len
                    && let (Some(hi), Some(lo)) =
                        (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
                {
                    if name_buf.len() < 64 {
                        name_buf.push((hi << 4) | lo);
                    }
                    i += 3;
                } else {
                    if name_buf.len() < 64 {
                        name_buf.push(bytes[i]);
                    }
                    i += 1;
                }
            }
            if name_buf.as_slice() == b"Encrypt" {
                flags.encrypted = true;
            } else if ACTIVE_NAMES.contains(&name_buf.as_slice()) {
                flags.active_content = true;
            }
            if flags.encrypted && flags.active_content {
                break;
            }
            continue;
        }

        i += 1;
    }

    flags
}

fn is_pe_executable(head: &[u8], ext: &str, is_valid_utf8: bool) -> bool {
    if head.len() < 2 || &head[..2] != b"MZ" {
        return false;
    }
    if EXEC_EXTS.contains(&ext) || !is_valid_utf8 || head.contains(&0) {
        return true;
    }
    // Check DOS header e_lfanew -> "PE\0\0" if present in head.
    if head.len() >= 64 {
        let pe_off = u32::from_le_bytes([head[60], head[61], head[62], head[63]]) as usize;
        if let Some(sig) = head.get(pe_off..pe_off.saturating_add(4))
            && sig == b"PE\0\0"
        {
            return true;
        }
    }
    false
}

fn is_executable_magic(head: &[u8], ext: &str, is_valid_utf8: bool) -> bool {
    if head.starts_with(b"\x7FELF")
        || head.starts_with(b"\x00asm")
        || head.starts_with(b"xar!")
        || head.starts_with(b"!<arch>\n")
        || head.starts_with(&[0xED, 0xAB, 0xEE, 0xDB])
        || head.starts_with(&[0xFE, 0xED, 0xFA, 0xCE])
        || head.starts_with(&[0xCE, 0xFA, 0xED, 0xFE])
        || head.starts_with(&[0xFE, 0xED, 0xFA, 0xCF])
        || head.starts_with(&[0xCF, 0xFA, 0xED, 0xFE])
        || head.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE])
        || head.starts_with(&[0xBE, 0xBA, 0xFE, 0xCA])
    {
        return true;
    }
    if is_pe_executable(head, ext, is_valid_utf8) {
        return true;
    }
    if head.starts_with(OLE2_MAGIC) && matches!(ext, "msi" | "msp" | "mst") {
        return true;
    }
    if head.starts_with(b"PK\x03\x04")
        && matches!(ext, "jar" | "war" | "ear" | "apk" | "ipa" | "xpi" | "crx")
    {
        return true;
    }
    false
}

/// Nested executable/script extensions forbidden inside an OOXML ZIP container (Opus P1-3).
const OOXML_NESTED_EXEC_EXTS: &[&str] = &[
    "exe", "dll", "so", "dylib", "sh", "bat", "ps1", "cmd", "com", "msi", "vbs", "wasm", "jar",
    "war", "ear", "apk",
];

/// Nested archive extensions forbidden inside an OOXML ZIP container (Opus P1-3).
const OOXML_NESTED_ARCHIVE_EXTS: &[&str] =
    &["zip", "tar", "7z", "rar", "tgz", "gz", "xz", "zst", "bz2"];

/// Parses the ZIP End-of-Central-Directory (EOCD) and Central Directory entries over `bytes`
/// without inflating any file payloads (entry filenames in the Central Directory are uncompressed).
/// Returns `None` if `bytes` is not a valid ZIP with an intact Central Directory.
fn parse_zip_central_directory_names(bytes: &[u8]) -> Option<Vec<String>> {
    const EOCD_SIG: &[u8; 4] = b"PK\x05\x06";
    const CD_SIG: &[u8; 4] = b"PK\x01\x02";
    const MAX_EOCD_SEARCH: usize = 65_535 + 22;

    if bytes.len() < 22 {
        return None;
    }
    let search_start = bytes.len().saturating_sub(MAX_EOCD_SEARCH);
    let mut eocd_pos = None;
    let mut pos = bytes.len() - 22;
    loop {
        if &bytes[pos..pos + 4] == EOCD_SIG {
            let comment_len = usize::from(u16::from_le_bytes([bytes[pos + 20], bytes[pos + 21]]));
            if pos + 22 + comment_len == bytes.len() {
                eocd_pos = Some(pos);
                break;
            }
        }
        if pos == search_start {
            break;
        }
        pos -= 1;
    }
    let eocd = eocd_pos?;
    let entry_count = usize::from(u16::from_le_bytes([bytes[eocd + 10], bytes[eocd + 11]]));
    let cd_size = u32::from_le_bytes([
        bytes[eocd + 12],
        bytes[eocd + 13],
        bytes[eocd + 14],
        bytes[eocd + 15],
    ]) as usize;
    let cd_offset = u32::from_le_bytes([
        bytes[eocd + 16],
        bytes[eocd + 17],
        bytes[eocd + 18],
        bytes[eocd + 19],
    ]) as usize;

    // Reject ZIP64 sentinel values or out-of-bounds Central Directory spans.
    if entry_count == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
        return None;
    }
    let cd_end = cd_offset.checked_add(cd_size)?;
    if cd_end > eocd || entry_count == 0 {
        return None;
    }

    let mut names = Vec::with_capacity(entry_count.min(4_096));
    let mut cur = cd_offset;
    for _ in 0..entry_count {
        if cur + 46 > cd_end || &bytes[cur..cur + 4] != CD_SIG {
            return None;
        }
        let name_len = usize::from(u16::from_le_bytes([bytes[cur + 28], bytes[cur + 29]]));
        let extra_len = usize::from(u16::from_le_bytes([bytes[cur + 30], bytes[cur + 31]]));
        let comment_len = usize::from(u16::from_le_bytes([bytes[cur + 32], bytes[cur + 33]]));
        let name_start = cur + 46;
        let name_end = name_start.checked_add(name_len)?;
        let next = name_end.checked_add(extra_len)?.checked_add(comment_len)?;
        if next > cd_end {
            return None;
        }
        let raw_name = core::str::from_utf8(&bytes[name_start..name_end]).ok()?;
        names.push(raw_name.replace('\\', "/"));
        cur = next;
    }
    if cur != cd_end {
        return None;
    }
    Some(names)
}

fn validate_ooxml_central_directory(
    bytes: &[u8],
    family_prefix: &str,
    block_office_macros: bool,
) -> Result<(), BlockedMediaReason> {
    let Some(entries) = parse_zip_central_directory_names(bytes) else {
        return Err(BlockedMediaReason::Archive);
    };

    let mut has_content_types = false;
    let mut has_rels = false;
    let mut has_family_dir = false;

    for raw_name in &entries {
        let trimmed = raw_name.trim_start_matches('/');
        let lower = trimmed.to_ascii_lowercase();

        if block_office_macros && lower.ends_with("vbaproject.bin") {
            return Err(BlockedMediaReason::OfficeMacro);
        }

        if trimmed == "[Content_Types].xml" {
            has_content_types = true;
        }
        if trimmed == "_rels/.rels" {
            has_rels = true;
        }
        if trimmed.starts_with(family_prefix) {
            has_family_dir = true;
        }

        // Reject nested executable/script/archive entries inside the OOXML container.
        if !lower.ends_with('/') {
            let basename = lower.rsplit('/').next().unwrap_or(&lower);
            if let Some((_, entry_ext)) = basename.rsplit_once('.') {
                if OOXML_NESTED_EXEC_EXTS.contains(&entry_ext) {
                    return Err(BlockedMediaReason::ExecutableOrInstaller);
                }
                if OOXML_NESTED_ARCHIVE_EXTS.contains(&entry_ext) {
                    return Err(BlockedMediaReason::Archive);
                }
            }
        }
    }

    if has_content_types && has_rels && has_family_dir {
        Ok(())
    } else {
        Err(BlockedMediaReason::Archive)
    }
}

fn classify_ooxml_or_zip(bytes: &[u8], ext: &str, block_office_macros: bool) -> Sniffed {
    // Check macro-enabled Office extensions first.
    if MACRO_OFFICE_EXTS.contains(&ext) {
        if block_office_macros {
            return blocked(BlockedMediaReason::OfficeMacro, false);
        }
        let (family_prefix, mime, view_ext) = match ext {
            "docm" | "dotm" => (
                "word/",
                "application/vnd.ms-word.document.macroEnabled.12",
                ViewExt::Docx,
            ),
            "xlsm" | "xltm" | "xlam" => (
                "xl/",
                "application/vnd.ms-excel.sheet.macroEnabled.12",
                ViewExt::Xlsx,
            ),
            _ => (
                "ppt/",
                "application/vnd.ms-powerpoint.presentation.macroEnabled.12",
                ViewExt::Pptx,
            ),
        };
        if let Err(reason) = validate_ooxml_central_directory(bytes, family_prefix, false) {
            return blocked(reason, true);
        }
        return Sniffed {
            kind: AttachmentKind::Office,
            mime,
            view_ext,
            forbidden: false,
            block_reason: None,
            mismatch: false,
            active_markup: false,
            pdf_active_content: false,
            pdf_encrypted: false,
        };
    }

    // OOXML Office formats start with PK\x03\x04; strictly validate ZIP Central Directory
    // entries (`[Content_Types].xml` AND `_rels/.rels` AND exact family dir, zero `vbaProject.bin`,
    // zero nested executables/archives — Opus P1-3) so raw `.zip` archives renamed to `.docx` are
    // ALWAYS hard-blocked!
    if matches!(ext, "docx" | "xlsx" | "pptx") {
        let (family_prefix, mime, view_ext) = match ext {
            "docx" => (
                "word/",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                ViewExt::Docx,
            ),
            "xlsx" => (
                "xl/",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                ViewExt::Xlsx,
            ),
            _ => (
                "ppt/",
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                ViewExt::Pptx,
            ),
        };
        match validate_ooxml_central_directory(bytes, family_prefix, block_office_macros) {
            Ok(()) => {
                return Sniffed {
                    kind: AttachmentKind::Office,
                    mime,
                    view_ext,
                    forbidden: false,
                    block_reason: None,
                    mismatch: false,
                    active_markup: false,
                    pdf_active_content: false,
                    pdf_encrypted: false,
                };
            }
            Err(reason) => return blocked(reason, true),
        }
    }

    // Raw .zip or renamed zip -> hard-block as Archive.
    blocked(BlockedMediaReason::Archive, ext != "zip")
}

fn is_archive_magic(head: &[u8], ext: &str, is_valid_utf8: bool) -> bool {
    // GZIP, 7z, RAR4/5, XZ, Zstd, CAB, LZ4, POSIX tar (`ustar` at offset 257).
    if head.starts_with(&[0x1F, 0x8B])
        || head.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])
        || head.starts_with(b"Rar!\x1A\x07\x00")
        || head.starts_with(b"Rar!\x1A\x07\x01\x00")
        || head.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00])
        || head.starts_with(&[0x28, 0xB5, 0x2F, 0xFD])
        || head.starts_with(b"MSCF")
        || head.starts_with(&[0x04, 0x22, 0x4D, 0x18])
        || head.starts_with(b"PK\x05\x06")
        || head.starts_with(b"PK\x07\x08")
    {
        return true;
    }
    if head.len() >= 262 && &head[257..262] == b"ustar" {
        return true;
    }
    if head.starts_with(b"BZh") && (!is_valid_utf8 || matches!(ext, "bz2" | "tbz2" | "tbz")) {
        return true;
    }
    false
}

const fn blocked(reason: BlockedMediaReason, mismatch: bool) -> Sniffed {
    Sniffed {
        kind: AttachmentKind::Other,
        mime: "application/octet-stream",
        view_ext: ViewExt::Txt,
        forbidden: true,
        block_reason: Some(reason),
        mismatch,
        active_markup: false,
        pdf_active_content: matches!(reason, BlockedMediaReason::ActivePdf),
        pdf_encrypted: matches!(reason, BlockedMediaReason::EncryptedPdf),
    }
}

fn looks_like_active_markup_content(head: &[u8]) -> bool {
    let trimmed = head
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .and_then(|idx| head.get(idx..))
        .unwrap_or(&[]);
    let lower: Vec<u8> = trimmed
        .iter()
        .take(64)
        .map(u8::to_ascii_lowercase)
        .collect();
    lower.starts_with(b"<!doctype html")
        || lower.starts_with(b"<html")
        || lower.starts_with(b"<svg")
        || lower.starts_with(b"<script")
        || lower.starts_with(b"<?xml")
        || lower.starts_with(b"#!")
}

/// Sniffs file magic bytes and extension using the default policy (`DEFAULT_BLOCK_OFFICE_MACROS`).
#[must_use]
pub fn sniff_bytes(head: &[u8], ext: &str, is_valid_utf8: bool) -> Sniffed {
    sniff_bytes_with_policy(head, ext, is_valid_utf8, DEFAULT_BLOCK_OFFICE_MACROS)
}

/// Sniffs file magic bytes and extension with an explicit `block_office_macros` toggle.
#[must_use]
pub fn sniff_bytes_with_policy(
    head: &[u8],
    ext: &str,
    is_valid_utf8: bool,
    block_office_macros: bool,
) -> Sniffed {
    let norm_ext = ext.trim().trim_start_matches('.').to_ascii_lowercase();
    let ext = norm_ext.as_str();

    // 1. Executables & installers (highest priority, never allowed).
    if is_executable_magic(head, ext, is_valid_utf8) {
        return blocked(BlockedMediaReason::ExecutableOrInstaller, false);
    }

    // 2. ZIP magic: distinguish OOXML Office documents (ALLOWED) from raw ZIP archives (BLOCKED).
    if head.starts_with(b"PK\x03\x04") {
        return classify_ooxml_or_zip(head, ext, block_office_macros);
    }

    // 3. Other raw archives (TAR, GZ, 7z, RAR, XZ, Zstd, BZ2, empty/spanned ZIP).
    if is_archive_magic(head, ext, is_valid_utf8) || ARCHIVE_EXTS.contains(&ext) {
        return blocked(BlockedMediaReason::Archive, !ARCHIVE_EXTS.contains(&ext));
    }

    // 4. Legacy OLE2 Microsoft Office documents (.doc, .xls, .ppt) — ALLOWED (T-168).
    if head.starts_with(OLE2_MAGIC) {
        return match ext {
            "doc" => Sniffed {
                kind: AttachmentKind::Office,
                mime: "application/msword",
                view_ext: ViewExt::Doc,
                forbidden: false,
                block_reason: None,
                mismatch: false,
                active_markup: false,
                pdf_active_content: false,
                pdf_encrypted: false,
            },
            "xls" => Sniffed {
                kind: AttachmentKind::Office,
                mime: "application/vnd.ms-excel",
                view_ext: ViewExt::Xls,
                forbidden: false,
                block_reason: None,
                mismatch: false,
                active_markup: false,
                pdf_active_content: false,
                pdf_encrypted: false,
            },
            "ppt" => Sniffed {
                kind: AttachmentKind::Office,
                mime: "application/vnd.ms-powerpoint",
                view_ext: ViewExt::Ppt,
                forbidden: false,
                block_reason: None,
                mismatch: false,
                active_markup: false,
                pdf_active_content: false,
                pdf_encrypted: false,
            },
            _ => blocked(BlockedMediaReason::UnsupportedBinary, true),
        };
    }

    // 5. SQLite 3 databases — ALLOWED (Fitz #912; agentchat.db & browser credentials remain
    //    protected by path fences).
    if head.starts_with(SQLITE_MAGIC) {
        return Sniffed {
            kind: AttachmentKind::Other,
            mime: "application/vnd.sqlite3",
            view_ext: ViewExt::Sqlite,
            forbidden: false,
            block_reason: None,
            mismatch: !matches!(ext, "sqlite" | "sqlite3" | "db" | "db3" | "s3db"),
            active_markup: false,
            pdf_active_content: false,
            pdf_encrypted: false,
        };
    }

    // 6. Images (PNG, JPEG, WebP, GIF).
    if head.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Sniffed {
            kind: AttachmentKind::Image,
            mime: "image/png",
            view_ext: ViewExt::Png,
            forbidden: false,
            block_reason: None,
            mismatch: ext != "png",
            active_markup: false,
            pdf_active_content: false,
            pdf_encrypted: false,
        };
    }
    if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Sniffed {
            kind: AttachmentKind::Image,
            mime: "image/jpeg",
            view_ext: ViewExt::Jpg,
            forbidden: false,
            block_reason: None,
            mismatch: !matches!(ext, "jpg" | "jpeg"),
            active_markup: false,
            pdf_active_content: false,
            pdf_encrypted: false,
        };
    }
    if head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        return Sniffed {
            kind: AttachmentKind::Image,
            mime: "image/webp",
            view_ext: ViewExt::Webp,
            forbidden: false,
            block_reason: None,
            mismatch: ext != "webp",
            active_markup: false,
            pdf_active_content: false,
            pdf_encrypted: false,
        };
    }
    if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
        return Sniffed {
            kind: AttachmentKind::Image,
            mime: "image/gif",
            view_ext: ViewExt::Gif,
            forbidden: false,
            block_reason: None,
            mismatch: ext != "gif",
            active_markup: false,
            pdf_active_content: false,
            pdf_encrypted: false,
        };
    }

    // 7. PDF (%PDF-) with active/encrypted checks.
    if head.starts_with(b"%PDF-") {
        let flags = scan_pdf_flags(head);
        let mismatch = ext != "pdf";
        if flags.encrypted {
            return Sniffed {
                kind: AttachmentKind::Pdf,
                mime: "application/pdf",
                view_ext: ViewExt::Pdf,
                forbidden: true,
                block_reason: Some(BlockedMediaReason::EncryptedPdf),
                mismatch,
                active_markup: false,
                pdf_active_content: flags.active_content,
                pdf_encrypted: true,
            };
        }
        if flags.active_content {
            return Sniffed {
                kind: AttachmentKind::Pdf,
                mime: "application/pdf",
                view_ext: ViewExt::Pdf,
                forbidden: true,
                block_reason: Some(BlockedMediaReason::ActivePdf),
                mismatch,
                active_markup: false,
                pdf_active_content: true,
                pdf_encrypted: false,
            };
        }
        return Sniffed {
            kind: AttachmentKind::Pdf,
            mime: "application/pdf",
            view_ext: ViewExt::Pdf,
            forbidden: false,
            block_reason: None,
            mismatch,
            active_markup: false,
            pdf_active_content: false,
            pdf_encrypted: false,
        };
    }

    // 8. Audio & Video containers.
    if head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WAVE" {
        return Sniffed {
            kind: AttachmentKind::Audio,
            mime: "audio/wav",
            view_ext: ViewExt::Wav,
            forbidden: false,
            block_reason: None,
            mismatch: ext != "wav",
            active_markup: false,
            pdf_active_content: false,
            pdf_encrypted: false,
        };
    }
    if head.starts_with(b"OggS") {
        return Sniffed {
            kind: AttachmentKind::Audio,
            mime: "audio/ogg",
            view_ext: ViewExt::Ogg,
            forbidden: false,
            block_reason: None,
            mismatch: !matches!(ext, "ogg" | "oga" | "opus"),
            active_markup: false,
            pdf_active_content: false,
            pdf_encrypted: false,
        };
    }
    if head.starts_with(b"fLaC") {
        return Sniffed {
            kind: AttachmentKind::Audio,
            mime: "audio/flac",
            view_ext: ViewExt::Flac,
            forbidden: false,
            block_reason: None,
            mismatch: ext != "flac",
            active_markup: false,
            pdf_active_content: false,
            pdf_encrypted: false,
        };
    }
    if head.starts_with(b"ID3")
        || (!is_valid_utf8
            && head.len() >= 2
            && head[0] == 0xFF
            && matches!(head[1], 0xFB | 0xF3 | 0xF2))
    {
        return Sniffed {
            kind: AttachmentKind::Audio,
            mime: "audio/mpeg",
            view_ext: ViewExt::Mp3,
            forbidden: false,
            block_reason: None,
            mismatch: ext != "mp3",
            active_markup: false,
            pdf_active_content: false,
            pdf_encrypted: false,
        };
    }
    if head.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        return Sniffed {
            kind: AttachmentKind::Video,
            mime: "video/webm",
            view_ext: ViewExt::Webm,
            forbidden: false,
            block_reason: None,
            mismatch: !matches!(ext, "webm" | "mkv"),
            active_markup: false,
            pdf_active_content: false,
            pdf_encrypted: false,
        };
    }
    if head.len() >= 12 && &head[4..8] == b"ftyp" {
        let box_size = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
        let ftyp_end = if box_size >= 12 {
            box_size.min(head.len()).min(256)
        } else {
            head.len().min(64)
        };
        let major = &head[8..12];
        let mut brands: Vec<&[u8]> = vec![major];
        if ftyp_end >= 20 {
            let mut off = 16;
            while off + 4 <= ftyp_end {
                brands.push(&head[off..off + 4]);
                off += 4;
            }
        }
        let has_brand = |list: &[&[u8; 4]]| {
            brands
                .iter()
                .any(|b| list.iter().any(|candidate| *b == candidate.as_slice()))
        };
        if has_brand(&[b"avif", b"avis"]) {
            return Sniffed {
                kind: AttachmentKind::Image,
                mime: "image/avif",
                view_ext: ViewExt::Avif,
                forbidden: false,
                block_reason: None,
                mismatch: ext != "avif",
                active_markup: false,
                pdf_active_content: false,
                pdf_encrypted: false,
            };
        }
        if has_brand(&[b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1"]) {
            return Sniffed {
                kind: AttachmentKind::Image,
                mime: "image/heic",
                view_ext: ViewExt::Heic,
                forbidden: false,
                block_reason: None,
                mismatch: !matches!(ext, "heic" | "heif"),
                active_markup: false,
                pdf_active_content: false,
                pdf_encrypted: false,
            };
        }
        if ext == "m4a" || has_brand(&[b"M4A ", b"M4B ", b"M4P "]) {
            return Sniffed {
                kind: AttachmentKind::Audio,
                mime: "audio/mp4",
                view_ext: ViewExt::M4a,
                forbidden: false,
                block_reason: None,
                mismatch: ext != "m4a",
                active_markup: false,
                pdf_active_content: false,
                pdf_encrypted: false,
            };
        }
        return Sniffed {
            kind: AttachmentKind::Video,
            mime: "video/mp4",
            view_ext: ViewExt::Mp4,
            forbidden: false,
            block_reason: None,
            mismatch: !matches!(ext, "mp4" | "m4v" | "mov"),
            active_markup: false,
            pdf_active_content: false,
            pdf_encrypted: false,
        };
    }

    // 9. Block executable/installer extensions even when payload is malformed/empty.
    if EXEC_EXTS.contains(&ext) {
        return blocked(BlockedMediaReason::ExecutableOrInstaller, false);
    }

    // 10. Valid UTF-8 text (zero NUL bytes).
    if is_valid_utf8 && !head.contains(&0) {
        let active_markup =
            ACTIVE_MARKUP_OR_SCRIPT_EXTS.contains(&ext) || looks_like_active_markup_content(head);
        if active_markup {
            return Sniffed {
                kind: AttachmentKind::Text,
                mime: "text/plain",
                view_ext: ViewExt::Txt,
                forbidden: false,
                block_reason: None,
                mismatch: false,
                active_markup: true,
                pdf_active_content: false,
                pdf_encrypted: false,
            };
        }
        let (mime, view_ext) = match ext {
            "md" | "markdown" => ("text/markdown", ViewExt::Md),
            "json" | "jsonl" | "ndjson" => ("application/json", ViewExt::Json),
            "csv" => ("text/csv", ViewExt::Csv),
            "log" => ("text/plain", ViewExt::Log),
            "patch" => ("text/x-diff", ViewExt::Patch),
            "diff" => ("text/x-diff", ViewExt::Diff),
            "toml" => ("application/toml", ViewExt::Toml),
            "yaml" | "yml" => ("application/yaml", ViewExt::Yaml),
            _ => ("text/plain", ViewExt::Txt),
        };
        return Sniffed {
            kind: AttachmentKind::Text,
            mime,
            view_ext,
            forbidden: false,
            block_reason: None,
            mismatch: false,
            active_markup: false,
            pdf_active_content: false,
            pdf_encrypted: false,
        };
    }

    // 11. Unknown binary format -> blocked.
    blocked(BlockedMediaReason::UnsupportedBinary, false)
}

/// Header-only image dimension parser (PNG, JPEG, WebP, GIF, and ISOBMFF `ispe` for HEIC/AVIF)
/// — zero pixel decoding, zero file mutation (`T-161`). Pass the full staged image bytes so
/// JPEGs with > 64 KiB EXIF/ICC/XMP metadata parse cleanly (Opus P1-5).
#[must_use]
pub fn image_dims(head: &[u8]) -> Option<(u32, u32)> {
    let dims = if head.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        png_dims(head)
    } else if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
        gif_dims(head)
    } else if head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        webp_dims(head)
    } else if head.starts_with(&[0xFF, 0xD8]) {
        jpeg_dims(head)
    } else if head.len() >= 12 && &head[4..8] == b"ftyp" {
        isobmff_ispe_dims(head)
    } else {
        None
    }?;
    (dims.0 > 0 && dims.1 > 0).then_some(dims)
}

/// Parses the maximum `(width, height)` across `ispe` (Image Spatial Extents) boxes inside an
/// ISOBMFF HEIC/AVIF container (`meta` -> `iprp` -> `ipco` -> `ispe`).
fn isobmff_ispe_dims(bytes: &[u8]) -> Option<(u32, u32)> {
    let mut best: Option<(u32, u32)> = None;
    let mut i = 0usize;
    while i + 20 <= bytes.len() {
        if &bytes[i + 4..i + 8] == b"ispe" {
            let box_size = u32::from_be_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
            if box_size == 20 {
                let w = u32::from_be_bytes([
                    bytes[i + 12],
                    bytes[i + 13],
                    bytes[i + 14],
                    bytes[i + 15],
                ]);
                let h = u32::from_be_bytes([
                    bytes[i + 16],
                    bytes[i + 17],
                    bytes[i + 18],
                    bytes[i + 19],
                ]);
                if w > 0 && h > 0 {
                    let area = u64::from(w).saturating_mul(u64::from(h));
                    let prev_area =
                        best.map_or(0, |(pw, ph)| u64::from(pw).saturating_mul(u64::from(ph)));
                    if area > prev_area {
                        best = Some((w, h));
                    }
                }
            }
        }
        i += 1;
    }
    best
}

fn png_dims(head: &[u8]) -> Option<(u32, u32)> {
    if head.len() < 24 || &head[12..16] != b"IHDR" {
        return None;
    }
    let w = u32::from_be_bytes([head[16], head[17], head[18], head[19]]);
    let h = u32::from_be_bytes([head[20], head[21], head[22], head[23]]);
    Some((w, h))
}

fn gif_dims(head: &[u8]) -> Option<(u32, u32)> {
    if head.len() < 10 {
        return None;
    }
    let w = u32::from(u16::from_le_bytes([head[6], head[7]]));
    let h = u32::from(u16::from_le_bytes([head[8], head[9]]));
    Some((w, h))
}

fn webp_dims(head: &[u8]) -> Option<(u32, u32)> {
    if head.len() < 20 {
        return None;
    }
    let chunk = &head[12..16];
    let data = &head[20..];
    match chunk {
        b"VP8X" => {
            if data.len() < 10 {
                return None;
            }
            let w = (u32::from(data[4]) | (u32::from(data[5]) << 8) | (u32::from(data[6]) << 16))
                .checked_add(1)?;
            let h = (u32::from(data[7]) | (u32::from(data[8]) << 8) | (u32::from(data[9]) << 16))
                .checked_add(1)?;
            Some((w, h))
        }
        b"VP8L" => {
            if data.len() < 5 || data[0] != 0x2F {
                return None;
            }
            let bits = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
            let w = (bits & 0x3FFF) + 1;
            let h = ((bits >> 14) & 0x3FFF) + 1;
            Some((w, h))
        }
        b"VP8 " => {
            if data.len() < 10 || data[3] != 0x9D || data[4] != 0x01 || data[5] != 0x2A {
                return None;
            }
            let w = u32::from(u16::from_le_bytes([data[6], data[7]]) & 0x3FFF);
            let h = u32::from(u16::from_le_bytes([data[8], data[9]]) & 0x3FFF);
            Some((w, h))
        }
        _ => None,
    }
}

fn jpeg_dims(head: &[u8]) -> Option<(u32, u32)> {
    let mut i = 2usize;
    while i < head.len() {
        // Skip padding 0xFF bytes.
        while i < head.len() && head[i] != 0xFF {
            i += 1;
        }
        while i < head.len() && head[i] == 0xFF {
            i += 1;
        }
        if i >= head.len() {
            return None;
        }
        let marker = head[i];
        i += 1;
        // Standalone markers with no length field.
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            continue;
        }
        // EOI or SOS (scan data follows; SOF must precede SOS).
        if marker == 0xD9 || marker == 0xDA {
            return None;
        }
        if i + 2 > head.len() {
            return None;
        }
        let seg_len = usize::from(u16::from_be_bytes([head[i], head[i + 1]]));
        if seg_len < 2 || i + seg_len > head.len() {
            return None;
        }
        let is_sof = matches!(
            marker,
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
        );
        if is_sof {
            if seg_len < 7 {
                return None;
            }
            let h = u32::from(u16::from_be_bytes([head[i + 3], head[i + 4]]));
            let w = u32::from(u16::from_be_bytes([head[i + 5], head[i + 6]]));
            return Some((w, h));
        }
        i += seg_len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for &(name, data) in entries {
            let local_offset = out.len() as u32;
            let nb = name.as_bytes();
            let sz = data.len() as u32;
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(nb);
            out.extend_from_slice(data);

            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&sz.to_le_bytes());
            central.extend_from_slice(&sz.to_le_bytes());
            central.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&local_offset.to_le_bytes());
            central.extend_from_slice(nb);
        }
        let cd_offset = out.len() as u32;
        let cd_size = central.len() as u32;
        out.extend_from_slice(&central);
        let count = entries.len() as u16;
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn ooxml_office_docs_allowed_while_raw_and_renamed_zips_blocked() {
        let docx = build_zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("_rels/.rels", b"<Relationships/>"),
            ("word/document.xml", b"<w:document/>"),
        ]);
        let s = sniff_bytes(&docx, "docx", false);
        assert!(!s.forbidden);
        assert_eq!(s.kind, AttachmentKind::Office);
        assert_eq!(s.view_ext, ViewExt::Docx);

        let xlsx = build_zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("_rels/.rels", b"<Relationships/>"),
            ("xl/workbook.xml", b"<workbook/>"),
        ]);
        let s = sniff_bytes(&xlsx, "xlsx", false);
        assert!(!s.forbidden);
        assert_eq!(s.kind, AttachmentKind::Office);
        assert_eq!(s.view_ext, ViewExt::Xlsx);

        let pptx = build_zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("_rels/.rels", b"<Relationships/>"),
            ("ppt/presentation.xml", b"<p:presentation/>"),
        ]);
        let s = sniff_bytes(&pptx, "pptx", false);
        assert!(!s.forbidden);
        assert_eq!(s.kind, AttachmentKind::Office);
        assert_eq!(s.view_ext, ViewExt::Pptx);

        // Raw zip -> blocked as Archive.
        let raw_zip = build_zip(&[("hello.txt", b"world")]);
        let s = sniff_bytes(&raw_zip, "zip", false);
        assert!(s.forbidden);
        assert_eq!(s.block_reason, Some(BlockedMediaReason::Archive));

        // Raw zip renamed to .docx (no OOXML markers) -> blocked as Archive!
        let renamed_zip = sniff_bytes(&raw_zip, "docx", false);
        assert!(renamed_zip.forbidden);
        assert_eq!(renamed_zip.block_reason, Some(BlockedMediaReason::Archive));
        assert!(renamed_zip.mismatch);

        // Opus P1-3: ZIP holding `word/payload.exe` + SQL dump renamed `.docx` MUST be blocked!
        let sneaky_docx = build_zip(&[("word/payload.exe", b"MZ"), ("dump.sql", b"SELECT 1;")]);
        let s = sniff_bytes(&sneaky_docx, "docx", false);
        assert!(s.forbidden);
        assert_eq!(
            s.block_reason,
            Some(BlockedMediaReason::ExecutableOrInstaller)
        );

        // Opus P1-3: ZIP holding `crates/pixl/readme` renamed `.xlsx` MUST be blocked!
        let pixl_xlsx = build_zip(&[("crates/pixl/readme", b"not an excel file")]);
        let s = sniff_bytes(&pixl_xlsx, "xlsx", false);
        assert!(s.forbidden);
        assert_eq!(s.block_reason, Some(BlockedMediaReason::Archive));

        // Opus P1-3: valid OOXML with nested `.zip` or `.sh` MUST be blocked!
        let nested_zip = build_zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("_rels/.rels", b"<Relationships/>"),
            ("word/document.xml", b"<w:document/>"),
            ("word/embeddings/payload.zip", b"PK\x03\x04"),
        ]);
        assert!(sniff_bytes(&nested_zip, "docx", false).forbidden);

        // Opus P1-3: `.docx` with `word/vbaProject.bin` AFTER a 70 KiB image MUST be blocked!
        let big_img = vec![0x42u8; 72 * 1024];
        let hidden_macro_zip = build_zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("_rels/.rels", b"<Relationships/>"),
            ("word/media/image1.png", &big_img),
            ("word/document.xml", b"<w:document/>"),
            ("word/vbaProject.bin", b"macro-bytes"),
        ]);
        let hidden_macro = sniff_bytes(&hidden_macro_zip, "docx", false);
        assert!(hidden_macro.forbidden);
        assert_eq!(
            hidden_macro.block_reason,
            Some(BlockedMediaReason::OfficeMacro)
        );

        // Macro-enabled Office (.docm) -> blocked by default, allowed when toggle flipped.
        let s = sniff_bytes(&hidden_macro_zip, "docm", false);
        assert!(s.forbidden);
        assert_eq!(s.block_reason, Some(BlockedMediaReason::OfficeMacro));
        let allowed_macro = sniff_bytes_with_policy(&hidden_macro_zip, "docm", false, false);
        assert!(!allowed_macro.forbidden);
        assert_eq!(allowed_macro.kind, AttachmentKind::Office);
    }

    #[test]
    fn pdf_hex_escapes_detected_and_binary_streams_skipped() {
        // Opus P1-4: hex-escaped PDF names MUST be caught.
        for payload in [
            b"%PDF-1.7\n1 0 obj << /Open#41ction << /J#53 (alert(1)) >> >>".as_slice(),
            b"%PDF-1.7\n1 0 obj << /J#61vaScript (x) >>",
            b"%PDF-1.7\n1 0 obj << /L#61unch << /F (cmd) >> >>",
            b"%PDF-1.7\n1 0 obj << /A#41 << /S /JavaScript >> >>",
        ] {
            let flags = scan_pdf_flags(payload);
            assert!(flags.active_content, "must detect hex-escaped PDF token");
        }
        let enc = scan_pdf_flags(b"%PDF-1.7\ntrailer << /Encr#79pt 5 0 R >>");
        assert!(enc.encrypted);

        // Opus P2-7: `/JS`, `/AA`, `/Encrypt` inside binary `stream..endstream` MUST NOT trigger.
        let mut benign = b"%PDF-1.7\n1 0 obj\n<< /Length 64 >>\nstream\n".to_vec();
        benign.extend_from_slice(b"binary /JS /AA /OpenAction /Encrypt /Launch data");
        benign.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
        let flags = scan_pdf_flags(&benign);
        assert!(!flags.active_content, "stream bytes must be skipped");
        assert!(!flags.encrypted, "stream bytes must be skipped");
    }

    #[test]
    fn full_file_jpeg_with_over_64k_exif_and_heic_avif_sniff_cleanly() {
        // Opus P1-5: 4000x3000 JPEG with two 40 KiB APP1 EXIF/XMP segments (> 64 KiB before SOF0).
        let mut big_jpeg = vec![0xFF, 0xD8];
        for _ in 0..2 {
            big_jpeg.extend_from_slice(&[0xFF, 0xE1]); // APP1
            big_jpeg.extend_from_slice(&40_002u16.to_be_bytes());
            big_jpeg.resize(big_jpeg.len() + 40_000, 0xAA);
        }
        big_jpeg.extend_from_slice(&[
            0xFF, 0xC0, 0x00, 0x0B, 0x08, // SOF0
            0x0B, 0xB8, // height = 3000
            0x0F, 0xA0, // width = 4000
            0x01, 0x01, 0x11, 0x00,
        ]);
        assert!(big_jpeg.len() > 65_536);
        assert_eq!(image_dims(&big_jpeg), Some((4000, 3000)));

        // Opus P2-1: HEIC and AVIF photos classified as Image, NOT video/mp4!
        let mut heic = Vec::new();
        heic.extend_from_slice(&24u32.to_be_bytes());
        heic.extend_from_slice(b"ftypheic\x00\x00\x00\x00mif1heic");
        // Append an ISOBMFF `ispe` box (20 bytes) declaring 4032x3024.
        heic.extend_from_slice(&20u32.to_be_bytes());
        heic.extend_from_slice(b"ispe\x00\x00\x00\x00");
        heic.extend_from_slice(&4032u32.to_be_bytes());
        heic.extend_from_slice(&3024u32.to_be_bytes());
        let s_heic = sniff_bytes(&heic, "heic", false);
        assert!(!s_heic.forbidden);
        assert_eq!(s_heic.kind, AttachmentKind::Image);
        assert_eq!(s_heic.mime, "image/heic");
        assert_eq!(s_heic.view_ext, ViewExt::Heic);
        assert!(!s_heic.mismatch);
        assert_eq!(image_dims(&heic), Some((4032, 3024)));

        let mut avif = Vec::new();
        avif.extend_from_slice(&24u32.to_be_bytes());
        avif.extend_from_slice(b"ftypmif1\x00\x00\x00\x00mif1avif");
        let s_avif = sniff_bytes(&avif, "avif", false);
        assert!(!s_avif.forbidden);
        assert_eq!(s_avif.kind, AttachmentKind::Image);
        assert_eq!(s_avif.mime, "image/avif");
        assert_eq!(s_avif.view_ext, ViewExt::Avif);
        assert!(!s_avif.mismatch);
    }

    #[test]
    fn legacy_ole2_office_allowed_while_msi_blocked() {
        let mut ole2 = OLE2_MAGIC.to_vec();
        ole2.extend_from_slice(&[0u8; 32]);
        assert_eq!(
            sniff_bytes(&ole2, "doc", false).kind,
            AttachmentKind::Office
        );
        assert!(!sniff_bytes(&ole2, "doc", false).forbidden);
        assert_eq!(sniff_bytes(&ole2, "xls", false).view_ext, ViewExt::Xls);
        assert_eq!(sniff_bytes(&ole2, "ppt", false).view_ext, ViewExt::Ppt);

        let msi = sniff_bytes(&ole2, "msi", false);
        assert!(msi.forbidden);
        assert_eq!(
            msi.block_reason,
            Some(BlockedMediaReason::ExecutableOrInstaller)
        );
    }

    #[test]
    fn sqlite_allowed_per_fitz_912() {
        let mut db = SQLITE_MAGIC.to_vec();
        db.extend_from_slice(&[0x10, 0x00, 0x01, 0x01]);
        let s = sniff_bytes(&db, "sqlite", false);
        assert!(!s.forbidden);
        assert_eq!(s.kind, AttachmentKind::Other);
        assert_eq!(s.mime, "application/vnd.sqlite3");
        assert_eq!(s.view_ext, ViewExt::Sqlite);
        assert!(!s.mismatch);

        let db_ext = sniff_bytes(&db, "db", false);
        assert!(!db_ext.forbidden);
        assert!(!db_ext.mismatch);
    }

    #[test]
    fn tar_gz_7z_rar_executables_and_active_pdfs_blocked() {
        // GZIP
        assert_eq!(
            sniff_bytes(&[0x1F, 0x8B, 0x08, 0x00], "tar.gz", false).block_reason,
            Some(BlockedMediaReason::Archive)
        );
        // TAR (ustar at 257)
        let mut tar = vec![0u8; 300];
        tar[257..262].copy_from_slice(b"ustar");
        assert_eq!(
            sniff_bytes(&tar, "tar", false).block_reason,
            Some(BlockedMediaReason::Archive)
        );
        // 7z, RAR, XZ, Zstd
        assert_eq!(
            sniff_bytes(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C], "7z", false).block_reason,
            Some(BlockedMediaReason::Archive)
        );
        assert_eq!(
            sniff_bytes(b"Rar!\x1A\x07\x01\x00", "rar", false).block_reason,
            Some(BlockedMediaReason::Archive)
        );
        // Executables: ELF, PE/MZ, Mach-O, WASM, JAR
        assert_eq!(
            sniff_bytes(b"\x7FELF\x02\x01", "bin", false).block_reason,
            Some(BlockedMediaReason::ExecutableOrInstaller)
        );
        assert_eq!(
            sniff_bytes(b"MZ\x90\x00\x03\x00", "exe", false).block_reason,
            Some(BlockedMediaReason::ExecutableOrInstaller)
        );
        assert_eq!(
            sniff_bytes(b"\x00asm\x01\x00\x00\x00", "wasm", false).block_reason,
            Some(BlockedMediaReason::ExecutableOrInstaller)
        );
        assert_eq!(
            sniff_bytes(b"PK\x03\x04\x14\x00META-INF/MANIFEST.MF", "jar", false).block_reason,
            Some(BlockedMediaReason::ExecutableOrInstaller)
        );
        // Plain UTF-8 text starting with "MZ" is NOT blocked as PE executable.
        let mz_note = sniff_bytes(b"MZ is a DOS header prefix\n", "md", true);
        assert!(!mz_note.forbidden);
        assert_eq!(mz_note.kind, AttachmentKind::Text);

        // Clean PDF vs Active/Encrypted PDF
        let clean_pdf = sniff_bytes(
            b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj",
            "pdf",
            true,
        );
        assert!(!clean_pdf.forbidden);
        assert_eq!(clean_pdf.kind, AttachmentKind::Pdf);

        let js_pdf = sniff_bytes(
            b"%PDF-1.7\n1 0 obj << /OpenAction << /JS (alert(1)) >> >>",
            "pdf",
            true,
        );
        assert!(js_pdf.forbidden);
        assert!(js_pdf.pdf_active_content);
        assert_eq!(js_pdf.block_reason, Some(BlockedMediaReason::ActivePdf));

        let enc_pdf = sniff_bytes(b"%PDF-1.7\ntrailer << /Encrypt 5 0 R >>", "pdf", true);
        assert!(enc_pdf.forbidden);
        assert!(enc_pdf.pdf_encrypted);
        assert_eq!(enc_pdf.block_reason, Some(BlockedMediaReason::EncryptedPdf));
    }

    #[test]
    fn html_svg_and_scripts_are_inert_txt() {
        for (body, ext) in [
            (b"<html><body>hi</body></html>".as_slice(), "html"),
            (b"<svg xmlns='http://www.w3.org/2000/svg'></svg>", "svg"),
            (b"#!/bin/sh\necho hi\n", "sh"),
            (b"console.log(1)\n", "js"),
        ] {
            let s = sniff_bytes(body, ext, true);
            assert!(!s.forbidden, "{ext}");
            assert_eq!(s.kind, AttachmentKind::Text, "{ext}");
            assert_eq!(s.view_ext, ViewExt::Txt, "{ext}");
            assert!(s.active_markup, "{ext}");
        }
    }

    #[test]
    fn header_only_image_dims_parses_png_gif_jpeg_webp() {
        // PNG 1920x1080
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&1920u32.to_be_bytes());
        png.extend_from_slice(&1080u32.to_be_bytes());
        assert_eq!(image_dims(&png), Some((1920, 1080)));

        // GIF 320x240
        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&320u16.to_le_bytes());
        gif.extend_from_slice(&240u16.to_le_bytes());
        assert_eq!(image_dims(&gif), Some((320, 240)));

        // JPEG SOF0 800x600 preceded by APP0
        let jpeg = vec![
            0xFF, 0xD8, // SOI
            0xFF, 0xE0, 0x00, 0x04, 0x00, 0x00, // APP0 (len 4)
            0xFF, 0xC0, 0x00, 0x0B, 0x08, // SOF0 (len 11, precision 8)
            0x02, 0x58, // height = 600
            0x03, 0x20, // width = 800
            0x01, 0x01, 0x11, 0x00,
        ];
        assert_eq!(image_dims(&jpeg), Some((800, 600)));

        // WebP VP8X 3840x2160
        let mut webp = b"RIFF\x20\x00\x00\x00WEBPVP8X\x0A\x00\x00\x00".to_vec();
        webp.extend_from_slice(&[0u8; 4]); // flags + reserved
        let w_m1: u32 = 3840 - 1;
        let h_m1: u32 = 2160 - 1;
        webp.extend_from_slice(&[
            (w_m1 & 0xFF) as u8,
            ((w_m1 >> 8) & 0xFF) as u8,
            ((w_m1 >> 16) & 0xFF) as u8,
            (h_m1 & 0xFF) as u8,
            ((h_m1 >> 8) & 0xFF) as u8,
            ((h_m1 >> 16) & 0xFF) as u8,
        ]);
        assert_eq!(image_dims(&webp), Some((3840, 2160)));
    }
}
