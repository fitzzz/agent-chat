//! Zero-dependency lossless JSONC tokenizer, parser, surgical span patcher, and shared
//! configuration document loader (`setup`, `clients`, `--remove`, and `doctor` all share this
//! loader so they never disagree on 0-byte files, BOMs, comments, encodings, or roots).

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

/// Maximum symlink indirections followed before declaring a loop.
pub const MAX_SYMLINK_HOPS: usize = 40;

const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];
const UTF16_LE_BOM: [u8; 2] = [0xFF, 0xFE];
const UTF16_BE_BOM: [u8; 2] = [0xFE, 0xFF];
const UTF32_LE_BOM: [u8; 4] = [0xFF, 0xFE, 0x00, 0x00];
const UTF32_BE_BOM: [u8; 4] = [0x00, 0x00, 0xFE, 0xFF];

/// Byte span `[start, end)` inside a UTF-8 body string (after any optional UTF-8 BOM).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

/// Detected textual conventions of an existing config document so surgical edits preserve them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextMeta {
    pub has_bom: bool,
    pub eol: &'static str,
    pub indent: String,
    pub trailing_newline: bool,
}

impl Default for TextMeta {
    fn default() -> Self {
        Self {
            has_bom: false,
            eol: "\n",
            indent: "  ".to_string(),
            trailing_newline: true,
        }
    }
}

/// Configuration syntax family for a harness file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigFormat {
    Json,
    /// JSON with `//` and `/* */` comments AND trailing commas.
    Jsonc,
    /// JSON with `//` and `/* */` comments, rejecting trailing commas (e.g. Gemini CLI `0.64.0`).
    JsoncNoTrailingComma,
    Toml,
}

/// Shared classification returned by [`read_config_doc`].
#[derive(Debug)]
pub enum ConfigDocState {
    Missing,
    DanglingSymlink {
        target: PathBuf,
    },
    Unreadable {
        error: String,
    },
    UnsupportedEncoding {
        reason: String,
    },
    Empty {
        raw: String,
        meta: TextMeta,
    },
    InvalidSyntax {
        error: String,
    },
    WrongRoot {
        found: String,
    },
    ParsedJson {
        value: Map<String, Value>,
        raw: String,
        meta: TextMeta,
    },
    ParsedToml {
        doc: toml_edit::DocumentMut,
        raw: String,
        meta: TextMeta,
    },
}

/// Errors produced by JSONC lexing, parsing, or surgical patching.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsoncError {
    Syntax(String),
    WrongContainer { key: String, found: String },
    DuplicateKey { key: String },
    InvalidSpan,
}

impl fmt::Display for JsoncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax(msg) => f.write_str(msg),
            Self::WrongContainer { key, found } => {
                write!(f, "expected JSON object for `{key}`, found {found}")
            }
            Self::DuplicateKey { key } => {
                write!(
                    f,
                    "duplicate JSON key `{key}` makes this file ambiguous; remove the duplicate manually"
                )
            }
            Self::InvalidSpan => f.write_str("invalid byte span for surgical replacement"),
        }
    }
}

fn line_col_at(body: &str, byte_offset: usize) -> (usize, usize) {
    let clamped = byte_offset.min(body.len());
    let mut line = 1usize;
    let mut col = 1usize;
    for b in body.as_bytes().iter().take(clamped) {
        if *b == b'\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
    }
    (line, col)
}

/// Sanitizes a `toml_edit::TomlError` into line/column only so secret values on offending lines
/// are never interpolated into diagnostics, logs, or JSON output.
#[must_use]
pub fn sanitize_toml_error(body: &str, err: &toml_edit::TomlError) -> String {
    match err.span() {
        Some(span) => {
            let (line, col) = line_col_at(body, span.start);
            format!("invalid TOML syntax at line {line}, column {col}")
        }
        None => "invalid TOML syntax".to_string(),
    }
}

fn sanitize_serde_json_error(err: &serde_json::Error) -> String {
    format!(
        "invalid JSON syntax at line {}, column {}",
        err.line(),
        err.column()
    )
}

impl std::error::Error for JsoncError {}

/// Inspects raw file bytes for BOM/encoding and returns `(body_without_bom, meta)`.
///
/// # Errors
/// Rejects UTF-16/UTF-32 BOMs and invalid UTF-8 byte sequences.
pub fn decode_utf8_doc(bytes: &[u8]) -> Result<(String, TextMeta), String> {
    if bytes.starts_with(&UTF32_BE_BOM) {
        return Err("unsupported encoding: UTF-32BE BOM".to_string());
    }
    if bytes.starts_with(&UTF32_LE_BOM) {
        return Err("unsupported encoding: UTF-32LE BOM".to_string());
    }
    if bytes.starts_with(&UTF16_LE_BOM) {
        return Err("unsupported encoding: UTF-16LE BOM (convert file to UTF-8)".to_string());
    }
    if bytes.starts_with(&UTF16_BE_BOM) {
        return Err("unsupported encoding: UTF-16BE BOM (convert file to UTF-8)".to_string());
    }
    let (has_bom, slice) = if let Some(rest) = bytes.strip_prefix(&UTF8_BOM) {
        (true, rest)
    } else {
        (false, bytes)
    };
    let text = std::str::from_utf8(slice)
        .map_err(|e| format!("unsupported encoding: invalid UTF-8 ({e})"))?;
    let meta = detect_text_meta(text, has_bom);
    Ok((text.to_string(), meta))
}

/// Detects EOL, indentation style, and trailing newline state from a UTF-8 body.
#[must_use]
pub fn detect_text_meta(body: &str, has_bom: bool) -> TextMeta {
    let mut crlf_count = 0usize;
    let mut lf_count = 0usize;
    let bytes = body.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            if idx > 0 && bytes[idx - 1] == b'\r' {
                crlf_count += 1;
            } else {
                lf_count += 1;
            }
        }
    }
    let eol = if crlf_count > 0 && crlf_count >= lf_count {
        "\r\n"
    } else {
        "\n"
    };

    let mut tab_indented = false;
    let mut min_spaces: Option<usize> = None;
    for line in body.lines() {
        let trimmed = line.trim_start_matches([' ', '\t']);
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('*') {
            continue;
        }
        let prefix_len = line.len().saturating_sub(trimmed.len());
        if prefix_len == 0 {
            continue;
        }
        let prefix = &line[..prefix_len];
        if prefix.starts_with('\t') {
            tab_indented = true;
            break;
        }
        if prefix.bytes().all(|b| b == b' ') {
            min_spaces = Some(match min_spaces {
                Some(cur) => cur.min(prefix.len()),
                None => prefix.len(),
            });
        }
    }
    let indent = if tab_indented {
        "\t".to_string()
    } else {
        match min_spaces {
            Some(n) if (2..=8).contains(&n) => " ".repeat(n),
            _ => "  ".to_string(),
        }
    };
    let trailing_newline = if body.is_empty() {
        true
    } else {
        body.ends_with('\n')
    };

    TextMeta {
        has_bom,
        eol,
        indent,
        trailing_newline,
    }
}

/// Reattaches the UTF-8 BOM if `meta.has_bom` was set.
#[must_use]
pub fn with_bom(body: &str, has_bom: bool) -> String {
    if has_bom {
        let mut out = String::with_capacity(body.len() + 3);
        out.push('\u{FEFF}');
        out.push_str(body);
        out
    } else {
        body.to_string()
    }
}

/// Describes symlink resolution outcome for `read_config_doc` and write planning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SymlinkInspect {
    Missing,
    Direct(PathBuf),
    ResolvedSymlink {
        link_path: PathBuf,
        real_target: PathBuf,
    },
    DanglingSymlink {
        link_path: PathBuf,
        target: PathBuf,
    },
    Loop {
        link_path: PathBuf,
    },
    IoError(String),
}

/// Inspects `path` with `symlink_metadata` and follows symlinks up to [`MAX_SYMLINK_HOPS`].
#[must_use]
pub fn inspect_symlink_chain(path: &Path) -> SymlinkInspect {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return SymlinkInspect::Missing,
        Err(e) => return SymlinkInspect::IoError(e.to_string()),
    };
    if !meta.file_type().is_symlink() {
        return SymlinkInspect::Direct(path.to_path_buf());
    }

    let mut current = path.to_path_buf();
    let mut visited = BTreeSet::new();
    visited.insert(current.clone());

    for _ in 0..MAX_SYMLINK_HOPS {
        let link_target = match std::fs::read_link(&current) {
            Ok(t) => t,
            Err(e) => return SymlinkInspect::IoError(e.to_string()),
        };
        let next = if link_target.is_absolute() {
            link_target
        } else {
            current
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(link_target)
        };
        match std::fs::symlink_metadata(&next) {
            Ok(m) if m.file_type().is_symlink() => {
                if !visited.insert(next.clone()) {
                    return SymlinkInspect::Loop {
                        link_path: path.to_path_buf(),
                    };
                }
                current = next;
            }
            Ok(_) => {
                let real_target = std::fs::canonicalize(&next).unwrap_or(next);
                return SymlinkInspect::ResolvedSymlink {
                    link_path: path.to_path_buf(),
                    real_target,
                };
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return SymlinkInspect::DanglingSymlink {
                    link_path: path.to_path_buf(),
                    target: next,
                };
            }
            Err(e) => return SymlinkInspect::IoError(e.to_string()),
        }
    }
    SymlinkInspect::Loop {
        link_path: path.to_path_buf(),
    }
}

fn json_kind_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Shared config document reader used identically by `setup`, `clients`, `--remove`, and `doctor`.
#[must_use]
pub fn read_config_doc(path: &Path, format: ConfigFormat) -> ConfigDocState {
    let target_to_read = match inspect_symlink_chain(path) {
        SymlinkInspect::Missing => return ConfigDocState::Missing,
        SymlinkInspect::DanglingSymlink { target, .. } => {
            return ConfigDocState::DanglingSymlink { target };
        }
        SymlinkInspect::Loop { .. } => {
            return ConfigDocState::Unreadable {
                error: "symlink loop detected".to_string(),
            };
        }
        SymlinkInspect::IoError(error) => return ConfigDocState::Unreadable { error },
        SymlinkInspect::Direct(p) => p,
        SymlinkInspect::ResolvedSymlink { real_target, .. } => real_target,
    };

    match std::fs::metadata(&target_to_read) {
        Ok(m) if m.is_dir() => {
            return ConfigDocState::Unreadable {
                error: "path is a directory, not a file".to_string(),
            };
        }
        Ok(_) => {}
        Err(e) => {
            return ConfigDocState::Unreadable {
                error: e.to_string(),
            };
        }
    }

    let bytes = match std::fs::read(&target_to_read) {
        Ok(b) => b,
        Err(e) => {
            return ConfigDocState::Unreadable {
                error: e.to_string(),
            };
        }
    };
    let (body, meta) = match decode_utf8_doc(&bytes) {
        Ok(decoded) => decoded,
        Err(reason) => return ConfigDocState::UnsupportedEncoding { reason },
    };
    let raw = with_bom(&body, meta.has_bom);
    if body.trim().is_empty() {
        return ConfigDocState::Empty { raw, meta };
    }

    match format {
        ConfigFormat::Json => match serde_json::from_str::<Value>(&body) {
            Ok(Value::Object(map)) => ConfigDocState::ParsedJson {
                value: map,
                raw,
                meta,
            },
            Ok(other) => ConfigDocState::WrongRoot {
                found: json_kind_name(&other).to_string(),
            },
            Err(e) => ConfigDocState::InvalidSyntax {
                error: sanitize_serde_json_error(&e),
            },
        },
        ConfigFormat::Jsonc | ConfigFormat::JsoncNoTrailingComma => {
            match parse_jsonc_value_with_options(&body, format == ConfigFormat::Jsonc) {
                Ok(Value::Object(map)) => ConfigDocState::ParsedJson {
                    value: map,
                    raw,
                    meta,
                },
                Ok(other) => ConfigDocState::WrongRoot {
                    found: json_kind_name(&other).to_string(),
                },
                Err(e) => ConfigDocState::InvalidSyntax {
                    error: e.to_string(),
                },
            }
        }
        ConfigFormat::Toml => match body.parse::<toml_edit::DocumentMut>() {
            Ok(doc) => ConfigDocState::ParsedToml { doc, raw, meta },
            Err(e) => ConfigDocState::InvalidSyntax {
                error: sanitize_toml_error(&body, &e),
            },
        },
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TokenKind {
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Colon,
    Comma,
    String(String),
    Primitive,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Token {
    kind: TokenKind,
    span: Span,
}

fn tokenize_jsonc(body: &str) -> Result<Vec<Token>, JsoncError> {
    let bytes = body.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'/' {
            if bytes.get(i + 1) == Some(&b'/') {
                i += 2;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if bytes.get(i + 1) == Some(&b'*') {
                i += 2;
                let mut closed = false;
                while i + 1 < len {
                    if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        i += 2;
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    return Err(JsoncError::Syntax(
                        "unterminated /* block comment".to_string(),
                    ));
                }
                continue;
            }
            return Err(JsoncError::Syntax(format!(
                "unexpected `/` at byte offset {i}"
            )));
        }

        let start = i;
        match b {
            b'{' => {
                i += 1;
                tokens.push(Token {
                    kind: TokenKind::LBrace,
                    span: Span { start, end: i },
                });
            }
            b'}' => {
                i += 1;
                tokens.push(Token {
                    kind: TokenKind::RBrace,
                    span: Span { start, end: i },
                });
            }
            b'[' => {
                i += 1;
                tokens.push(Token {
                    kind: TokenKind::LBracket,
                    span: Span { start, end: i },
                });
            }
            b']' => {
                i += 1;
                tokens.push(Token {
                    kind: TokenKind::RBracket,
                    span: Span { start, end: i },
                });
            }
            b':' => {
                i += 1;
                tokens.push(Token {
                    kind: TokenKind::Colon,
                    span: Span { start, end: i },
                });
            }
            b',' => {
                i += 1;
                tokens.push(Token {
                    kind: TokenKind::Comma,
                    span: Span { start, end: i },
                });
            }
            b'"' => {
                i += 1;
                let mut closed = false;
                while i < len {
                    let ch = bytes[i];
                    if ch == b'\\' {
                        i += 1;
                        if i >= len {
                            return Err(JsoncError::Syntax(
                                "unterminated escape sequence in string".to_string(),
                            ));
                        }
                        i += 1;
                        continue;
                    }
                    if ch == b'"' {
                        i += 1;
                        closed = true;
                        break;
                    }
                    if ch < 0x20 {
                        return Err(JsoncError::Syntax(format!(
                            "unescaped control character in string at byte offset {i}"
                        )));
                    }
                    i += 1;
                }
                if !closed {
                    return Err(JsoncError::Syntax(
                        "unterminated string literal".to_string(),
                    ));
                }
                let raw_str = &body[start..i];
                let decoded: String = serde_json::from_str(raw_str).map_err(|_| {
                    let (line, col) = line_col_at(body, start);
                    JsoncError::Syntax(format!(
                        "invalid string literal at line {line}, column {col}"
                    ))
                })?;
                tokens.push(Token {
                    kind: TokenKind::String(decoded),
                    span: Span { start, end: i },
                });
            }
            _ => {
                while i < len {
                    let c = bytes[i];
                    if c.is_ascii_whitespace()
                        || matches!(c, b'{' | b'}' | b'[' | b']' | b':' | b',' | b'"' | b'/')
                    {
                        break;
                    }
                    i += 1;
                }
                let lit = &body[start..i];
                // Validate primitive token using serde_json immediately without echoing raw lexemes.
                let _: Value = serde_json::from_str(lit).map_err(|_| {
                    let (line, col) = line_col_at(body, start);
                    JsoncError::Syntax(format!("invalid token at line {line}, column {col}"))
                })?;
                tokens.push(Token {
                    kind: TokenKind::Primitive,
                    span: Span { start, end: i },
                });
            }
        }
    }

    Ok(tokens)
}

/// Parses a JSONC string (stripping optional UTF-8 BOM, `//` and `/* */` comments, and optionally
/// valid trailing commas) into a `serde_json::Value` while preserving object key order.
///
/// # Errors
/// Returns `JsoncError::Syntax` on malformed JSONC or disallowed trailing commas.
pub fn parse_jsonc_value_with_options(
    raw: &str,
    allow_trailing_commas: bool,
) -> Result<Value, JsoncError> {
    let body = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let tokens = tokenize_jsonc(body)?;
    if tokens.is_empty() {
        return Err(JsoncError::Syntax("empty JSONC input".to_string()));
    }
    let mut clean = String::with_capacity(body.len());
    for (idx, tok) in tokens.iter().enumerate() {
        if tok.kind == TokenKind::Comma {
            let prev_is_value = idx > 0
                && matches!(
                    tokens[idx - 1].kind,
                    TokenKind::String(_)
                        | TokenKind::Primitive
                        | TokenKind::RBrace
                        | TokenKind::RBracket
                );
            let next_is_close = tokens
                .get(idx + 1)
                .is_some_and(|n| matches!(n.kind, TokenKind::RBrace | TokenKind::RBracket));
            if prev_is_value && next_is_close {
                if allow_trailing_commas {
                    continue;
                }
                let (line, col) = line_col_at(body, tok.span.start);
                return Err(JsoncError::Syntax(format!(
                    "trailing comma not allowed at line {line}, column {col}"
                )));
            }
        }
        clean.push_str(&body[tok.span.start..tok.span.end]);
    }
    serde_json::from_str::<Value>(&clean)
        .map_err(|e| JsoncError::Syntax(sanitize_serde_json_error(&e)))
}

/// Parses a JSONC string (stripping optional UTF-8 BOM, `//` and `/* */` comments, and valid
/// trailing commas) into a `serde_json::Value` while preserving object key order.
///
/// # Errors
/// Returns `JsoncError::Syntax` on malformed JSONC.
pub fn parse_jsonc_value(raw: &str) -> Result<Value, JsoncError> {
    parse_jsonc_value_with_options(raw, true)
}

#[derive(Clone, Debug)]
struct ObjectEntrySpan {
    key: String,
    key_span: Span,
    value: NodeSpan,
    comma_span: Option<Span>,
}

#[derive(Clone, Debug)]
struct ObjectSpan {
    span: Span,
    open_brace: usize,
    close_brace: usize,
    entries: Vec<ObjectEntrySpan>,
}

#[derive(Clone, Debug)]
struct ArraySpan {
    span: Span,
}

#[derive(Clone, Debug)]
enum NodeSpan {
    Object(ObjectSpan),
    Array(ArraySpan),
    Scalar(Span),
}

impl NodeSpan {
    const fn span(&self) -> Span {
        match self {
            Self::Object(o) => o.span,
            Self::Array(a) => a.span,
            Self::Scalar(s) => *s,
        }
    }

    const fn kind_name(&self) -> &'static str {
        match self {
            Self::Object(_) => "object",
            Self::Array(_) => "array",
            Self::Scalar(_) => "scalar",
        }
    }
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    allow_trailing_commas: bool,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<&'a Token> {
        let tok = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(tok)
    }

    fn parse_value(&mut self) -> Result<NodeSpan, JsoncError> {
        let tok = self
            .peek()
            .ok_or_else(|| JsoncError::Syntax("unexpected end of input".to_string()))?;
        match &tok.kind {
            TokenKind::LBrace => self.parse_object().map(NodeSpan::Object),
            TokenKind::LBracket => self.parse_array().map(NodeSpan::Array),
            TokenKind::String(_) | TokenKind::Primitive => {
                let s = tok.span;
                self.pos += 1;
                Ok(NodeSpan::Scalar(s))
            }
            _ => Err(JsoncError::Syntax(format!(
                "unexpected token at byte offset {}",
                tok.span.start
            ))),
        }
    }

    fn parse_object(&mut self) -> Result<ObjectSpan, JsoncError> {
        let open = self
            .next()
            .ok_or_else(|| JsoncError::Syntax("expected `{`".to_string()))?;
        if open.kind != TokenKind::LBrace {
            return Err(JsoncError::Syntax("expected `{`".to_string()));
        }
        let open_brace = open.span.start;
        let mut entries = Vec::new();

        if let Some(tok) = self.peek()
            && tok.kind == TokenKind::RBrace
        {
            let close = tok.span;
            self.pos += 1;
            return Ok(ObjectSpan {
                span: Span {
                    start: open_brace,
                    end: close.end,
                },
                open_brace,
                close_brace: close.start,
                entries,
            });
        }

        loop {
            let key_tok = self
                .next()
                .ok_or_else(|| JsoncError::Syntax("unterminated object".to_string()))?;
            let TokenKind::String(key) = &key_tok.kind else {
                return Err(JsoncError::Syntax(format!(
                    "expected object key string at byte offset {}",
                    key_tok.span.start
                )));
            };
            let colon_tok = self
                .next()
                .ok_or_else(|| JsoncError::Syntax("expected `:` after object key".to_string()))?;
            if colon_tok.kind != TokenKind::Colon {
                return Err(JsoncError::Syntax(format!(
                    "expected `:` at byte offset {}",
                    colon_tok.span.start
                )));
            }
            let value = self.parse_value()?;
            let next_tok = self
                .peek()
                .ok_or_else(|| JsoncError::Syntax("unterminated object".to_string()))?;
            match next_tok.kind {
                TokenKind::Comma => {
                    let comma_span = next_tok.span;
                    self.pos += 1;
                    entries.push(ObjectEntrySpan {
                        key: key.clone(),
                        key_span: key_tok.span,
                        value,
                        comma_span: Some(comma_span),
                    });
                    if let Some(after_comma) = self.peek()
                        && after_comma.kind == TokenKind::RBrace
                    {
                        if !self.allow_trailing_commas {
                            return Err(JsoncError::Syntax(format!(
                                "trailing comma at byte offset {}",
                                comma_span.start
                            )));
                        }
                        let close = after_comma.span;
                        self.pos += 1;
                        return Ok(ObjectSpan {
                            span: Span {
                                start: open_brace,
                                end: close.end,
                            },
                            open_brace,
                            close_brace: close.start,
                            entries,
                        });
                    }
                }
                TokenKind::RBrace => {
                    let close = next_tok.span;
                    self.pos += 1;
                    entries.push(ObjectEntrySpan {
                        key: key.clone(),
                        key_span: key_tok.span,
                        value,
                        comma_span: None,
                    });
                    return Ok(ObjectSpan {
                        span: Span {
                            start: open_brace,
                            end: close.end,
                        },
                        open_brace,
                        close_brace: close.start,
                        entries,
                    });
                }
                _ => {
                    return Err(JsoncError::Syntax(format!(
                        "expected `,` or `}}` at byte offset {}",
                        next_tok.span.start
                    )));
                }
            }
        }
    }

    fn parse_array(&mut self) -> Result<ArraySpan, JsoncError> {
        let open = self
            .next()
            .ok_or_else(|| JsoncError::Syntax("expected `[`".to_string()))?;
        if open.kind != TokenKind::LBracket {
            return Err(JsoncError::Syntax("expected `[`".to_string()));
        }
        let open_bracket = open.span.start;

        if let Some(tok) = self.peek()
            && tok.kind == TokenKind::RBracket
        {
            let close = tok.span;
            self.pos += 1;
            return Ok(ArraySpan {
                span: Span {
                    start: open_bracket,
                    end: close.end,
                },
            });
        }

        loop {
            let _ = self.parse_value()?;
            let next_tok = self
                .peek()
                .ok_or_else(|| JsoncError::Syntax("unterminated array".to_string()))?;
            match next_tok.kind {
                TokenKind::Comma => {
                    let comma_span = next_tok.span;
                    self.pos += 1;
                    if let Some(after_comma) = self.peek()
                        && after_comma.kind == TokenKind::RBracket
                    {
                        if !self.allow_trailing_commas {
                            return Err(JsoncError::Syntax(format!(
                                "trailing comma at byte offset {}",
                                comma_span.start
                            )));
                        }
                        let close = after_comma.span;
                        self.pos += 1;
                        return Ok(ArraySpan {
                            span: Span {
                                start: open_bracket,
                                end: close.end,
                            },
                        });
                    }
                }
                TokenKind::RBracket => {
                    let close = next_tok.span;
                    self.pos += 1;
                    return Ok(ArraySpan {
                        span: Span {
                            start: open_bracket,
                            end: close.end,
                        },
                    });
                }
                _ => {
                    return Err(JsoncError::Syntax(format!(
                        "expected `,` or `]` at byte offset {}",
                        next_tok.span.start
                    )));
                }
            }
        }
    }
}

fn parse_root_object_span(body: &str, format: ConfigFormat) -> Result<ObjectSpan, JsoncError> {
    let tokens = tokenize_jsonc(body)?;
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
        allow_trailing_commas: format == ConfigFormat::Jsonc,
    };
    let node = parser.parse_value()?;
    if parser.pos != tokens.len() {
        return Err(JsoncError::Syntax(format!(
            "trailing tokens at byte offset {}",
            tokens[parser.pos].span.start
        )));
    }
    match node {
        NodeSpan::Object(obj) => Ok(obj),
        other => Err(JsoncError::WrongContainer {
            key: "<root>".to_string(),
            found: other.kind_name().to_string(),
        }),
    }
}

/// Replaces `span` inside `raw` (byte offsets are relative to the BOM-stripped body) with
/// `replacement`, preserving any leading UTF-8 BOM.
///
/// # Errors
/// Returns `JsoncError::InvalidSpan` if `span` is out of bounds or not on UTF-8 boundaries.
pub fn surgical_replace_span(
    raw: &str,
    span: Span,
    replacement: &str,
) -> Result<String, JsoncError> {
    let (has_bom, body) = match raw.strip_prefix('\u{FEFF}') {
        Some(rest) => (true, rest),
        None => (false, raw),
    };
    if span.start > span.end
        || span.end > body.len()
        || !body.is_char_boundary(span.start)
        || !body.is_char_boundary(span.end)
    {
        return Err(JsoncError::InvalidSpan);
    }
    let mut out = String::with_capacity(raw.len() + replacement.len());
    if has_bom {
        out.push('\u{FEFF}');
    }
    out.push_str(&body[..span.start]);
    out.push_str(replacement);
    out.push_str(&body[span.end..]);
    Ok(out)
}

/// Formats `value` using the document's indentation unit and EOL, where the first line starts at
/// the current cursor column and subsequent lines are prefixed with `base_indent`.
#[must_use]
pub fn format_value_indented(
    value: &Value,
    base_indent: &str,
    indent_unit: &str,
    eol: &str,
) -> String {
    let mut out = String::new();
    write_formatted_value(value, base_indent, indent_unit, eol, &mut out);
    out
}

fn write_formatted_value(
    value: &Value,
    cur_indent: &str,
    indent_unit: &str,
    eol: &str,
    out: &mut String,
) {
    match value {
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            let child_indent = format!("{cur_indent}{indent_unit}");
            out.push('{');
            out.push_str(eol);
            let len = map.len();
            for (idx, (k, v)) in map.iter().enumerate() {
                out.push_str(&child_indent);
                if let Ok(key_json) = serde_json::to_string(k) {
                    out.push_str(&key_json);
                }
                out.push_str(": ");
                write_formatted_value(v, &child_indent, indent_unit, eol, out);
                if idx + 1 < len {
                    out.push(',');
                }
                out.push_str(eol);
            }
            out.push_str(cur_indent);
            out.push('}');
        }
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            let child_indent = format!("{cur_indent}{indent_unit}");
            out.push('[');
            out.push_str(eol);
            let len = items.len();
            for (idx, item) in items.iter().enumerate() {
                out.push_str(&child_indent);
                write_formatted_value(item, &child_indent, indent_unit, eol, out);
                if idx + 1 < len {
                    out.push(',');
                }
                out.push_str(eol);
            }
            out.push_str(cur_indent);
            out.push(']');
        }
        _ => {
            if let Ok(s) = serde_json::to_string(value) {
                out.push_str(&s);
            }
        }
    }
}

fn line_indent_at(body: &str, byte_offset: usize) -> &str {
    let prefix = &body[..byte_offset];
    let line_start = prefix.rfind('\n').map_or(0, |pos| pos + 1);
    let line_before = &body[line_start..byte_offset];
    let ws_len = line_before
        .bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count();
    &line_before[..ws_len]
}

fn line_start_of(body: &str, byte_offset: usize) -> usize {
    body[..byte_offset].rfind('\n').map_or(0, |pos| pos + 1)
}

fn build_nested_object(keys: &[&str], leaf: Value) -> Value {
    let mut current = leaf;
    for key in keys.iter().rev() {
        let mut map = Map::new();
        map.insert((*key).to_string(), current);
        current = Value::Object(map);
    }
    current
}

fn verify_patched(patched: &str, format: ConfigFormat) -> Result<(), JsoncError> {
    let body = patched.strip_prefix('\u{FEFF}').unwrap_or(patched);
    match format {
        ConfigFormat::Json => {
            let _: Value = serde_json::from_str(body).map_err(|e| {
                JsoncError::Syntax(format!(
                    "post-patch JSON validation failed ({})",
                    sanitize_serde_json_error(&e)
                ))
            })?;
        }
        ConfigFormat::Jsonc => {
            let _ = parse_jsonc_value(body)?;
        }
        ConfigFormat::JsoncNoTrailingComma => {
            let _ = parse_jsonc_value_with_options(body, false)?;
        }
        ConfigFormat::Toml => {}
    }
    Ok(())
}

/// Checks whether any object along `path` contains duplicate occurrences of that path's key.
///
/// # Errors
/// Fails on invalid syntax or wrong intermediate container.
pub fn find_duplicate_key_along_path(
    raw: &str,
    path: &[&str],
    format: ConfigFormat,
) -> Result<Option<String>, JsoncError> {
    let body = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    if body.trim().is_empty() || path.is_empty() {
        return Ok(None);
    }
    let root = parse_root_object_span(body, format)?;
    let mut cur_obj = &root;
    for (idx, seg) in path.iter().enumerate() {
        let count = cur_obj.entries.iter().filter(|e| e.key == *seg).count();
        if count > 1 {
            return Ok(Some((*seg).to_string()));
        }
        let Some(entry) = cur_obj.entries.iter().find(|e| e.key == *seg) else {
            return Ok(None);
        };
        if idx + 1 < path.len() {
            match &entry.value {
                NodeSpan::Object(child) => cur_obj = child,
                other => {
                    return Err(JsoncError::WrongContainer {
                        key: (*seg).to_string(),
                        found: other.kind_name().to_string(),
                    });
                }
            }
        }
    }
    Ok(None)
}

/// Surgically inserts or updates `path` (for example `&["mcpServers", "agent-chat"]`) in `raw`
/// without rewriting unrelated keys, comments, floats, escapes, BOM, EOL, or formatting.
///
/// # Errors
/// Fails if `raw` is invalid syntax or if any intermediate container along `path` is not a JSON
/// object.
pub fn surgical_upsert_object_entry(
    raw: &str,
    path: &[&str],
    value: &Value,
    format: ConfigFormat,
) -> Result<String, JsoncError> {
    if path.is_empty() {
        return Err(JsoncError::InvalidSpan);
    }
    let (has_bom, body) = match raw.strip_prefix('\u{FEFF}') {
        Some(rest) => (true, rest),
        None => (false, raw),
    };
    let meta = detect_text_meta(body, has_bom);

    if body.trim().is_empty() {
        let nested = build_nested_object(path, value.clone());
        let mut rendered = format_value_indented(&nested, "", &meta.indent, meta.eol);
        if meta.trailing_newline {
            rendered.push_str(meta.eol);
        }
        return Ok(with_bom(&rendered, has_bom));
    }

    let root = parse_root_object_span(body, format)?;
    let mut cur_obj = &root;
    let mut insert_key = path[path.len() - 1];
    let mut insert_val = value.clone();

    for (idx, seg) in path[..path.len() - 1].iter().enumerate() {
        let matches = cur_obj.entries.iter().filter(|e| e.key == *seg).count();
        if matches > 1 {
            return Err(JsoncError::DuplicateKey {
                key: (*seg).to_string(),
            });
        }
        if let Some(entry) = cur_obj.entries.iter().rev().find(|e| e.key == *seg) {
            match &entry.value {
                NodeSpan::Object(child) => cur_obj = child,
                other => {
                    return Err(JsoncError::WrongContainer {
                        key: (*seg).to_string(),
                        found: other.kind_name().to_string(),
                    });
                }
            }
        } else {
            insert_key = seg;
            insert_val = build_nested_object(&path[idx + 1..], value.clone());
            break;
        }
    }

    if cur_obj
        .entries
        .iter()
        .filter(|e| e.key == insert_key)
        .count()
        > 1
    {
        return Err(JsoncError::DuplicateKey {
            key: insert_key.to_string(),
        });
    }

    // Case A: key already exists in `cur_obj` -> replace only its value span!
    if let Some(existing) = cur_obj.entries.iter().rev().find(|e| e.key == insert_key) {
        let entry_indent = line_indent_at(body, existing.key_span.start);
        let replacement = format_value_indented(&insert_val, entry_indent, &meta.indent, meta.eol);
        let patched = surgical_replace_span(raw, existing.value.span(), &replacement)?;
        verify_patched(&patched, format)?;
        return Ok(patched);
    }

    // Case B: insert new key into `cur_obj` while keeping all sibling bytes untouched.
    let key_json =
        serde_json::to_string(insert_key).map_err(|e| JsoncError::Syntax(e.to_string()))?;
    let is_multiline = body[cur_obj.open_brace..cur_obj.close_brace].contains('\n');
    let close_line_start = line_start_of(body, cur_obj.close_brace);
    let close_indent = line_indent_at(body, cur_obj.close_brace);

    let new_body = if cur_obj.entries.is_empty() {
        let entry_indent = format!("{close_indent}{}", meta.indent);
        let val_str = format_value_indented(&insert_val, &entry_indent, &meta.indent, meta.eol);
        if is_multiline {
            let only_ws_before_close = body[close_line_start..cur_obj.close_brace]
                .bytes()
                .all(|b| b == b' ' || b == b'\t');
            let insert_at = if only_ws_before_close {
                close_line_start
            } else {
                cur_obj.close_brace
            };
            let prefix_eol = if insert_at > 0 && !body[..insert_at].ends_with('\n') {
                meta.eol
            } else {
                ""
            };
            let suffix = if only_ws_before_close {
                meta.eol.to_string()
            } else {
                format!("{}{close_indent}", meta.eol)
            };
            format!(
                "{}{prefix_eol}{entry_indent}{key_json}: {val_str}{suffix}{}",
                &body[..insert_at],
                &body[insert_at..]
            )
        } else {
            // Preserve any inline comment inside `{ /* comment */ }`.
            let inner = &body[cur_obj.open_brace + 1..cur_obj.close_brace];
            let has_inner_comment = !inner.trim().is_empty();
            if has_inner_comment {
                format!(
                    "{}{}{entry_indent}{key_json}: {val_str}{}{close_indent}{}",
                    &body[..cur_obj.close_brace],
                    meta.eol,
                    meta.eol,
                    &body[cur_obj.close_brace..]
                )
            } else {
                format!(
                    "{}{}{entry_indent}{key_json}: {val_str}{}{close_indent}{}",
                    &body[..=cur_obj.open_brace],
                    meta.eol,
                    meta.eol,
                    &body[cur_obj.close_brace..]
                )
            }
        }
    } else {
        let last = &cur_obj.entries[cur_obj.entries.len() - 1];
        if is_multiline {
            let entry_indent = line_indent_at(body, last.key_span.start).to_string();
            let val_str = format_value_indented(&insert_val, &entry_indent, &meta.indent, meta.eol);
            let only_ws_before_close = body[close_line_start..cur_obj.close_brace]
                .bytes()
                .all(|b| b == b' ' || b == b'\t');
            let insert_at = if only_ws_before_close {
                close_line_start
            } else {
                cur_obj.close_brace
            };
            let need_comma_at = if last.comma_span.is_some() {
                None
            } else {
                Some(last.value.span().end)
            };

            let mut out = String::with_capacity(body.len() + val_str.len() + 32);
            if let Some(comma_pos) = need_comma_at {
                out.push_str(&body[..comma_pos]);
                out.push(',');
                out.push_str(&body[comma_pos..insert_at]);
            } else {
                out.push_str(&body[..insert_at]);
            }
            if !out.ends_with('\n') {
                out.push_str(meta.eol);
            }
            out.push_str(&entry_indent);
            out.push_str(&key_json);
            out.push_str(": ");
            out.push_str(&val_str);
            out.push_str(meta.eol);
            if !only_ws_before_close {
                out.push_str(close_indent);
            }
            out.push_str(&body[insert_at..]);
            out
        } else {
            // Single-line object such as `{"other": 1}` -> keep compact and valid.
            let val_compact = serde_json::to_string(&insert_val)
                .map_err(|e| JsoncError::Syntax(e.to_string()))?;
            let comma_pos = last.value.span().end;
            let mut out = String::with_capacity(body.len() + val_compact.len() + 16);
            if last.comma_span.is_some() {
                out.push_str(&body[..cur_obj.close_brace]);
                if !out.ends_with(' ') {
                    out.push(' ');
                }
                out.push_str(&key_json);
                out.push_str(": ");
                out.push_str(&val_compact);
                out.push_str(&body[cur_obj.close_brace..]);
            } else {
                out.push_str(&body[..comma_pos]);
                out.push(',');
                out.push_str(&body[comma_pos..cur_obj.close_brace]);
                if !out.ends_with(' ') {
                    out.push(' ');
                }
                out.push_str(&key_json);
                out.push_str(": ");
                out.push_str(&val_compact);
                out.push_str(&body[cur_obj.close_brace..]);
            }
            out
        }
    };

    let patched = with_bom(&new_body, has_bom);
    verify_patched(&patched, format)?;
    Ok(patched)
}

/// Surgically removes the entry at `path` from `raw`, returning `Ok(None)` when the path does not
/// exist so untouched files perform zero writes.
///
/// # Errors
/// Fails if `raw` is invalid syntax or an existing intermediate container is not a JSON object.
pub fn surgical_remove_object_entry(
    raw: &str,
    path: &[&str],
    format: ConfigFormat,
) -> Result<Option<String>, JsoncError> {
    if path.is_empty() {
        return Err(JsoncError::InvalidSpan);
    }
    let mut current = raw.to_string();
    let mut removed_any = false;
    loop {
        match surgical_remove_object_entry_once(&current, path, format)? {
            Some(next) => {
                current = next;
                removed_any = true;
            }
            None => return Ok(removed_any.then_some(current)),
        }
    }
}

fn surgical_remove_object_entry_once(
    raw: &str,
    path: &[&str],
    format: ConfigFormat,
) -> Result<Option<String>, JsoncError> {
    if path.is_empty() {
        return Err(JsoncError::InvalidSpan);
    }
    let (has_bom, body) = match raw.strip_prefix('\u{FEFF}') {
        Some(rest) => (true, rest),
        None => (false, raw),
    };
    if body.trim().is_empty() {
        return Ok(None);
    }

    let root = parse_root_object_span(body, format)?;
    let mut cur_obj = &root;
    for seg in &path[..path.len() - 1] {
        let matches = cur_obj.entries.iter().filter(|e| e.key == *seg).count();
        if matches > 1 {
            return Err(JsoncError::DuplicateKey {
                key: (*seg).to_string(),
            });
        }
        let Some(entry) = cur_obj.entries.iter().rev().find(|e| e.key == *seg) else {
            return Ok(None);
        };
        match &entry.value {
            NodeSpan::Object(child) => cur_obj = child,
            other => {
                return Err(JsoncError::WrongContainer {
                    key: (*seg).to_string(),
                    found: other.kind_name().to_string(),
                });
            }
        }
    }

    let target_key = path[path.len() - 1];
    let Some(idx) = cur_obj.entries.iter().rposition(|e| e.key == target_key) else {
        return Ok(None);
    };

    let entry = &cur_obj.entries[idx];
    let entry_start = entry.key_span.start;
    let entry_end = entry
        .comma_span
        .map_or_else(|| entry.value.span().end, |c| c.end);

    // Expand removal start to line start if only horizontal whitespace precedes the key on its line.
    let start_line = line_start_of(body, entry_start);
    let owns_line_prefix = body[start_line..entry_start]
        .bytes()
        .all(|b| b == b' ' || b == b'\t');
    let rem_start = if owns_line_prefix {
        start_line
    } else {
        entry_start
    };

    // Expand removal end past trailing spaces + single newline ONLY if nothing else (like a comment)
    // follows on the same line.
    let mut rem_end = entry_end;
    let rest = &body[rem_end..];
    let ws_after = rest
        .bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count();
    let after_ws = &rest[ws_after..];
    if owns_line_prefix {
        if after_ws.starts_with("\r\n") {
            rem_end += ws_after + 2;
        } else if after_ws.starts_with('\n') {
            rem_end += ws_after + 1;
        }
    } else if idx + 1 < cur_obj.entries.len() {
        // Inline removal of a non-last entry: trim separating horizontal space after its comma.
        rem_end += ws_after;
    }

    let is_last = idx + 1 == cur_obj.entries.len();
    let prev_comma_to_drop = if is_last && idx > 0 {
        cur_obj.entries[idx - 1].comma_span
    } else {
        None
    };

    let mut new_body = String::with_capacity(body.len());
    if let Some(prev_comma) = prev_comma_to_drop {
        new_body.push_str(&body[..prev_comma.start]);
        if owns_line_prefix {
            new_body.push_str(&body[prev_comma.end..rem_start]);
        } else {
            // Single-line object: also drop horizontal spaces between previous comma and removed key.
            let between = &body[prev_comma.end..rem_start];
            if between.bytes().all(|b| b == b' ' || b == b'\t') {
                // Skip pure spacing before removed trailing entry.
            } else {
                new_body.push_str(between);
            }
        }
        new_body.push_str(&body[rem_end..]);
    } else {
        new_body.push_str(&body[..rem_start]);
        new_body.push_str(&body[rem_end..]);
    }

    let patched = with_bom(&new_body, has_bom);
    verify_patched(&patched, format)?;
    Ok(Some(patched))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn decodes_utf8_bom_crlf_and_rejects_utf16() {
        let mut utf16le = vec![0xFF, 0xFE];
        utf16le.extend_from_slice(b"{\0}\0");
        assert!(decode_utf8_doc(&utf16le).is_err());

        let utf16be = vec![0xFE, 0xFF, 0x00, b'{', 0x00, b'}'];
        assert!(decode_utf8_doc(&utf16be).is_err());

        let mut bom_crlf = Vec::from(UTF8_BOM);
        bom_crlf.extend_from_slice(b"{\r\n    \"a\": 1\r\n}\r\n");
        let (body, meta) = decode_utf8_doc(&bom_crlf).unwrap();
        assert_eq!(body, "{\r\n    \"a\": 1\r\n}\r\n");
        assert!(meta.has_bom);
        assert_eq!(meta.eol, "\r\n");
        assert_eq!(meta.indent, "    ");
        assert!(meta.trailing_newline);
    }

    #[test]
    fn parses_jsonc_comments_and_trailing_commas_while_rejecting_malformed_commas() {
        let src = r#"{
            // line comment with "quotes" and ,
            "first": 1,
            /* block
               comment */
            "second": [1, 2,],
        }"#;
        let val = parse_jsonc_value(src).unwrap();
        let keys: Vec<&str> = val
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, ["first", "second"]);
        assert_eq!(val["second"], json!([1, 2]));

        // Invalid commas must still be rejected.
        assert!(parse_jsonc_value("{,}").is_err());
        assert!(parse_jsonc_value("[1,,]").is_err());
        assert!(parse_jsonc_value("{\"a\": 1 /* unterminated").is_err());
    }

    #[test]
    fn surgical_upsert_and_remove_preserve_comments_floats_escapes_order_bom_and_crlf() {
        let original = "\u{FEFF}{\r\n  // top comment\r\n  \"zebra\": 1.0000, // keep exact float\r\n  \"alpha\": \"\\u0041\", /* block */\r\n  \"mcpServers\": {\r\n    // existing server\r\n    \"other\": { \"command\": \"foo\" } // inline\r\n  }\r\n}\r\n";
        let added = surgical_upsert_object_entry(
            original,
            &["mcpServers", "agent-chat"],
            &json!({"command": "/opt/bin/agentchat-mcp"}),
            ConfigFormat::Jsonc,
        )
        .unwrap();

        assert!(added.starts_with('\u{FEFF}'));
        assert!(added.contains("// top comment\r\n"));
        assert!(added.contains("\"zebra\": 1.0000, // keep exact float\r\n"));
        assert!(added.contains("\"alpha\": \"\\u0041\", /* block */\r\n"));
        assert!(added.contains("// existing server\r\n"));
        assert!(added.contains("\"other\": { \"command\": \"foo\" }, // inline\r\n"));

        let parsed = parse_jsonc_value(&added).unwrap();
        let keys: Vec<&str> = parsed
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, ["zebra", "alpha", "mcpServers"]);
        assert_eq!(
            parsed["mcpServers"]["agent-chat"]["command"],
            "/opt/bin/agentchat-mcp"
        );

        // Update existing entry in place: still preserves every unrelated byte.
        let updated = surgical_upsert_object_entry(
            &added,
            &["mcpServers", "agent-chat"],
            &json!({"command": "/usr/local/bin/agentchat-mcp"}),
            ConfigFormat::Jsonc,
        )
        .unwrap();
        assert!(updated.contains("\"zebra\": 1.0000, // keep exact float\r\n"));
        assert_eq!(
            parse_jsonc_value(&updated).unwrap()["mcpServers"]["agent-chat"]["command"],
            "/usr/local/bin/agentchat-mcp"
        );

        // Removing restores byte-for-byte original!
        let removed = surgical_remove_object_entry(
            &updated,
            &["mcpServers", "agent-chat"],
            ConfigFormat::Jsonc,
        )
        .unwrap()
        .unwrap();
        assert_eq!(removed, original);
    }

    #[test]
    fn surgical_remove_on_missing_key_returns_none() {
        let src = "{\n  \"other\": true\n}\n";
        assert_eq!(
            surgical_remove_object_entry(src, &["mcpServers", "agent-chat"], ConfigFormat::Json)
                .unwrap(),
            None
        );
    }

    #[test]
    fn read_config_doc_classifies_empty_bom_wrong_root_and_invalid_syntax() {
        let dir = std::env::temp_dir().join(format!("agentchat-jsonc-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let missing = dir.join("missing.json");
        assert!(matches!(
            read_config_doc(&missing, ConfigFormat::Json),
            ConfigDocState::Missing
        ));

        let zero = dir.join("zero.json");
        std::fs::write(&zero, b"").unwrap();
        assert!(matches!(
            read_config_doc(&zero, ConfigFormat::Json),
            ConfigDocState::Empty { .. }
        ));

        let ws_bom = dir.join("ws-bom.json");
        let mut bytes = Vec::from(UTF8_BOM);
        bytes.extend_from_slice(b"  \r\n\t ");
        std::fs::write(&ws_bom, bytes).unwrap();
        assert!(matches!(
            read_config_doc(&ws_bom, ConfigFormat::Json),
            ConfigDocState::Empty { .. }
        ));

        let arr = dir.join("arr.json");
        std::fs::write(&arr, "[1, 2, 3]").unwrap();
        assert!(matches!(
            read_config_doc(&arr, ConfigFormat::Json),
            ConfigDocState::WrongRoot { .. }
        ));

        let utf16 = dir.join("utf16.json");
        std::fs::write(&utf16, [0xFF, 0xFE, b'{', 0, b'}', 0]).unwrap();
        assert!(matches!(
            read_config_doc(&utf16, ConfigFormat::Json),
            ConfigDocState::UnsupportedEncoding { .. }
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn jsonc_no_trailing_comma_accepts_comments_and_rejects_trailing_commas() {
        let with_comment = "{\n  // gemini comment\n  \"a\": 1\n}\n";
        assert!(parse_jsonc_value_with_options(with_comment, false).is_ok());

        let with_trailing = "{\n  // gemini comment\n  \"a\": 1,\n}\n";
        assert!(parse_jsonc_value_with_options(with_trailing, false).is_err());
        assert!(
            surgical_upsert_object_entry(
                with_trailing,
                &["mcpServers", "agent-chat"],
                &json!({"command": "x"}),
                ConfigFormat::JsoncNoTrailingComma
            )
            .is_err()
        );
    }

    #[test]
    fn parse_errors_never_echo_secret_lexemes_or_toml_lines() {
        let secret = "sk_live_SUPER_SECRET_TOKEN_987654321";
        let bad_jsonc = format!("{{\n  \"api_key\": {secret}\n}}");
        let err = parse_jsonc_value(&bad_jsonc).unwrap_err().to_string();
        assert!(!err.contains(secret), "JSONC error leaked secret: {err}");
        assert!(err.contains("line 2"));

        let bad_toml = format!("api_key = {secret} =\n");
        let toml_err = bad_toml.parse::<toml_edit::DocumentMut>().unwrap_err();
        let sanitized = sanitize_toml_error(&bad_toml, &toml_err);
        assert!(
            !sanitized.contains(secret),
            "TOML error leaked secret: {sanitized}"
        );
    }

    #[test]
    fn duplicate_keys_reject_upsert_and_remove_all_owned_occurrences() {
        let dup_leaf = r#"{
  "mcpServers": {
    "agent-chat": { "command": "old-1" },
    "other": { "command": "keep" },
    "agent-chat": { "command": "old-2" }
  }
}"#;
        let err = surgical_upsert_object_entry(
            dup_leaf,
            &["mcpServers", "agent-chat"],
            &json!({"command": "new"}),
            ConfigFormat::Json,
        )
        .unwrap_err();
        assert!(matches!(err, JsoncError::DuplicateKey { .. }));

        let removed = surgical_remove_object_entry(
            dup_leaf,
            &["mcpServers", "agent-chat"],
            ConfigFormat::Json,
        )
        .unwrap()
        .unwrap();
        assert!(!removed.contains("agent-chat"));
        assert!(removed.contains("\"other\""));

        let dup_parent = r#"{
  "mcpServers": { "agent-chat": { "command": "a" } },
  "mcpServers": { "agent-chat": { "command": "b" } }
}"#;
        assert!(matches!(
            surgical_remove_object_entry(
                dup_parent,
                &["mcpServers", "agent-chat"],
                ConfigFormat::Json
            ),
            Err(JsoncError::DuplicateKey { .. })
        ));
    }
}
