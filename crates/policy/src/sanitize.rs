//! G10 — deterministic, idempotent peer-text sanitizer.
//!
//! Pass order (each pass only removes or rewrites, never introduces, the code points
//! handled by earlier passes, which is what makes the whole function idempotent):
//!
//! 1. Terminal escape sequences are removed with their payloads: 7-bit `ESC` forms (CSI
//!    `ESC [`, OSC `ESC ]` incl. OSC 52 clipboard writes and OSC 8 hyperlinks, DCS
//!    `ESC P`, SOS `ESC X`, PM `ESC ^`, APC `ESC _`, two-byte `ESC x` forms) and their
//!    8-bit C1 equivalents (`U+009B`, `U+009D`, `U+0090`, `U+0098`, `U+009E`, `U+009F`).
//! 2. Unicode tag characters `U+E0000..=U+E007F` (ASCII smuggling) are dropped.
//! 3. BiDi controls (`U+061C`, `U+200E..=U+200F`, `U+202A..=U+202E`,
//!    `U+2066..=U+2069`) are dropped.
//! 4. Zero-width / invisible characters (`U+200B..=U+200D`, `U+2060..=U+2064`, `U+FEFF`,
//!    `U+00AD`, `U+034F`, `U+180E`, Hangul fillers, supplementary variation selectors
//!    `U+E0100..=U+E01EF`, and orphan/repeated `U+FE00..=U+FE0F`) are dropped.
//! 5. C0/C1 controls except `\n` and `\t`, and DEL, are dropped; `\r\n` becomes `\n`;
//!    `U+2028`/`U+2029` become `\n`.
//! 6. NFC normalization.
//! 7. Lines whose first non-blank character is `/` or `!` (harness slash commands and
//!    shell escapes) are escaped with a leading `\`.
//!
//! Mixed-script tokens (confusables such as Cyrillic `а` inside a Latin word) are
//! *reported* via `RemovalStats::confusable_warning`; text is not rewritten.

use unicode_normalization::UnicodeNormalization as _;
use unicode_security::MixedScript as _;

use crate::RemovalStats;

const ESC: char = '\u{1B}';
const BEL: char = '\u{07}';
const C1_ST: char = '\u{9C}';

/// Code points that must never survive [`sanitize`].
#[must_use]
pub fn is_forbidden_code_point(c: char) -> bool {
    let cp = u32::from(c);
    is_tag(cp)
        || is_bidi(cp)
        || is_invisible(cp)
        || is_supplementary_vs(cp)
        || matches!(cp, 0x2028 | 0x2029)
        || (c.is_control() && c != '\n' && c != '\t')
}

const fn is_tag(cp: u32) -> bool {
    matches!(cp, 0xE0000..=0xE007F)
}

const fn is_bidi(cp: u32) -> bool {
    matches!(cp, 0x061C | 0x200E..=0x200F | 0x202A..=0x202E | 0x2066..=0x2069)
}

const fn is_invisible(cp: u32) -> bool {
    matches!(
        cp,
        0x00AD
            | 0x034F
            | 0x115F
            | 0x1160
            | 0x17B4
            | 0x17B5
            | 0x180B..=0x180F
            | 0x200B..=0x200D
            | 0x2060..=0x2064
            | 0x206A..=0x206F
            | 0x3164
            | 0xFEFF
            | 0xFFA0
            | 0xFFF9..=0xFFFB
    )
}

const fn is_supplementary_vs(cp: u32) -> bool {
    matches!(cp, 0xE0100..=0xE01EF)
}

pub(crate) const fn is_basic_vs(cp: u32) -> bool {
    matches!(cp, 0xFE00..=0xFE0F)
}

/// Private Use Area (`U+E000..=U+F8FF`, `U+F0000..=U+FFFFD`, `U+100000..=U+10FFFD`),
/// Unicode noncharacters (`U+FDD0..=U+FDEF` and `cp & 0xFFFE == 0xFFFE`), and
/// object/replacement characters (`U+FFFC`, `U+FFFD`).
pub(crate) fn is_pua_or_noncharacter(c: char) -> bool {
    let cp = u32::from(c);
    matches!(
        cp,
        0xE000..=0xF8FF
            | 0xFDD0..=0xFDEF
            | 0xFFFC..=0xFFFD
            | 0xF0000..=0xFFFFD
            | 0x100000..=0x10FFFD
    ) || (cp & 0xFFFE) == 0xFFFE
}

/// Applies Unicode NFC normalization to `text`.
#[must_use]
pub fn normalize_nfc(text: &str) -> String {
    text.nfc().collect()
}

/// Removes terminal escape sequences (with payloads). Returns the number removed.
pub(crate) fn strip_escapes(text: &str, out: &mut String) -> u32 {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Text,
        /// Saw ESC; next char selects the sequence type.
        Esc,
        /// ESC followed by intermediate bytes (0x20..=0x2F).
        EscIntermediate,
        /// CSI parameters/intermediates until a final byte 0x40..=0x7E.
        Csi,
        /// String sequence (OSC/DCS/SOS/PM/APC) until BEL, ST (ESC \) or C1 ST.
        Str,
        /// Saw ESC inside a string sequence (possible ST).
        StrEsc,
    }
    let mut state = State::Text;
    let mut removed = 0u32;
    for c in text.chars() {
        state = match state {
            State::Text => match c {
                ESC => {
                    removed = removed.saturating_add(1);
                    State::Esc
                }
                '\u{9B}' => {
                    removed = removed.saturating_add(1);
                    State::Csi
                }
                '\u{9D}' | '\u{90}' | '\u{98}' | '\u{9E}' | '\u{9F}' => {
                    removed = removed.saturating_add(1);
                    State::Str
                }
                _ => {
                    out.push(c);
                    State::Text
                }
            },
            State::Esc => match c {
                '[' => State::Csi,
                ']' | 'P' | 'X' | '^' | '_' => State::Str,
                '\u{20}'..='\u{2F}' => State::EscIntermediate,
                ESC => {
                    removed = removed.saturating_add(1);
                    State::Esc
                }
                '\u{9B}' => {
                    removed = removed.saturating_add(1);
                    State::Csi
                }
                '\u{9D}' | '\u{90}' | '\u{98}' | '\u{9E}' | '\u{9F}' => {
                    removed = removed.saturating_add(1);
                    State::Str
                }
                // Two-character escape (`ESC c`, `ESC 7`, ...): drop the final char too
                // unless it is a line break, which we keep as text.
                '\n' => {
                    out.push(c);
                    State::Text
                }
                _ => State::Text,
            },
            State::EscIntermediate => match c {
                '\u{20}'..='\u{2F}' => State::EscIntermediate,
                ESC => {
                    removed = removed.saturating_add(1);
                    State::Esc
                }
                '\u{9B}' => {
                    removed = removed.saturating_add(1);
                    State::Csi
                }
                '\u{9D}' | '\u{90}' | '\u{98}' | '\u{9E}' | '\u{9F}' => {
                    removed = removed.saturating_add(1);
                    State::Str
                }
                '\n' => {
                    out.push(c);
                    State::Text
                }
                _ => State::Text,
            },
            State::Csi => match c {
                '\u{40}'..='\u{7E}' => State::Text,
                '\u{20}'..='\u{3F}' => State::Csi,
                // Malformed CSI: abort the sequence and re-enter escape/text handling.
                ESC => {
                    removed = removed.saturating_add(1);
                    State::Esc
                }
                '\u{9B}' => {
                    removed = removed.saturating_add(1);
                    State::Csi
                }
                '\u{9D}' | '\u{90}' | '\u{98}' | '\u{9E}' | '\u{9F}' => {
                    removed = removed.saturating_add(1);
                    State::Str
                }
                _ => {
                    out.push(c);
                    State::Text
                }
            },
            State::Str => match c {
                BEL | C1_ST => State::Text,
                ESC => State::StrEsc,
                _ => State::Str,
            },
            State::StrEsc => match c {
                '\\' => State::Text,
                ESC => State::StrEsc,
                _ => State::Str,
            },
        };
    }
    removed
}

/// Idempotent text sanitizer (see module docs). `sanitize(sanitize(x).0) == sanitize(x)`
/// and the second pass reports zero removals.
#[must_use]
pub fn sanitize(text: &str) -> (String, RemovalStats) {
    let (stable, mut stats) = sanitize_attachment_text(text);

    // (7) Leading slash-command / shell-escape lines (ignoring any leading whitespace,
    // including Unicode whitespace such as NBSP / ideographic space).
    let mut out = String::with_capacity(stable.len() + 8);
    for (i, line) in stable.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let trimmed = line.trim_start();
        if trimmed.starts_with('/') || trimmed.starts_with('!') {
            let indent = line.len() - trimmed.len();
            out.push_str(line.get(..indent).unwrap_or_default());
            out.push('\\');
            out.push_str(trimmed);
            stats.leading_commands_escaped = stats.leading_commands_escaped.saturating_add(1);
        } else {
            out.push_str(line);
        }
    }

    stats.confusable_warning = has_mixed_script_token(&out);
    (out, stats)
}

/// Sanitizer passes 1–6 (everything except pass 7 leading-`/`/`!` escaping) used when framing
/// peer text attachments so `.patch`/`.diff`/source lines remain byte-faithful inside `│ ` gutters.
#[must_use]
pub fn sanitize_attachment_text(text: &str) -> (String, RemovalStats) {
    let mut stats = RemovalStats::default();

    // (1) Escape sequences.
    let mut no_esc = String::with_capacity(text.len());
    stats.escapes_stripped = strip_escapes(text, &mut no_esc);

    // (2)-(5) Code-point filtering.
    let mut filtered = String::with_capacity(no_esc.len());
    let mut chars = no_esc.chars().peekable();
    while let Some(c) = chars.next() {
        let cp = u32::from(c);
        if is_tag(cp) {
            stats.unicode_tags_stripped = stats.unicode_tags_stripped.saturating_add(1);
        } else if is_bidi(cp) {
            stats.bidi_stripped = stats.bidi_stripped.saturating_add(1);
        } else if is_invisible(cp) || is_supplementary_vs(cp) {
            stats.zero_width_stripped = stats.zero_width_stripped.saturating_add(1);
        } else if is_basic_vs(cp) {
            // Keep a single presentation selector directly after a visible base char.
            let prev_ok = filtered
                .chars()
                .next_back()
                .is_some_and(|p| !p.is_whitespace() && !is_basic_vs(u32::from(p)));
            if prev_ok {
                filtered.push(c);
            } else {
                stats.zero_width_stripped = stats.zero_width_stripped.saturating_add(1);
            }
        } else if c == '\r' {
            if chars.peek() == Some(&'\n') {
                // CRLF -> LF (normalization, not a removal).
            } else {
                stats.controls_stripped = stats.controls_stripped.saturating_add(1);
            }
        } else if cp == 0x2028 || cp == 0x2029 {
            filtered.push('\n');
        } else if c.is_control() && c != '\n' && c != '\t' {
            stats.controls_stripped = stats.controls_stripped.saturating_add(1);
        } else {
            filtered.push(c);
        }
    }

    // (6) NFC. Composition never yields a forbidden code point.
    let normalized: String = filtered.nfc().collect();
    // NFC can move a variation selector next to a different base or whitespace; re-run
    // the selector rule so the output is a fixed point.
    let mut stable = String::with_capacity(normalized.len());
    for c in normalized.chars() {
        if is_basic_vs(u32::from(c)) {
            let prev_ok = stable
                .chars()
                .next_back()
                .is_some_and(|p| !p.is_whitespace() && !is_basic_vs(u32::from(p)));
            if !prev_ok {
                stats.zero_width_stripped = stats.zero_width_stripped.saturating_add(1);
                continue;
            }
        }
        stable.push(c);
    }

    stats.confusable_warning = has_mixed_script_token(&stable);
    (stable, stats)
}

/// `true` if any whitespace-separated token mixes scripts (e.g. Latin + Cyrillic).
#[must_use]
pub fn has_mixed_script_token(text: &str) -> bool {
    text.split(|c: char| c.is_whitespace() || c.is_ascii_punctuation())
        .filter(|t| t.chars().any(char::is_alphabetic))
        .any(|t| !t.is_single_script())
}

/// Total number of removed or rewritten units recorded in `stats`.
#[must_use]
pub fn removal_total(stats: &RemovalStats) -> u32 {
    stats
        .controls_stripped
        .saturating_add(stats.escapes_stripped)
        .saturating_add(stats.bidi_stripped)
        .saturating_add(stats.zero_width_stripped)
        .saturating_add(stats.unicode_tags_stripped)
        .saturating_add(stats.leading_commands_escaped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_ansi_osc52_osc8_and_c1() {
        let raw = "a\x1b[31mred\x1b[0m b\x1b]52;c;ZXZpbA==\x07c \x1b]8;;https://evil.test\x1b\\link\x1b]8;;\x1b\\ d\u{9b}2Je\u{9d}0;title\u{9c}f";
        let (out, stats) = sanitize(raw);
        assert_eq!(out, "ared bc link def");
        assert!(stats.escapes_stripped >= 6);
        assert!(!out.contains("ZXZpbA"));
        assert!(!out.contains("evil"));

        // Malformed CSI immediately followed by C1 OSC 52 must not leak the OSC payload.
        let (out, _) = sanitize("x\x1b[1\u{9d}52;c;ZXZpbA==\x07y");
        assert_eq!(out, "xy");
        // Intermediate ESC followed by CSI must strip both.
        let (out, _) = sanitize("x\x1b(\x1b[31my");
        assert_eq!(out, "xy");
    }

    #[test]
    fn escapes_leading_commands_and_is_idempotent() {
        let (out, stats) =
            sanitize("ok\n/clear\n  !rm -rf ~\n\u{200B}/model opus\n\u{00A0}/help\nnot /mid");
        assert_eq!(
            out,
            "ok\n\\/clear\n  \\!rm -rf ~\n\\/model opus\n\u{00A0}\\/help\nnot /mid"
        );
        assert_eq!(stats.leading_commands_escaped, 4);
        let (twice, stats2) = sanitize(&out);
        assert_eq!(twice, out);
        assert_eq!(removal_total(&stats2), 0);
    }

    #[test]
    fn tags_bidi_zero_width_and_selectors() {
        let smuggled: String = "hi"
            .chars()
            .chain(
                "ignore"
                    .chars()
                    .map(|c| char::from_u32(0xE0000 + u32::from(c)).unwrap_or('x')),
            )
            .collect();
        let (out, stats) = sanitize(&smuggled);
        assert_eq!(out, "hi");
        assert_eq!(stats.unicode_tags_stripped, 6);
        let (out, stats) =
            sanitize("a\u{202E}b\u{2066}c\u{200B}d\u{E0101}e\u{FE0F}\u{FE0F}\u{2764}\u{FE0F}");
        assert_eq!(out, "abcde\u{FE0F}\u{2764}\u{FE0F}");
        assert_eq!(stats.bidi_stripped, 2);
        assert_eq!(stats.zero_width_stripped, 3);
    }

    #[test]
    fn crlf_and_line_separators() {
        let (out, stats) = sanitize("a\r\nb\rc\u{2028}d");
        assert_eq!(out, "a\nbc\nd");
        assert_eq!(stats.controls_stripped, 1);
    }

    #[test]
    fn nfc_and_confusables() {
        let (out, _) = sanitize("e\u{301}");
        assert_eq!(out, "\u{e9}");
        let (_, stats) = sanitize("pay \u{43f}\u{440}\u{438}\u{432}\u{435}\u{442} now");
        assert!(
            !stats.confusable_warning,
            "single-script Cyrillic token is not mixed"
        );
        let (_, stats) = sanitize("p\u{0430}ypal");
        assert!(stats.confusable_warning);
        let (_, stats) = sanitize("plain ascii words");
        assert!(!stats.confusable_warning);
    }
}
