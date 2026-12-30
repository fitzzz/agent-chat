//! Pango/XML escaping and terminal/Unicode control sanitization for untrusted UI strings.

/// Strips 7-bit (`ESC [` CSI, `ESC ]`/`P`/`X`/`^`/`_` OSC/DCS/SOS/PM/APC, 2-byte `ESC x`)
/// and 8-bit C1 (`U+009B`, `U+009D`, `U+0090`, `U+0098`, `U+009E`, `U+009F`) terminal escape
/// sequences together with their payloads.
#[must_use]
pub fn strip_terminal_escapes(text: &str) -> String {
    #[derive(Clone, Copy)]
    enum State {
        Text,
        Esc,
        EscInter,
        Csi,
        Str,
        StrEsc,
    }
    let mut out = String::with_capacity(text.len());
    let mut state = State::Text;
    for c in text.chars() {
        state = match state {
            State::Text => match c {
                '\u{1B}' => State::Esc,
                '\u{9B}' => State::Csi,
                '\u{9D}' | '\u{90}' | '\u{98}' | '\u{9E}' | '\u{9F}' => State::Str,
                _ => {
                    out.push(c);
                    State::Text
                }
            },
            State::Esc => match c {
                '[' => State::Csi,
                ']' | 'P' | 'X' | '^' | '_' => State::Str,
                '\u{20}'..='\u{2F}' => State::EscInter,
                '\u{1B}' => State::Esc,
                '\u{9B}' => State::Csi,
                '\u{9D}' | '\u{90}' | '\u{98}' | '\u{9E}' | '\u{9F}' => State::Str,
                '\n' => {
                    out.push(c);
                    State::Text
                }
                _ => State::Text,
            },
            State::EscInter => match c {
                '\u{20}'..='\u{2F}' => State::EscInter,
                '\u{1B}' => State::Esc,
                '\u{9B}' => State::Csi,
                '\u{9D}' | '\u{90}' | '\u{98}' | '\u{9E}' | '\u{9F}' => State::Str,
                '\n' => {
                    out.push(c);
                    State::Text
                }
                _ => State::Text,
            },
            State::Csi => match c {
                '\u{40}'..='\u{7E}' => State::Text,
                '\u{20}'..='\u{3F}' => State::Csi,
                '\u{1B}' => State::Esc,
                '\u{9B}' => State::Csi,
                '\u{9D}' | '\u{90}' | '\u{98}' | '\u{9E}' | '\u{9F}' => State::Str,
                _ => {
                    out.push(c);
                    State::Text
                }
            },
            State::Str => match c {
                '\u{07}' | '\u{9C}' => State::Text,
                '\u{1B}' => State::StrEsc,
                _ => State::Str,
            },
            State::StrEsc => match c {
                '\\' => State::Text,
                '\u{1B}' => State::StrEsc,
                _ => State::Str,
            },
        };
    }
    out
}

/// Strips ANSI/CSI/OSC/DCS/C1 escape sequences and Ring-0 forbidden code points (BiDi overrides,
/// zero-width/invisible characters, Unicode tag characters, `U+2028`/`U+2029`, and control
/// characters). Preserves `\n` only when `multiline` is `true`.
#[must_use]
pub fn strip_escapes_and_forbidden(text: &str, multiline: bool) -> String {
    strip_terminal_escapes(text)
        .chars()
        .filter(|&c| {
            !agentchat_policy::is_forbidden_code_point(c)
                && (!c.is_control() || (multiline && c == '\n'))
        })
        .collect()
}

/// Escapes `&`, `<`, `>`, `"`, and `'`, and strips terminal escape sequences, forbidden Unicode
/// format/BiDi/tag characters, and control characters other than newline.
#[must_use]
pub fn pango_escape(text: &str) -> String {
    let cleaned = strip_escapes_and_forbidden(text, true);
    let mut out = String::with_capacity(cleaned.len());
    for c in cleaned.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_markup_and_controls() {
        assert_eq!(
            pango_escape("<b>hi</b> & 'x' \"y\"\u{1b}[31m\nz"),
            "&lt;b&gt;hi&lt;/b&gt; &amp; &apos;x&apos; &quot;y&quot;\nz"
        );
        assert_eq!(
            pango_escape("<a href=\"x\">"),
            "&lt;a href=&quot;x&quot;&gt;"
        );
    }

    #[test]
    fn strips_bidi_osc_dcs_and_c1_escapes() {
        assert_eq!(
            pango_escape("Alice \u{202e}txt.exe\x1b[31m!\x1b[0m"),
            "Alice txt.exe!"
        );
        assert_eq!(
            pango_escape("Andres<>Fitz Collab 🚀 ❤️"),
            "Andres&lt;&gt;Fitz Collab 🚀 ❤️"
        );
        assert_eq!(
            strip_escapes_and_forbidden(
                "hi\x1b]52;c;ZGF0YQ==\x07\x1bPignored\x1b\\\u{009B}1m\u{200b}\u{e0041}ok",
                false
            ),
            "hiok"
        );
    }
}
