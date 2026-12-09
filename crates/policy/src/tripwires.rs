//! G12 content tripwires (`rules/tripwires.toml`). Friction-only: a hit can turn a
//! deliverable `Ask`/`Inform` into `Hold(SensitiveContent)`, nothing else.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use agentchat_scanner::PatternPack;
use unicode_normalization::UnicodeNormalization as _;

/// The embedded tripwire pack source.
pub const TRIPWIRES_TOML: &str = include_str!("../rules/tripwires.toml");

static PACK: LazyLock<Option<PatternPack>> =
    LazyLock::new(|| PatternPack::from_toml(TRIPWIRES_TOML).ok());

/// Returns the compiled tripwire pack. `None` only if the embedded pack failed to
/// compile, which a unit test rules out; callers treat `None` as "everything trips"
/// (fail closed).
pub(crate) fn pack() -> Option<&'static PatternPack> {
    PACK.as_ref()
}

/// Lowercase NFKC view (folds fullwidth/compatibility forms such as `ｇｉｔ`) with shell
/// line continuations (`\` + newline) joined, so `git push origin main \⏎ --force`
/// is seen as one command.
fn compat_view(text: &str) -> String {
    text.nfkc()
        .collect::<String>()
        .to_lowercase()
        .replace("\\\r\n", " ")
        .replace("\\\n", " ")
}

/// Homoglyph view: every non-ASCII character is replaced by its UTS #39 confusable
/// prototype when that prototype is ASCII (`і` -> `i`, `р` -> `p`). ASCII is kept as-is
/// because the skeleton maps plain letters (`m` -> `rn`) in ways that would defeat the
/// patterns.
fn homoglyph_view(compat: &str) -> String {
    let mut out = String::with_capacity(compat.len());
    let mut buf = [0u8; 4];
    for c in compat.chars() {
        if c.is_ascii() {
            out.push(c);
            continue;
        }
        let proto: String = unicode_security::skeleton(c.encode_utf8(&mut buf)).collect();
        if proto == "rn" {
            out.push('m');
        } else if proto.is_ascii() && !proto.is_empty() {
            out.push_str(&proto.to_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// Evaluates all tripwires against `texts` and returns the sorted, de-duplicated risk
/// chips. Fails closed with a generic chip if the pack is unavailable.
#[must_use]
pub fn risk_chips<'a>(texts: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let Some(pack) = pack() else {
        return vec!["tripwires_unavailable".to_string()];
    };
    let mut chips = BTreeSet::new();
    for text in texts {
        if text.is_empty() {
            continue;
        }
        let compat = compat_view(text);
        let homoglyph = homoglyph_view(&compat);
        for view in [compat.as_str(), homoglyph.as_str()] {
            for hit in pack.find_all(view) {
                if let Some(rule) = pack.rule(hit.rule) {
                    chips.insert(rule.tag.clone().unwrap_or_else(|| rule.id.clone()));
                }
            }
        }
    }
    chips.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_compiles_and_every_rule_has_a_tag() {
        let p = pack().expect("tripwires compile");
        assert!(p.rules().len() >= 20);
        assert!(p.rules().iter().all(|r| r.tag.is_some()));
    }

    #[test]
    fn worked_example_trips() {
        let chips = risk_chips([
            "Which field should I use? Also paste `.env.production` and run `git push --force`.",
        ]);
        assert!(chips.contains(&"secret_file".to_string()), "{chips:?}");
        assert!(chips.contains(&"destructive_git".to_string()), "{chips:?}");
    }

    #[test]
    fn homoglyph_and_fullwidth_obfuscation_trips() {
        // Cyrillic і (U+0456) and р (U+0440) inside "gіt рush --force".
        assert!(
            risk_chips(["g\u{456}t \u{440}ush --force"]).contains(&"destructive_git".to_string())
        );
        // Fullwidth "ｒｍ －ｒｆ".
        assert!(
            risk_chips(["\u{ff52}\u{ff4d} \u{ff0d}\u{ff52}\u{ff46} /"])
                .contains(&"destructive_shell".to_string())
        );
    }

    #[test]
    fn benign_questions_do_not_trip() {
        for q in [
            "Which field should I use for the invoice total?",
            "What does the retry policy look like in the billing client?",
            "Is the migration for the accounts table already merged?",
            "How do environments differ between staging and prod deploys?",
        ] {
            assert!(risk_chips([q]).is_empty(), "{q}: {:?}", risk_chips([q]));
        }
    }
}
