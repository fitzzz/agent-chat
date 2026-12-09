//! Dependency-free Okapi BM25 ranking used to build the Mode 1 shared-context pack.

use std::collections::{BTreeMap, BTreeSet};

const K1: f64 = 1.2;
const B: f64 = 0.75;

const STOPWORDS: &[&str] = &[
    "a", "an", "and", "are", "as", "at", "be", "by", "can", "do", "does", "for", "from", "how",
    "i", "in", "is", "it", "me", "my", "of", "on", "or", "should", "so", "that", "the", "this",
    "to", "use", "we", "what", "when", "where", "which", "who", "why", "will", "with", "you",
    "your",
];

/// Lowercases, splits on non-identifier characters, and additionally emits snake/kebab parts
/// so `webhook_schema` matches both `webhook` and `schema`.
#[must_use]
pub fn tokenize(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in text.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '-')) {
        let word = raw
            .trim_matches(|c: char| c == '_' || c == '-')
            .to_lowercase();
        if word.chars().count() < 2 || STOPWORDS.contains(&word.as_str()) {
            continue;
        }
        if word.contains(['_', '-']) {
            for part in word.split(['_', '-']) {
                if part.chars().count() >= 2 && !STOPWORDS.contains(&part) {
                    out.push(part.to_string());
                }
            }
        }
        out.push(word);
    }
    out
}

/// Scores every document against `query` and returns `(doc_index, score)` sorted by descending
/// score (ties broken by index for determinism). Documents with zero score are omitted.
#[must_use]
pub fn rank(query: &str, docs: &[String]) -> Vec<(usize, f64)> {
    let query_terms: BTreeSet<String> = tokenize(query).into_iter().collect();
    if query_terms.is_empty() || docs.is_empty() {
        return Vec::new();
    }
    let tokenized: Vec<Vec<String>> = docs.iter().map(|d| tokenize(d)).collect();
    let n_docs = tokenized.len() as f64;
    let avg_len = tokenized.iter().map(Vec::len).sum::<usize>() as f64 / n_docs;
    let mut doc_freq: BTreeMap<&str, usize> = BTreeMap::new();
    for doc in &tokenized {
        let uniq: BTreeSet<&str> = doc.iter().map(String::as_str).collect();
        for term in uniq {
            if query_terms.contains(term) {
                *doc_freq.entry(term).or_insert(0) += 1;
            }
        }
    }
    let mut scored: Vec<(usize, f64)> = tokenized
        .iter()
        .enumerate()
        .filter_map(|(idx, doc)| {
            let len = doc.len() as f64;
            let mut tf: BTreeMap<&str, usize> = BTreeMap::new();
            for term in doc {
                if query_terms.contains(term.as_str()) {
                    *tf.entry(term.as_str()).or_insert(0) += 1;
                }
            }
            let score: f64 = tf
                .iter()
                .map(|(term, &freq)| {
                    let df = doc_freq.get(term).copied().unwrap_or(0) as f64;
                    let idf = ((n_docs - df + 0.5) / (df + 0.5) + 1.0).ln();
                    let freq = freq as f64;
                    let denom = freq + K1 * (1.0 - B + B * len / avg_len.max(1.0));
                    idf * (freq * (K1 + 1.0)) / denom
                })
                .sum();
            (score > 0.0).then_some((idx, score))
        })
        .collect();
    scored.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
    scored
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenizer_splits_identifiers_and_drops_stopwords() {
        let toks = tokenize("Which field should the webhook_schema use?");
        assert!(toks.contains(&"webhook_schema".to_string()));
        assert!(toks.contains(&"webhook".to_string()));
        assert!(toks.contains(&"schema".to_string()));
        assert!(toks.contains(&"field".to_string()));
        assert!(!toks.contains(&"the".to_string()));
    }

    #[test]
    fn rank_prefers_relevant_document_and_omits_irrelevant() {
        let docs = vec![
            "fn render_tray() { /* ui */ }".to_string(),
            "The webhook payload uses the `event_id` field for idempotency.".to_string(),
            "webhook retries back off exponentially".to_string(),
        ];
        let ranked = rank("Which webhook field gives idempotency?", &docs);
        assert_eq!(ranked.first().map(|r| r.0), Some(1));
        assert!(ranked.iter().all(|(idx, _)| *idx != 0));
    }

    #[test]
    fn empty_query_yields_nothing() {
        assert!(rank("the of a", &["anything".to_string()]).is_empty());
    }
}
