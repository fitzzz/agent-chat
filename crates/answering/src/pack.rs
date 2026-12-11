//! Mode 1 shared-context pack (BM25-ranked git-tracked excerpts + owner-published notes) and the
//! Mode 2 bounded session snapshot. Every excerpt is pre-scanned by the Outbound Scanner BEFORE it
//! can enter a model prompt: Critical findings drop the excerpt, lower severities are redacted.

use agentchat_connector_api::SessionContext;
use agentchat_ports::{RepoReader, SharedNote};
use agentchat_protocol::ContentRef;
use agentchat_scanner::{Scanner, Severity};

use crate::bm25;

/// Lines per repository chunk.
pub const CHUNK_LINES: usize = 30;
/// Upper bound on files read while building one pack.
pub const MAX_PACK_FILES: usize = 400;
/// Upper bound on bytes read while building one pack.
pub const MAX_PACK_READ_BYTES: usize = 8 * 1024 * 1024;
/// Approximate characters per token used to convert token budgets.
pub const CHARS_PER_TOKEN: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackItem {
    pub reference: ContentRef,
    pub label: String,
    pub text: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContextPack {
    pub items: Vec<PackItem>,
    pub redactions: u32,
    pub dropped_critical: u32,
}

impl ContextPack {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    #[must_use]
    pub fn references(&self, max: usize) -> Vec<ContentRef> {
        self.items
            .iter()
            .take(max)
            .map(|i| i.reference.clone())
            .collect()
    }

    /// Renders the pack as delimited, numbered excerpts for a prompt.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::from("<shared_context>\n");
        for (idx, item) in self.items.iter().enumerate() {
            out.push_str(&format!("[{}] {}\n{}\n\n", idx + 1, item.label, item.text));
        }
        out.push_str("</shared_context>");
        out
    }
}

enum Prescan {
    Keep(String, u32),
    Drop,
}

fn prescan(scanner: &Scanner, text: &str) -> Prescan {
    let report = scanner.scan(text);
    match report.worst_severity() {
        None => Prescan::Keep(text.to_string(), 0),
        Some(Severity::Critical) => Prescan::Drop,
        Some(_) => {
            let (redacted, n) = scanner.redact(text, &report);
            Prescan::Keep(redacted, n)
        }
    }
}

/// Builds a BM25-ranked pack within `budget_chars` from repository chunks and published notes.
pub async fn build_shared_pack(
    question: &str,
    repo: &dyn RepoReader,
    notes: &[SharedNote],
    scanner: &Scanner,
    budget_chars: usize,
) -> ContextPack {
    let mut candidates: Vec<PackItem> = Vec::new();
    for note in notes {
        candidates.push(PackItem {
            reference: ContentRef::Note {
                id: note.id.clone(),
                title: note.title.clone(),
            },
            label: format!("note: {}", note.title),
            text: format!("{}\n{}", note.title, note.body),
        });
    }
    let files = repo.list().await.unwrap_or_default();
    let mut read_bytes = 0usize;
    for rel in files.into_iter().take(MAX_PACK_FILES) {
        let remaining = MAX_PACK_READ_BYTES.saturating_sub(read_bytes);
        if remaining == 0 {
            break;
        }
        let Ok(file) = repo.read(&rel, None, None).await else {
            continue;
        };
        let bounded_content = if file.content.len() > remaining {
            let mut end = remaining;
            while end > 0 && !file.content.is_char_boundary(end) {
                end -= 1;
            }
            &file.content[..end]
        } else {
            file.content.as_str()
        };
        read_bytes = read_bytes.saturating_add(bounded_content.len());
        let lines: Vec<&str> = bounded_content.lines().collect();
        for (chunk_idx, chunk) in lines.chunks(CHUNK_LINES).enumerate() {
            let start = chunk_idx * CHUNK_LINES + 1;
            let end = start + chunk.len() - 1;
            let start_u32 = u32::try_from(start).unwrap_or(u32::MAX);
            let end_u32 = u32::try_from(end).unwrap_or(u32::MAX);
            candidates.push(PackItem {
                reference: ContentRef::RepoPath {
                    remote_hash: String::new(),
                    commit: file.commit.clone(),
                    path: file.rel_path.clone(),
                    lines: Some((start_u32, end_u32)),
                },
                label: format!("{}:{start}-{end}", file.rel_path),
                // The path participates in ranking so `webhook.rs` matches "webhook".
                text: format!("{}\n{}", file.rel_path, chunk.join("\n")),
            });
        }
    }
    let docs: Vec<String> = candidates.iter().map(|c| c.text.clone()).collect();
    let mut pack = ContextPack::default();
    let wrapper_bytes = "<shared_context>\n</shared_context>".len();
    let mut used = wrapper_bytes;
    for (idx, _score) in bm25::rank(question, &docs) {
        let Some(item) = candidates.get(idx) else {
            continue;
        };
        let (label, label_redactions) = match prescan(scanner, &item.label) {
            Prescan::Drop => {
                pack.dropped_critical = pack.dropped_critical.saturating_add(1);
                continue;
            }
            Prescan::Keep(l, n) => (l, n),
        };
        let (text, text_redactions) = match prescan(scanner, &item.text) {
            Prescan::Drop => {
                pack.dropped_critical = pack.dropped_critical.saturating_add(1);
                continue;
            }
            Prescan::Keep(t, n) => (t, n),
        };
        let next_num = pack.items.len() + 1;
        let rendered_block = format!("[{next_num}] {label}\n{text}\n\n");
        // Defense-in-depth scan over the combined rendered block in case label + body join
        // across a secret boundary.
        let combined_redactions = match prescan(scanner, &rendered_block) {
            Prescan::Drop => {
                pack.dropped_critical = pack.dropped_critical.saturating_add(1);
                continue;
            }
            Prescan::Keep(_, n) => n,
        };
        if used.saturating_add(rendered_block.len()) > budget_chars {
            continue;
        }
        used = used.saturating_add(rendered_block.len());
        pack.redactions = pack
            .redactions
            .saturating_add(label_redactions)
            .saturating_add(text_redactions)
            .saturating_add(combined_redactions);
        pack.items.push(PackItem {
            label,
            text,
            ..item.clone()
        });
    }
    pack
}

/// Sanitized, pre-scanned, bounded rendering of the owner's live-session snapshot (Mode 2 only).
#[must_use]
pub fn render_session_snapshot(
    ctx: &SessionContext,
    scanner: &Scanner,
    max_chars: usize,
) -> (String, u32) {
    let opening = "<owner_session_snapshot read_only=\"true\">\n";
    let closing = "</owner_session_snapshot>";
    if max_chars < opening.len().saturating_add(closing.len()) {
        return (String::new(), 0);
    }
    let mut out = String::from(opening);
    let mut redactions = 0u32;
    for excerpt in &ctx.excerpts {
        let Prescan::Keep(scanned_source, src_n) = prescan(scanner, &excerpt.source) else {
            redactions = redactions.saturating_add(1);
            continue;
        };
        let (clean, _) = agentchat_policy::sanitize(&excerpt.content);
        let Prescan::Keep(text, n) = prescan(scanner, &clean) else {
            redactions = redactions.saturating_add(1);
            continue;
        };
        let safe_source = agentchat_policy::SafeLabel::new(&scanned_source);
        let block = format!("--- {safe_source} ---\n{text}\n");
        let Prescan::Keep(final_block, blk_n) = prescan(scanner, &block) else {
            redactions = redactions.saturating_add(1);
            continue;
        };
        if out
            .len()
            .saturating_add(final_block.len())
            .saturating_add(closing.len())
            > max_chars
        {
            break;
        }
        redactions = redactions
            .saturating_add(src_n)
            .saturating_add(n)
            .saturating_add(blk_n);
        out.push_str(&final_block);
    }
    out.push_str(closing);
    (out, redactions)
}

#[cfg(test)]
mod tests {
    use agentchat_connector_api::ContextExcerpt;
    use agentchat_protocol::{NoteId, SharedSessionId, Timestamp};

    use super::*;
    use crate::api_worker::tests::scanner;
    use crate::repo::tests::sample_repo;

    #[tokio::test]
    async fn pack_ranks_relevant_files_and_notes_and_never_includes_denied() {
        let (_repo, reader) = sample_repo();
        let notes = vec![SharedNote {
            id: NoteId::from_timestamp_and_random(1, [1; 10]),
            session: SharedSessionId::from_timestamp_and_random(1, [2; 10]),
            title: "Idempotency decision".into(),
            body: "We settled on event_id as the idempotency key.".into(),
            created_at: Timestamp(1),
        }];
        let pack = build_shared_pack(
            "webhook idempotency key field",
            &reader,
            &notes,
            &scanner(),
            10_000,
        )
        .await;
        assert!(!pack.is_empty());
        let rendered = pack.render();
        assert!(rendered.contains("event_id"));
        assert!(!rendered.contains("sk_live"));
        assert!(!rendered.contains("PRIVATE KEY"));
        assert!(
            pack.items
                .iter()
                .any(|i| matches!(i.reference, ContentRef::Note { .. }))
        );
    }

    #[tokio::test]
    async fn irrelevant_question_yields_empty_pack() {
        let (_repo, reader) = sample_repo();
        let pack = build_shared_pack(
            "kubernetes ingress annotations",
            &reader,
            &[],
            &scanner(),
            10_000,
        )
        .await;
        assert!(pack.is_empty());
    }

    #[test]
    fn snapshot_is_sanitized_prescanned_and_bounded() {
        let ctx = SessionContext {
            excerpts: vec![
                ContextExcerpt {
                    source: "transcript".into(),
                    content: "we chose event_id\u{202E} because\x1b[31m retries".into(),
                },
                ContextExcerpt {
                    source: "transcript".into(),
                    content: "-----BEGIN OPENSSH PRIVATE KEY----- abc".into(),
                },
            ],
            truncated: false,
            captured_at: Timestamp(5),
        };
        let (text, redactions) = render_session_snapshot(&ctx, &scanner(), 10_000);
        assert!(text.contains("event_id"));
        assert!(!text.contains('\u{202E}'));
        assert!(!text.contains('\x1b'));
        assert!(!text.contains("PRIVATE KEY"));
        assert_eq!(redactions, 1);
        let (short, _) = render_session_snapshot(&ctx, &scanner(), 60);
        assert!(!short.contains("event_id"));
    }
}
