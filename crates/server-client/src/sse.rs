//! Minimal incremental `text/event-stream` parser (WHATWG SSE `data:` field semantics).

/// Accumulates raw bytes and yields the `data` payload of each completed event.
#[derive(Debug, Default)]
pub(crate) struct SseParser {
    buf: Vec<u8>,
    max_event_bytes: usize,
}

impl SseParser {
    pub(crate) fn new(max_event_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_event_bytes,
        }
    }

    /// Feeds a chunk; returns completed event payloads or an error when any single event exceeds
    /// `max_event_bytes` (including when the completing `\n\n` arrives in the same chunk).
    pub(crate) fn push(&mut self, chunk: &[u8]) -> Result<Vec<String>, String> {
        let mut events = Vec::new();
        for &b in chunk {
            if b == b'\r' {
                continue;
            }
            if b == b'\n' && self.buf.last() == Some(&b'\n') {
                // Terminator `\n\n` completes the current event (excluding trailing `\n`).
                let end = self.buf.len() - 1;
                if end > self.max_event_bytes {
                    self.buf.clear();
                    return Err(format!(
                        "SSE event exceeds {} bytes",
                        self.max_event_bytes
                    ));
                }
                let text = String::from_utf8_lossy(&self.buf[..end]);
                let mut data: Option<String> = None;
                for line in text.split('\n') {
                    if line.starts_with(':') {
                        continue; // comment / keep-alive
                    }
                    let (field, value) = line.split_once(':').unwrap_or((line, ""));
                    if field == "data" {
                        let value = value.strip_prefix(' ').unwrap_or(value);
                        match &mut data {
                            Some(d) => {
                                d.push('\n');
                                d.push_str(value);
                            }
                            None => data = Some(value.to_owned()),
                        }
                    }
                }
                self.buf.clear();
                if let Some(d) = data {
                    events.push(d);
                }
                continue;
            }
            // Enforce per-event ceiling before buffering the byte (allow one trailing `\n` that
            // may be the first byte of the `\n\n` terminator right at `max_event_bytes`).
            let max_buffered = if b == b'\n' {
                self.max_event_bytes.saturating_add(1)
            } else {
                self.max_event_bytes
            };
            if self.buf.len() >= max_buffered {
                self.buf.clear();
                return Err(format!(
                    "SSE event exceeds {} bytes",
                    self.max_event_bytes
                ));
            }
            self.buf.push(b);
        }
        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_split_multiline_and_comment_events() {
        let mut p = SseParser::new(1024);
        assert!(
            p.push(b": keep-alive\n\nevent: x\ndata: {\"a\"")
                .unwrap()
                .is_empty()
        );
        let out = p.push(b":1}\r\n\r\ndata: one\ndata: two\n\n").unwrap();
        assert_eq!(out, vec!["{\"a\":1}".to_string(), "one\ntwo".to_string()]);
        assert!(p.push(b"data:nospace\n\n").unwrap() == vec!["nospace".to_string()]);
    }

    #[test]
    fn rejects_unbounded_events() {
        let mut p = SseParser::new(8);
        assert!(p.push(b"data: 0123456789").is_err());
    }

    #[test]
    fn rejects_oversized_complete_events_and_allows_multiple_small_events_in_one_chunk() {
        // TC-23: single oversized complete event in one chunk must fail.
        let mut p = SseParser::new(10);
        assert!(p.push(b"data: 0123456789\n\n").is_err());

        // Split event exceeding the limit only on its final chunk must fail.
        let mut p = SseParser::new(10);
        assert!(p.push(b"data: 1234").unwrap().is_empty());
        assert!(p.push(b"5678\n\n").is_err());

        // Multiple individually valid events whose combined chunk size exceeds max_event_bytes pass.
        let mut p = SseParser::new(10);
        let out = p.push(b"data: 1234\n\ndata: 5678\n\ndata: abcd\n\n").unwrap();
        assert_eq!(out, vec!["1234", "5678", "abcd"]);
    }
}
