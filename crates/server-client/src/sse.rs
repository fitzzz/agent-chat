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

    /// Feeds a chunk; returns completed event payloads or an error when one event exceeds
    /// `max_event_bytes` (a hostile or broken server cannot make us buffer unboundedly).
    pub(crate) fn push(&mut self, chunk: &[u8]) -> Result<Vec<String>, String> {
        self.buf
            .extend(chunk.iter().copied().filter(|b| *b != b'\r'));
        let mut events = Vec::new();
        while let Some(end) = self.buf.windows(2).position(|w| w == b"\n\n") {
            let raw: Vec<u8> = self.buf.drain(..end + 2).collect();
            let text = String::from_utf8_lossy(&raw[..end]);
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
            if let Some(d) = data {
                events.push(d);
            }
        }
        if self.buf.len() > self.max_event_bytes {
            return Err(format!(
                "SSE event exceeds {} bytes without terminator",
                self.max_event_bytes
            ));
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
}
