//! Server-sent events, framed incrementally and losslessly.
//!
//! Exact Rust port of `backend/aegiscommand/services/agent_runtime/model_stream/sse.py`.

use std::fmt;

pub const DEFAULT_MAX_EVENT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseOverflow {
    pub max_bytes: usize,
}

impl fmt::Display for SseOverflow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "an event exceeded {} bytes without ending", self.max_bytes)
    }
}

impl std::error::Error for SseOverflow {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub data: String,
    pub raw: Vec<u8>,
    pub comment: bool,
}

fn parse_block(block: Vec<u8>) -> SseEvent {
    let mut name: Option<String> = None;
    let mut data_lines: Vec<String> = Vec::new();

    // Split on \r\n, \n, or \r without mutating `block`.
    let bytes = block.as_slice();
    let mut start = 0usize;
    let len = bytes.len();
    while start < len {
        let mut end = start;
        let mut next = len;
        while end < len {
            let b = bytes.get(end).copied().unwrap_or(0);
            if b == b'\n' {
                next = end.saturating_add(1);
                break;
            }
            if b == b'\r' {
                next = if bytes.get(end.saturating_add(1)) == Some(&b'\n') {
                    end.saturating_add(2)
                } else {
                    end.saturating_add(1)
                };
                break;
            }
            end = end.saturating_add(1);
        }
        let line = bytes.get(start..end).unwrap_or(&[]);
        start = next;

        if line.is_empty() || line.first() == Some(&b':') {
            continue;
        }
        let (field, value) = match line.iter().position(|&b| b == b':') {
            Some(colon) => {
                let f = line.get(..colon).unwrap_or(&[]);
                let mut v = line.get(colon.saturating_add(1)..).unwrap_or(&[]);
                if v.first() == Some(&b' ') {
                    v = v.get(1..).unwrap_or(&[]);
                }
                (f, v)
            }
            None => (line, &[][..]),
        };
        if field == b"event" {
            name = Some(String::from_utf8_lossy(value).into_owned());
        } else if field == b"data" {
            data_lines.push(String::from_utf8_lossy(value).into_owned());
        }
    }

    let comment = name.is_none() && data_lines.is_empty();
    SseEvent { event: name, data: data_lines.join("\n"), raw: block, comment }
}

/// Splits a byte stream into SSE events losslessly. Line endings may be LF, CRLF, or CR,
/// and chunks may split anywhere — including between a CR and its LF.
#[derive(Debug)]
pub struct SseFramer {
    buffer: Vec<u8>,
    scan: usize,
    line_start: usize,
    max_event_bytes: usize,
    after_cr: bool,
}

impl Default for SseFramer {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_EVENT_BYTES)
    }
}

impl SseFramer {
    #[must_use]
    pub const fn new(max_event_bytes: usize) -> Self {
        Self { buffer: Vec::new(), scan: 0, line_start: 0, max_event_bytes, after_cr: false }
    }

    #[must_use]
    pub fn pending(&self) -> &[u8] {
        &self.buffer
    }

    #[must_use]
    pub fn has_pending(&self) -> bool {
        !self.buffer.is_empty()
    }

    pub fn feed(&mut self, mut chunk: &[u8]) -> Result<Vec<SseEvent>, SseOverflow> {
        if chunk.is_empty() {
            return Ok(Vec::new());
        }
        let mut events = Vec::new();
        if self.after_cr {
            self.after_cr = false;
            if chunk.first() == Some(&b'\n') {
                chunk = chunk.get(1..).unwrap_or(&[]);
                if self.buffer.is_empty() {
                    events.push(SseEvent { event: None, data: String::new(), raw: vec![b'\n'], comment: true });
                } else {
                    self.buffer.push(b'\n');
                    self.scan = self.buffer.len();
                    self.line_start = self.buffer.len();
                }
            }
        }
        self.buffer.extend_from_slice(chunk);

        while let Some((position, width)) = self.next_line_end() {
            let blank = position == self.line_start;
            let next_pos = position.saturating_add(width);
            self.scan = next_pos;
            self.line_start = next_pos;
            if blank {
                let block = self.buffer.drain(..next_pos).collect::<Vec<u8>>();
                events.push(parse_block(block));
                self.scan = 0;
                self.line_start = 0;
            }
        }

        if self.buffer.len() > self.max_event_bytes {
            return Err(SseOverflow { max_bytes: self.max_event_bytes });
        }
        Ok(events)
    }

    fn next_line_end(&mut self) -> Option<(usize, usize)> {
        let len = self.buffer.len();
        let mut index = self.scan;
        while index < len {
            let byte = self.buffer.get(index).copied().unwrap_or(0);
            if byte == b'\n' {
                return Some((index, 1));
            }
            if byte == b'\r' {
                let next = index.saturating_add(1);
                if next == len {
                    self.after_cr = true;
                    return Some((index, 1));
                }
                let width = if self.buffer.get(next) == Some(&b'\n') { 2 } else { 1 };
                return Some((index, width));
            }
            index = index.saturating_add(1);
        }
        self.scan = len;
        None
    }
}

#[must_use]
pub fn encode(event: Option<&str>, data: &str) -> Vec<u8> {
    let mut out = String::new();
    if let Some(name) = event {
        out.push_str("event: ");
        out.push_str(name);
        out.push('\n');
    }
    for (idx, line) in data.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str("data: ");
        out.push_str(line);
    }
    out.push_str("\n\n");
    out.into_bytes()
}

#[must_use]
pub fn comment(text: &str) -> Vec<u8> {
    format!(": {text}\n\n").into_bytes()
}
