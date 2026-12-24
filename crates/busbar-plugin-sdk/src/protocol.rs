// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Shared stateless framing helpers and established error/media vocabulary.
//! Wire-protocol declarations and codecs live in their owning plane.

use zeroize::Zeroize;

/// Error `type` for a missing or invalid API key.
pub const ERR_TYPE_AUTHENTICATION: &str = "authentication_error";
/// Error `type` for a malformed / bad-argument request.
pub const ERR_TYPE_INVALID_REQUEST: &str = "invalid_request_error";
/// Error `type` for a permission / access-control denial.
pub const ERR_TYPE_PERMISSION: &str = "permission_error";
/// Error `type` for a resource that does not exist.
pub const ERR_TYPE_NOT_FOUND: &str = "not_found_error";
/// Error `type` for a rate-limit / throttle response.
pub const ERR_TYPE_RATE_LIMIT: &str = "rate_limit_error";
/// Error `type` for a billing-quota exhaustion (HTTP 429).
pub const ERR_TYPE_INSUFFICIENT_QUOTA: &str = "insufficient_quota";
/// Generic upstream/API failure error type and agnostic forward kind.
pub const ERR_TYPE_API_ERROR: &str = "api_error";
/// Oversized request error type (HTTP 413).
pub const ERR_TYPE_REQUEST_TOO_LARGE: &str = "request_too_large";

/// Agnostic forward kind for a generic upstream/API failure.
pub const KIND_API_ERROR: &str = ERR_TYPE_API_ERROR;
/// Deliberately bare `overloaded`, distinct from `"overloaded_error"`.
pub const KIND_OVERLOADED: &str = "overloaded";
pub const KIND_AUTHENTICATION: &str = ERR_TYPE_AUTHENTICATION;
pub const KIND_PERMISSION: &str = ERR_TYPE_PERMISSION;
pub const KIND_RATE_LIMIT: &str = ERR_TYPE_RATE_LIMIT;
pub const KIND_INVALID_REQUEST: &str = ERR_TYPE_INVALID_REQUEST;
pub const KIND_INSUFFICIENT_QUOTA: &str = ERR_TYPE_INSUFFICIENT_QUOTA;
pub const KIND_REQUEST_TOO_LARGE: &str = ERR_TYPE_REQUEST_TOO_LARGE;

/// Metric-label value for a context-length disposition.
pub const DISPOSITION_CONTEXT_LENGTH: &str = crate::upstream::Disposition::ContextLength.label();

/// Default `application/json` media type.
pub const APPLICATION_JSON: &str = "application/json";

// Length of the line terminator ending at `end` (2 for CRLF, 1 for CR or LF).
fn terminator_before(buf: &[u8], end: usize) -> usize {
    if end >= 2 && buf[end - 1] == b'\n' && buf[end - 2] == b'\r' {
        2
    } else {
        1
    }
}

// Scan complete lines from `line`; returns `Ok(end)` on the first blank line after `frame`,
// or `Err(incomplete_start)` where the next scan resumes (a trailing CR stays incomplete until LF is ruled out).
fn blank_line_end(buf: &[u8], mut line: usize, frame: usize) -> Result<usize, usize> {
    loop {
        let Some((kind, next)) = sseer::parser::parse_line(&buf[line..]) else {
            return Err(line);
        };
        let end = buf.len() - next.len();
        if matches!(kind, sseer::parser::RawEventLine::Empty) && line > frame {
            return Ok(end);
        }
        line = end;
    }
}

/// Find the first SSE frame terminator (blank line) in `buf`, returning `(offset, len)`.
pub fn find_frame_terminator(buf: &[u8]) -> Option<(usize, usize)> {
    let end = blank_line_end(buf, 0, 0).ok()?;
    let blank = end - terminator_before(buf, end);
    let first = blank - terminator_before(buf, blank);
    Some((first, end - first))
}

/// Split SSE frame text into lines using SSE line-terminator rules.
pub fn sse_lines(text: &str) -> Vec<&str> {
    sse_line_spans(text.as_bytes())
        .into_iter()
        .map(|(start, end)| &text[start..end])
        .collect()
}

/// Return `(start, end)` byte spans of each line in `bytes` under SSE line-terminator rules.
pub fn sse_line_spans(bytes: &[u8]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut start = 0;
    while let Some((_, next)) = sseer::parser::parse_line(&bytes[start..]) {
        let end = bytes.len() - next.len();
        spans.push((start, end - terminator_before(bytes, end)));
        start = end;
    }
    // `parse_line` holds back a final CR in case LF follows; treat it as terminating the final line.
    let rest = &bytes[start..];
    if !rest.is_empty() {
        spans.push((start, bytes.len() - usize::from(rest.ends_with(b"\r"))));
    }
    spans
}

/// The most storage an [`SseFrames`] keeps across frames that no longer need it.
const SSE_KEPT: usize = 64 << 10;

/// Incremental SSE frame reassembler yielding zero-copy frames from a single buffer.
///
/// Compacts consumed bytes on [`push`](Self::push), gives back storage past 64 KiB once its frames are consumed,
/// and zeroes reclaimed/replaced storage on growth and drop.
#[derive(Clone, Default)]
pub struct SseFrames {
    buf: Vec<u8>,
    consumed: usize,
    scanned: usize,
    line: usize,
}

impl std::fmt::Debug for SseFrames {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SseFrames")
            .field("buffered_bytes", &self.buf.len())
            .field("consumed", &self.consumed)
            .finish_non_exhaustive()
    }
}

impl SseFrames {
    /// An empty reassembler.
    #[must_use]
    pub const fn new() -> Self {
        SseFrames {
            buf: Vec::new(),
            consumed: 0,
            scanned: 0,
            line: 0,
        }
    }

    /// Append a chunk after compacting and zeroing already-yielded frames.
    pub fn push(&mut self, chunk: &[u8]) {
        if self.consumed > 0 {
            let remaining = self.buf.len() - self.consumed;
            self.buf.copy_within(self.consumed.., 0);

            self.buf[remaining..].zeroize();
            self.buf.truncate(remaining);
            self.scanned -= self.consumed;
            self.line -= self.consumed;
            self.consumed = 0;
        }
        let required = self
            .buf
            .len()
            .checked_add(chunk.len())
            .expect("SSE buffer length overflow");
        let held = self.buf.capacity();
        // Storage one large frame needed goes back once what is live fits the kept size again.
        let peak = held > SSE_KEPT && required <= SSE_KEPT;
        if required > held || peak {
            // Allocate fresh storage and zero the old buffer so live bytes are never left behind on realloc.
            let room = if peak { 0 } else { held.saturating_mul(2) };
            let mut grown = Vec::with_capacity(required.max(room));
            grown.extend_from_slice(&self.buf);
            self.buf.zeroize();
            self.buf = grown;
        }
        self.buf.extend_from_slice(chunk);
    }

    /// Return the byte span in [`buffer`](Self::buffer) of the next complete frame (terminator included).
    pub fn next_span(&mut self) -> Option<std::ops::Range<usize>> {
        let line = self.line.max(self.consumed);
        let probe = self.scanned.max(line).min(self.buf.len());
        if memchr::memchr2(b'\r', b'\n', &self.buf[probe..]).is_none() {
            self.line = line;
            self.scanned = self.buf.len();
            return None;
        }
        match blank_line_end(&self.buf, line, self.consumed) {
            Ok(end) => {
                let start = self.consumed;
                self.consumed = end;
                self.scanned = end;
                self.line = end;
                Some(start..end)
            }
            Err(incomplete) => {
                self.line = incomplete;
                // Re-probe a trailing CR on the next push in case LF follows.
                self.scanned = self.buf.len() - usize::from(self.buf.last() == Some(&b'\r'));
                None
            }
        }
    }

    /// Return the next complete frame (terminator included), or `None` until more bytes arrive.
    pub fn next_frame(&mut self) -> Option<&[u8]> {
        let span = self.next_span()?;
        self.buf.get(span)
    }

    /// Backing buffer retained since the last [`push`](Self::push).
    #[must_use]
    pub fn buffer(&self) -> &[u8] {
        &self.buf
    }

    /// Number of unconsumed bytes buffered.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.buf.len() - self.consumed
    }
}

impl Drop for SseFrames {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

/// Ordered request header name/value byte pairs.
pub type HeadFields<'a> = &'a [(&'a [u8], &'a [u8])];

/// Return the value of the first header matching `name` (ASCII case-insensitive) with valid header-value bytes.
#[must_use]
pub fn head_field<'a>(fields: HeadFields<'a>, name: &str) -> Option<&'a [u8]> {
    fields
        .iter()
        .find(|(n, v)| {
            n.eq_ignore_ascii_case(name.as_bytes())
                && v.iter().all(|b| (*b >= 0x20 && *b != 0x7f) || *b == b'\t')
        })
        .map(|(_, v)| *v)
}

#[cfg(test)]
#[path = "tests/sse_frames_tests.rs"]
mod sse_frames_tests;
