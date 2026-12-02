// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Framing of a channel's byte stream (IF §8.6 `CH_FRAME_*`, §12.19): core splits what a child writes (or a held
//! request flows) into messages before the plane's `demux` sees them, and frames what core writes the same way.
//!
//! * `CH_FRAME_NONE`: each read is one message; a write is the message as it is.
//! * `CH_FRAME_NDJSON`: one message per `\n`-terminated line (a trailing `\r` is dropped, a blank line is nothing); a
//!   write is the message and one `\n`, and a message holding a `\n` or a `\r` is refused before it is charged.
//! * `CH_FRAME_SSE`: one message per Server-Sent Event (WHATWG: `data:` lines joined by `\n`, a blank line ends the
//!   event, `:` comments, `id:` and `retry:` ignored). An event with no `event:` name, or the name `message`, is its
//!   data; any other named event is `event: <name>\ndata: <data>` so the plane can tell it apart (for example an
//!   `endpoint` event). A write is `data:` lines and a blank line; a message holding a `\r` is refused.

use busbar_plugin_sdk::plane::{CH_FRAME_NDJSON, CH_FRAME_NONE, CH_FRAME_SSE};

/// The longest message core buffers before it gives the channel up: a stream that never ends a line or an event is
/// not a protocol this driver can serve.
pub const MAX_MESSAGE: usize = 4 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    None,
    Ndjson,
    Sse,
}

impl Framing {
    /// The framing a `CH_FRAME_*` code names; `None` for a code this core does not know.
    #[must_use]
    pub fn of(code: u32) -> Option<Self> {
        match code {
            CH_FRAME_NONE => Some(Self::None),
            CH_FRAME_NDJSON => Some(Self::Ndjson),
            CH_FRAME_SSE => Some(Self::Sse),
            _ => None,
        }
    }
}

/// A message exceeded its bound or its original account could not fund framing storage.
#[derive(Debug, PartialEq, Eq)]
pub struct Overlong;

/// Splits a byte stream while retaining the original general storage owner through every frame.
pub struct Framer {
    framing: Framing,
    source: busbar_contract::storage::StorageSource,
    line: crate::limits::output::OutputBuffer,
    name: crate::limits::output::OutputBuffer,
    data: crate::limits::output::OutputBuffer,
    max_message: usize,
    has_data: bool,
    pending_cr: bool,
}

impl Framer {
    pub fn new(
        framing: Framing,
        source: busbar_contract::storage::StorageSource,
    ) -> Result<Self, Overlong> {
        Self::bounded(framing, source, MAX_MESSAGE)
    }

    pub fn bounded(
        framing: Framing,
        source: busbar_contract::storage::StorageSource,
        max_message: usize,
    ) -> Result<Self, Overlong> {
        use crate::limits::output::OutputBuffer;
        Ok(Self {
            framing,
            line: OutputBuffer::with_source(&source, 0).map_err(|_| Overlong)?,
            name: OutputBuffer::with_source(&source, 0).map_err(|_| Overlong)?,
            data: OutputBuffer::with_source(&source, 0).map_err(|_| Overlong)?,
            source,
            max_message,
            has_data: false,
            pending_cr: false,
        })
    }

    pub fn limit(&mut self, maximum: usize) -> Result<(), Overlong> {
        if self.line.as_ref().len() > maximum
            || self.name.as_ref().len() > maximum
            || self.data.as_ref().len() > maximum
        {
            return Err(Overlong);
        }
        self.max_message = maximum;
        Ok(())
    }

    /// Consume at most one completed message. The caller retains the charged read backing while
    /// delivering it; there is no uncharged intermediate vector of completed frame descriptors.
    pub fn feed(&mut self, bytes: &mut &[u8]) -> Result<Option<bytes::Bytes>, Overlong> {
        use crate::limits::output::OutputBuffer;
        if self.framing == Framing::None {
            if bytes.len() > self.max_message {
                return Err(Overlong);
            }
            if bytes.is_empty() {
                return Ok(None);
            }
            let mut out =
                OutputBuffer::with_source(&self.source, bytes.len()).map_err(|_| Overlong)?;
            out.write_bytes(bytes).map_err(|_| Overlong)?;
            *bytes = &[];
            return out.into_bytes().map(Some).map_err(|_| Overlong);
        }
        while !bytes.is_empty() {
            if std::mem::take(&mut self.pending_cr) {
                if self.framing == Framing::Sse {
                    if let Some(rest) = bytes.strip_prefix(b"\n") {
                        *bytes = rest;
                        continue;
                    }
                } else if bytes[0] != b'\n' {
                    self.append_line(b"\r")?;
                }
            }
            let end = bytes
                .iter()
                .position(|b| *b == b'\n' || (self.framing == Framing::Sse && *b == b'\r'))
                .unwrap_or(bytes.len());
            let (payload, tail) = bytes.split_at(end);
            let payload = if self.framing == Framing::Ndjson {
                if let Some(without_cr) = payload.strip_suffix(b"\r") {
                    self.pending_cr = tail.is_empty();
                    without_cr
                } else {
                    payload
                }
            } else {
                payload
            };
            self.append_line(payload)?;
            let Some((&delimiter, rest)) = tail.split_first() else {
                *bytes = &[];
                return Ok(None);
            };
            *bytes = rest;
            self.pending_cr = self.framing == Framing::Sse && delimiter == b'\r';
            let fresh = OutputBuffer::with_source(&self.source, 0).map_err(|_| Overlong)?;
            let line = std::mem::replace(&mut self.line, fresh);
            if self.framing == Framing::Ndjson {
                if !line.as_ref().iter().all(u8::is_ascii_whitespace) {
                    return line.into_bytes().map(Some).map_err(|_| Overlong);
                }
            } else if let Some(message) = self.sse_line(line.as_ref())? {
                return Ok(Some(message));
            }
        }
        Ok(None)
    }

    fn append_line(&mut self, payload: &[u8]) -> Result<(), Overlong> {
        if payload.len() > self.max_message - self.line.as_ref().len() {
            return Err(Overlong);
        }
        self.line.write_bytes(payload).map_err(|_| Overlong)
    }

    /// Test convenience over the same incremental parser; production never collects uncharged frames.
    #[cfg(test)]
    pub fn push(&mut self, mut bytes: &[u8]) -> Result<Vec<bytes::Bytes>, Overlong> {
        let mut out = Vec::new();
        while let Some(message) = self.feed(&mut bytes)? {
            out.push(message);
        }
        Ok(out)
    }

    /// An unterminated NDJSON line is a final message; an incomplete SSE event is not.
    pub fn finish(&mut self) -> Result<Option<bytes::Bytes>, Overlong> {
        use crate::limits::output::OutputBuffer;
        if std::mem::take(&mut self.pending_cr) && self.framing == Framing::Ndjson {
            self.append_line(b"\r")?;
        }
        let fresh = OutputBuffer::with_source(&self.source, 0).map_err(|_| Overlong)?;
        let line = std::mem::replace(&mut self.line, fresh);
        if self.framing == Framing::Ndjson && !line.as_ref().iter().all(u8::is_ascii_whitespace) {
            line.into_bytes().map(Some).map_err(|_| Overlong)
        } else {
            Ok(None)
        }
    }

    fn sse_line(&mut self, line: &[u8]) -> Result<Option<bytes::Bytes>, Overlong> {
        if line.is_empty() {
            return self.dispatch();
        }
        if line[0] == b':' {
            return Ok(None);
        }
        let (field, value) = match line.iter().position(|byte| *byte == b':') {
            Some(at) => {
                let value = &line[at + 1..];
                (&line[..at], value.strip_prefix(b" ").unwrap_or(value))
            }
            None => (line, &[][..]),
        };
        match field {
            b"data" => {
                let needed = self
                    .data
                    .as_ref()
                    .len()
                    .checked_add(usize::from(self.has_data))
                    .and_then(|len| len.checked_add(value.len()))
                    .ok_or(Overlong)?;
                if needed > self.max_message {
                    return Err(Overlong);
                }
                if self.has_data {
                    self.data.write_bytes(b"\n").map_err(|_| Overlong)?;
                }
                self.has_data = true;
                self.data.write_bytes(value).map_err(|_| Overlong)?;
            }
            b"event" => {
                self.name.clear();
                self.name.write_bytes(value).map_err(|_| Overlong)?;
            }
            _ => {}
        }
        Ok(None)
    }

    fn dispatch(&mut self) -> Result<Option<bytes::Bytes>, Overlong> {
        use crate::limits::output::OutputBuffer;
        let name = std::mem::replace(
            &mut self.name,
            OutputBuffer::with_source(&self.source, 0).map_err(|_| Overlong)?,
        );
        let data = std::mem::replace(
            &mut self.data,
            OutputBuffer::with_source(&self.source, 0).map_err(|_| Overlong)?,
        );
        if !std::mem::take(&mut self.has_data) {
            return Ok(None);
        }
        if name.as_ref().is_empty() || name.as_ref() == b"message" {
            return data.into_bytes().map(Some).map_err(|_| Overlong);
        }
        let len = name
            .as_ref()
            .len()
            .checked_add(data.as_ref().len())
            .and_then(|len| len.checked_add(14))
            .ok_or(Overlong)?;
        if len > self.max_message {
            return Err(Overlong);
        }
        let mut message = OutputBuffer::with_source(&self.source, len).map_err(|_| Overlong)?;
        for bytes in [
            b"event: ".as_slice(),
            name.as_ref(),
            b"\ndata: ".as_slice(),
            data.as_ref(),
        ] {
            message.write_bytes(bytes).map_err(|_| Overlong)?;
        }
        message.into_bytes().map(Some).map_err(|_| Overlong)
    }
}

/// Whether `message`, written under `framing`, reaches the far end as the one message it is. Newline-delimited: no
/// `\n` and no `\r` anywhere (a reader that ends a line on a lone `\r`, as universal-newline readers do, would split
/// it too). SSE: no `\r` (an event-stream reader ends a field on `\r`; each `\n` is written as its own `data:` line).
/// No framing: always. One scan of the bytes, no copy.
#[must_use]
pub fn stays_one_message(framing: Framing, message: &[u8]) -> bool {
    match framing {
        Framing::None => true,
        Framing::Ndjson => !message.iter().any(|b| matches!(b, b'\n' | b'\r')),
        Framing::Sse => !message.contains(&b'\r'),
    }
}
