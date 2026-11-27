// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The labels of a connection's output: which stream each run of serialized bytes belongs to, whether it is
//! body or control, where a sealed value goes and where a message ends. The serializer (our hyper and h2
//! forks) states a label as it encodes; the label waits beside the byte pipe until its bytes leave the plugin
//! as WIRE_PART, WIRE_SEALED and WIRE_END records (`MemIo::flush`).
//!
//! The queue starts empty, takes no capacity and has no limit of its own: a label lives from encode until its
//! bytes leave, and what bounds the bytes (the serializer's write buffer, the image's mark on a stream's
//! queue) bounds the labels. Nothing is kept per message, and nothing is kept for the engine.

use std::collections::VecDeque;

use crate::memio::records::{WIRE_CONTROL, WIRE_PAYLOAD};

/// How the serializer ended a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// Its last unit is encoded: complete once flushed.
    Flush,
    /// Complete only when the connection is shut down (a close-delimited HTTP/1 body).
    Shutdown,
    /// The serializer gave the message up; the code is its protocol diagnostic (0 when it has none).
    Failed(u32),
}

/// The serializer's own end, as a label sink states it (every image's `hyper::serialization::Labels::end`).
impl From<hyper::serialization::End> for Ended {
    fn from(end: hyper::serialization::End) -> Self {
        match end {
            hyper::serialization::End::Flush => Ended::Flush,
            hyper::serialization::End::Shutdown => Ended::Shutdown,
            hyper::serialization::End::Failed(code) => Ended::Failed(code),
        }
    }
}

/// One label, in the order the serializer encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Label {
    /// `len` encoded bytes (never 0) of `stream` (0: the connection) in `class`.
    Span { stream: u64, class: u32, len: u64 },
    /// The engine writes bytes `offset..offset + len` of sealed value `slot` here. No bytes in the pipe.
    Sealed {
        stream: u64,
        slot: u32,
        offset: u32,
        len: u32,
    },
    /// Nothing more is encoded for `stream`.
    End { stream: u64, how: Ended },
}

/// The labels not yet out, oldest first.
#[derive(Default)]
pub(crate) struct Queue {
    labels: VecDeque<Label>,
    /// The bytes the spans in the queue cover: what the pipe must still receive or already holds.
    covered: u64,
}

impl Queue {
    /// A run of encoded bytes. Joined to the run before it when they carry the same label.
    pub(crate) fn span(&mut self, stream: u64, payload: bool, len: u64) {
        if len == 0 {
            return;
        }
        let class = if payload && stream != 0 {
            WIRE_PAYLOAD
        } else {
            WIRE_CONTROL
        };
        self.covered = self.covered.saturating_add(len);
        if let Some(Label::Span {
            stream: s,
            class: c,
            len: n,
        }) = self.labels.back_mut()
            && *s == stream
            && *c == class
        {
            *n = n.saturating_add(len);
            return;
        }
        self.labels.push_back(Label::Span { stream, class, len });
    }

    /// A sealed value's place.
    pub(crate) fn sealed(&mut self, stream: u64, slot: u32, offset: u32, len: u32) {
        if stream != 0 && len != 0 {
            self.labels.push_back(Label::Sealed {
                stream,
                slot,
                offset,
                len,
            });
        }
    }

    /// The end of a message's output.
    pub(crate) fn end(&mut self, stream: u64, how: Ended) {
        if stream != 0 {
            self.labels.push_back(Label::End { stream, how });
        }
    }

    pub(crate) fn front(&self) -> Option<Label> {
        self.labels.front().copied()
    }

    /// `n` bytes of the front span left the plugin.
    pub(crate) fn took(&mut self, n: u64) {
        self.covered = self.covered.saturating_sub(n);
        if let Some(Label::Span { len, .. }) = self.labels.front_mut() {
            *len = len.saturating_sub(n);
            if *len == 0 {
                self.labels.pop_front();
            }
        }
    }

    /// The front label (a sealed place or an end) left the plugin.
    pub(crate) fn pop(&mut self) {
        self.labels.pop_front();
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.labels.is_empty()
    }

    /// The bytes the queued spans still cover.
    pub(crate) fn covered(&self) -> u64 {
        self.covered
    }

    /// Returns the queue's memory: an idle connection holds none for labels.
    pub(crate) fn release_if_empty(&mut self) {
        if self.labels.is_empty() && self.labels.capacity() != 0 {
            self.labels = VecDeque::new();
        }
    }
}

/// What the image decides as labelled output leaves: the rules of the output shape that need the engine's
/// side of the story (which stream the engine ended, how many body bytes it gave). The helper knows neither.
pub trait Shape {
    /// The label a run stated as (`stream`, `class`) leaves with: a stream that is not open is the
    /// connection's (0, control); a refusal's text is control. Changes nothing: the run may not fit the
    /// answer, and is then asked about again.
    fn label(&self, stream: u64, class: u32) -> (u64, u32);
    /// `len` bytes left under the label [`Shape::label`] gave for (`stream`, `class`).
    fn wrote(&mut self, stream: u64, class: u32, len: usize);
    /// The serializer placed a sealed value for `stream`. `Some(stream as the engine knows it)`: the record
    /// leaves; `None` drops it (the stream is not open). Changes nothing.
    fn sealed(&self, stream: u64, slot: u32, offset: u32, len: u32) -> Option<u64>;
    /// The serializer ended `stream`, and every byte before that has left. `Some((stream, how, arg))`: write
    /// that WIRE_END here (the stream as the engine knows it). Asked once: the image's answer ends the
    /// stream in its own state. `None`: not now (the engine has not ended the stream, rule L5; or the stream already
    /// ended): the image writes the end mark itself when the engine's piece arrives.
    fn end(&mut self, stream: u64, how: Ended) -> Option<(u64, u32, u32)>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adjacent_runs_with_one_label_join_and_a_class_change_splits() {
        let mut q = Queue::default();
        q.span(1, false, 10);
        q.span(1, false, 5);
        q.span(1, true, 7);
        q.span(0, true, 3);
        assert_eq!(
            q.front(),
            Some(Label::Span {
                stream: 1,
                class: WIRE_CONTROL,
                len: 15
            })
        );
        q.took(15);
        assert_eq!(
            q.front(),
            Some(Label::Span {
                stream: 1,
                class: WIRE_PAYLOAD,
                len: 7
            })
        );
        q.took(7);
        // Stream 0 is control whatever the serializer said (rule L3).
        assert_eq!(
            q.front(),
            Some(Label::Span {
                stream: 0,
                class: WIRE_CONTROL,
                len: 3
            })
        );
        assert_eq!(q.covered(), 3);
    }

    #[test]
    fn an_idle_queue_owns_no_memory() {
        let mut q = Queue::default();
        q.span(1, true, 1);
        q.took(1);
        q.release_if_empty();
        assert!(q.is_empty());
        assert_eq!(q.labels.capacity(), 0);
    }
}
