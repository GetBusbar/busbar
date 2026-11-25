// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE OUTBOX ITEM WITH ITS MONEY (M10 B2): what a core hands its flusher once the cold path is
//! on. A unit's audit line with its money tail BESIDE it (outside the signed body: designer ruling
//! 5), or a tail of its own when the money has no line (a TAIL-ONLY item: see
//! [`super::seam::TailEvent::Alone`]).
//!
//! The line is the same value the core's outbox holds today (the root's `AuditInputs`): the item
//! never touches it, so a line's bytes are the same with or without a tail. The tail rides as its
//! canonical encoding ([`MoneyTail::encode_into`], bounded by `MAX_TAIL_BYTES`), made once by the
//! worker and read back by the cold thread only.
//!
//! THE SEALED RANGE: the cold thread reads its items in order (the pull's order); a commit seals a
//! range of LINES; [`range_tails`] yields the tails of exactly that range, in order, nothing beyond
//! it, so the fold of a commit is a pure function of the lines it holds. A tail-only item rides
//! with the first line after it, or, when no line follows it in the pull, with the range that
//! reaches the pull's last line.
//!
//! Not yet used by the production money writer, which rides tails on its own riders; today only the
//! tests build an item, and the items are `pub` on the lib seam.

use std::ops::Range;

use super::tail::{MoneyTail, TailError};

/// A tail as it rides in an item: its canonical encoding, never empty, never past the bound.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailBytes(Box<[u8]>);

impl TailBytes {
    /// The tail's encoding; `None` for a tail that moves nothing. Refused past a bound.
    pub fn of(tail: &MoneyTail) -> Result<Option<Self>, TailError> {
        if tail.is_empty() {
            return Ok(None);
        }
        let mut bytes = Vec::new();
        tail.encode_into(&mut bytes)?;
        Ok(Some(Self(Box::from(bytes))))
    }

    /// The tail, read strictly.
    pub fn decode(&self) -> Result<MoneyTail, TailError> {
        MoneyTail::decode(&self.0)
    }

    /// The encoding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// ONE OUTBOX ITEM: `L` is the core's line (the root's `AuditInputs`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutboxItem<L> {
    /// A unit's audit line, with its unit's money tail beside it when the unit moved money.
    Line { line: L, tail: Option<TailBytes> },
    /// Money with no line of its own, ordered with the lines by `mono` (the monotonic reading the
    /// worker took when it applied the money; a line orders by its own `mono`).
    Tail { mono: u64, tail: TailBytes },
}

impl<L> OutboxItem<L> {
    /// A line with no money: the item today's outbox holds.
    pub fn line(line: L) -> Self {
        Self::Line { line, tail: None }
    }

    /// A line with its unit's tail beside it (an empty tail rides as none).
    pub fn line_with(line: L, tail: &MoneyTail) -> Result<Self, TailError> {
        Ok(Self::Line {
            line,
            tail: TailBytes::of(tail)?,
        })
    }

    /// A tail-only item; `None` for a tail that moves nothing.
    pub fn tail_only(mono: u64, tail: &MoneyTail) -> Result<Option<Self>, TailError> {
        Ok(TailBytes::of(tail)?.map(|tail| Self::Tail { mono, tail }))
    }

    /// The audit line, untouched.
    pub fn audit_line(&self) -> Option<&L> {
        match self {
            Self::Line { line, .. } => Some(line),
            Self::Tail { .. } => None,
        }
    }

    /// The audit line, as the flusher stages it today.
    pub fn into_line(self) -> Option<L> {
        match self {
            Self::Line { line, .. } => Some(line),
            Self::Tail { .. } => None,
        }
    }

    /// The money beside the line, or the tail-only item's money.
    pub fn tail(&self) -> Option<&TailBytes> {
        match self {
            Self::Line { tail, .. } => tail.as_ref(),
            Self::Tail { tail, .. } => Some(tail),
        }
    }

    /// The item's place in the node's order: a line's own reading (`line_mono`), a tail-only
    /// item's `mono`.
    pub fn mono(&self, line_mono: impl FnOnce(&L) -> u64) -> u64 {
        match self {
            Self::Line { line, .. } => line_mono(line),
            Self::Tail { mono, .. } => *mono,
        }
    }
}

/// The items a sealed range of lines covers: `lines` counts lines (not items) from the first line
/// of `items`. It starts after the line before the range (the first item when the range starts at
/// the first line) and ends with the range's last line, or with the last item when the range
/// reaches the last line (a trailing tail-only item is never stranded). Out-of-range bounds are
/// clamped to the lines there are. Consecutive ranges `0..a, a..b, .., k..lines` cover every item
/// exactly once.
fn covered<L>(items: &[OutboxItem<L>], lines: Range<usize>) -> Range<usize> {
    let mut total = 0usize;
    for item in items {
        if item.audit_line().is_some() {
            total += 1;
        }
    }
    let end_line = lines.end.min(total);
    let start_line = lines.start.min(end_line);
    // The item index just past line `n` (counting from one); 0 for n == 0.
    let past = |n: usize| -> usize {
        if n == 0 {
            return 0;
        }
        let mut seen = 0usize;
        for (at, item) in items.iter().enumerate() {
            if item.audit_line().is_some() {
                seen += 1;
                if seen == n {
                    return at + 1;
                }
            }
        }
        items.len()
    };
    let start = past(start_line);
    // Trailing tail-only items ride with the range that reaches the last line (with every item
    // when there is no line): never with an empty range past it, so consecutive ranges cover
    // each item exactly once.
    let end = if end_line == total && (start_line < end_line || total == 0) {
        items.len()
    } else {
        past(end_line)
    };
    start..end
}

/// THE SEALED RANGE'S TAILS: the tails of exactly the items `lines` covers, in order. The fold
/// consumes them (decode each, then `fold`).
pub fn range_tails<L>(
    items: &[OutboxItem<L>],
    lines: Range<usize>,
) -> impl Iterator<Item = &TailBytes> + '_ {
    let covered = covered(items, lines);
    items[covered].iter().filter_map(OutboxItem::tail)
}

/// The tails of a sealed range, decoded strictly, in order. Refused at the first tail that does
/// not read.
pub fn decode_range<L>(
    items: &[OutboxItem<L>],
    lines: Range<usize>,
) -> Result<Vec<MoneyTail>, TailError> {
    let mut tails = Vec::new();
    for tail in range_tails(items, lines) {
        tails.push(tail.decode()?);
    }
    Ok(tails)
}
