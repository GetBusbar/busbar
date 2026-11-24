// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Size limits shared by record readers, the answer-validator helpers and the byte [`Span`].
//!
//! These names are core's own and are defined here: they moved out of the old plugin interface
//! folder `abi/`, whose `abi::mechanism::check` and `abi::mechanism::call` paths only re-export
//! them until `abi/` is deleted. Nothing here is part of the plugin interface.

use crate::abi::mechanism::call::AbiStr;

/// A span with no bytes; its length is then `0`.
pub const SPAN_ABSENT: u32 = u32::MAX;

/// The largest blob, or byte `needed`, one answer of the secret, hook or export kind may state
pub const HARD_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Which rule an answer broke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// A needed size above the kind's maximum for it.
    OverMax,
    /// A written count above its capacity.
    OverCap,
    /// A needed size on an outcome other than FAILED.
    NeededNotFailed,
    /// A short reply for which every required size fits the supplied capacity.
    WastedRecall,
    /// A short answer that wrote something.
    WrittenOnShort,
    /// A count above zero with a NULL pointer.
    NullWithCount,
    /// An absent span with a non-zero length.
    SpanNotAbsent,
    /// A span outside the bytes written.
    SpanOutOfBounds,
    /// An index past the end of the list it names.
    IndexOutOfRange,
    /// An unknown code or bit.
    UnknownCode,
    /// An "exactly one of" with none or several.
    NotExactlyOne,
    /// A list the answer must carry is empty.
    Missing,
    /// A struct of a foreign size, or for another generation.
    Foreign,
    /// A number that is not finite, or negative where it may not be.
    NotFinite,
    /// Two fields that contradict each other.
    Contradiction,
    /// A list pointer not aligned for its entry type: no slice may be built over it.
    Misaligned,
}

/// Why an answer is FAULT: the rule, and the field that broke it (a distinct message per arm).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fault {
    /// The rule.
    pub rule: Rule,
    /// The field, as `op.field`.
    pub field: &'static str,
}

/// A [`Fault`].
#[must_use]
pub const fn fault(rule: Rule, field: &'static str) -> Fault {
    Fault { rule, field }
}

/// A list: a count above zero never comes with a NULL pointer.
pub fn listed<T>(ptr: *const T, len: usize, field: &'static str) -> Result<(), Fault> {
    if len > 0 && ptr.is_null() {
        return Err(fault(Rule::NullWithCount, field));
    }
    Ok(())
}

/// A string: a length above zero never comes with a NULL pointer.
pub fn text(s: AbiStr, field: &'static str) -> Result<(), Fault> {
    listed(s.ptr, s.len, field)
}

/// A code in `lo..=hi`.
pub const fn code(v: u64, lo: u64, hi: u64, field: &'static str) -> Result<(), Fault> {
    if v < lo || v > hi {
        return Err(fault(Rule::UnknownCode, field));
    }
    Ok(())
}

/// Bits within `known`.
pub const fn bits(v: u64, known: u64, field: &'static str) -> Result<(), Fault> {
    if v & !known != 0 {
        return Err(fault(Rule::UnknownCode, field));
    }
    Ok(())
}

/// A string that must be present: non-empty, and never counted with a NULL pointer.
pub fn named(s: AbiStr, field: &'static str) -> Result<(), Fault> {
    if s.len == 0 {
        return Err(fault(Rule::Missing, field));
    }
    text(s, field)
}

/// A byte range of a buffer the call names, in bytes; `offset ==`
/// [`SPAN_ABSENT`] = absent (distinct from present and empty). THE one
/// span of every kind.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    /// Byte offset into the buffer; [`SPAN_ABSENT`] = absent.
    pub offset: u32,
    /// Byte length.
    pub len: u32,
}

impl Span {
    /// THE EMPTY DECLARATION: every field zero (NULL lists, empty strings, no flags). A plugin
    pub const ZERO: Self = Self { offset: 0, len: 0 };
}
