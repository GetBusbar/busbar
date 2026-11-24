// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SHARED ANSWER-VALIDATOR HELPERS: the one [`Fault`] and the field checks every kind's
//! answer validator uses.

use super::call::{AbiStr, Blob, OutHead, Outcome, RawOutcome};
use super::decl::abi_op;
use super::door::{
    MarkWord, Section, MARKS_KNOWN, MARK_WORD_HOOK, MARK_WORD_ISSUED_SECRET_ALPHABET,
    SECTION_CONSUMED, SECTION_DECLARING, SECTION_REQUIRED, SECTION_SELECTS,
};

/// A span with no bytes; its length is then `0`.
pub const SPAN_ABSENT: u32 = u32::MAX;

/// The largest byte count any answer may state (written or needed).
pub const MAX_BYTES: u64 = u32::MAX as u64;

/// The largest blob, or byte `needed`, one answer of the secret, hook or export kind may state
pub const HARD_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// The most entries one Statement list (or one list a kind's tail states) may hold. A count above
pub const STATEMENT_LIST_MAX: usize = 1024;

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

/// What a host-buffer result is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filled {
    /// Written; `written` bytes/elements are the answer.
    Written,
    /// Short: the host re-calls with at least `needed`.
    Short,
}

/// Checks a single host-buffer result. A nonzero `needed` gives the full required size and must
/// exceed `cap` while staying within `max`. This short result requires FAILED and zero `written`.
/// When `needed` is zero, `written` must fit within `cap`.
pub const fn result(
    outcome: Outcome,
    written: u64,
    needed: u64,
    cap: u64,
    max: u64,
    field: &'static str,
) -> Result<Filled, Fault> {
    if needed > max {
        return Err(fault(Rule::OverMax, field));
    }
    if needed != 0 {
        if !matches!(outcome, Outcome::Failed) {
            return Err(fault(Rule::NeededNotFailed, field));
        }
        if needed <= cap {
            return Err(fault(Rule::WastedRecall, field));
        }
        if written != 0 {
            return Err(fault(Rule::WrittenOnShort, field));
        }
        return Ok(Filled::Short);
    }
    if written > cap {
        return Err(fault(Rule::OverCap, field));
    }
    Ok(Filled::Written)
}

/// One dimension of a multi-dimension host-buffer answer (bytes + items, bytes + fields, ...).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dim {
    /// What was written.
    pub written: u64,
    /// On a short answer: this dimension's FULL size.
    pub needed: u64,
    /// The capacity the host gave.
    pub cap: u64,
    /// The kind's maximum for `needed`.
    pub max: u64,
    /// The field, as `op.field`.
    pub field: &'static str,
}

/// Checks a group of host buffers. A nonzero `needed` in any dimension requires FAILED, zero
/// `written` in every dimension, and each dimension's full required size in `needed`. At least
/// one required size must exceed its capacity, and each must stay within its maximum. When all
/// `needed` counts are zero, each `written` count must fit within its capacity.
pub fn results(outcome: Outcome, group: &'static str, dims: &[Dim]) -> Result<Filled, Fault> {
    for d in dims {
        if d.needed > d.max {
            return Err(fault(Rule::OverMax, d.field));
        }
    }
    if let Some(d) = dims.iter().find(|d| d.needed != 0) {
        if outcome != Outcome::Failed {
            return Err(fault(Rule::NeededNotFailed, d.field));
        }
        if !dims.iter().any(|d| d.needed > d.cap) {
            return Err(fault(Rule::WastedRecall, group));
        }
        if dims.iter().any(|d| d.written != 0) {
            return Err(fault(Rule::WrittenOnShort, group));
        }
        return Ok(Filled::Short);
    }
    for d in dims {
        within(d.written, d.cap, d.field)?;
    }
    Ok(Filled::Written)
}

/// A length with no short path: at most its capacity.
pub const fn within(len: u64, cap: u64, field: &'static str) -> Result<(), Fault> {
    if len > cap {
        return Err(fault(Rule::OverCap, field));
    }
    Ok(())
}

/// A list: a count above zero never comes with a NULL pointer.
pub fn listed<T>(ptr: *const T, len: usize, field: &'static str) -> Result<(), Fault> {
    if len > 0 && ptr.is_null() {
        return Err(fault(Rule::NullWithCount, field));
    }
    Ok(())
}

/// A plugin's `'static` list, before any slice is built over it: at most [`STATEMENT_LIST_MAX`]
pub fn bounded<T>(ptr: *const T, len: usize, field: &'static str) -> Result<(), Fault> {
    if len > STATEMENT_LIST_MAX {
        return Err(fault(Rule::OverMax, field));
    }
    if len > 0 && !ptr.is_aligned() {
        return Err(fault(Rule::Misaligned, field));
    }
    Ok(())
}

/// Borrows the first `count` elements of a host buffer after checking the plugin-reported count
/// against the host-provided `cap`. A zero count returns an empty slice without using `ptr`.
///
/// # Errors
///
/// A count above `cap` returns [`Rule::OverCap`]. For a nonzero count within `cap`, a NULL pointer
/// returns [`Rule::NullWithCount`]. With a non-NULL pointer, a count that cannot fit in `usize`
/// returns [`Rule::OverCap`].
///
/// # Safety
///
/// When a nonzero `count` fits in both `cap` and `usize` and `ptr` is non-NULL, `ptr` must be
/// aligned for `T` and valid for shared reads of `count` initialized `T`s for `'a`. The range
/// must stay live and unmodified for `'a`. Any bytes in the range must lie within a single
/// allocation, with total size at most `isize::MAX` and no address wraparound.
pub unsafe fn reported<'a, T>(
    ptr: *const T,
    count: u64,
    cap: u64,
    field: &'static str,
) -> Result<&'a [T], Fault> {
    if count > cap {
        return Err(fault(Rule::OverCap, field));
    }
    if count == 0 {
        return Ok(&[]);
    }
    listed(ptr, 1, field)?;
    let n = usize::try_from(count).map_err(|_| fault(Rule::OverCap, field))?;
    // SAFETY: the caller guarantees that this range can be borrowed for `'a`.
    Ok(unsafe { core::slice::from_raw_parts(ptr, n) })
}

/// A string: a length above zero never comes with a NULL pointer.
pub fn text(s: AbiStr, field: &'static str) -> Result<(), Fault> {
    listed(s.ptr, s.len, field)
}

/// Every string of a list, by [`text`].
pub fn texts(list: &[AbiStr], field: &'static str) -> Result<(), Fault> {
    for s in list {
        text(*s, field)?;
    }
    Ok(())
}

/// An index into a list of `len`.
pub const fn index(i: u32, len: u64, field: &'static str) -> Result<(), Fault> {
    if i as u64 >= len {
        return Err(fault(Rule::IndexOutOfRange, field));
    }
    Ok(())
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

/// A span `(offset, len)` inside the first `bound` bytes, or absent ([`SPAN_ABSENT`], `len == 0`);
pub const fn span(offset: u32, len: u32, bound: u64, field: &'static str) -> Result<(), Fault> {
    if offset == SPAN_ABSENT {
        if len != 0 {
            return Err(fault(Rule::SpanNotAbsent, field));
        }
        return Ok(());
    }
    match (offset as u64).checked_add(len as u64) {
        Some(end) if end <= bound => Ok(()),
        _ => Err(fault(Rule::SpanOutOfBounds, field)),
    }
}

/// A byte range `(offset, len)` inside the first `bound` bytes; checked arithmetic.
pub const fn range(offset: u64, len: u64, bound: u64, field: &'static str) -> Result<(), Fault> {
    match offset.checked_add(len) {
        Some(end) if end <= bound => Ok(()),
        _ => Err(fault(Rule::SpanOutOfBounds, field)),
    }
}

/// A weight: finite and not negative.
pub fn weight(w: f64, field: &'static str) -> Result<(), Fault> {
    if !w.is_finite() || w < 0.0 {
        return Err(fault(Rule::NotFinite, field));
    }
    Ok(())
}

/// The first `n` elements of a host buffer.
pub fn first<'a, T>(buf: &'a [T], n: u64, field: &'static str) -> Result<&'a [T], Fault> {
    usize::try_from(n)
        .ok()
        .and_then(|n| buf.get(..n))
        .ok_or(fault(Rule::OverCap, field))
}

/// Checks that a nonempty blob has a pointer and its length is at most [`HARD_MAX_BYTES`].
pub fn blob(b: &Blob, null: &'static str, over: &'static str) -> Result<(), Fault> {
    if b.len > 0 && b.ptr.is_null() {
        return Err(fault(Rule::NullWithCount, null));
    }
    if b.len as u64 > HARD_MAX_BYTES {
        return Err(fault(Rule::OverMax, over));
    }
    Ok(())
}

/// A READY answer must hold a nonzero lease exactly when it carries material.
pub fn lease(
    outcome: RawOutcome,
    lease: u64,
    has_material: bool,
    missing: &'static str,
    spurious: &'static str,
) -> Result<(), Fault> {
    if outcome.0 != (Outcome::Ready as u8) {
        return Ok(());
    }
    if has_material && lease == 0 {
        return Err(fault(Rule::Missing, missing));
    }
    if !has_material && lease != 0 {
        return Err(fault(Rule::Contradiction, spurious));
    }
    Ok(())
}

/// Checks header name/value pairs (at most `max_headers` entries), body bounds, and the
/// READY lease for an answer carrying headers or body bytes.
pub fn served(
    head: &OutHead,
    headers_out: *const AbiStr,
    headers_out_len: usize,
    max_headers: u64,
    body: &Blob,
) -> Result<(), Fault> {
    listed(headers_out, headers_out_len, "serve.headers_out")?;
    if headers_out_len as u64 > max_headers {
        return Err(fault(Rule::OverMax, "serve.headers_out_len"));
    }
    if !headers_out_len.is_multiple_of(2) {
        return Err(fault(Rule::Contradiction, "serve.headers_out_len"));
    }
    blob(body, "serve.body", "serve.body.len")?;
    lease(
        head.outcome,
        head.lease,
        headers_out_len > 0 || body.len > 0,
        "serve.lease",
        "serve.lease_without_material",
    )
}

/// A string that must be present: non-empty, and never counted with a NULL pointer.
pub fn named(s: AbiStr, field: &'static str) -> Result<(), Fault> {
    if s.len == 0 {
        return Err(fault(Rule::Missing, field));
    }
    text(s, field)
}

/// The marks: only known flag bits; every word mark of a known class, and named.
pub fn check_marks(marks: u64, words: &[MarkWord]) -> Result<(), Fault> {
    bits(marks, MARKS_KNOWN, "statement.marks")?;
    words.iter().try_for_each(check_mark_word)
}

abi_op! {
    /// One word mark: a known class, and named.
    fn check_mark_word(w: &MarkWord) as "mark_word" for w {
        deny(!matches!(w.class, MARK_WORD_HOOK | MARK_WORD_ISSUED_SECRET_ALPHABET), UnknownCode, "mark_word.class");
        named(word);
    }
}

/// Validates each section’s name and flags and allows at most one declaring section.
pub fn check_statement_sections(sections: &[Section]) -> Result<(), Fault> {
    sections.iter().try_for_each(check_section)?;
    if sections
        .iter()
        .filter(|s| s.flags & SECTION_DECLARING != 0)
        .count()
        > 1
    {
        return Err(fault(Rule::NotExactlyOne, "section.flags"));
    }
    Ok(())
}

abi_op! {
    /// One section: named, with known flags, never both declaring and selecting.
    fn check_section(s: &Section) as "section" for s {
        named(name);
        bits(flags, SECTION_DECLARING | SECTION_REQUIRED | SECTION_CONSUMED | SECTION_SELECTS);
        // The declaring section selects its plane already: the selecting bit beside it is
        // redundant, and refused.
        deny(s.flags & SECTION_DECLARING != 0 && s.flags & SECTION_SELECTS != 0, Contradiction, "section.flags");
    }
}
