// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MIN-3 plane usage (IF §12.4): the cumulative USAGE kept per session, the cancel table that decides
//! what a session's end bills, and the one generic mapping from a USAGE onto a ledger `UsageLine`.
//!
//! The plane reports quantities only (§8.6 `UsageRec`, class text in the tail). Core keeps, per session,
//! the last value per (class, source) any `request`, `piece` or `end` answer stated; it never adds two
//! USAGE of one (class, source). When the session ends, [`bill`] decides from core's own facts
//! (`far_end_answered`, `streamed`) what of that set is posted, and [`DeclaredClasses::map`] turns it
//! into `UsageLine`s for the existing `Posting::from_usage` + `cost::price` path.

use busbar_contract::caps::{QuantitySource, ReasonCode, UsageLine};
use busbar_contract::{ids::MeterClassId, Count};
use std::sync::Arc;

use busbar_plugin_sdk::plane::{UsageRec, SRC_REPORTED};
use busbar_ports::plane::UsageClass;

/// The four pinned 1.5.5 cancel rules, as core's own text (IF §12.4). Byte-equal to the headings of
/// busbar-contract abi/plane/mod.rs until D1 deletes that module; C-CANCEL-BILL pins it.
pub const CANCEL_RULES: [&str; 4] = [
    "A TRANSLATE-ABORT IS NEVER BILLED",
    "ONLY FAR-END-REPORTED USAGE IS BILLED",
    "A NON-STREAMED PARTIAL BILLS ZERO",
    "THE BUDGET REFUND IS A SEPARATE ACT",
];

/// The most scale a USAGE may state (§8.6: scale 0..=9).
pub const MAX_SCALE: u32 = 9;

/// The longest class text (§8.6: `[a-z0-9_.:]{1,64}`).
pub const MAX_CLASS: usize = 64;

/// Round 11: a core cancel bills the reported units only when a byte of the reply reached the client
/// (rule 3). The plane no longer answers a disposition, so this is `streamed`.
#[must_use]
pub const fn cancel_bills_reported_units(streamed: bool) -> bool {
    streamed
}

/// Whether a USAGE source bills on a cancel (rule 2): SRC_REPORTED, the one source a plane states (the retired
/// sources 2 and 3 never reach a session, INTERFACE-MOVE row 20).
#[must_use]
pub const fn source_bills(source: u32) -> bool {
    source == SRC_REPORTED
}

/// A USAGE the session may not keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsageInvalid {
    /// The class text is empty, longer than 64 bytes or outside `[a-z0-9_.:]`, or names a class the
    /// plane did not declare ([`SessionUsage::declares`] tells the two apart). Either way the session
    /// notes it ([`SessionUsage::refuse_undeclared`]) and its end audits `usage_class_undeclared` once.
    Class,
    /// `scale` > 9.
    Scale,
    /// `source` is not SRC_REPORTED.
    Source,
}

/// One kept value: the session's running total for (class, source).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reported {
    pub class: Box<str>,
    pub source: u32,
    pub amount: u64,
    pub scale: u32,
}

/// The USAGE sources a session keeps one value of per class (§8.6).
const SOURCES: [u32; 1] = [SRC_REPORTED];

/// The last value per (class, source) a session answered (IF §12.4, §8.6 `UsageRec` round 11).
///
/// NEEDS 142 (SECURITY): there is no unbounded session. Every session keeps only the classes its
/// plane declared at describe; `Default` declares none, so it keeps nothing (a result's empty usage).
#[derive(Debug, Clone, Default)]
pub struct SessionUsage {
    last: Vec<Reported>,
    /// The usage classes the plane declared at describe (the architecture rulings, item 2), each with its place in
    /// the declared list, shared, never copied: the only classes this session keeps.
    declared: Arc<foldhash::HashMap<Box<str>, usize>>,
    /// Where the kept value of each (declared class, source) sits in `last`: one cell per declared
    /// class and source, so the one kept for a USAGE is found by key, not by a scan.
    slots: Vec<Option<usize>>,
    /// The first class this session refused as undeclared, as its audit row names it
    /// ([`audited_class`]): kept once, never replaced, so a flood of classes costs one row.
    undeclared: Option<String>,
    /// How many times a USAGE changed the kept set (0 = never): two reads of one session's usage
    /// at the same revision are the same set.
    revision: u64,
    /// INTERFACE-MOVE row 11: the first USAGE_UNREAD an answer of this session stated. A mark, not
    /// a usage figure: it changes no kept value and no revision (LEDGER-PLANE-DECIDES).
    unread: Option<StatedUnread>,
}

/// Why the plane said a session's usage could not be read (USAGE_UNREAD, INTERFACE-MOVE row 11),
/// in core's words: the wire set is closed (UR_UNREADABLE, UR_TRUNCATED; the adapter refuses any
/// other byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatedUnread {
    /// UR_UNREADABLE: the answer carried no usage the plane could read.
    Unreadable,
    /// UR_TRUNCATED: the answer was cut before its usage was read.
    Truncated,
}

impl StatedUnread {
    /// The reason byte's word; `None` for a byte outside the wire set.
    #[must_use]
    pub const fn from_wire(reason: u8) -> Option<Self> {
        match reason {
            busbar_plugin_sdk::plane::UR_UNREADABLE => Some(Self::Unreadable),
            busbar_plugin_sdk::plane::UR_TRUNCATED => Some(Self::Truncated),
            _ => None,
        }
    }

    /// Core's word for it, as the `plane-usage-unread` row names it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Unreadable => "unreadable",
            Self::Truncated => "truncated",
        }
    }
}

/// A refused class as an audit row may name it: at most [`MAX_CLASS`] bytes (the describe's name
/// limit), every byte outside `[a-z0-9_.:]` written `?`, so plane text never shapes the row.
/// Written into `row` (cleared first): the session's own kept text, not a buffer of this call.
pub fn audited_class(class: &str, row: &mut String) {
    // One byte per character kept: the row is sized once, exactly.
    let kept = class.chars().take(MAX_CLASS);
    row.clear();
    row.reserve_exact(kept.clone().count());
    for c in kept {
        row.push(match c {
            'a'..='z' | '0'..='9' | '_' | '.' | ':' => c,
            _ => '?',
        });
    }
}

impl SessionUsage {
    /// A session's usage bounded by the plane's declared classes: it keeps only those, so its kept
    /// set is sized once at open (one value per declared class and source) and never grows.
    #[must_use]
    #[cfg_attr(
        not(test),
        expect(
            clippy::needless_pass_by_value,
            reason = "public signature shared with busbar-plugin-test (tests/c_usage.rs, tests/c_cancel_bill.rs), which hand over an owned Arc; the Arc is dropped at return, a borrow would be a cross-crate API change"
        )
    )]
    pub fn declared(classes: Arc<[UsageClass]>) -> Self {
        let mut declared = foldhash::HashMap::<Box<str>, usize>::default();
        for (at, class) in classes.iter().enumerate() {
            declared.entry(class.class.clone()).or_insert(at);
        }
        Self {
            last: Vec::with_capacity(classes.len() * SOURCES.len()),
            slots: vec![None; classes.len() * SOURCES.len()],
            declared: Arc::new(declared),
            undeclared: None,
            revision: 0,
            unread: None,
        }
    }

    /// Note the plane's USAGE_UNREAD `reason` (a UR_* byte). Only the first is kept; a byte outside
    /// the wire set is never kept.
    pub fn state_unread(&mut self, reason: u8) {
        if self.unread.is_none() {
            self.unread = StatedUnread::from_wire(reason);
        }
    }

    /// The USAGE_UNREAD the plane stated for this session, if it stated one.
    #[must_use]
    pub fn unread(&self) -> Option<StatedUnread> {
        self.unread
    }

    /// Tests: a session whose plane declared exactly `classes` (token units, no expected count).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn declaring(classes: &[&str]) -> Self {
        Self::declared(
            classes
                .iter()
                .map(|class| UsageClass {
                    class: (*class).into(),
                    unit: busbar_plugin_sdk::plane::UNIT_COUNT,
                    expected_units: None,
                })
                .collect(),
        )
    }

    /// Whether this session keeps `class`: only a class its plane declared.
    #[must_use]
    pub fn declares(&self, class: &str) -> bool {
        self.declared.contains_key(class)
    }

    /// The first class this session refused as undeclared, cut for its audit row; `None` when it
    /// refused none.
    #[must_use]
    pub fn undeclared(&self) -> Option<&str> {
        self.undeclared.as_deref()
    }

    /// Note that this session refused `class` as undeclared. Only the first is kept: the session
    /// ends at its first refusal and is audited once.
    pub fn refuse_undeclared(&mut self, class: &str) {
        if self.undeclared.is_none() {
            audited_class(class, self.undeclared.insert(String::new()));
        }
    }

    /// Keep one USAGE from any `request`, `piece` or `end` answer: it replaces the (class, source)'s
    /// previous value, never adds to it. A class the plane did not declare (a malformed class never
    /// is) is refused first, whatever the rest of the report, and not kept.
    pub fn answer(&mut self, class: &str, rec: UsageRec) -> Result<(), UsageInvalid> {
        let spelled = !class.is_empty()
            && class.len() <= MAX_CLASS
            && class
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b':'));
        let Some(declared_at) = self.declared.get(class).copied().filter(|_| spelled) else {
            return Err(UsageInvalid::Class);
        };
        if rec.scale > MAX_SCALE {
            return Err(UsageInvalid::Scale);
        }
        let Some(source_at) = SOURCES.iter().position(|source| *source == rec.source) else {
            return Err(UsageInvalid::Source);
        };
        let slot = declared_at * SOURCES.len() + source_at;
        let held = self.slots.get(slot).copied().flatten();
        if let Some(kept) = held.and_then(|at| self.last.get_mut(at)) {
            if kept.amount == rec.amount && kept.scale == rec.scale {
                return Ok(());
            }
            kept.amount = rec.amount;
            kept.scale = rec.scale;
        } else {
            if let Some(cell) = self.slots.get_mut(slot) {
                *cell = Some(self.last.len());
            }
            self.last.push(Reported {
                class: class.into(),
                source: rec.source,
                amount: rec.amount,
                scale: rec.scale,
            });
        }
        self.revision = self.revision.wrapping_add(1);
        Ok(())
    }

    /// The kept set's revision: it moves whenever a USAGE changes the set, never otherwise.
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// The kept set, in first-answered order.
    #[must_use]
    pub fn last(&self) -> &[Reported] {
        &self.last
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.last.is_empty()
    }
}

/// How a session ended, from core's own facts (never the plane's word alone).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The plane's `end` was called (also a cancel that came after `end` was called).
    End,
    /// Core cancelled it: client gone, deadline, budget cut or drain.
    Cancel {
        cause: ReasonCode,
        /// An upstream exchange of this session returned its head.
        far_end_answered: bool,
        /// A byte of the reply reached the client.
        streamed: bool,
    },
    /// A plane FAULT, a quarantine, a failed `end` or a USAGE the session refused: it bills the
    /// far-end usage the session accepted before it broke (P087B).
    Failed,
}

/// The kept values a bill posts, read in place from the session's own list: every kept value
/// (an `end`), or only the sources that bill on a cancel (rule 2). It copies nothing and holds
/// no list of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Billed<'a> {
    kept: &'a [Reported],
    billing_sources_only: bool,
}

impl<'a> Billed<'a> {
    /// The billed values, in first-answered order.
    #[must_use]
    pub fn iter(&self) -> BilledIter<'a> {
        BilledIter {
            kept: self.kept.iter(),
            billing_sources_only: self.billing_sources_only,
        }
    }
}

/// [`Billed`]'s values, one by one.
#[derive(Debug, Clone)]
pub struct BilledIter<'a> {
    kept: std::slice::Iter<'a, Reported>,
    billing_sources_only: bool,
}

impl<'a> Iterator for BilledIter<'a> {
    type Item = &'a Reported;

    fn next(&mut self) -> Option<&'a Reported> {
        let billing_sources_only = self.billing_sources_only;
        self.kept
            .by_ref()
            .find(|reported| !billing_sources_only || source_bills(reported.source))
    }
}

impl<'a> IntoIterator for Billed<'a> {
    type Item = &'a Reported;
    type IntoIter = BilledIter<'a>;

    fn into_iter(self) -> BilledIter<'a> {
        self.iter()
    }
}

impl<'a> IntoIterator for &Billed<'a> {
    type Item = &'a Reported;
    type IntoIter = BilledIter<'a>;

    fn into_iter(self) -> BilledIter<'a> {
        self.iter()
    }
}

/// What a session's end posts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bill<'a> {
    /// These kept values, once.
    Usage(Billed<'a>),
    /// `Usage::estimate`: the session ended by `end` and answered no USAGE.
    Estimate,
    /// Nothing at all (no estimate either).
    Nothing,
}

/// The §12.4 cancel table. Rule 4 (the budget hold is released on its own path, whatever the bill) is
/// the caller's: this never folds in or returns the refund.
///
/// A session bills exactly the usage it accepted, once, whatever its ending (owner decision P087B,
/// which replaced "a failed session bills nothing"): a failed session posts the billing sources it
/// kept (rule 2: never an estimate), the usage the far end stated before the session broke. A USAGE
/// the session refused was never kept, so it is never billed.
#[must_use]
pub fn bill(ending: Ending, usage: &SessionUsage) -> Bill<'_> {
    match ending {
        Ending::Failed => {
            let billed = Billed {
                kept: &usage.last,
                billing_sources_only: true,
            };
            if billed.iter().next().is_none() {
                Bill::Nothing
            } else {
                Bill::Usage(billed)
            }
        }
        Ending::End if usage.is_empty() => Bill::Estimate,
        Ending::End => Bill::Usage(Billed {
            kept: &usage.last,
            billing_sources_only: false,
        }),
        Ending::Cancel {
            far_end_answered,
            streamed,
            ..
        } => {
            if !far_end_answered || !cancel_bills_reported_units(streamed) {
                return Bill::Nothing;
            }
            let billed = Billed {
                kept: &usage.last,
                billing_sources_only: true,
            };
            if billed.iter().next().is_none() {
                Bill::Nothing
            } else {
                Bill::Usage(billed)
            }
        }
    }
}

/// The quantity a USAGE states, at the ledger's micro-unit scale. Scale > 6 rounds half-even; the second
/// value says it rounded (the caller audits it).
#[must_use]
pub fn scaled(amount: u64, scale: u32) -> Option<(Count, bool)> {
    if scale > MAX_SCALE {
        return None;
    }
    let amount = i128::from(amount);
    if scale <= 6 {
        return Some((Count::from_micros(amount * 10_i128.pow(6 - scale)), false));
    }
    let divisor = 10_i128.pow(scale - 6);
    let (quotient, remainder) = (amount / divisor, amount % divisor);
    let twice = remainder * 2;
    let up = twice > divisor || (twice == divisor && quotient % 2 == 1);
    Some((
        Count::from_micros(quotient + i128::from(up)),
        remainder != 0,
    ))
}

/// One D_USAGE_CLASS the plane described.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DeclaredClass {
    pub class: MeterClassId,
    pub unit: u32,
    /// NaN = no default (left out of candidate cost recipes).
    pub expected_units: f64,
}

/// The classes an instance declared at describe, interned by the caller (`vocabulary::Registration`).
#[derive(Debug, Clone, Default)]
pub struct DeclaredClasses {
    classes: Vec<DeclaredClass>,
    /// Each class name with the place of its first declaration in `classes`.
    by_name: foldhash::HashMap<String, usize>,
}

/// The mapped lines of one bill, with what the caller audits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Mapped {
    pub lines: Vec<UsageLine>,
    /// Classes the plane never declared: dropped and audited (C-USAGE).
    pub dropped: Vec<Box<str>>,
    /// Classes whose scale > 6 was rounded half-even: audited.
    pub rounded: Vec<Box<str>>,
}

impl DeclaredClasses {
    #[must_use]
    pub fn new(classes: Vec<DeclaredClass>) -> Self {
        let mut by_name = foldhash::HashMap::<String, usize>::default();
        for (at, declared) in classes.iter().enumerate() {
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "construction: once per plane open, bounded by the plane's declared usage classes"
                )
            )]
            by_name
                .entry(declared.class.as_str().to_owned())
                .or_insert(at);
        }
        Self { classes, by_name }
    }

    #[must_use]
    pub fn get(&self, class: &str) -> Option<&DeclaredClass> {
        self.by_name.get(class).and_then(|&at| self.classes.get(at))
    }

    #[must_use]
    pub fn classes(&self) -> &[DeclaredClass] {
        &self.classes
    }

    /// Map each billed value to one `UsageLine`: class = the declared class, quantity =
    /// [`scaled`], source = the figure the plane reported (`QuantitySource::Count`, as the teller writes
    /// a plane's figure), never `estimated` (a plane states reported usage only, INTERFACE-MOVE row 20).
    #[must_use]
    pub fn map<'r>(&self, billed: impl IntoIterator<Item = &'r Reported>) -> Mapped {
        let mut mapped = Mapped::default();
        for r in billed {
            let Some(declared) = self.get(&r.class) else {
                if !mapped.dropped.contains(&r.class) {
                    mapped.dropped.push(r.class.clone());
                }
                continue;
            };
            let Some((quantity, rounded)) = scaled(r.amount, r.scale) else {
                continue;
            };
            if rounded && !mapped.rounded.contains(&r.class) {
                mapped.rounded.push(r.class.clone());
            }
            mapped.lines.push(UsageLine {
                class: declared.class,
                quantity,
                source: QuantitySource::Count,
                estimated: false,
            });
        }
        mapped
    }
}

/// An EXPECT's quantity at the ledger's micro-unit scale, rounded UP (an estimate is never read
/// short): exact at a scale of 6 or less, the next micro-unit above a finer quantity. `None`: the
/// scale is past [`MAX_SCALE`], so the EXPECT states no count.
#[must_use]
pub fn estimate_scaled(amount: u64, scale: u32) -> Option<Count> {
    if scale > MAX_SCALE {
        return None;
    }
    if scale <= 6 {
        return Some(Count::from_micros(
            i128::from(amount) * 10_i128.pow(6 - scale),
        ));
    }
    let micros = u64::div_ceil(amount, 10_u64.pow(scale - 6));
    Some(Count::from_micros(i128::from(micros)))
}

/// A class's declared default expectation (`expected_units`) at the ledger's micro-unit scale,
/// rounded UP. `None`: NaN, infinite or below zero, so the class states no default. A default
/// past the count range is held at the range's end, which no cap admits.
#[must_use]
pub fn estimate_of_default(expected_units: f64) -> Option<Count> {
    if !expected_units.is_finite() || expected_units < 0.0 {
        return None;
    }
    // A float-to-integer cast saturates: a product past the range is the range's end.
    Some(Count::from_micros((expected_units * 1e6).ceil() as i128))
}

/// A unit of work's estimate per class its plane declared, known before the call (design d):
/// the largest EXPECT the plane stated for the class, else the class's declared finite
/// `expected_units`, each rounded UP to the count scale. A class with neither has no estimate,
/// and a budget on it is settle-only. Empty: no estimate at all, which reserves nothing.
#[derive(Clone, Debug, Default)]
pub struct UnitEstimates {
    /// The plane's declared classes, shared with its declaration: an estimate names its class by
    /// its place there, so no name is copied.
    classes: Arc<[UsageClass]>,
    /// (the class's place in `classes`, its estimate), in declared order.
    counts: smallvec::SmallVec<[(usize, Count); 8]>,
}

impl UnitEstimates {
    /// The estimates of `classes` (the plane's declaration) from the EXPECTs it `stated`, each
    /// as (class, amount, scale). An EXPECT of a class the plane did not declare is no estimate.
    #[must_use]
    pub fn of<'a>(
        classes: &Arc<[UsageClass]>,
        stated: &(impl Iterator<Item = (&'a str, u64, u32)> + Clone),
    ) -> Self {
        let mut counts = smallvec::SmallVec::new();
        for (at, class) in classes.iter().enumerate() {
            let said = stated
                .clone()
                .filter(|(name, _, _)| **name == *class.class)
                .filter_map(|(_, amount, scale)| estimate_scaled(amount, scale))
                .max();
            if let Some(estimate) =
                said.or_else(|| class.expected_units.and_then(estimate_of_default))
            {
                counts.push((at, estimate));
            }
        }
        Self {
            classes: Arc::clone(classes),
            counts,
        }
    }

    /// Whether no class has an estimate.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.counts.is_empty()
    }

    /// Each estimate as (class, count), the class named by the declaration's own text.
    pub fn each(&self) -> impl Iterator<Item = (&str, Count)> + '_ {
        self.counts
            .iter()
            .map(|(at, count)| (&*self.classes[*at].class, *count))
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/usage_tests.rs"]
mod usage_tests;
