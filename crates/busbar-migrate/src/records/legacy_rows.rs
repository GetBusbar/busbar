// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! LEGACY ROWS (`R0_ROW`; ARCH-X08, DESIGN-REFINE §1, NEEDS 358): a 1.5.5 table a store copied row
//! for row, raw, under its head (`R0_HEAD`). Core reads each row only through its head, by the 1.5.5
//! reference names and the role the head states, never by a column position or a table name, and
//! gives the plane's counts their meaning through the plane's declared map ([`LegacyColumns`],
//! `D_LEGACY_CLASS`). What 1.5.5's own read did is done here, once, for every store alike:
//! - a negative count (a request count, a plane's count, a revision) reads as 0;
//! - the rows of one usage read key `(bucket_id, window_start)` fold into one record ([`Fold`]): the
//!   request counts of every row summed, a row with no lane (or the empty lane) the key's head,
//!   every other row one lane entry.
//!
//! Money is never guessed: a count above what 1.6.0 stores refuses BOUNDS; a lane twice in one read
//! key, or a head row holding the plane's counts, refuses UNKNOWN; every sum is `checked_add`; and
//! the totals of the rows equal the totals of the records they fold into ([`Totals`]).

use std::collections::BTreeMap;

use busbar_contract::persistence::cells::{self, table, Cell};
use busbar_contract::records::{scope_kinds, ScopeRef, VirtualKey};

use super::units::LegacyColumns;
use super::{scale6, Metering, Native, Refusal, SelfKeys, Units, UsageCell, MAX_WHOLE_UNITS};

/// One legacy table's head (`R0_HEAD`): the 1.5.5 role its records held, how many key cells follow
/// the table id in each of its rows' keys, and the reference name of each value cell, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Head {
    role: u8,
    pk_cells: usize,
    names: Vec<String>,
}

/// The roles a head may state: the R0 tags whose records 1.5.5 held as tables.
const ROLES: [u8; 3] = [table::KEY, table::USAGE, table::METERING];

/// The columns core reads itself, by role, by their reference names (a 1.5.5 name core renamed in
/// 1.6.0 is read under its new name: [`rename_columns`]). Every other column of a
/// usage or metering table is a plane's count, named only by the plane's `D_LEGACY_CLASS` map, or
/// that table's one lane column. A key table's scope grant column is the stored-record scope
/// convention's (`allowed_<kind>s`, [`scope_kinds`]), its kind read from the column's name.
const KEY_COLUMNS: [&str; 11] = [
    "id",
    "name",
    "key_group",
    "labels",
    "enabled",
    "generation_hash",
    "created_at",
    "updated_at",
    "expires_at",
    "deleted_at",
    "revision",
];
/// A usage table's own columns. `bucket_scope` is read and then ignored, as 1.5.5's read ignored it
/// (it folded a read key's rows whatever their scope). The lane column is not core's: it is the one
/// column the head names that is neither core's own nor a count the plane's map names
/// ([`Named::lane_column`]).
const USAGE_COLUMNS: [&str; 5] = [
    "window_start",
    "bucket_id",
    "bucket_scope",
    "requests",
    "billable_requests",
];
/// A metering table's own columns; its lane column is found as a usage table's is.
const METERING_COLUMNS: [&str; 7] = [
    "bucket",
    "key_id",
    "provider",
    "key_group_at_use",
    "pricing_version",
    "requests",
    "billable_requests",
];

/// The table id an `R0_ROW` or `R0_HEAD` key names (its first key cell), and the count of its other
/// cells.
fn keyed(key: &[u8]) -> Result<(&str, usize), Refusal> {
    let cells = cells::decode(key.get(1..).unwrap_or_default()).map_err(|_| {
        Refusal::Bounds("a legacy row's key is malformed; nothing imported".to_owned())
    })?;
    match cells.first() {
        Some(Cell::Text(id)) => Ok((id, cells.len() - 1)),
        _ => Err(Refusal::Bounds(
            "a legacy row's key names no table id; nothing imported".to_owned(),
        )),
    }
}

/// Decode one `R0_HEAD`: `(table id, head)`.
///
/// # Errors
/// BOUNDS for a head whose key and value name different tables, an unknown role (a legacy table
/// 1.6.0 does not know), a negative key-cell count, or a column named twice; each names the table id.
pub(super) fn head(key: &[u8], value: &[u8]) -> Result<(String, Head), Refusal> {
    let (id, _) = keyed(key)?;
    let bad = |what: &str| {
        Refusal::Bounds(format!(
            "the head of legacy table `{id}` {what}; nothing imported"
        ))
    };
    let cells = cells::decode(value).map_err(|_| bad("is malformed"))?;
    let (Some(Cell::Text(named)), Some(Cell::Int(role)), Some(Cell::Int(pk))) =
        (cells.first(), cells.get(1), cells.get(2))
    else {
        return Err(bad("is not table id, role, key-cell count"));
    };
    if *named != id {
        return Err(bad("names another table in its value"));
    }
    let role = u8::try_from(*role)
        .ok()
        .filter(|role| ROLES.contains(role))
        .ok_or_else(|| bad("states an unknown role: 1.6.0 does not know this legacy table"))?;
    let pk_cells = usize::try_from(*pk).map_err(|_| bad("states a negative key-cell count"))?;
    let mut names: Vec<String> = Vec::with_capacity(cells.len().saturating_sub(3));
    for cell in &cells[3..] {
        let Cell::Text(name) = cell else {
            return Err(bad("names a column with a cell that is not text"));
        };
        if names.iter().any(|known| known == name) {
            return Err(bad(&format!("names column `{name}` twice")));
        }
        names.push((*name).to_owned());
    }
    rename_columns(id, role, &mut names)?;
    Ok((
        id.to_owned(),
        Head {
            role,
            pk_cells,
            names,
        },
    ))
}

/// The record kind a head's role states, as core's key-move data names it
/// (`crate::key_moves::RECORD_SCOPES`, in role order: key, usage, metering).
fn record_kind(role: u8) -> &'static str {
    let [key, usage, metering] = crate::key_moves::RECORD_SCOPES;
    match role {
        table::KEY => key,
        table::USAGE => usage,
        _ => metering,
    }
}

/// A head's column names, read under core's 1.6.0 spellings: each `record` row of
/// formats/1.5.5/key-moves.tsv for the head's kind renames its 1.5.5 column before any row of the
/// table is read. Pure and repeated on every read, so a resumed boot reads the heads exactly as the
/// first did and no half-renamed head is ever stored.
///
/// # Errors
/// BOUNDS naming the table when its head names both spellings of one column; UNSUPPORTED when the
/// embedded data is malformed (the crate's tests fail first).
fn rename_columns(id: &str, role: u8, names: &mut [String]) -> Result<(), Refusal> {
    let rows = crate::key_moves::shipped().map_err(|text| {
        Refusal::Unsupported(format!(
            "this busbar's own key-move data is malformed ({text}); nothing imported"
        ))
    })?;
    crate::key_moves::rename_columns(record_kind(role), names, rows).map_err(|text| {
        Refusal::Bounds(format!(
            "the head of legacy table `{id}` {text}; nothing imported"
        ))
    })
}

/// A count above what 1.6.0 stores, naming the table id and the column.
fn too_big(table: &str, field: &str, v: i64) -> Refusal {
    Refusal::Bounds(format!(
        "legacy table `{table}`: 1.5.5 count `{field}` = {v} exceeds what 1.6.0 stores (≤ \
         {MAX_WHOLE_UNITS} whole units); nothing native was written"
    ))
}

/// A sum above what 1.6.0 stores, naming the table id and the column.
fn sum(table: &str, field: &str, a: u64, b: u64) -> Result<u64, Refusal> {
    a.checked_add(b).ok_or_else(|| {
        Refusal::Bounds(format!(
            "legacy table `{table}`: the total of `{field}` exceeds what 1.6.0 stores; nothing \
             native was written"
        ))
    })
}

/// One legacy row's cells, by its head's names.
struct Named<'a> {
    table: &'a str,
    cells: Vec<(&'a str, Cell<'a>)>,
}

impl<'a> Named<'a> {
    fn has(&self, name: &str) -> bool {
        self.cells.iter().any(|(n, _)| *n == name)
    }

    fn get(&self, name: &str) -> Result<Cell<'a>, Refusal> {
        self.cells
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, cell)| *cell)
            .ok_or_else(|| {
                Refusal::Unknown(format!(
                    "legacy table `{}` has no column `{name}`, which 1.6.0 reads; nothing native \
                     was written",
                    self.table
                ))
            })
    }

    fn wrong(&self, name: &str, what: &str) -> Refusal {
        Refusal::Unknown(format!(
            "column `{name}` of legacy table `{}` {what}; nothing native was written",
            self.table
        ))
    }

    fn text(&self, name: &str) -> Result<&'a str, Refusal> {
        match self.get(name)? {
            Cell::Text(t) => Ok(t),
            _ => Err(self.wrong(name, "is not text")),
        }
    }

    fn opt_text(&self, name: &str) -> Result<Option<&'a str>, Refusal> {
        match self.get(name)? {
            Cell::Null => Ok(None),
            Cell::Text(t) => Ok(Some(t)),
            _ => Err(self.wrong(name, "is not text")),
        }
    }

    fn int(&self, name: &str) -> Result<i64, Refusal> {
        match self.get(name)? {
            Cell::Int(v) => Ok(v),
            _ => Err(self.wrong(name, "is not an integer")),
        }
    }

    /// A time: 1.5.5 never stores a negative one.
    fn time(&self, name: &str) -> Result<u64, Refusal> {
        u64::try_from(self.int(name)?).map_err(|_| self.wrong(name, "is negative"))
    }

    fn opt_time(&self, name: &str) -> Result<Option<u64>, Refusal> {
        match self.get(name)? {
            Cell::Null => Ok(None),
            Cell::Int(v) => u64::try_from(v)
                .map(Some)
                .map_err(|_| self.wrong(name, "is negative")),
            _ => Err(self.wrong(name, "is not an integer")),
        }
    }

    /// A whole count (a request count, a revision): a negative one reads as 0, as 1.5.5's read
    /// clamped it.
    fn clamped(&self, name: &str) -> Result<u64, Refusal> {
        Ok(self.int(name)?.max(0).unsigned_abs())
    }

    /// The one column of a usage or metering row that is neither in `own` nor a count the plane's
    /// map names: the row's lane, whatever the 1.5.5 head called it. `None` when the head names no
    /// such column.
    ///
    /// # Errors
    /// UNKNOWN for a second such column: neither core nor the plane's map names it.
    fn lane_column(
        &self,
        own: &[&str],
        legacy: &LegacyColumns<'_>,
    ) -> Result<Option<&'a str>, Refusal> {
        let mut rest = self.cells.iter().map(|(name, _)| *name).filter(|name| {
            !own.contains(name) && !legacy.columns.iter().any(|(from, _)| from == name)
        });
        let lane = rest.next();
        if let Some(name) = rest.next() {
            return Err(self.unnamed(name, legacy));
        }
        Ok(lane)
    }

    fn unnamed(&self, name: &str, legacy: &LegacyColumns<'_>) -> Refusal {
        Refusal::Unknown(format!(
            "column `{name}` of legacy table `{}` is neither one core reads nor one the plane \
             `{}` declares a usage class for (`D_LEGACY_CLASS`); its counts are never dropped or \
             zeroed, so nothing native was written",
            self.table, legacy.term
        ))
    }

    /// Every column outside `own`, each to its class by the plane's map, a negative count read as 0,
    /// counts in scale 6; a class no column counted is absent.
    fn classes(
        &self,
        own: &[&str],
        legacy: &LegacyColumns<'_>,
    ) -> Result<Vec<(String, u64)>, Refusal> {
        let mut out: Vec<(String, u64)> = Vec::new();
        for (name, cell) in &self.cells {
            if own.contains(name) {
                continue;
            }
            let Some((_, class)) = legacy.columns.iter().find(|(from, _)| from == name) else {
                return Err(self.unnamed(name, legacy));
            };
            let Cell::Int(v) = cell else {
                return Err(self.wrong(name, "is not an integer"));
            };
            let v = (*v).max(0);
            let count = scale6(v).ok_or_else(|| too_big(self.table, name, v))?;
            if count == 0 {
                continue;
            }
            match out.iter_mut().find(|(c, _)| c.as_str() == *class) {
                Some((_, total)) => *total = sum(self.table, class, *total, count)?,
                None => out.push(((*class).to_owned(), count)),
            }
        }
        Ok(out)
    }
}

/// A usage read key: `(bucket_id, window_start)`.
pub(super) type ReadKey = (String, i64);

/// One row of a usage read key, as read; [`Fold`] folds it with the key's other rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Part {
    table: String,
    bucket: String,
    window_start: i64,
    /// `None`: a head row (the table has no lane column, or the row's lane is empty).
    lane: Option<String>,
    requests: u64,
    billable_requests: u64,
    classes: Vec<(String, u64)>,
}

impl Part {
    /// The read key this row belongs to.
    pub(super) fn read_key(&self) -> ReadKey {
        (self.bucket.clone(), self.window_start)
    }
}

/// What one legacy row reads as.
#[derive(Debug)]
pub(super) enum Read {
    /// A record of its own: a key or a metering row.
    Record {
        /// The record.
        native: Box<Native>,
        /// A self-serve-looking key that could not be verified.
        self_unverified: bool,
    },
    /// One row of a usage read key.
    Usage(Part),
}

/// Read one `R0_ROW` through its table's head, by name and role: no column position and no backend
/// table name is read. `legacy` is the plane's map, needed by usage and metering tables.
///
/// # Errors
/// BOUNDS for a row whose table has no head, whose key or cell count differs from its head, whose
/// value names another table, or whose count does not fit; UNKNOWN for a column neither core nor the
/// plane's map names, a column core reads that is missing or of another type, or a head row holding
/// the plane's counts; CONFIG when a usage or metering table arrives and the boot handed no plane map.
/// Every refusal names the table id.
pub(super) fn read(
    key: &[u8],
    value: &[u8],
    heads: &BTreeMap<String, Head>,
    legacy: Option<&LegacyColumns<'_>>,
    self_id: Option<SelfKeys<'_>>,
) -> Result<Read, Refusal> {
    let (id, pk) = keyed(key)?;
    let Some(head) = heads.get(id) else {
        return Err(Refusal::Bounds(format!(
            "legacy table `{id}` has rows and no head (R0_HEAD); nothing imported"
        )));
    };
    let bad = |what: &str| {
        Refusal::Bounds(format!(
            "a row of legacy table `{id}` {what}; nothing imported"
        ))
    };
    if pk != head.pk_cells {
        return Err(bad("has another key-cell count than its head states"));
    }
    let cells = cells::decode(value).map_err(|_| bad("is malformed"))?;
    match cells.first() {
        Some(Cell::Text(named)) if *named == id => {}
        _ => return Err(bad("names another table in its value")),
    }
    if cells.len() - 1 != head.names.len() {
        return Err(bad("has another cell count than its head names"));
    }
    let named = Named {
        table: id,
        cells: head
            .names
            .iter()
            .map(String::as_str)
            .zip(cells[1..].iter().copied())
            .collect(),
    };
    let plane_map = || {
        legacy.ok_or_else(|| {
            Refusal::Config(format!(
                "legacy table `{id}` holds usage counts, and this boot handed no plane map \
                 (`D_LEGACY_CLASS`) to name them; nothing native was written"
            ))
        })
    };
    match head.role {
        table::KEY => {
            if let Some((name, _)) = named.cells.iter().find(|(n, _)| {
                !KEY_COLUMNS.contains(n) && scope_kinds::kind_for_wire_field(n).is_none()
            }) {
                return Err(Refusal::Unknown(format!(
                    "column `{name}` of legacy key table `{id}` is not one 1.6.0 reads; nothing \
                     native was written"
                )));
            }
            let (key, unverified) = named_key(&named, self_id)?;
            Ok(Read::Record {
                native: Box::new(Native::Key(key)),
                self_unverified: unverified,
            })
        }
        table::METERING => {
            let legacy = plane_map()?;
            let lane = named
                .lane_column(&METERING_COLUMNS, legacy)?
                .ok_or_else(|| {
                    Refusal::Unknown(format!(
                        "legacy metering table `{id}` has no lane column, which 1.6.0 reads; \
                         nothing native was written"
                    ))
                })?;
            let own: Vec<&str> = METERING_COLUMNS.iter().copied().chain([lane]).collect();
            Ok(Read::Record {
                native: Box::new(Native::Metering(Metering {
                    bucket: day_bucket(&named)?,
                    key_id: named.text("key_id")?.to_owned(),
                    provider: named.text("provider")?.to_owned(),
                    lane: named.text(lane)?.to_owned(),
                    key_group_at_use: named.text("key_group_at_use")?.to_owned(),
                    pricing_version: named.text("pricing_version")?.to_owned(),
                    units: Units {
                        requests: named.clamped("requests")?,
                        billable_requests: named.clamped("billable_requests")?,
                        ..Units::default()
                    },
                    classes: named.classes(&own, legacy)?,
                })),
                self_unverified: false,
            })
        }
        _ => usage_part(&named, plane_map()?).map(Read::Usage),
    }
}

/// A metering row's day bucket as 1.5.5's read took it: a whole number, whether the store kept it as
/// an integer or as its decimal text (zero-padded or not); written as its decimal text.
fn day_bucket(named: &Named<'_>) -> Result<String, Refusal> {
    let day = match named.get("bucket")? {
        Cell::Int(v) => u64::try_from(v).ok(),
        Cell::Text(t) if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) => t.parse().ok(),
        _ => None,
    };
    day.map(|day: u64| day.to_string())
        .ok_or_else(|| named.wrong("bucket", "is not a whole day number"))
}

/// One row of a usage table: its read key, its lane (none for a head row), its request counts (a
/// column the table does not have counts 0: the store kept that count in another of its tables) and
/// the plane's counts.
fn usage_part(named: &Named<'_>, legacy: &LegacyColumns<'_>) -> Result<Part, Refusal> {
    let window_start = named.int("window_start")?;
    if window_start < 0 {
        return Err(named.wrong("window_start", "is negative"));
    }
    let bucket = named.text("bucket_id")?;
    if named.has("bucket_scope") {
        named.text("bucket_scope")?;
    }
    let column = named.lane_column(&USAGE_COLUMNS, legacy)?;
    let lane = match column {
        Some(column) => Some(named.text(column)?).filter(|lane| !lane.is_empty()),
        None => None,
    };
    let count = |name: &str| {
        if named.has(name) {
            named.clamped(name)
        } else {
            Ok(0)
        }
    };
    let own: Vec<&str> = USAGE_COLUMNS.iter().copied().chain(column).collect();
    let classes = named.classes(&own, legacy)?;
    if lane.is_none() {
        if let Some((class, _)) = classes.first() {
            return Err(Refusal::Unknown(format!(
                "a head row (no lane) of legacy table `{}` at read key ({bucket}, \
                 {window_start}) holds a count of class `{class}`; 1.5.5 never writes this and \
                 never read it, so it is not guessed: nothing native was written",
                named.table
            )));
        }
    }
    Ok(Part {
        table: named.table.to_owned(),
        bucket: bucket.to_owned(),
        window_start,
        lane: lane.map(str::to_owned),
        requests: count("requests")?,
        billable_requests: count("billable_requests")?,
        classes,
    })
}

/// The rows of one usage read key, folded as 1.5.5's read folded them: every row's request counts
/// summed, a head row marks the key headed, every other row one lane entry with the plane's counts.
#[derive(Debug)]
pub(super) struct Fold {
    bucket: String,
    window_start: i64,
    /// The tables the rows came from, for a refusal's text.
    tables: Vec<String>,
    headed: bool,
    requests: u64,
    billable_requests: u64,
    lanes: Vec<(String, Vec<(String, u64)>)>,
}

impl Fold {
    /// An empty fold for `key`.
    pub(super) fn new(key: &ReadKey) -> Self {
        Self {
            bucket: key.0.clone(),
            window_start: key.1,
            tables: Vec::new(),
            headed: false,
            requests: 0,
            billable_requests: 0,
            lanes: Vec::new(),
        }
    }

    /// Fold one more row of the key in.
    ///
    /// # Errors
    /// BOUNDS when a summed request count exceeds what 1.6.0 stores; UNKNOWN for a lane the key
    /// already holds (rows that differ only by a column 1.5.5's read ignored; 1.5.5 never writes
    /// this), naming the table ids.
    pub(super) fn add(&mut self, part: Part) -> Result<(), Refusal> {
        if !self.tables.contains(&part.table) {
            self.tables.push(part.table.clone());
        }
        self.requests = sum(&part.table, "requests", self.requests, part.requests)?;
        self.billable_requests = sum(
            &part.table,
            "billable_requests",
            self.billable_requests,
            part.billable_requests,
        )?;
        let Some(lane) = part.lane else {
            self.headed = true;
            return Ok(());
        };
        if self.lanes.iter().any(|(known, _)| *known == lane) {
            return Err(Refusal::Unknown(format!(
                "lane `{lane}` appears twice in read key ({}, {}) of legacy table `{}`: the rows \
                 differ only by a column 1.5.5's read ignored, and 1.5.5 never writes this; delete \
                 one. Nothing native was written",
                self.bucket,
                self.window_start,
                self.tables.join("`, `")
            )));
        }
        self.lanes.push((lane, part.classes));
        Ok(())
    }

    /// Whether no row headed the key and no request was counted: its head reads as zero.
    pub(super) fn headless(&self) -> bool {
        !self.headed && self.requests == 0 && self.billable_requests == 0
    }

    /// The usage record of the key: the summed requests its head, each lane's counts by class.
    pub(super) fn cell(self) -> UsageCell {
        let headless = self.headless();
        let (lanes, classes): (LaneUnits, LaneClasses) = self
            .lanes
            .into_iter()
            .map(|(lane, counts)| ((lane, Units::default()), counts))
            .unzip();
        UsageCell {
            bucket: self.bucket,
            window_start: self.window_start,
            headless,
            head: Units {
                requests: self.requests,
                billable_requests: self.billable_requests,
                ..Units::default()
            },
            lanes,
            classes,
        }
    }
}

/// A usage key's lanes, each with its (zeroed) units.
type LaneUnits = Vec<(String, Units)>;
/// A usage key's per-lane counts by class.
type LaneClasses = Vec<Vec<(String, u64)>>;

/// The money a set of legacy rows or records holds: the request counts and each class's count,
/// summed exactly (integers, never a float). The rows' totals equal the totals of the records they
/// become.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Totals {
    requests: u128,
    billable_requests: u128,
    classes: BTreeMap<String, u128>,
}

impl Totals {
    fn add(
        &mut self,
        requests: u64,
        billable: u64,
        classes: &[(String, u64)],
    ) -> Result<(), Refusal> {
        let over = || {
            Refusal::Bounds(
                "the legacy rows' totals exceed what core can add; nothing native was written"
                    .to_owned(),
            )
        };
        let plus = |a: u128, b: u64| a.checked_add(u128::from(b)).ok_or_else(over);
        self.requests = plus(self.requests, requests)?;
        self.billable_requests = plus(self.billable_requests, billable)?;
        for (class, count) in classes {
            let total = self.classes.entry(class.clone()).or_default();
            *total = plus(*total, *count)?;
        }
        Ok(())
    }

    /// One row as read, before any fold.
    ///
    /// # Errors
    /// BOUNDS when a total cannot be added.
    pub(super) fn add_read(&mut self, read: &Read) -> Result<(), Refusal> {
        match read {
            Read::Record { native, .. } => self.add_native(native),
            Read::Usage(part) => self.add(part.requests, part.billable_requests, &part.classes),
        }
    }

    /// One record a legacy row (or a read key's rows) became.
    ///
    /// # Errors
    /// BOUNDS when a total cannot be added.
    pub(super) fn add_native(&mut self, native: &Native) -> Result<(), Refusal> {
        match native {
            Native::Metering(row) => self.add(
                row.units.requests,
                row.units.billable_requests,
                &row.classes,
            ),
            Native::Usage(cell) => {
                self.add(cell.head.requests, cell.head.billable_requests, &[])?;
                for ((_, units), classes) in cell.lanes.iter().zip(&cell.classes) {
                    self.add(units.requests, units.billable_requests, classes)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

/// A key table row, by name. A store that keeps "no group" as the empty text (a NOT NULL column) and
/// one that keeps it as NULL both read as no group, as 1.5.5's read returned; `enabled` is an integer
/// 0/1 or a boolean's text; `updated_at` (no 1.6.0 field) is checked when the table has it; a
/// negative revision reads as 0, as 1.5.5's read clamped it. The scope grant is the one
/// `allowed_<kind>s` column the head names, its kind read from the column's name by the stored-record
/// scope convention, never a kind of core's.
fn named_key(
    named: &Named<'_>,
    self_id: Option<SelfKeys<'_>>,
) -> Result<(VirtualKey, bool), Refusal> {
    let mut grants = named
        .cells
        .iter()
        .filter_map(|(name, _)| scope_kinds::kind_for_wire_field(name).map(|kind| (*name, kind)));
    let Some((column, kind)) = grants.next() else {
        return Err(Refusal::Unknown(format!(
            "legacy key table `{}` has no scope grant column (`allowed_<kind>s`), which 1.6.0 \
             reads; nothing native was written",
            named.table
        )));
    };
    if let Some((other, _)) = grants.next() {
        return Err(named.wrong(other, "is a second scope grant column; 1.5.5 kept one"));
    }
    let granted = named
        .opt_text(column)?
        .map(|json| {
            busbar_contract::json::parse_str::<Vec<String>>(json)
                .map_err(|_| named.wrong(column, "is not a JSON array of names"))
        })
        .transpose()?;
    let labels = busbar_contract::json::parse_str(named.text("labels")?)
        .map_err(|_| named.wrong("labels", "is not a JSON object of text"))?;
    let enabled = match named.get("enabled")? {
        Cell::Int(0) | Cell::Text("false") => false,
        Cell::Int(1) | Cell::Text("true") => true,
        _ => return Err(named.wrong("enabled", "is not 0 or 1")),
    };
    let mut key = VirtualKey {
        id: named.text("id")?.to_owned(),
        name: named.text("name")?.to_owned(),
        group: named
            .opt_text("key_group")?
            .filter(|group| !group.is_empty())
            .map(str::to_owned),
        allowed_scopes: granted.map(|names| {
            names
                .into_iter()
                .map(|name| ScopeRef::of(kind.as_str(), name))
                .collect()
        }),
        labels,
        enabled,
        generation_hash: named.text("generation_hash")?.to_owned(),
        created_at: named.time("created_at")?,
        expires_at: named.opt_time("expires_at")?,
        deleted_at: named.opt_time("deleted_at")?,
        revision: named.clamped("revision")?,
        migrated_from: Some("1.5.5".to_owned()),
        ..VirtualKey::default()
    };
    if named.has("updated_at") {
        named.time("updated_at")?;
    }
    let verdict = super::self_keys::convert(&mut key, kind.as_str(), self_id);
    Ok((key, verdict == super::self_keys::Verdict::Unverified))
}
