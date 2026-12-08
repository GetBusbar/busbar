// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plugin metrics: D_METRIC declarations and METRIC observations recorded under `kind` and `instance` (IF §12.17,
//! DES-NATIVE-HOOKS-PARITY §B.2(5)).
//!
//! Every kind's metrics are recorded as `<name>{kind=<kind word>, instance=<instance name>, <declared labels>}`.
//! There is no `plugin` label: no snapshot carries a stamp name, a module or a former name (I2). Series are keyed by
//! the configured instance **name**, so they survive a reconfigure. Each metric holds at most
//! [`MAX_LABEL_SETS`] label sets per instance; the excess is dropped and audited `plugin_metric_cardinality` once.
//! Hook metrics are served at SCOPE_HOOKS, every other kind's at SCOPE_METRICS. Summaries keep sum, count, min and
//! max. The decoder of METRIC records is `abi::host::decode_metrics` (H1); this module takes its decoded fields.
//!
//! The loader opens an instance and decodes the METRIC records of its answers; it asks the process [`Recorder`]
//! core made ([`installed`]) for the instance's [`InstanceMetrics`] at open and records every decoded observation
//! into it. Core's audit log enters as a plain [`Audit`] fn when core makes the recorder ([`process`]). A process
//! that made none (a test harness) records nothing. A metric-free answer skips recording.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use busbar_plugin_sdk::records::metric::{
    MX_ADD, MX_COUNTER, MX_GAUGE, MX_OBSERVE, MX_SET, MX_SUMMARY,
};
use busbar_plugin_sdk::types::KindCode;

/// The label core writes on every plugin metric: the instance's kind word (IF §12.17). There is no `plugin` label:
/// no metric names a stamp name, module or former name (I2).
pub const KIND_LABEL: &str = "kind";
/// The label core writes on every MIN-3 plugin metric: the configured instance name (IF §12.17).
pub const INSTANCE_LABEL: &str = "instance";

/// The most label sets one metric holds per instance (IF §12.17).
pub const MAX_LABEL_SETS: usize = 256;
/// The most label keys one declaration names.
const MAX_LABEL_KEYS: usize = 8;
/// The most bytes of one label value core keeps (cut at a char boundary).
pub const LABEL_VALUE_MAX: usize = 64;
/// The audit reason written the first time an instance's metric passes [`MAX_LABEL_SETS`].
const CARDINALITY_REASON: &str = "plugin_metric_cardinality";
/// The audit reason written the first time an instance reports a metric id it did not declare (records.rs METRIC).
const UNDECLARED_REASON: &str = "plugin_metric_undeclared";

/// Core's audit of a plugin's metric refusal: `(kind word, instance name, reason)`. Given when the recorder is made;
/// called cold, at most once per (instance, metric) and reason.
pub type Audit = fn(kind: &'static str, instance: &str, reason: &str);

/// Where a kind's metrics are served.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// SCOPE_METRICS: every kind but hook.
    Metrics,
    /// SCOPE_HOOKS: today's `/metrics/hooks`.
    Hooks,
}

impl Scope {
    #[must_use]
    pub fn of(kind: KindCode) -> Self {
        if kind == KindCode::Hook {
            Self::Hooks
        } else {
            Self::Metrics
        }
    }
}

/// One admitted D_METRIC item: `MetricDecl { id, kind }` (its MX_* kind), the name and the label keys in order.
#[derive(Clone, Copy, Debug)]
pub struct MetricDecl<'a> {
    pub id: u32,
    pub kind: u32,
    pub name: &'a str,
    pub label_keys: &'a [&'a str],
}

/// Why a describe's metric declarations were refused (the caller answers DescribeInvalid).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeclareError {
    /// The name is not `[a-z_][a-z0-9_]{0,63}`.
    Name,
    /// `kind` is not MX_COUNTER, MX_GAUGE or MX_SUMMARY.
    Kind,
    /// More than `MAX_LABEL_KEYS` label keys.
    LabelCount,
    /// A label key is not `[a-z_][a-z0-9_]{0,63}`, or repeats.
    LabelKey,
    /// A label key is `kind` or `instance`, which core writes.
    ReservedLabel,
    /// Two declarations share an id.
    DuplicateId,
    /// Two declarations share a name.
    DuplicateName,
    /// Two declarations would publish conflicting wire identities and labels.
    DuplicateSample,
}

/// What became of one observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Observed {
    Recorded,
    /// No declaration has this id.
    Undeclared,
    /// The op does not fit the declared kind (ADD on a counter, SET on a gauge, OBSERVE on a summary).
    WrongOp,
    /// Not finite, or a negative counter increment.
    BadValue,
    /// The label values do not match the declared keys.
    LabelCount,
    /// A new label set past [`MAX_LABEL_SETS`]: dropped. `first` = this was the metric's first drop for the
    /// instance (the one that was audited).
    Capped {
        first: bool,
    },
}

/// One series' value.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Value {
    Counter(f64),
    Gauge(f64),
    Summary {
        sum: f64,
        count: u64,
        min: f64,
        max: f64,
    },
}

/// One label set of a family: `kind`, `instance`, then the declared keys in order.
#[derive(Clone, Debug, PartialEq)]
pub struct Sample {
    pub labels: Vec<(String, String)>,
    pub value: Value,
}

/// One metric name of one type, across every instance in the scope.
#[derive(Clone, Debug, PartialEq)]
pub struct Family {
    pub name: String,
    /// MX_COUNTER, MX_GAUGE or MX_SUMMARY.
    pub kind: u32,
    pub samples: Vec<Sample>,
}

fn valid_word(s: &str) -> bool {
    let b = s.as_bytes();
    matches!(b.first(), Some(c) if c.is_ascii_lowercase() || *c == b'_')
        && b.len() <= 64
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

fn cut(value: &str) -> &str {
    if value.len() <= LABEL_VALUE_MAX {
        return value;
    }
    let mut at = LABEL_VALUE_MAX;
    while !value.is_char_boundary(at) {
        at -= 1;
    }
    &value[..at]
}

#[derive(Clone)]
struct Series {
    kind: u32,
    keys: Arc<[Box<str>]>,
    samples: Arc<Mutex<Samples>>,
}

#[derive(Default)]
struct Samples {
    sets: Vec<(Box<[Box<str>]>, Value)>,
    capped: bool,
}

/// Exact audit deduplication over u32 ids. Each high word starts sparse and
/// switches to an 8 KiB bitmap once its sorted low words would use as much.
#[derive(Default)]
struct UndeclaredIds(BTreeMap<u16, IdPage>);

enum IdPage {
    Sparse(Vec<u16>),
    Dense(Box<[u64; 1024]>),
}

impl UndeclaredIds {
    fn insert(&mut self, id: u32) -> bool {
        let high = (id >> 16) as u16;
        let low = id as u16;
        let page = self
            .0
            .entry(high)
            .or_insert_with(|| IdPage::Sparse(Vec::new()));
        let slot = usize::from(low) / 64;
        let mask = 1 << (low % 64);
        match page {
            IdPage::Dense(bits) => {
                let first = bits[slot] & mask == 0;
                bits[slot] |= mask;
                first
            }
            IdPage::Sparse(words) => {
                let Err(index) = words.binary_search(&low) else {
                    return false;
                };
                if words.len() < 4096 {
                    words.insert(index, low);
                } else {
                    let mut bits = Box::new([0; 1024]);
                    for &word in words.iter() {
                        bits[usize::from(word) / 64] |= 1 << (word % 64);
                    }
                    bits[slot] |= mask;
                    *page = IdPage::Dense(bits);
                }
                true
            }
        }
    }
}

#[derive(Default)]
struct Book {
    /// id -> metric name, from the current describe.
    ids: HashMap<u32, Box<str>>,
    /// name -> series, kept across describes while the name stays declared with the same kind and keys.
    series: BTreeMap<Box<str>, Series>,
    /// Declared ids whose malformed observation was already logged.
    misfits: HashSet<u32>,
    undeclared: Arc<Mutex<UndeclaredIds>>,
}

/// One instance's metrics, by its configured name. The adapter keeps the `Arc` and records into it.
pub struct InstanceMetrics {
    kind: KindCode,
    name: Box<str>,
    audit: Audit,
    book: Mutex<Book>,
}

impl InstanceMetrics {
    fn new(kind: KindCode, name: &str, audit: Audit) -> Self {
        Self {
            kind,
            name: name.into(),
            audit,
            book: Mutex::new(Book::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Book> {
        self.book.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Installs a describe's declarations. A series whose name is still declared with the same kind and keys keeps
    /// its values (reconfigure); one that changed starts empty; one no longer declared is dropped. All or nothing:
    /// a refused list changes nothing.
    pub fn declare(&self, decls: &[MetricDecl<'_>]) -> Result<(), DeclareError> {
        check(decls)?;
        self.install_declarations(decls);
        Ok(())
    }

    fn install_declarations(&self, decls: &[MetricDecl<'_>]) {
        let mut book = self.lock();
        let mut old = std::mem::take(&mut book.series);
        book.ids.clear();
        for d in decls {
            let prior = old.remove_entry(d.name);
            let (name, prior) = match prior {
                Some((name, series)) => (name, Some(series)),
                None => (Box::from(d.name), None),
            };
            let series = prior
                .filter(|s| {
                    s.kind == d.kind
                        && s.keys
                            .iter()
                            .map(Box::as_ref)
                            .eq(d.label_keys.iter().copied())
                })
                .unwrap_or_else(|| Series {
                    kind: d.kind,
                    keys: d.label_keys.iter().map(|k| Box::from(*k)).collect(),
                    samples: Arc::default(),
                });
            book.ids.insert(d.id, d.name.into());
            book.series.insert(name, series);
        }
        let Book { ids, misfits, .. } = &mut *book;
        misfits.retain(|id| ids.contains_key(id));
    }

    /// Record a validated wire observation without allocating label references. One
    /// extra label is sufficient to detect an observation that exceeds every declaration.
    pub fn record_wire(&self, observation: busbar_plugin_sdk::host_side::answer::MetricObsIn<'_>) {
        let mut labels = [""; MAX_LABEL_KEYS + 1];
        let mut count = 0;
        for value in observation.labels().take(labels.len()) {
            labels[count] = value;
            count += 1;
        }
        self.record(
            observation.id,
            observation.op,
            observation.value,
            &labels[..count],
        );
    }

    /// Records one METRIC observation of a plugin's answer (`MetricObs { id, op, value }` and its label values in
    /// declared-key order). Called on the request path; it never fails the call: an observation that does not fit
    /// the declarations is dropped and audited once per (instance, id).
    pub fn record(&self, id: u32, op: u32, value: f64, labels: &[&str]) {
        let observed = self.observe(id, op, value, labels);
        if matches!(
            observed,
            Observed::Undeclared | Observed::WrongOp | Observed::BadValue | Observed::LabelCount
        ) {
            self.misfit(id, observed);
        }
    }

    /// Records one METRIC observation: `MetricObs { id, op, value }` and the label values, in declared key order.
    pub fn observe(&self, id: u32, op: u32, value: f64, labels: &[&str]) -> Observed {
        let book = self.lock();
        let Some(series) = book.ids.get(&id).and_then(|name| book.series.get(name)) else {
            return Observed::Undeclared;
        };
        let fits = matches!(
            (series.kind, op),
            (MX_COUNTER, MX_ADD) | (MX_GAUGE, MX_SET) | (MX_SUMMARY, MX_OBSERVE)
        );
        if !fits {
            return Observed::WrongOp;
        }
        if !value.is_finite() || (series.kind == MX_COUNTER && value < 0.0) {
            return Observed::BadValue;
        }
        if labels.len() != series.keys.len() {
            return Observed::LabelCount;
        }
        let kind = series.kind;
        let samples = Arc::clone(&series.samples);
        drop(book);
        let mut samples = samples.lock().unwrap_or_else(PoisonError::into_inner);
        let mut cut_labels = [""; MAX_LABEL_KEYS];
        let cut_labels = &mut cut_labels[..labels.len()];
        for (slot, label) in cut_labels.iter_mut().zip(labels) {
            *slot = cut(label);
        }
        let index = match samples.sets.binary_search_by(|(existing, _)| {
            existing
                .iter()
                .map(Box::as_ref)
                .cmp(cut_labels.iter().copied())
        }) {
            Ok(index) => index,
            Err(_) if samples.sets.len() >= MAX_LABEL_SETS => {
                let first = !samples.capped;
                samples.capped = true;
                drop(samples);
                if first {
                    self.cardinality_capped(id);
                }
                return Observed::Capped { first };
            }
            Err(index) => {
                let set = cut_labels.iter().map(|&v| Box::from(v)).collect();
                let initial = match kind {
                    MX_COUNTER => Value::Counter(0.0),
                    MX_GAUGE => Value::Gauge(0.0),
                    _ => Value::Summary {
                        sum: 0.0,
                        count: 0,
                        min: f64::INFINITY,
                        max: f64::NEG_INFINITY,
                    },
                };
                samples.sets.insert(index, (set, initial));
                index
            }
        };
        match &mut samples.sets[index].1 {
            Value::Counter(v) => *v += value,
            Value::Gauge(v) => *v = value,
            Value::Summary {
                sum,
                count,
                min,
                max,
            } => {
                *sum += value;
                *count += 1;
                *min = min.min(value);
                *max = max.max(value);
            }
        }
        Observed::Recorded
    }

    #[cold]
    fn cardinality_capped(&self, id: u32) {
        let kind = self.kind.word();
        tracing::warn!(
            kind,
            instance = &*self.name,
            metric_id = id,
            max_label_sets = MAX_LABEL_SETS,
            "plugin metric passed its label-set cap; new label sets are dropped"
        );
        let audit = self.audit;
        audit(kind, &self.name, CARDINALITY_REASON);
    }

    /// An observation that does not fit the declarations: dropped, and audited once per (instance, id).
    #[cold]
    fn misfit(&self, id: u32, observed: Observed) {
        let mut book = self.lock();
        let first = if observed == Observed::Undeclared {
            book.undeclared
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(id)
        } else {
            book.ids.contains_key(&id) && book.misfits.insert(id)
        };
        drop(book);
        if !first {
            return;
        }
        let kind = self.kind.word();
        tracing::warn!(
            kind,
            instance = &*self.name,
            metric_id = id,
            ?observed,
            "plugin metric observation does not fit its declaration; dropped"
        );
        if observed == Observed::Undeclared {
            let audit = self.audit;
            audit(kind, &self.name, UNDECLARED_REASON);
        }
    }

    /// A fresh instance holding `decls`, outside any table (cold: at a candidate's open).
    fn staged(
        kind: KindCode,
        name: &str,
        audit: Audit,
        decls: &[MetricDecl<'_>],
    ) -> Result<Self, DeclareError> {
        let staged = Self::new(kind, name, audit);
        staged.declare(decls)?;
        Ok(staged)
    }

    /// Shares `live`'s sample state of every declaration this instance holds unchanged (same name, kind and keys).
    /// `self` is unpublished, so no request records into it while both books are held.
    fn adopt(&self, live: &Self) {
        let old = live.lock();
        let mut book = self.lock();
        book.undeclared = Arc::clone(&old.undeclared);
        for (name, series) in &mut book.series {
            if let Some(kept) = old
                .series
                .get(name)
                .filter(|kept| kept.kind == series.kind && kept.keys == series.keys)
            {
                series.samples = Arc::clone(&kept.samples);
            }
        }
    }
}

/// The family name used for this scalar in OpenMetrics.
#[must_use]
pub fn scalar_family_name((name, counter): (&str, bool)) -> &str {
    if counter {
        name.strip_suffix("_total").unwrap_or(name)
    } else {
        name
    }
}

/// Plain text uses the original name. In OpenMetrics a counter occupies both
/// its family name (without one trailing `_total`) and its suffixed sample name.
#[must_use]
pub fn scalar_names_overlap(left: (&str, bool), right: (&str, bool)) -> bool {
    let left_family = scalar_family_name(left);
    let right_family = scalar_family_name(right);
    left_family == right_family
        || (left.1 && right_family.strip_suffix("_total") == Some(left_family))
        || (right.1 && left_family.strip_suffix("_total") == Some(right_family))
}

/// Includes the four scalar families published for a summary.
#[must_use]
pub fn declared_names_overlap(left: (&str, u32), right: (&str, u32)) -> bool {
    if !left.0.starts_with(right.0) && !right.0.starts_with(left.0) {
        return false;
    }
    fn any(name: &str, kind: u32, mut test: impl FnMut((&str, bool)) -> bool) -> bool {
        if kind != MX_SUMMARY {
            return test((name, kind == MX_COUNTER));
        }
        [
            ("sum", true),
            ("count", true),
            ("min", false),
            ("max", false),
        ]
        .into_iter()
        .any(|(suffix, counter)| test((&format!("{name}_{suffix}"), counter)))
    }
    any(left.0, left.1, |a| {
        any(right.0, right.1, |b| scalar_names_overlap(a, b))
    })
}

fn check(decls: &[MetricDecl<'_>]) -> Result<(), DeclareError> {
    let mut ids = HashSet::new();
    let mut names = HashSet::new();
    for (index, d) in decls.iter().enumerate() {
        if !valid_word(d.name) {
            return Err(DeclareError::Name);
        }
        if !matches!(d.kind, MX_COUNTER | MX_GAUGE | MX_SUMMARY) {
            return Err(DeclareError::Kind);
        }
        if d.label_keys.len() > MAX_LABEL_KEYS {
            return Err(DeclareError::LabelCount);
        }
        let mut keys = HashSet::new();
        for k in d.label_keys {
            if *k == KIND_LABEL || *k == INSTANCE_LABEL {
                return Err(DeclareError::ReservedLabel);
            }
            if !valid_word(k) || !keys.insert(*k) {
                return Err(DeclareError::LabelKey);
            }
        }
        if !ids.insert(d.id) {
            return Err(DeclareError::DuplicateId);
        }
        if !names.insert(d.name) {
            return Err(DeclareError::DuplicateName);
        }
        if decls[..index].iter().any(|previous| {
            declared_names_overlap((d.name, d.kind), (previous.name, previous.kind))
                && previous.label_keys.len() == keys.len()
                && previous.label_keys.iter().all(|key| keys.contains(key))
        }) {
            return Err(DeclareError::DuplicateSample);
        }
    }
    Ok(())
}

/// Core's plugin metrics recorder: every instance's metrics, by (kind, configured instance name).
pub struct Recorder {
    audit: Audit,
    instances: Mutex<Table>,
}

/// Every instance's metrics, by (kind, configured instance name).
type Table = HashMap<(KindCode, Box<str>), Arc<InstanceMetrics>>;

impl Recorder {
    /// An empty recorder whose instances audit their refused observations through `audit`.
    #[must_use]
    pub fn new(audit: Audit) -> Self {
        Self {
            audit,
            instances: Mutex::default(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Table> {
        self.instances
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The instance's metrics (cold: at open). The same name gets the same metrics across reconfigures.
    pub fn instance(&self, kind: KindCode, name: &str) -> Arc<InstanceMetrics> {
        Arc::clone(
            self.lock()
                .entry((kind, name.into()))
                .or_insert_with(|| Arc::new(InstanceMetrics::new(kind, name, self.audit))),
        )
    }

    /// `instance` then `declare`.
    pub fn declare(
        &self,
        kind: KindCode,
        name: &str,
        decls: &[MetricDecl<'_>],
    ) -> Result<Arc<InstanceMetrics>, DeclareError> {
        check(decls)?;
        let metrics = self.instance(kind, name);
        metrics.install_declarations(decls);
        Ok(metrics)
    }

    /// The metrics an opened instance records into (cold: at open): its admitted D_METRIC declarations, declared
    /// under its configured name (series kept across a reopen of the same name). `None` when it declared nothing.
    /// A candidate generation's open (inside [`staging`]) gets a fresh instance, published with its generation.
    pub fn sink(
        &self,
        kind: KindCode,
        instance: &str,
        decls: &[MetricDecl<'_>],
    ) -> Result<Option<Arc<InstanceMetrics>>, DeclareError> {
        let sink = self.open_sink(kind, instance, decls)?;
        Ok((!decls.is_empty()).then_some(sink))
    }

    /// Retains the declaration set even when empty, so an adapter can audit an
    /// unexpected METRIC without looking up a newer generation's declarations.
    pub fn open_sink(
        &self,
        kind: KindCode,
        instance: &str,
        decls: &[MetricDecl<'_>],
    ) -> Result<Arc<InstanceMetrics>, DeclareError> {
        let staged = STAGE.try_with(|stage| {
            InstanceMetrics::staged(kind, instance, self.audit, decls).map(|staged| {
                let staged = Arc::new(staged);
                stage.borrow_mut().push(Arc::clone(&staged));
                staged
            })
        });
        match staged {
            Ok(staged) => staged,
            Err(_outside_staging) => self.declare(kind, instance, decls),
        }
    }

    /// Drops an instance the operator removed from config (a reconfigure that keeps the name keeps its series).
    pub fn forget(&self, kind: KindCode, name: &str) {
        self.lock().remove(&(kind, name.into()));
    }

    /// Applies a reload (FU2, B32): keeps the series of every (kind, name) in `live`, whatever its config became, and
    /// drops every other instance's series at once, so the next scrape no longer carries them. A name dropped here
    /// and opened again later starts from zero. Equivalent to `forget` for each instance the reload no longer names.
    pub fn reconfigure(&self, live: &[(KindCode, &str)]) {
        let live: HashSet<_> = live.iter().copied().collect();
        self.lock()
            .retain(|(kind, name), _| live.contains(&(*kind, name.as_ref())));
    }

    /// Lends live samples to a projection, without copying label sets. The callback
    /// runs under the registry and sample locks and must not reenter the recorder.
    pub fn try_visit_samples<E>(
        &self,
        scope: Scope,
        live: impl Fn(&str) -> bool,
        mut visit: impl FnMut(&str, &[(&str, &str)], Value) -> Result<(), E>,
    ) -> Result<(), E> {
        let table = self.lock();
        for instance in table
            .values()
            .filter(|i| Scope::of(i.kind) == scope && live(&i.name))
        {
            let book = instance.lock();
            for (name, series) in &book.series {
                let samples = series
                    .samples
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                for (values, value) in &samples.sets {
                    let mut labels = [("", ""); MAX_LABEL_KEYS + 2];
                    labels[0] = (KIND_LABEL, instance.kind.word());
                    labels[1] = (INSTANCE_LABEL, &instance.name);
                    for (slot, (key, value)) in labels[2..]
                        .iter_mut()
                        .zip(series.keys.iter().zip(values.iter()))
                    {
                        *slot = (key, value);
                    }
                    visit(name, &labels[..2 + values.len()], *value)?;
                }
            }
        }
        Ok(())
    }

    /// Every family in `scope`, ordered by name, then type; samples ordered by instance, then label values.
    #[must_use]
    pub fn snapshot(&self, scope: Scope) -> Vec<Family> {
        let mut instances: Vec<Arc<InstanceMetrics>> = self
            .lock()
            .values()
            .filter(|m| Scope::of(m.kind) == scope)
            .map(Arc::clone)
            .collect();
        instances.sort_by(|a, b| (a.kind.word(), &a.name).cmp(&(b.kind.word(), &b.name)));
        let mut families: BTreeMap<(String, u32), Vec<Sample>> = BTreeMap::new();
        for inst in &instances {
            let series = inst.lock().series.clone();
            for (name, series) in series {
                let samples = families
                    .entry((String::from(name), series.kind))
                    .or_default();
                let values = series
                    .samples
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                for (values, value) in &values.sets {
                    let mut labels = Vec::with_capacity(2 + values.len());
                    labels.push((String::from(KIND_LABEL), String::from(inst.kind.word())));
                    labels.push((String::from(INSTANCE_LABEL), String::from(&*inst.name)));
                    for (k, v) in series.keys.iter().zip(values.iter()) {
                        labels.push((String::from(&**k), String::from(&**v)));
                    }
                    samples.push(Sample {
                        labels,
                        value: *value,
                    });
                }
            }
        }
        families
            .into_iter()
            .map(|((name, kind), samples)| Family {
                name,
                kind,
                samples,
            })
            .collect()
    }
}

static PROCESS: OnceLock<Recorder> = OnceLock::new();

/// The process's one plugin metrics recorder (DES-NATIVE-HOOKS-PARITY §B.2(5)), made at core's first use with
/// core's `audit`: every opened instance records into it, and `/metrics/hooks` serves its [`Scope::Hooks`]
/// families. Later calls get the same recorder (the first `audit` stays).
pub fn process(audit: Audit) -> &'static Recorder {
    PROCESS.get_or_init(|| Recorder::new(audit))
}

/// The process recorder, if core made one ([`process`]); `None` in a process that made none (a test harness),
/// which records nothing.
#[must_use]
pub fn installed() -> Option<&'static Recorder> {
    PROCESS.get()
}

/// The metric instances one candidate generation's opens declared, held off the live table until that generation
/// is published ([`StagedMetrics::publish`]); dropped unpublished, they leave the live series untouched
/// (DES-NATIVE-HOOKS-PARITY §B.2(5), B-3).
#[derive(Default)]
pub struct StagedMetrics {
    instances: Vec<Arc<InstanceMetrics>>,
    configured: Option<HashSet<(KindCode, Box<str>)>>,
}

tokio::task_local! {
    /// The staged instances of the candidate whose opens run in this task ([`staging`]).
    static STAGE: std::cell::RefCell<Vec<Arc<InstanceMetrics>>>;
}

/// Runs a candidate generation's `opens`, staging every instance [`Recorder::sink`] hands out inside them: each is a
/// fresh instance outside the live table, so nothing the candidate declares touches a live series. Opens outside
/// any staging (a test harness, a lone reopen) declare onto the live table as before.
pub async fn staging<F: std::future::Future>(opens: F) -> (F::Output, StagedMetrics) {
    STAGE
        .scope(std::cell::RefCell::new(Vec::new()), async {
            let out = opens.await;
            let instances = STAGE.with(std::cell::RefCell::take);
            (
                out,
                StagedMetrics {
                    instances,
                    configured: None,
                },
            )
        })
        .await
}

impl StagedMetrics {
    /// Restricts a full generation publication to its configured instance identities.
    /// A retained instance that did not reopen keeps its current sink.
    #[must_use]
    pub fn configured<'a>(mut self, instances: impl Iterator<Item = (KindCode, &'a str)>) -> Self {
        self.configured = Some(instances.map(|(kind, name)| (kind, name.into())).collect());
        self
    }

    /// Publishes the staged instances into `recorder`, once the generation they belong to serves: each adopts
    /// the live series of every declaration whose name, kind and label keys are unchanged, then replaces the live
    /// entry of its (kind, name), in one step under the table lock.
    pub fn publish(self, recorder: &Recorder) {
        if self.instances.is_empty() && self.configured.is_none() {
            return;
        }
        let mut table = recorder.lock();
        if let Some(configured) = &self.configured {
            table.retain(|key, _| configured.contains(key));
        }
        for staged in self.instances {
            let key = (staged.kind, staged.name.clone());
            if self
                .configured
                .as_ref()
                .is_some_and(|keys| !keys.contains(&key))
            {
                continue;
            }
            if let Some(live) = table.get(&key) {
                staged.adopt(live);
            }
            table.insert(key, staged);
        }
    }
}

#[cfg(test)]
mod id_tests {
    use super::*;

    #[test]
    fn sparse_and_dense_ids_remain_exact_across_pages() {
        let mut ids = UndeclaredIds::default();
        for id in 0..=4096 {
            assert!(ids.insert(id));
        }
        assert!(!ids.insert(4096));
        assert!(!ids.insert(2));
        assert!(ids.insert(u32::MAX));
        assert!(ids.insert(0xffff));
        assert!(!ids.insert(u32::MAX));
    }

    #[test]
    fn declared_observation_refusals_do_not_suppress_undeclared_audits() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        let r = Recorder::new(|_, _, reason| {
            assert_eq!(reason, UNDECLARED_REASON);
            CALLS.fetch_add(1, Ordering::Relaxed);
        });
        let metric = MetricDecl {
            id: 1,
            kind: MX_COUNTER,
            name: "reads",
            label_keys: &[],
        };
        let m = r.declare(KindCode::Hook, "test", &[metric]).unwrap();
        m.record(1, MX_SET, 1.0, &[]);
        m.declare(&[]).unwrap();
        m.record(1, MX_SET, 1.0, &[]);
        m.record(1, MX_SET, 1.0, &[]);
        assert_eq!(CALLS.load(Ordering::Relaxed), 1);
    }

    /// LIM-MAX_LABEL_KEYS: a declaration naming exactly MAX_LABEL_KEYS label keys is admitted.
    #[test]
    fn lim_max_label_keys_at_limit_accepted() {
        let owned: Vec<String> = (0..MAX_LABEL_KEYS).map(|n| format!("k{n}")).collect();
        let keys: Vec<&str> = owned.iter().map(String::as_str).collect();
        let decl = MetricDecl {
            id: 1,
            kind: MX_COUNTER,
            name: "reads",
            label_keys: &keys,
        };
        assert_eq!(check(&[decl]), Ok(()));
    }

    /// LIM-MAX_LABEL_KEYS: a declaration naming MAX_LABEL_KEYS + 1 label keys is refused.
    #[test]
    fn lim_max_label_keys_over_limit_refused() {
        let owned: Vec<String> = (0..=MAX_LABEL_KEYS).map(|n| format!("k{n}")).collect();
        let keys: Vec<&str> = owned.iter().map(String::as_str).collect();
        let decl = MetricDecl {
            id: 1,
            kind: MX_COUNTER,
            name: "reads",
            label_keys: &keys,
        };
        assert_eq!(check(&[decl]), Err(DeclareError::LabelCount));
    }
}
