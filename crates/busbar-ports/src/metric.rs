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
//! that made none (a test harness) records nothing, and an instance that declared no metric gets none, so it pays
//! nothing per call.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use busbar_plugin_abi::records::metric::{
    MX_ADD, MX_COUNTER, MX_GAUGE, MX_OBSERVE, MX_SET, MX_SUMMARY,
};
use busbar_plugin_abi::types::KindCode;

/// The label core writes on every plugin metric: the instance's kind word (IF §12.17). There is no `plugin` label:
/// no metric names a stamp name, module or former name (I2).
pub const KIND_LABEL: &str = "kind";
/// The label core writes on every MIN-3 plugin metric: the configured instance name (IF §12.17).
pub const INSTANCE_LABEL: &str = "instance";

/// The most label sets one metric holds per instance (IF §12.17).
pub const MAX_LABEL_SETS: usize = 256;
/// The most label keys one declaration names.
pub const MAX_LABEL_KEYS: usize = 8;
/// The most bytes of one label value core keeps (cut at a char boundary).
pub const LABEL_VALUE_MAX: usize = 64;
/// The audit reason written the first time an instance's metric passes [`MAX_LABEL_SETS`].
pub const CARDINALITY_REASON: &str = "plugin_metric_cardinality";
/// The audit reason written the first time an instance reports a metric id it did not declare (records.rs METRIC).
pub const UNDECLARED_REASON: &str = "plugin_metric_undeclared";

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

struct Series {
    kind: u32,
    keys: Box<[Box<str>]>,
    sets: BTreeMap<Box<[Box<str>]>, Value>,
    capped: bool,
}

#[derive(Default)]
struct Book {
    /// id -> metric name, from the current describe.
    ids: HashMap<u32, Box<str>>,
    /// name -> series, kept across describes while the name stays declared with the same kind and keys.
    series: BTreeMap<Box<str>, Series>,
    /// The ids whose misfit observation was already logged (and, undeclared, audited): once per instance and id.
    misfits: HashSet<u32>,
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
        let mut book = self.lock();
        let mut old = std::mem::take(&mut book.series);
        book.ids.clear();
        for d in decls {
            let keys: Box<[Box<str>]> = d.label_keys.iter().map(|k| Box::from(*k)).collect();
            let series = match old.remove(d.name) {
                Some(s) if s.kind == d.kind && s.keys == keys => s,
                _ => Series {
                    kind: d.kind,
                    keys,
                    sets: BTreeMap::new(),
                    capped: false,
                },
            };
            book.ids.insert(d.id, d.name.into());
            book.series.insert(d.name.into(), series);
        }
        Ok(())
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
        let mut book = self.lock();
        let Book { ids, series, .. } = &mut *book;
        let Some(series) = ids.get(&id).and_then(|name| series.get_mut(name)) else {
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
        let set: Box<[Box<str>]> = labels.iter().map(|v| Box::from(cut(v))).collect();
        if !series.sets.contains_key(&set) && series.sets.len() >= MAX_LABEL_SETS {
            let first = !series.capped;
            series.capped = true;
            drop(book);
            if first {
                self.cardinality_capped(id);
            }
            return Observed::Capped { first };
        }
        let slot = series.sets.entry(set).or_insert(match series.kind {
            MX_COUNTER => Value::Counter(0.0),
            MX_GAUGE => Value::Gauge(0.0),
            _ => Value::Summary {
                sum: 0.0,
                count: 0,
                min: f64::INFINITY,
                max: f64::NEG_INFINITY,
            },
        });
        match slot {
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
        if !self.lock().misfits.insert(id) {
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

    /// Takes over `live`'s series of every declaration this instance holds unchanged (same name, kind and keys).
    /// `self` is unpublished, so no request records into it while both books are held.
    fn adopt(&self, live: &Self) {
        let mut old = live.lock();
        let mut book = self.lock();
        for (name, series) in &mut book.series {
            if let Some(kept) = old
                .series
                .get_mut(name)
                .filter(|kept| kept.kind == series.kind && kept.keys == series.keys)
            {
                series.sets = std::mem::take(&mut kept.sets);
                series.capped = kept.capped;
            }
        }
    }
}

fn check(decls: &[MetricDecl<'_>]) -> Result<(), DeclareError> {
    let mut ids = HashSet::new();
    let mut names = HashSet::new();
    for d in decls {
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
        metrics.declare(decls)?;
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
        if decls.is_empty() {
            return Ok(None);
        }
        let staged = STAGE.try_with(|stage| {
            InstanceMetrics::staged(kind, instance, self.audit, decls).map(|staged| {
                let staged = Arc::new(staged);
                stage.borrow_mut().push(Arc::clone(&staged));
                staged
            })
        });
        match staged {
            Ok(staged) => staged.map(Some),
            Err(_outside_staging) => self.declare(kind, instance, decls).map(Some),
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
        self.lock()
            .retain(|(kind, name), _| live.iter().any(|(k, n)| k == kind && *n == &**name));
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
            let book = inst.lock();
            for (name, series) in &book.series {
                let samples = families
                    .entry((String::from(&**name), series.kind))
                    .or_default();
                for (values, value) in &series.sets {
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
            (out, StagedMetrics { instances })
        })
        .await
}

impl StagedMetrics {
    /// Publishes the staged instances into `recorder`, once the generation they belong to serves: each adopts
    /// the live series of every declaration whose name, kind and label keys are unchanged, then replaces the live
    /// entry of its (kind, name), in one step under the table lock.
    pub fn publish(self, recorder: &Recorder) {
        if self.instances.is_empty() {
            return;
        }
        let mut table = recorder.lock();
        for staged in self.instances {
            let key = (staged.kind, staged.name.clone());
            if let Some(live) = table.get(&key) {
                staged.adopt(live);
            }
            table.insert(key, staged);
        }
    }
}
