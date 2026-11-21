// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plugin metrics: D_METRIC declarations and METRIC observations recorded under `kind` and `instance` (IF §12.17).
//!
//! Every kind's metrics are recorded as `<name>{kind=<kind word>, instance=<instance name>, <declared labels>}`.
//! There is no `plugin` label: no snapshot carries a stamp name, a module or a former name (I2). Series are keyed by
//! the configured instance **name**, so they survive a reconfigure. Each metric holds at most
//! [`MAX_LABEL_SETS`] label sets per instance; the excess is dropped and audited `plugin_metric_cardinality` once.
//! Hook metrics are served at SCOPE_HOOKS, every other kind's at SCOPE_METRICS. Summaries keep sum, count, min and
//! max. The decoder of METRIC records is `abi::host::decode_metrics` (H1); this module takes its decoded fields.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use busbar_plugin_abi::records::metric::{
    MX_ADD, MX_COUNTER, MX_GAUGE, MX_OBSERVE, MX_SET, MX_SUMMARY,
};
use busbar_plugin_abi::types::KindCode;

use crate::snapshot::observe::{INSTANCE_LABEL, KIND_LABEL};

/// The most label sets one metric holds per instance (IF §12.17).
pub const MAX_LABEL_SETS: usize = 256;
/// The most label keys one declaration names.
pub(crate) const MAX_LABEL_KEYS: usize = 8;
/// The most bytes of one label value core keeps (cut at a char boundary).
pub(crate) const LABEL_VALUE_MAX: usize = 64;
/// The audit reason written the first time an instance's metric passes [`MAX_LABEL_SETS`].
pub(crate) const CARDINALITY_REASON: &str = "plugin_metric_cardinality";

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

/// One decoded D_METRIC item: `MetricDecl { id, kind }`, the name and the label keys.
#[derive(Clone, Copy, Debug)]
pub struct MetricDeclIn<'a> {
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
    book: Mutex<Book>,
}

impl InstanceMetrics {
    fn lock(&self) -> std::sync::MutexGuard<'_, Book> {
        self.book.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Installs a describe's declarations. A series whose name is still declared with the same kind and keys keeps
    /// its values (reconfigure); one that changed starts empty; one no longer declared is dropped. All or nothing:
    /// a refused list changes nothing.
    pub fn declare(&self, decls: &[MetricDeclIn<'_>]) -> Result<(), DeclareError> {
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
        crate::audit::auditlog::record_plugin_refusal(
            crate::audit::auditlog::PluginRefusal::Op,
            kind,
            &self.name,
            CARDINALITY_REASON,
        );
    }
}

fn check(decls: &[MetricDeclIn<'_>]) -> Result<(), DeclareError> {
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
#[derive(Default)]
pub struct Recorder {
    instances: Mutex<Table>,
}

/// Every instance's metrics, by (kind, configured instance name).
type Table = HashMap<(KindCode, Box<str>), Arc<InstanceMetrics>>;

impl Recorder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Table> {
        self.instances
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The instance's metrics (cold: at open). The same name gets the same metrics across reconfigures.
    pub fn instance(&self, kind: KindCode, name: &str) -> Arc<InstanceMetrics> {
        Arc::clone(self.lock().entry((kind, name.into())).or_insert_with(|| {
            Arc::new(InstanceMetrics {
                kind,
                name: name.into(),
                book: Mutex::new(Book::default()),
            })
        }))
    }

    /// `instance` then `declare`.
    pub fn declare(
        &self,
        kind: KindCode,
        name: &str,
        decls: &[MetricDeclIn<'_>],
    ) -> Result<Arc<InstanceMetrics>, DeclareError> {
        check(decls)?;
        let metrics = self.instance(kind, name);
        metrics.declare(decls)?;
        Ok(metrics)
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

/// The process's one plugin metrics recorder (DES-NATIVE-HOOKS-PARITY §B.2(5)): every opened instance records
/// into it through [`ProcessSinks`], and `/metrics/hooks` serves its [`Scope::Hooks`] families.
#[must_use]
pub fn process() -> &'static Recorder {
    static PROCESS: std::sync::OnceLock<Recorder> = std::sync::OnceLock::new();
    PROCESS.get_or_init(Recorder::new)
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

/// Runs a candidate generation's `opens`, staging every sink [`ProcessSinks`] hands out inside them: each is a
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

impl InstanceMetrics {
    /// A fresh instance holding `decls`, outside any table (cold: at a candidate's open).
    fn staged(
        kind: KindCode,
        name: &str,
        decls: &[MetricDeclIn<'_>],
    ) -> Result<Self, DeclareError> {
        let staged = Self {
            kind,
            name: name.into(),
            book: Mutex::new(Book::default()),
        };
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

/// The audit reason written the first time an instance reports a metric id it did not declare (records.rs METRIC).
pub(crate) const UNDECLARED_REASON: &str = "plugin_metric_undeclared";

impl busbar_ports::metric::MetricSink for InstanceMetrics {
    fn observe(&self, id: u32, op: u32, value: f64, labels: &[&str]) {
        let observed = InstanceMetrics::observe(self, id, op, value, labels);
        if matches!(
            observed,
            Observed::Undeclared | Observed::WrongOp | Observed::BadValue | Observed::LabelCount
        ) {
            self.misfit(id, observed);
        }
    }
}

impl InstanceMetrics {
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
            crate::audit::auditlog::record_plugin_refusal(
                crate::audit::auditlog::PluginRefusal::Op,
                kind,
                &self.name,
                UNDECLARED_REASON,
            );
        }
    }
}

/// The process recorder as the loader's [`busbar_ports::metric::MetricSinks`]: an opened instance's admitted
/// D_METRIC declarations are declared under its configured name (series kept across a reopen of the same name);
/// an instance that declared nothing gets no sink.
pub struct ProcessSinks;

impl busbar_ports::metric::MetricSinks for ProcessSinks {
    fn sink(
        &self,
        kind: KindCode,
        instance: &str,
        decls: &[busbar_ports::metric::MetricDecl<'_>],
    ) -> Result<
        Option<Arc<dyn busbar_ports::metric::MetricSink>>,
        busbar_ports::metric::DeclareRefused,
    > {
        if decls.is_empty() {
            return Ok(None);
        }
        let decls: Vec<MetricDeclIn<'_>> = decls
            .iter()
            .map(|d| MetricDeclIn {
                id: d.id,
                kind: d.kind,
                name: d.name,
                label_keys: d.label_keys,
            })
            .collect();
        let refused = |why: DeclareError| {
            busbar_ports::metric::DeclareRefused(format!(
                "{} `{instance}` declared metrics the recorder refuses: {why:?}",
                kind.word()
            ))
        };
        // A candidate's open (inside `staging`) gets a fresh instance, published with its generation.
        let staged = STAGE.try_with(|stage| {
            InstanceMetrics::staged(kind, instance, &decls).map(|staged| {
                let staged = Arc::new(staged);
                stage.borrow_mut().push(Arc::clone(&staged));
                staged
            })
        });
        if let Ok(staged) = staged {
            return staged
                .map(|metrics| Some(metrics as Arc<dyn busbar_ports::metric::MetricSink>))
                .map_err(refused);
        }
        process()
            .declare(kind, instance, &decls)
            .map(|metrics| Some(metrics as Arc<dyn busbar_ports::metric::MetricSink>))
            .map_err(refused)
    }
}

/// The recorder's `scope` families as export families, for the instances `live` keeps (the published
/// generation's names: an instance a reload removed is not served, whatever the table still holds).
///
/// A counter or gauge is one family of its type. A summary (sum, count, min, max) is served as `<name>_sum` and
/// `<name>_count` counters and `<name>_min` and `<name>_max` gauges: core keeps no quantiles, so it never claims
/// a summary type it cannot fill (DES-NATIVE-HOOKS-PARITY §B.2(6)).
#[must_use]
pub fn export_families(
    recorder: &Recorder,
    scope: Scope,
    live: impl Fn(&str) -> bool,
) -> Vec<busbar_contract::export_calls::Family> {
    use busbar_contract::export_calls::codes::{SCRAPE_KIND_COUNTER, SCRAPE_KIND_GAUGE};
    use busbar_contract::export_calls::{Family as Out, Sample as OutSample};
    fn instance_of(s: &Sample) -> Option<&str> {
        s.labels
            .iter()
            .find(|(k, _)| k == INSTANCE_LABEL)
            .map(|(_, v)| v.as_str())
    }
    let mut out: BTreeMap<String, Out> = BTreeMap::new();
    let mut push = |name: String, kind: u8, labels: &[(String, String)], value: f64| {
        let family = out.entry(name.clone()).or_insert_with(|| Out {
            name: name.clone(),
            help: None,
            unit: None,
            kind,
            samples: Vec::new(),
        });
        family.samples.push(OutSample {
            name,
            labels: labels.to_vec(),
            value: value.to_string(),
        });
    };
    for family in recorder.snapshot(scope) {
        for sample in family
            .samples
            .iter()
            .filter(|s| instance_of(s).is_some_and(&live))
        {
            match sample.value {
                Value::Counter(v) => {
                    push(family.name.clone(), SCRAPE_KIND_COUNTER, &sample.labels, v);
                }
                Value::Gauge(v) => push(family.name.clone(), SCRAPE_KIND_GAUGE, &sample.labels, v),
                Value::Summary {
                    sum,
                    count,
                    min,
                    max,
                } => {
                    let named = |suffix: &str| format!("{}_{suffix}", family.name);
                    push(named("sum"), SCRAPE_KIND_COUNTER, &sample.labels, sum);
                    // A sample count stays far below 2^53, where an f64 is exact.
                    push(
                        named("count"),
                        SCRAPE_KIND_COUNTER,
                        &sample.labels,
                        count as f64,
                    );
                    push(named("min"), SCRAPE_KIND_GAUGE, &sample.labels, min);
                    push(named("max"), SCRAPE_KIND_GAUGE, &sample.labels, max);
                }
            }
        }
    }
    out.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const HITS: MetricDeclIn<'static> = MetricDeclIn {
        id: 1,
        kind: MX_COUNTER,
        name: "hits_total",
        label_keys: &["route"],
    };

    fn sample<'a>(f: &'a [Family], name: &str) -> &'a Family {
        f.iter().find(|f| f.name == name).expect("family")
    }

    /// C-METRIC: declared metrics are labelled kind + instance, never plugin, and survive a reconfigure of the
    /// same instance name.
    #[test]
    fn declared_metrics_survive_reconfigure() {
        let r = Recorder::new();
        let m = r
            .declare(KindCode::Store, "main", &[HITS])
            .expect("declare");
        assert_eq!(m.observe(1, MX_ADD, 2.0, &["a"]), Observed::Recorded);
        let again = r
            .declare(KindCode::Store, "main", &[HITS])
            .expect("redeclare");
        assert!(Arc::ptr_eq(&m, &again));
        assert_eq!(again.observe(1, MX_ADD, 3.0, &["a"]), Observed::Recorded);
        let snap = r.snapshot(Scope::Metrics);
        let hits = sample(&snap, "hits_total");
        assert_eq!(hits.samples.len(), 1);
        assert_eq!(hits.samples[0].value, Value::Counter(5.0));
        assert_eq!(
            hits.samples[0].labels,
            vec![
                ("kind".into(), "store".into()),
                ("instance".into(), "main".into()),
                ("route".into(), "a".into()),
            ]
        );
        assert!(snap
            .iter()
            .flat_map(|f| &f.samples)
            .all(|s| s.labels.iter().all(|(k, _)| k != "plugin")));
    }

    /// A changed declaration starts the series empty; an undeclared one is gone.
    #[test]
    fn a_changed_declaration_resets_its_series() {
        let r = Recorder::new();
        let m = r
            .declare(KindCode::Store, "main", &[HITS])
            .expect("declare");
        m.observe(1, MX_ADD, 2.0, &["a"]);
        let gauge = MetricDeclIn {
            kind: MX_GAUGE,
            ..HITS
        };
        m.declare(&[gauge]).expect("redeclare");
        assert!(sample(&r.snapshot(Scope::Metrics), "hits_total")
            .samples
            .is_empty());
        m.declare(&[]).expect("nothing");
        assert!(r.snapshot(Scope::Metrics).is_empty());
    }

    /// `kind` and `instance` are core's labels: a declaration naming one is refused (DescribeInvalid).
    #[test]
    fn reserved_and_malformed_declarations_are_refused() {
        let r = Recorder::new();
        for (keys, want) in [
            (&["kind"][..], DeclareError::ReservedLabel),
            (&["instance"][..], DeclareError::ReservedLabel),
            (&["Bad"][..], DeclareError::LabelKey),
            (&["a", "a"][..], DeclareError::LabelKey),
            (
                &["a", "b", "c", "d", "e", "f", "g", "h", "i"][..],
                DeclareError::LabelCount,
            ),
        ] {
            let d = MetricDeclIn {
                label_keys: keys,
                ..HITS
            };
            assert_eq!(r.declare(KindCode::Auth, "x", &[d]).err(), Some(want));
        }
        let bad_name = MetricDeclIn {
            name: "9lives",
            ..HITS
        };
        assert_eq!(
            r.declare(KindCode::Auth, "x", &[bad_name]).err(),
            Some(DeclareError::Name)
        );
        let bad_kind = MetricDeclIn { kind: 9, ..HITS };
        assert_eq!(
            r.declare(KindCode::Auth, "x", &[bad_kind]).err(),
            Some(DeclareError::Kind)
        );
        let twin = MetricDeclIn {
            name: "other",
            ..HITS
        };
        assert_eq!(
            r.declare(KindCode::Auth, "x", &[HITS, twin]).err(),
            Some(DeclareError::DuplicateId)
        );
    }

    /// 256 label sets per metric per instance; the 257th is dropped, and only the first drop is audited.
    #[test]
    fn label_sets_are_capped_per_instance() {
        let r = Recorder::new();
        let m = r
            .declare(KindCode::Export, "out", &[HITS])
            .expect("declare");
        for i in 0..MAX_LABEL_SETS {
            let v = i.to_string();
            assert_eq!(m.observe(1, MX_ADD, 1.0, &[v.as_str()]), Observed::Recorded);
        }
        assert_eq!(
            m.observe(1, MX_ADD, 1.0, &["new"]),
            Observed::Capped { first: true }
        );
        assert_eq!(
            m.observe(1, MX_ADD, 1.0, &["newer"]),
            Observed::Capped { first: false }
        );
        assert_eq!(m.observe(1, MX_ADD, 1.0, &["0"]), Observed::Recorded);
        let other = r
            .declare(KindCode::Export, "out2", &[HITS])
            .expect("declare");
        assert_eq!(other.observe(1, MX_ADD, 1.0, &["new"]), Observed::Recorded);
        assert_eq!(
            sample(&r.snapshot(Scope::Metrics), "hits_total")
                .samples
                .len(),
            MAX_LABEL_SETS + 1
        );
    }

    /// Hook metrics are served at SCOPE_HOOKS only; summaries keep sum, count, min and max.
    #[test]
    fn hooks_scope_and_summaries() {
        let r = Recorder::new();
        let lat = MetricDeclIn {
            id: 4,
            kind: MX_SUMMARY,
            name: "latency_ms",
            label_keys: &[],
        };
        let h = r.declare(KindCode::Hook, "gate", &[lat]).expect("declare");
        for v in [3.0, 1.0, 8.0] {
            assert_eq!(h.observe(4, MX_OBSERVE, v, &[]), Observed::Recorded);
        }
        assert!(r.snapshot(Scope::Metrics).is_empty());
        let snap = r.snapshot(Scope::Hooks);
        assert_eq!(
            sample(&snap, "latency_ms").samples[0].value,
            Value::Summary {
                sum: 12.0,
                count: 3,
                min: 1.0,
                max: 8.0
            }
        );
    }

    /// B.4(10, 11): a candidate generation's opens stage their sinks. A refused candidate (its staged metrics
    /// dropped) leaves the live hook's series as they were, even when it re-declared the metric differently; a
    /// published one adopts the live series of every unchanged declaration, and its own sink records on from them.
    #[tokio::test]
    async fn a_refused_candidate_leaves_the_live_series_and_a_published_one_adopts_them() {
        use busbar_ports::metric::{MetricDecl, MetricSinks as _};
        let name = "staged-ranker";
        let hits_of = |want: &str| {
            process()
                .snapshot(Scope::Hooks)
                .into_iter()
                .filter(|f| f.name == "hits_total")
                .flat_map(|f| f.samples)
                .find(|s| {
                    s.labels
                        .iter()
                        .any(|(k, v)| k == INSTANCE_LABEL && v == want)
                })
                .map(|s| s.value)
        };
        let live = process()
            .declare(KindCode::Hook, name, &[HITS])
            .expect("declare");
        assert_eq!(live.observe(1, MX_ADD, 3.0, &["a"]), Observed::Recorded);

        let changed = [MetricDecl {
            id: 1,
            kind: MX_GAUGE,
            name: "hits_total",
            label_keys: &["route"],
        }];
        let (refused, staged) =
            staging(async { ProcessSinks.sink(KindCode::Hook, name, &changed) }).await;
        assert!(refused.expect("the candidate's sink").is_some());
        drop(staged);
        assert_eq!(
            hits_of(name),
            Some(Value::Counter(3.0)),
            "a refused candidate's re-declaration reset the live series"
        );

        let unchanged = [MetricDecl {
            id: 1,
            kind: MX_COUNTER,
            name: "hits_total",
            label_keys: &["route"],
        }];
        let (sink, staged) =
            staging(async { ProcessSinks.sink(KindCode::Hook, name, &unchanged) }).await;
        let sink = sink.expect("the candidate's sink").expect("declared");
        assert_eq!(
            hits_of(name),
            Some(Value::Counter(3.0)),
            "an unpublished candidate is not served"
        );
        staged.publish(process());
        busbar_ports::metric::MetricSink::observe(&*sink, 1, MX_ADD, 2.0, &["a"]);
        assert_eq!(
            hits_of(name),
            Some(Value::Counter(5.0)),
            "the published sink records on from the adopted series"
        );
    }

    /// Observations that do not fit their declaration are dropped, not recorded.
    #[test]
    fn misfit_observations_are_dropped() {
        let r = Recorder::new();
        let m = r
            .declare(KindCode::Secret, "vault", &[HITS])
            .expect("declare");
        assert_eq!(m.observe(2, MX_ADD, 1.0, &["a"]), Observed::Undeclared);
        assert_eq!(m.observe(1, MX_SET, 1.0, &["a"]), Observed::WrongOp);
        assert_eq!(m.observe(1, MX_ADD, -1.0, &["a"]), Observed::BadValue);
        assert_eq!(m.observe(1, MX_ADD, f64::NAN, &["a"]), Observed::BadValue);
        assert_eq!(m.observe(1, MX_ADD, 1.0, &[]), Observed::LabelCount);
        let long = "x".repeat(100);
        assert_eq!(
            m.observe(1, MX_ADD, 1.0, &[long.as_str()]),
            Observed::Recorded
        );
        let snap = r.snapshot(Scope::Metrics);
        assert_eq!(
            sample(&snap, "hits_total").samples[0].labels[2].1.len(),
            LABEL_VALUE_MAX
        );
    }
}
