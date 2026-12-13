// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The process's metric registry (rc1's `snapshot`): counters, gauges and distributions recorded by name and
//! labels from any thread ([`count`], [`total`], [`set`], [`observe`]), read as families in rc1's order (counters,
//! gauges, distributions, each by name, then labels). A hit allocates nothing; a series is made on its first
//! recording. Help texts are the catalogue's (`metrics/catalogue.tsv`: name, type, labels, help), in the fallback
//! plane's words. A label whose key is empty (a slot the plane states no word for) is left out.

use std::collections::HashMap;
use std::hash::{BuildHasher as _, Hash as _, Hasher as _, RandomState};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use busbar_plugin_sdk::export::{
    FAMILY_COUNTER, FAMILY_GAUGE, FAMILY_SUMMARY, SAMPLE_COUNT, SAMPLE_QUANTILE, SAMPLE_SUM,
    SAMPLE_VALUE,
};
use sketches_ddsketch::{Config, DDSketch};

/// Every host family: `name`, `type`, its label keys (`{set}` and `{member}` the plane's words) and its help.
pub(crate) const CATALOGUE: &str = include_str!("metrics/catalogue.tsv");
/// The quantiles a distribution states.
const QUANTILES: [f64; 7] = [0.0, 0.5, 0.9, 0.95, 0.99, 0.999, 1.0];
/// The spans a distribution's retention is kept in.
const SPANS: u32 = 3;
/// `telemetry.retention_seconds`' default.
const RETENTION_SECS: u64 = 300;
/// How long a gauge nothing sets is still served.
const GAUGE_IDLE_SECS: u64 = 24 * 60 * 60;

/// A series' labels, in emission order.
pub type Labels<'l> = &'l [(&'l str, &'l str)];

/// One family of a scrape: `kind` is the SDK's FAMILY_* (0: untyped).
#[derive(Clone, Debug, PartialEq)]
pub struct Family {
    pub name: String,
    pub help: String,
    pub kind: u32,
    pub samples: Vec<Sample>,
}

/// One sample: `role` is the SDK's SAMPLE_*, `bound` its quantile (NaN for any other role).
#[derive(Clone, Debug, PartialEq)]
pub struct Sample {
    pub role: u32,
    pub bound: f64,
    pub value: f64,
    pub labels: Vec<(String, String)>,
}

/// A distribution: its spans' sketches (newest first, each with its start), and the count and sum of every sample.
#[derive(Default)]
struct Rolling {
    spans: Vec<(Instant, DDSketch)>,
    count: u64,
    sum: f64,
}

/// An empty sketch with rc1's parameters.
fn sketch() -> DDSketch {
    DDSketch::new(Config::new(0.0001, 32_768, 1.0e-9))
}

impl Rolling {
    fn add(&mut self, value: f64, at: Instant, width: Duration) {
        self.count = self.count.saturating_add(1);
        self.sum += value;
        let newest = self.spans.first().map(|(start, _)| *start);
        let since = newest.map(|start| at.saturating_duration_since(start));
        if since.is_none_or(|since| since >= width) {
            // The next span starts on the grid of the one before, or now once the whole window passed.
            let steps = since.map_or(0, |since| since.as_nanos() / width.as_nanos());
            let start = match (newest, u32::try_from(steps)) {
                (Some(start), Ok(steps)) if steps < SPANS => start + width * steps,
                _ => at,
            };
            self.spans
                .retain(|(old, _)| start.saturating_duration_since(*old) < width * SPANS);
            self.spans.insert(0, (start, sketch()));
        }
        if let Some((_, span)) = self.spans.first_mut().filter(|_| !value.is_infinite()) {
            span.add(value);
        }
    }

    /// The samples of the window ending `now`, in one sketch.
    fn window(&self, now: Instant, width: Duration) -> DDSketch {
        let mut all = sketch();
        for (start, span) in &self.spans {
            if now.saturating_duration_since(*start) < width * SPANS {
                // Every sketch has the same parameters, the one thing a merge refuses.
                let _ = all.merge(span);
            }
        }
        all
    }
}

struct Series {
    kind: u32,
    name: &'static str,
    labels: Vec<(String, String)>,
    /// A counter's count, or a gauge's f64 bits.
    value: AtomicU64,
    /// When a gauge was last set, in seconds since the registry began.
    set_at: AtomicU64,
    rolling: Mutex<Rolling>,
}

/// A label set as recorded: the pairs whose key is stated.
fn stated<'l>(labels: Labels<'l>) -> impl Iterator<Item = (&'l str, &'l str)> {
    labels.iter().copied().filter(|(key, _)| !key.is_empty())
}

impl Series {
    fn is(&self, kind: u32, name: &str, labels: Labels<'_>) -> bool {
        let held = self.labels.iter().map(|(k, v)| (k.as_str(), v.as_str()));
        self.kind == kind && self.name == name && held.eq(stated(labels))
    }

    /// The labels as served: a repeated key keeps its first place and its last value.
    fn served(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::with_capacity(self.labels.len());
        for (key, value) in &self.labels {
            match out.iter_mut().find(|(k, _)| k == key) {
                Some(held) => held.1.clone_from(value),
                None => out.push((key.clone(), value.clone())),
            }
        }
        out
    }

    fn samples(&self, now: Instant, width: Duration) -> Vec<Sample> {
        let labels = self.served();
        let sample = |role, bound, value| Sample {
            role,
            bound,
            value,
            labels: labels.clone(),
        };
        let held = self.value.load(Ordering::Acquire);
        match self.kind {
            FAMILY_COUNTER => vec![sample(SAMPLE_VALUE, f64::NAN, held as f64)],
            FAMILY_GAUGE => vec![sample(SAMPLE_VALUE, f64::NAN, f64::from_bits(held))],
            _ => {
                let rolling = self.rolling.lock().unwrap_or_else(PoisonError::into_inner);
                let window = rolling.window(now, width);
                let at = |q| window.quantile(q).ok().flatten().unwrap_or(0.0);
                let mut out: Vec<Sample> = QUANTILES
                    .iter()
                    .map(|q| sample(SAMPLE_QUANTILE, *q, at(*q)))
                    .collect();
                out.push(sample(SAMPLE_SUM, f64::NAN, rolling.sum));
                out.push(sample(SAMPLE_COUNT, f64::NAN, rolling.count as f64));
                out
            }
        }
    }
}

/// Cached handle to a metric series (avoids per-unit label hashing and registry lock on the notary path).
#[derive(Clone)]
pub struct SeriesHandle(Arc<Series>);

impl std::fmt::Debug for SeriesHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0.name)
    }
}

impl SeriesHandle {
    pub fn count_add(&self, by: u64) {
        self.0.value.fetch_add(by, Ordering::AcqRel);
    }
    pub fn observe_batch(&self, values: &[f64], at: Instant, width: Duration) {
        let mut rolling = self
            .0
            .rolling
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        values.iter().for_each(|&v| rolling.add(v, at, width));
    }
}

/// Every series, by the hash of its kind, name and labels.
type Table = HashMap<u64, Vec<Arc<Series>>>;

/// A metric registry; the process has one ([`registry`]).
pub struct Registry {
    hasher: RandomState,
    table: RwLock<Table>,
    began: Instant,
    /// A distribution's span, in milliseconds.
    width_ms: AtomicU64,
    off: AtomicBool,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            hasher: RandomState::new(),
            table: RwLock::default(),
            began: Instant::now(),
            width_ms: AtomicU64::new(RETENTION_SECS * 1000 / u64::from(SPANS)),
            off: AtomicBool::new(false),
        }
    }
}

impl Registry {
    /// `telemetry:` at boot: how long a distribution's samples are kept, or `None` to record nothing.
    pub fn retain(&self, kept: Option<Duration>) {
        self.off.store(kept.is_none(), Ordering::Release);
        if let Some(kept) = kept {
            let span = u64::try_from((kept / SPANS).as_millis()).unwrap_or(u64::MAX);
            self.width_ms.store(span.max(1), Ordering::Release);
        }
    }

    pub fn is_off(&self) -> bool {
        self.off.load(Ordering::Acquire)
    }

    pub fn width(&self) -> Duration {
        Duration::from_millis(self.width_ms.load(Ordering::Acquire))
    }

    fn series(&self, kind: u32, name: &'static str, labels: Labels<'_>) -> Option<Arc<Series>> {
        if self.is_off() {
            return None;
        }
        let mut hasher = self.hasher.build_hasher();
        (kind, name).hash(&mut hasher);
        stated(labels).for_each(|pair| pair.hash(&mut hasher));
        let hash = hasher.finish();
        let find = |table: &Table| {
            let held = table.get(&hash)?;
            held.iter().find(|s| s.is(kind, name, labels)).cloned()
        };
        let held = find(&self.table.read().unwrap_or_else(PoisonError::into_inner));
        Some(held.unwrap_or_else(|| {
            let mut table = self.table.write().unwrap_or_else(PoisonError::into_inner);
            find(&table).unwrap_or_else(|| {
                let made = Arc::new(Series {
                    kind,
                    name,
                    labels: stated(labels)
                        .map(|(k, v)| (k.to_owned(), v.to_owned()))
                        .collect(),
                    value: AtomicU64::new(0),
                    set_at: AtomicU64::new(self.began.elapsed().as_secs()),
                    rolling: Mutex::default(),
                });
                table.entry(hash).or_default().push(Arc::clone(&made));
                made
            })
        }))
    }

    pub fn handle(
        &self,
        kind: u32,
        name: &'static str,
        labels: Labels<'_>,
    ) -> Option<SeriesHandle> {
        self.series(kind, name, labels).map(SeriesHandle)
    }

    /// `act` on the series `kind`, `name` and `labels` name, made when it is new; `None` while nothing is recorded.
    fn on<T>(
        &self,
        kind: u32,
        name: &'static str,
        labels: Labels<'_>,
        act: impl FnOnce(&Series) -> T,
    ) -> Option<T> {
        self.series(kind, name, labels).map(|series| act(&series))
    }

    /// Adds `by` to a counter (0 only makes its series); what it held before.
    pub fn count(&self, name: &'static str, labels: Labels<'_>, by: u64) -> Option<u64> {
        self.on(FAMILY_COUNTER, name, labels, |series| {
            series.value.fetch_add(by, Ordering::AcqRel)
        })
    }

    /// A counter kept elsewhere stands at `value` (it never goes down).
    pub fn total(&self, name: &'static str, labels: Labels<'_>, value: u64) {
        self.on(FAMILY_COUNTER, name, labels, |series| {
            series.value.fetch_max(value, Ordering::AcqRel)
        });
    }

    /// Sets a gauge.
    pub fn set(&self, name: &'static str, labels: Labels<'_>, value: f64) {
        self.on(FAMILY_GAUGE, name, labels, |series| {
            series.value.store(value.to_bits(), Ordering::Release);
            let now = self.began.elapsed().as_secs();
            series.set_at.store(now, Ordering::Release);
        });
    }

    /// Adds one sample to a distribution.
    pub fn observe(&self, name: &'static str, labels: Labels<'_>, value: f64) {
        let width = self.width();
        self.on(FAMILY_SUMMARY, name, labels, |series| {
            let mut rolling = series
                .rolling
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            rolling.add(value, Instant::now(), width);
        });
    }

    /// Every family rendered with the engine's frozen customer label words.
    pub fn default_families(&self) -> Vec<Family> {
        self.families((
            crate::frozen_customer_text::METRIC_LABEL_GROUP,
            crate::frozen_customer_text::METRIC_LABEL_MEMBER,
        ))
    }

    /// Every family, in rc1's order, its help in the words `(set, member)`. A gauge idle for a day is dropped.
    pub fn families(&self, words: (&str, &str)) -> Vec<Family> {
        let (now, width) = (Instant::now(), self.width());
        let idle = now.saturating_duration_since(self.began).as_secs();
        let mut table = self.table.write().unwrap_or_else(PoisonError::into_inner);
        let mut all: Vec<Arc<Series>> = Vec::new();
        table.retain(|_, held| {
            held.retain(|s| {
                let unset = idle.saturating_sub(s.set_at.load(Ordering::Acquire));
                s.kind != FAMILY_GAUGE || unset <= GAUGE_IDLE_SECS
            });
            all.extend(held.iter().cloned());
            !held.is_empty()
        });
        drop(table);
        all.sort_by(|a, b| (a.kind, a.name, &a.labels).cmp(&(b.kind, b.name, &b.labels)));
        let mut out: Vec<Family> = Vec::new();
        for series in &all {
            let samples = series.samples(now, width);
            match out.last_mut() {
                Some(f) if f.kind == series.kind && f.name == series.name => {
                    f.samples.extend(samples);
                }
                _ => out.push(Family {
                    name: series.name.to_owned(),
                    help: help(series.name, words),
                    kind: series.kind,
                    samples,
                }),
            }
        }
        out
    }
}

/// The catalogue's help for `name` in the plane's words (empty for a family it does not list).
fn help(name: &str, (set, member): (&str, &str)) -> String {
    let mut rows = CATALOGUE.lines().map(|row| row.splitn(4, '\t'));
    rows.find_map(|mut row| (row.next() == Some(name)).then(|| row.nth(2)).flatten())
        .map_or_else(String::new, |help| {
            help.replace("{set}", set).replace("{member}", member)
        })
}

/// The process's registry.
pub fn registry() -> &'static Registry {
    static PROCESS: LazyLock<Registry> = LazyLock::new(|| {
        let registry = Registry::default();
        // 1.5.5 served this series from boot.
        registry.count("busbar_billing_truncated_total", &[], 0);
        registry
    });
    &PROCESS
}

/// Adds `by` to the counter `name`.
pub fn count(name: &'static str, labels: Labels<'_>, by: u64) {
    registry().count(name, labels, by);
}

/// The counter `name`, kept elsewhere, stands at `value`.
pub fn total(name: &'static str, labels: Labels<'_>, value: u64) {
    registry().total(name, labels, value);
}

/// Sets the gauge `name`.
pub fn set(name: &'static str, labels: Labels<'_>, value: f64) {
    registry().set(name, labels, value);
}

/// Adds one sample to the distribution `name`.
pub fn observe(name: &'static str, labels: Labels<'_>, value: f64) {
    registry().observe(name, labels, value);
}
