// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Process metric registry: counters, gauges, and rolling DDSketch distributions.
//!
//! Series are allocated on first recording; help text comes from `metrics/catalogue.tsv`. Labels with empty keys
//! are omitted.

use std::collections::HashMap;
use std::hash::{BuildHasher as _, Hash as _, Hasher as _, RandomState};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError, RwLock, Weak};
use std::time::{Duration, Instant};

use busbar_host::kinds::{HookMetric, MetricSink};
use busbar_plugin_sdk::export::{FAMILY_COUNTER, FAMILY_GAUGE, FAMILY_SUMMARY, SAMPLE_COUNT};
use busbar_plugin_sdk::export::{SAMPLE_QUANTILE, SAMPLE_SUM, SAMPLE_VALUE};
use busbar_plugin_sdk::host_side::answer::MetricObsIn;
use busbar_plugin_sdk::records::metric as mx;
use sketches_ddsketch::{Config, DDSketch};

pub(crate) const CATALOGUE: &str = include_str!("metrics/catalogue.tsv");
const QUANTILES: [f64; 7] = [0.0, 0.5, 0.9, 0.95, 0.99, 0.999, 1.0];
const SPANS: u32 = 3;
const RETENTION_SECS: u64 = 300;
const GAUGE_IDLE_SECS: u64 = 24 * 60 * 60;

/// Ordered `(key, value)` label slice.
pub type Labels<'l> = &'l [(&'l str, &'l str)];

/// Metric family snapshot (`kind` is an SDK `FAMILY_*` constant; `0` is untyped).
#[derive(Clone, Debug, PartialEq)]
pub struct Family {
    pub name: String,
    pub help: String,
    pub kind: u32,
    pub samples: Vec<Sample>,
}

/// Metric sample (`role` is an SDK `SAMPLE_*` constant; `bound` is the quantile or `NaN`).
#[derive(Clone, Debug, PartialEq)]
pub struct Sample {
    pub role: u32,
    pub bound: f64,
    pub value: f64,
    pub labels: Vec<(String, String)>,
}

#[derive(Default)]
struct Rolling {
    spans: Vec<(Instant, DDSketch)>,
    count: u64,
    sum: f64,
}

impl_one! { fn sketch() -> DDSketch { DDSketch::new(Config::new(0.01, 1_024, 1.0e-9)) } }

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

    fn window(&self, now: Instant, width: Duration) -> DDSketch {
        let mut all = sketch();
        for (start, span) in &self.spans {
            if now.saturating_duration_since(*start) < width * SPANS {
                // Merge only fails on mismatched DDSketch configs; all spans share `sketch()`.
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
    // Counter value, or f64 bits for gauges.
    value: AtomicU64,
    set_at: AtomicU64,
    rolling: Mutex<Rolling>,
}

fn stated<'l>(labels: Labels<'l>) -> impl Iterator<Item = (&'l str, &'l str)> {
    labels.iter().copied().filter(|(key, _)| !key.is_empty())
}

impl Series {
    impl_one! {
        fn is(&self, kind: u32, name: &str, labels: Labels<'_>) -> bool { self.kind == kind && self.name == name && self.labels.iter().map(|(k, v)| (k.as_str(), v.as_str())).eq(stated(labels)) }
        fn served(&self) -> Vec<(String, String)> { let mut out: Vec<(String, String)> = Vec::with_capacity(self.labels.len()); for (key, value) in &self.labels { match out.iter_mut().find(|(k, _)| k == key) { Some(held) => held.1.clone_from(value), None => out.push((key.clone(), value.clone())), } } out }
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
                let rolling = crate::lock_of(&self.rolling);
                let window = rolling.window(now, width);
                let at = |q| window.quantile(q).ok().flatten().unwrap_or(0.0);
                let qs = QUANTILES.iter();
                let mut out: Vec<Sample> = qs.map(|&q| sample(SAMPLE_QUANTILE, q, at(q))).collect();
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
    impl_one! { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(self.0.name) } }
}

impl SeriesHandle {
    impl_one! {
        pub fn count_add(&self, by: u64) { self.0.value.fetch_add(by, Ordering::AcqRel); }
        pub fn observe_batch(&self, values: &[f64], at: Instant, width: Duration) { let mut rolling = crate::lock_of(&self.0.rolling); values.iter().for_each(|&v| rolling.add(v, at, width)); }
    }
}

type Table = HashMap<u64, Vec<Arc<Series>>>;

/// Thread-safe metric registry (process singleton via [`registry`]).
pub struct Registry {
    hasher: RandomState,
    table: RwLock<Table>,
    began: Instant,
    width_ms: AtomicU64,
    off: AtomicBool,
}

impl Default for Registry {
    impl_one! { fn default() -> Self { Self { hasher: RandomState::new(), table: RwLock::default(), began: Instant::now(), width_ms: AtomicU64::new(RETENTION_SECS * 1000 / u64::from(SPANS)), off: AtomicBool::new(false) } } }
}

impl Registry {
    impl_one! {
        pub fn retain(&self, kept: Option<Duration>) { self.off.store(kept.is_none(), Ordering::Release); if let Some(kept) = kept { self.width_ms.store(u64::try_from((kept / SPANS).as_millis()).unwrap_or(u64::MAX).max(1), Ordering::Release); } }
        pub fn is_off(&self) -> bool { self.off.load(Ordering::Acquire) }
        pub fn width(&self) -> Duration { Duration::from_millis(self.width_ms.load(Ordering::Acquire)) }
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

    impl_one! {
        pub fn handle(&self, kind: u32, name: &'static str, labels: Labels<'_>) -> Option<SeriesHandle> { self.series(kind, name, labels).map(SeriesHandle) }
        pub fn count(&self, name: &'static str, labels: Labels<'_>, by: u64) -> Option<u64> { self.series(FAMILY_COUNTER, name, labels).map(|s| s.value.fetch_add(by, Ordering::AcqRel)) }
        pub fn total(&self, name: &'static str, labels: Labels<'_>, value: u64) { if let Some(s) = self.series(FAMILY_COUNTER, name, labels) { s.value.fetch_max(value, Ordering::AcqRel); } }
        pub fn set(&self, name: &'static str, labels: Labels<'_>, value: f64) { if let Some(s) = self.series(FAMILY_GAUGE, name, labels) { s.value.store(value.to_bits(), Ordering::Release); s.set_at.store(self.began.elapsed().as_secs(), Ordering::Release); } }
        pub fn observe(&self, name: &'static str, labels: Labels<'_>, value: f64) { let w = self.width(); if let Some(s) = self.series(FAMILY_SUMMARY, name, labels) { crate::lock_of(&s.rolling).add(value, Instant::now(), w); } }
        /// Every family in the default words, the listeners' own refusal count read as it stands.
        pub fn default_families(&self) -> Vec<Family> { let refused = busbar_host::carriers::listener_cap_refusals(); if refused > 0 { self.total("busbar_listener_cap_refusals_total", &[], refused); } self.families((crate::frozen_customer_text::METRIC_LABEL_GROUP, crate::frozen_customer_text::METRIC_LABEL_MEMBER)) }
    }

    /// Snapshots all active families ordered by `(kind, name, labels)`, pruning gauges idle past 24h.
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
        hook_families(&mut out);
        out
    }
}

const HOOK_SETS: usize = 256;
static HOOKS: Mutex<Vec<Weak<HookMetrics>>> = Mutex::new(Vec::new());

impl_one! {
    /// One label set of a declared metric: its label values, and `[value or sum, count, min, max]`.
    type HookSet = (Vec<String>, [f64; 4]);
    /// What one configured hook's plugin declared (`D_METRIC`) and observed (`METRIC`), kept while a configuration defines the hook.
    pub struct HookMetrics { hook: String, decls: Vec<HookMetric>, sets: Vec<Mutex<Vec<HookSet>>>, told: Mutex<Vec<(u32, &'static str)>> }
    impl HookMetrics {
        /// The recorder of hook `hook` (none when it declares no metric): the live one while its declaration is unchanged, so a reload keeps the series.
        pub fn of(hook: &str, decls: &[HookMetric]) -> Option<Arc<dyn MetricSink>> { if decls.is_empty() { return None; } let mut live = crate::lock_of(&HOOKS); live.retain(|held| held.strong_count() > 0); let kept = live.iter().filter_map(Weak::upgrade).find(|m| m.hook == hook && m.decls == decls); let mine = kept.unwrap_or_else(|| { let made = Arc::new(Self { hook: hook.to_owned(), decls: decls.to_vec(), sets: decls.iter().map(|_| Mutex::default()).collect(), told: Mutex::default() }); live.push(Arc::downgrade(&made)); made }); Some(mine) }
        #[cold] fn dropped(&self, id: u32, why: &'static str) { let mut told = crate::lock_of(&self.told); if told.len() < HOOK_SETS && !told.contains(&(id, why)) { told.push((id, why)); crate::pipeline::warn(&format!("hooks.{}: metric {id} {why}; its observations are dropped", self.hook)); } }
    }
    impl MetricSink for HookMetrics {
        fn record(&self, seen: MetricObsIn<'_>) {
            let Some((decl, sets)) = self.decls.iter().zip(&self.sets).find(|(d, _)| d.id == seen.id) else { return self.dropped(seen.id, "is not declared"); };
            let fits = matches!((decl.kind, seen.op), (mx::MX_COUNTER, mx::MX_ADD) | (mx::MX_GAUGE, mx::MX_SET) | (mx::MX_SUMMARY, mx::MX_OBSERVE)) && seen.value.is_finite() && (decl.kind != mx::MX_COUNTER || seen.value >= 0.0) && seen.labels().count() == decl.keys.len();
            if !fits { return self.dropped(seen.id, "does not fit its declaration"); }
            let cut = |v: &'_ str| v.floor_char_boundary(64); let mut sets = crate::lock_of(sets);
            let at = sets.iter().position(|(held, _)| held.iter().map(String::as_str).eq(seen.labels().map(|v| &v[..cut(v)])));
            let at = match at { Some(at) => at, None if sets.len() >= HOOK_SETS => { drop(sets); return self.dropped(seen.id, "passed 256 label sets"); } None => { sets.push((seen.labels().map(|v| v[..cut(v)].to_owned()).collect(), [0.0, 0.0, f64::INFINITY, f64::NEG_INFINITY])); sets.len() - 1 } };
            let Some((_, [value, count, min, max])) = sets.get_mut(at) else { return; };
            *value = if decl.kind == mx::MX_GAUGE { seen.value } else { *value + seen.value }; *count += 1.0; *min = min.min(seen.value); *max = max.max(seen.value);
        }
    }
    /// Whether `family` is served at `/metrics/hooks`: core's hook families and every metric a hook declared.
    pub fn of_hooks(family: &Family) -> bool { family.name.starts_with("busbar_hook_") || (!family.name.starts_with("busbar_") && family.samples.iter().any(|s| s.labels.iter().any(|(k, v)| k == "kind" && v == "hook"))) }
    fn hook_families(out: &mut Vec<Family>) { let live: Vec<Arc<HookMetrics>> = crate::lock_of(&HOOKS).iter().filter_map(Weak::upgrade).collect(); for m in &live { for (decl, sets) in m.decls.iter().zip(&m.sets) { let parts: &[(&str, u32, usize)] = match decl.kind { mx::MX_COUNTER => &[("", FAMILY_COUNTER, 0)], mx::MX_GAUGE => &[("", FAMILY_GAUGE, 0)], _ => &[("_sum", FAMILY_COUNTER, 0), ("_count", FAMILY_COUNTER, 1), ("_min", FAMILY_GAUGE, 2), ("_max", FAMILY_GAUGE, 3)] }; let sets = crate::lock_of(sets); for &(suffix, kind, at) in parts.iter().filter(|_| !sets.is_empty()) { let name = format!("{}{suffix}", decl.name); let samples = sets.iter().map(|(values, held)| Sample { role: SAMPLE_VALUE, bound: f64::NAN, value: held[at], labels: [("kind", "hook"), ("instance", m.hook.as_str())].into_iter().chain(decl.keys.iter().map(String::as_str).zip(values.iter().map(String::as_str))).map(|(k, v)| (k.to_owned(), v.to_owned())).collect() }); match out.iter_mut().find(|f| f.name == name) { Some(held) if held.kind == kind => held.samples.extend(samples), Some(_) => {} None => { let samples = samples.collect(); out.push(Family { name, help: decl.help.clone(), kind, samples }); } } } } } }
    /// The `metrics` of `GET /hooks/{name}/status`: hook `hook`'s own samples, their labels without `kind` and `instance`.
    pub fn hook_samples_json(hook: &str) -> String { let quote = busbar_host::errors::quote; let mut families = Vec::new(); hook_families(&mut families); let mut rows = Vec::new(); for f in &families { for s in f.samples.iter().filter(|s| s.labels.iter().any(|(k, v)| k == "instance" && v == hook)) { let labels: Vec<String> = s.labels.iter().skip(2).map(|(k, v)| format!("{}:{}", quote(k), quote(v))).collect(); rows.push(format!(r#"{{"name":{},"type":"{}","value":{},"labels":{{{}}}}}"#, quote(&f.name), if f.kind == FAMILY_COUNTER { "counter" } else { "gauge" }, s.value, labels.join(","))); } } rows.join(",") }
}

impl_one! {
    fn help(name: &str, (set, member): (&str, &str)) -> String { CATALOGUE.lines().map(|r| r.splitn(4, '\t')).find_map(|mut r| (r.next() == Some(name)).then(|| r.nth(2)).flatten()).map_or_else(String::new, |h| h.replace("{set}", set).replace("{member}", member)) }
}

/// Returns the process-wide metric registry.
pub fn registry() -> &'static Registry {
    static PROCESS: LazyLock<Registry> = LazyLock::new(|| {
        let registry = Registry::default();
        // Pre-register so scrapes always expose these families from boot.
        registry.count("busbar_billing_truncated_total", &[], 0);
        registry.set(
            "busbar_build_info",
            &[("version", env!("CARGO_PKG_VERSION"))],
            1.0,
        );
        registry
    });
    &PROCESS
}

/// Increments counter `name` by `by`.
pub fn count(name: &'static str, labels: Labels<'_>, by: u64) {
    registry().count(name, labels, by);
}

#[cfg(test)]
mod sketch_tests {
    use super::*;

    #[test]
    fn ddsketch_preserves_tail_accuracy_across_six_orders_of_magnitude() {
        let reg = Registry::default();
        let h = reg
            .handle(
                FAMILY_SUMMARY,
                "busbar_plane_request_duration_seconds",
                &[("plane", "test")],
            )
            .expect("summary handle");
        let now = Instant::now();
        let mut samples = Vec::with_capacity(2000);
        for i in 0..1000 {
            // 10us..1ms fast requests
            samples.push(0.000_010 + (i as f64) * 0.000_001);
        }
        for i in 0..900 {
            // 10ms..100ms medium requests
            samples.push(0.010 + (i as f64) * 0.000_100);
        }
        for i in 0..100 {
            // 1s..10s slow tail requests
            samples.push(1.0 + (i as f64) * 0.09);
        }
        h.observe_batch(&samples, now, Duration::from_secs(60));
        let rendered = h.0.samples(now, Duration::from_secs(60));
        let q = |target: f64| {
            rendered
                .iter()
                .find(|s| s.role == SAMPLE_QUANTILE && (s.bound - target).abs() < 1.0e-9)
                .map(|s| s.value)
                .expect("quantile present")
        };
        let p50 = q(0.5);
        let p95 = q(0.95);
        let p99 = q(0.99);
        assert!(p50 > 0.000_9 && p50 < 0.012, "p50={p50}");
        assert!(p95 > 0.09 && p95 < 1.2, "p95={p95}");
        assert!(p99 > 7.5 && p99 < 9.5, "p99={p99}");
    }
}
