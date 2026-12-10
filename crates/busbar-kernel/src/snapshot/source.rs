// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::limits::output::{CaptureScope, Captured, OutputError};
use crate::limits::process_admission::RequestLease;
use busbar_contract::export_calls::codes::{
    SCRAPE_KIND_COUNTER, SCRAPE_KIND_GAUGE, SCRAPE_KIND_SUMMARY,
};
use busbar_contract::export_calls::{Family, Sample};
use metrics::atomics::AtomicU64;
use metrics::{Counter, Gauge, Histogram, HistogramFn, Key, KeyName, Metadata, Recorder};
use metrics::{SharedString, Unit};
use metrics_util::registry::{Generation, GenerationalStorage, Registry, Storage};
use metrics_util::storage::Summary;

#[path = "output.rs"]
pub(super) mod output;

#[path = "request_store.rs"]
pub(crate) mod request_store;

const QUANTILES: [f64; 7] = [0.0, 0.5, 0.9, 0.95, 0.99, 0.999, 1.0];

pub(super) const QUANTILE_LABEL: &str = "quantile";
const SUMMARY_SUM_SUFFIX: &str = "_sum";
const SUMMARY_COUNT_SUFFIX: &str = "_count";

type Distributions = Mutex<HashMap<Key, Rolling>>;

/// One histogram's samples since the last drain.
///
/// A plain mutex, not `metrics_util`'s `AtomicBucket`: that bucket's `clear_with` can detach a
/// block that a concurrent `push` already loaded and then writes into, and the sample is never
/// read. Here a sample is pushed and taken under one lock, so each one lands in exactly one drain.
pub struct Samples {
    pending: Mutex<Vec<(f64, Instant)>>,
    key: Key,
    storage: Stamped,
}

impl Samples {
    /// Transfer buffered observations. Once background maintenance fails, release the raw buffer.
    fn take(&self) -> Vec<(f64, Instant)> {
        let mut samples = lock(&self.pending);
        if self.storage.inline.load(Ordering::Acquire) {
            return std::mem::take(&mut *samples);
        }
        let capacity = samples.len();
        std::mem::replace(&mut *samples, Vec::with_capacity(capacity))
    }

    fn record_at(&self, value: f64, at: Instant) {
        let mut pending = lock(&self.pending);
        if !self.storage.inline.load(Ordering::Acquire) {
            pending.push((value, at));
            return;
        }
        drop(pending);

        // Maintenance and this path acquire distributions before pending samples.
        // Fold earlier queued observations before adding this one, preserving the
        // rolling window's existing timestamp and ordering rules.
        let mut distributions = lock(&self.storage.distributions);
        let rolling = distributions.entry(self.key.clone()).or_default();
        for (value, at) in self.take() {
            rolling.add(value, at, self.storage.width, self.storage.buckets);
        }
        rolling.add(value, at, self.storage.width, self.storage.buckets);
    }
}

impl HistogramFn for Samples {
    fn record(&self, value: f64) {
        self.record_at(value, Instant::now());
    }
}

#[derive(Clone)]
pub struct Stamped {
    inline: Arc<AtomicBool>,
    distributions: Arc<Distributions>,
    width: Duration,
    buckets: u32,
}

impl Storage<Key> for Stamped {
    type Counter = Arc<AtomicU64>;
    type Gauge = Arc<AtomicU64>;
    type Histogram = Arc<Samples>;
    fn counter(&self, _: &Key) -> Self::Counter {
        Arc::new(AtomicU64::new(0))
    }
    fn gauge(&self, _: &Key) -> Self::Gauge {
        Arc::new(AtomicU64::new(0))
    }
    fn histogram(&self, key: &Key) -> Self::Histogram {
        Arc::new(Samples {
            pending: Mutex::default(),
            key: key.clone(),
            storage: self.clone(),
        })
    }
}

/// One distribution: the window's summaries (newest first, each with when its span begins) and
/// the running count and sum of every sample, never reset.
#[derive(Default)]
struct Rolling {
    buckets: Vec<(Instant, Summary)>,
    count: u64,
    sum: f64,
}

impl Rolling {
    fn add(&mut self, v: f64, at: Instant, width: Duration, n: u32) {
        self.count = self.count.saturating_add(1);
        self.sum += v;
        if let Some((latest, summary)) = self.buckets.first_mut() {
            if at >= *latest && at.duration_since(*latest) < width {
                summary.add(v);
                return;
            }
        }
        let begin = match self.buckets.first() {
            None => at,
            Some(&(latest, _)) if at >= latest => {
                let elapsed = at.duration_since(latest);
                if elapsed >= width.saturating_mul(n) {
                    self.buckets.clear();
                    at
                } else {
                    // Less than n intervals can have elapsed, so this fits in u32.
                    let steps = u32::try_from(elapsed.as_nanos() / width.as_nanos())
                        .expect("elapsed intervals bounded by the window");
                    latest + width * steps
                }
            }
            Some(&(latest, _)) => {
                // Concurrent producers can append in a different order from their timestamps.
                let steps = latest
                    .duration_since(at)
                    .as_nanos()
                    .div_ceil(width.as_nanos());
                if steps >= u128::from(n) {
                    return;
                }
                let span = width.saturating_mul(u32::try_from(steps).expect("interval in window"));
                let Some(begin) = latest.checked_sub(span) else {
                    return;
                };
                begin
            }
        };
        self.buckets
            .retain(|(b, _)| begin.saturating_duration_since(*b) < width.saturating_mul(n));
        match self.buckets.binary_search_by(|(b, _)| begin.cmp(b)) {
            Ok(index) => self.buckets[index].1.add(v),
            Err(index) => {
                let mut summary = Summary::with_defaults();
                summary.add(v);
                self.buckets.insert(index, (begin, summary));
            }
        }
    }

    fn window(&self, now: Instant, width: Duration, n: u32) -> Summary {
        let cutoff = now.checked_sub(width.saturating_mul(n));
        let mut acc = Summary::with_defaults();
        for (_, s) in self
            .buckets
            .iter()
            .filter(|(b, _)| cutoff.is_none_or(|c| *b > c))
        {
            acc.merge(s)
                .expect("every summary is built with the same parameters");
        }
        acc
    }
}

// Exclusive bins, with one final +Inf bin. These are not cumulative exposition buckets.
const REQUEST_BOUNDS_MS: [u64; 15] = [
    1, 5, 10, 25, 50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000, 30_000, 60_000, 120_000,
];
pub(crate) const REQUEST_COUNT: &str = "busbar_request_phase_duration_count_total";
pub(crate) const REQUEST_SUM: &str = "busbar_request_phase_duration_sum_us_total";
pub(crate) const REQUEST_ERRORS: &str = "busbar_request_phase_errors_total";
pub(crate) const REQUEST_CLIENT_ERRORS: &str = "busbar_request_phase_client_errors_total";
pub(crate) const REQUEST_BIN: &str = "busbar_request_phase_duration_bin_total";
#[derive(Clone, Default)]
struct RequestDistribution {
    count: u64,
    errors: u64,
    client_errors: u64,
    sum_us: u64,
    bins: [u64; 16],
}

impl RequestDistribution {
    fn add(&mut self, seconds: f64, outcome: &str) -> Result<(), usize> {
        // Quantize the existing measured f64 seconds by truncating to whole microseconds. This
        // does not claim more precision than the input. u64::MAX rounds UP to 2^64 as f64: reject
        // equality too, rather than accepting Rust's saturating float-to-integer cast.
        if !matches!(outcome, "ok" | "exhausted" | "client_error" | "error") {
            return Err(0);
        }
        let micros = seconds * 1_000_000.0;
        if !seconds.is_finite() || seconds < 0.0 || micros >= u64::MAX as f64 {
            return Err(0);
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let micros = micros as u64;
        let count = self.count.checked_add(1).ok_or(1usize)?;
        let sum_us = self.sum_us.checked_add(micros).ok_or(1usize)?;
        let bin = REQUEST_BOUNDS_MS.partition_point(|bound| micros > bound * 1000);
        // bin <= count, so the successful count increment also proves this cannot overflow.
        self.bins[bin] += 1;
        self.count = count;
        self.sum_us = sum_us;
        // These subsets cannot overflow after the successful total-count increment. Both are
        // disjoint: errors is exhausted/error; client_errors is the existing client_error outcome.
        self.errors += u64::from(matches!(outcome, "exhausted" | "error"));
        self.client_errors += u64::from(outcome == "client_error");
        Ok(())
    }

    fn put(&self, out: &mut Building, key: &Key, nonce: &str) {
        let mut labels: Vec<_> = key.labels().cloned().collect();
        labels.push(metrics::Label::new("process_boot_nonce", nonce.to_owned()));
        for (name, value) in [
            (REQUEST_COUNT, self.count),
            (REQUEST_SUM, self.sum_us),
            (REQUEST_ERRORS, self.errors),
            (REQUEST_CLIENT_ERRORS, self.client_errors),
        ] {
            put(
                out,
                SCRAPE_KIND_COUNTER,
                &Key::from_parts(name, labels.clone()),
                vec![("", None, value.to_string())],
            );
        }
        for (i, value) in self.bins.iter().enumerate() {
            let bound = REQUEST_BOUNDS_MS
                .get(i)
                .map_or_else(|| "+Inf".to_string(), u64::to_string);
            let mut labels = labels.clone();
            labels.push(metrics::Label::new("upper_bound_ms", bound));
            put(
                out,
                SCRAPE_KIND_COUNTER,
                &Key::from_parts(REQUEST_BIN, labels),
                vec![("", None, value.to_string())],
            );
        }
    }
}

struct ProcessEpoch {
    nonce: Option<String>,
    /// The nonce's 16 bytes, all zero when the fill failed.
    bytes: [u8; 16],
    started: Instant,
}

fn process_epoch() -> &'static ProcessEpoch {
    static EPOCH: OnceLock<ProcessEpoch> = OnceLock::new();
    EPOCH.get_or_init(|| {
        let mut bytes = [0u8; 16];
        let nonce = busbar_contract::crypto::fill(&mut bytes)
            .ok()
            .map(|()| hex::encode(bytes));
        if nonce.is_none() {
            bytes = [0; 16];
        }
        ProcessEpoch {
            nonce,
            bytes,
            started: Instant::now(),
        }
    })
}

/// The process boot nonce's 16 random bytes, all zero when the RNG fill failed: what a sealed
/// unit record carries as its incarnation (ADMIN-API-1.6 §3.4), and the bytes whose hex is
/// `process_boot_nonce`.
#[must_use]
pub fn boot_nonce() -> [u8; 16] {
    process_epoch().bytes
}

fn process_boot_nonce() -> Option<&'static str> {
    process_epoch().nonce.as_deref()
}

/// Process generation and monotonic milliseconds since telemetry initialization. The epoch is
/// established once when the recorder is constructed, and survives app/exporter reloads.
pub fn process_generation() -> Option<(&'static str, u64)> {
    let epoch = process_epoch();
    Some((
        epoch.nonce.as_deref()?,
        u64::try_from(epoch.started.elapsed().as_millis()).unwrap_or(u64::MAX),
    ))
}

/// Bounded internal admin projection, independent of the public SDK/ABI.
pub struct RequestSnapshot {
    pub process_boot_nonce: String,
    pub uptime_ms: u64,
    pub captured_at_unix_ms: u64,
    pub identities: Vec<RequestIdentity>,
    pub omitted_identities: u64,
    /// invalid_duration, integer_overflow, series_capacity, boot_nonce_unavailable,
    /// histogram_capacity, unregistered_labels. Copied with the same numeric state as identities.
    pub dropped: [u64; 6],
}

pub struct RequestIdentity {
    pub plane: String,
    pub phase: String,
    pub member_set: String,
    pub ingress_protocol: String,
    pub count: u64,
    /// Existing exhausted/error outcomes; excludes client_error.
    pub errors: u64,
    pub client_errors: u64,
    pub sum_us: u64,
    pub bins: [u64; 16],
}

fn unix_millis(time: SystemTime) -> Option<u64> {
    u64::try_from(time.duration_since(UNIX_EPOCH).ok()?.as_millis()).ok()
}

pub struct Source {
    registry: Registry<Key, GenerationalStorage<Stamped>>,
    help: Mutex<HashMap<String, String>>,
    distributions: Arc<Distributions>,
    inline_histograms: Arc<AtomicBool>,
    requests: Arc<request_store::RequestStore>,
    process_boot_nonce: Option<&'static str>,
    gauges_seen: Mutex<HashMap<Key, (Generation, Instant)>>,
    width: Duration,
    buckets: u32,
    gauge_idle: Duration,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn labels_of(key: &Key) -> Vec<(String, String)> {
    let mut labels: Vec<(&str, &str)> = Vec::new();
    for l in key.labels() {
        match labels.iter_mut().find(|(k, _)| *k == l.key()) {
            Some(e) => e.1 = l.value(),
            None => labels.push((l.key(), l.value())),
        }
    }
    labels
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

struct Series {
    samples: Vec<Sample>,
}

/// The families being built: by kind then displayed name, each series by its full raw recorder key.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SnapshotName(String);

impl Drop for SnapshotName {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

/// A series' place in its family: labels first, then the raw recorder key. The map keeps this
/// order as series are inserted, so a scrape never sorts.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SeriesSlot(Vec<(String, String)>, Key);

impl Drop for SeriesSlot {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

type Building = BTreeMap<(u8, SnapshotName), BTreeMap<SeriesSlot, Series>>;

fn put(out: &mut Building, kind: u8, key: &Key, lines: Vec<(&str, Option<String>, String)>) {
    let name = SnapshotName(key.name().to_owned());
    let mut labels = labels_of(key);
    let samples = lines.into_iter().map(|(suffix, quantile, value)| {
        let mut sample_labels = labels.clone();
        sample_labels.extend(quantile.map(|q| (QUANTILE_LABEL.to_string(), q)));
        Sample {
            // One exact allocation (LINT-RULES LR-117).
            name: [name.0.as_str(), suffix].concat(),
            labels: sample_labels,
            value,
        }
    });
    let series = out.entry((kind, name.clone())).or_default();
    series.insert(
        SeriesSlot(labels.clone(), key.clone()),
        Series {
            samples: samples.collect(),
        },
    );
    zeroize::Zeroize::zeroize(&mut labels);
}

/// The host owns its exported family and sample names. Check the counter spelling
/// used by OpenMetrics as well as histogram/summary component names.
fn append_plugin_families(
    families: &mut Vec<Family>,
    mut plugins: Vec<Family>,
    scope: &mut Option<CaptureScope>,
) -> Result<(), OutputError> {
    use busbar_ports::metric::{scalar_family_name, scalar_names_overlap};
    if plugins.is_empty() {
        return Ok(());
    }
    fn identity(family: &Family) -> (&str, bool) {
        (&family.name, family.kind == SCRAPE_KIND_COUNTER)
    }
    plugins.sort_unstable_by(|a, b| {
        scalar_family_name(identity(a)).cmp(scalar_family_name(identity(b)))
    });
    let mut exclude = |name: &str, counter: bool| {
        let base = scalar_family_name((name, counter));
        // Only the same family, its counter sample, or its counter base can collide.
        let mut check = |stem: &str, suffix: &str| {
            let compare = |f: &Family| {
                scalar_family_name(identity(f))
                    .bytes()
                    .cmp(stem.bytes().chain(suffix.bytes()))
            };
            let start = plugins.partition_point(|f| compare(f).is_lt());
            for candidate in &mut plugins[start..] {
                if !compare(candidate).is_eq() {
                    break;
                }
                if scalar_names_overlap(identity(candidate), (name, counter)) {
                    candidate.samples.clear();
                }
            }
        };
        check(base, "");
        if counter {
            check(base, "_total");
        }
        if let Some(short) = base.strip_suffix("_total") {
            check(short, "");
        }
    };
    for family in families.iter() {
        let counter = family.kind == SCRAPE_KIND_COUNTER;
        exclude(&family.name, counter);
        // Summary component names recur across every label set.
        let mut components = [None; 4];
        for sample in &family.samples {
            let name = sample.name.as_str();
            if name == family.name || components.contains(&Some(name)) {
                continue;
            }
            if let Some(slot) = components.iter_mut().find(|slot| slot.is_none()) {
                *slot = Some(name);
            }
            exclude(name, counter);
        }
    }
    // Sample projections create a family only when they have an actual sample.
    plugins.retain(|family| !family.samples.is_empty());
    plugins.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    for plugin in plugins {
        if let Some(scope) = scope {
            scope.grow_vector(families, 1)?;
        }
        families.push(plugin);
    }
    Ok(())
}

impl Source {
    #[must_use]
    pub fn new(width: Duration, buckets: std::num::NonZeroU32, gauge_idle: Duration) -> Self {
        Self::with_requests(
            width,
            buckets,
            gauge_idle,
            Arc::clone(request_store::process()),
        )
    }

    #[cfg(test)]
    pub fn isolated(width: Duration, buckets: std::num::NonZeroU32, gauge_idle: Duration) -> Self {
        Self::with_requests(
            width,
            buckets,
            gauge_idle,
            Arc::new(request_store::RequestStore::new(false)),
        )
    }

    fn with_requests(
        width: Duration,
        buckets: std::num::NonZeroU32,
        gauge_idle: Duration,
        requests: Arc<request_store::RequestStore>,
    ) -> Self {
        let width = width.max(Duration::from_nanos(1));
        let distributions = Arc::new(Mutex::default());
        let inline_histograms = Arc::new(AtomicBool::new(false));
        let storage = Stamped {
            inline: Arc::clone(&inline_histograms),
            distributions: Arc::clone(&distributions),
            width,
            buckets: buckets.get(),
        };
        Source {
            registry: Registry::new(GenerationalStorage::new(storage)),
            help: Mutex::default(),
            distributions,
            inline_histograms,
            requests,
            process_boot_nonce: process_boot_nonce(),
            gauges_seen: Mutex::default(),
            width,
            buckets: buckets.get(),
            gauge_idle,
        }
    }

    pub(super) fn enable_histogram_fallback(&self) {
        self.inline_histograms.store(true, Ordering::Release);
        self.drain();
    }

    pub fn drain(&self) {
        let mut dists = lock(&self.distributions);
        for (key, h) in self.registry.get_histogram_handles() {
            let d = dists.entry(key).or_default();
            let (width, n) = (self.width, self.buckets);
            for (v, at) in h.get_inner().take() {
                d.add(v, at, width, n);
            }
        }
    }

    fn fresh(&self, key: &Key, gen: Generation, now: Instant) -> bool {
        let mut seen = lock(&self.gauges_seen);
        let Some((g, at)) = seen.get_mut(key) else {
            seen.insert(key.clone(), (gen, now));
            return true;
        };
        if *g != gen {
            (*g, *at) = (gen, now);
            return true;
        }
        let idle = now.duration_since(*at) > self.gauge_idle && self.registry.delete_gauge(key);
        if idle {
            seen.remove(key);
        }
        !idle
    }

    #[must_use]
    pub fn snapshot(&self) -> Option<Vec<Family>> {
        self.snapshot_at(Instant::now())
    }

    /// The scrape as read at `now`: a gauge idle longer than the gauge timeout by then expires.
    #[must_use]
    pub(crate) fn snapshot_at(&self, now: Instant) -> Option<Vec<Family>> {
        self.project(&mut None, now).ok().flatten()
    }

    pub(super) fn snapshot_budgeted(
        &self,
        request: &RequestLease,
    ) -> Result<Option<Captured<Vec<Family>>>, OutputError> {
        let mut scope = Some(CaptureScope::new(request)?);
        let result = self.project(&mut scope, Instant::now())?;
        Ok(result.map(|families| {
            scope
                .take()
                .expect("budgeted projection scope")
                .finish(families)
        }))
    }

    fn project(
        &self,
        scope: &mut Option<CaptureScope>,
        gauges_at: Instant,
    ) -> Result<Option<Vec<Family>>, OutputError> {
        if self.process_boot_nonce.is_none() {
            request_store::unavailable();
            return Ok(None);
        }
        // Generic maintenance, including raw histogram drain/replacement, is outside #420.
        self.drain();
        let mut out = Building::new();
        let mut counters = Vec::new();
        let mut failure = None;
        self.registry.visit_counters(|key, value| {
            if failure.is_none() {
                failure = retain_handle(scope, &mut counters, key, value).err();
            }
        });
        if let Some(error) = failure {
            return Err(error);
        }
        for (key, c) in counters {
            if let Some(scope) = scope {
                output::series(scope, &key, 1)?;
            }
            let v = c.get_inner().load(Ordering::Acquire).to_string();
            put(&mut out, SCRAPE_KIND_COUNTER, &key, vec![("", None, v)]);
        }
        let mut gauges = Vec::new();
        self.registry.visit_gauges(|key, value| {
            if failure.is_none() {
                failure = retain_handle(scope, &mut gauges, key, value).err();
            }
        });
        if let Some(error) = failure {
            return Err(error);
        }
        for (key, g) in gauges {
            // This may delete from the registry, so it runs AFTER visitor read guards drop.
            if self.fresh(&key, g.get_generation(), gauges_at) {
                if let Some(scope) = scope {
                    output::series(scope, &key, 1)?;
                }
                let v = f64::from_bits(g.get_inner().load(Ordering::Acquire)).to_string();
                put(&mut out, SCRAPE_KIND_GAUGE, &key, vec![("", None, v)]);
            }
        }
        let now = Instant::now();
        for (key, d) in lock(&self.distributions).iter() {
            if let Some(scope) = scope {
                output::series(scope, key, 9)?;
                // Both 32768-bin Summary stores, geometric growth traffic and overlap.
                scope.reserve_requested(2 * 32_768 * std::mem::size_of::<u64>() * 6)?;
            }
            let window = d.window(now, self.width, self.buckets);
            let at = |q: f64| window.quantile(q).unwrap_or(0.0).to_string();
            let mut lines: Vec<_> = QUANTILES.map(|q| ("", Some(q.to_string()), at(q))).into();
            lines.push((SUMMARY_SUM_SUFFIX, None, d.sum.to_string()));
            lines.push((SUMMARY_COUNT_SUFFIX, None, d.count.to_string()));
            put(&mut out, SCRAPE_KIND_SUMMARY, key, lines);
        }
        // One captured set supplies count, sum, and all exclusive bins, even while another
        // exporter drains concurrently. Rolling-window expiration never affects these totals.
        if self.requests.put_with_scope(&mut out, scope)?.is_none() {
            return Ok(None);
        }
        let mut families = output::finish(out, &lock(&self.help), scope)?;
        if let Some(recorder) = busbar_ports::metric::installed() {
            let plugins = crate::recorder::try_export_families(
                recorder,
                crate::recorder::Scope::Metrics,
                |_| true,
                |name, labels, lines| {
                    if let Some(scope) = scope {
                        output::series_labels(scope, name, labels.iter().copied(), lines)?;
                    }
                    Ok::<_, OutputError>(())
                },
            )?;
            append_plugin_families(&mut families, plugins, scope)?;
        }
        Ok(Some(families))
    }

    /// Select at most 32 stable lexical identities without constructing the generic scrape.
    pub fn request_snapshot(&self, limit: usize) -> Option<RequestSnapshot> {
        self.requests.snapshot(limit)
    }

    pub(super) fn request_snapshot_budgeted(
        &self,
        limit: usize,
        request: &RequestLease,
    ) -> Result<Option<Captured<RequestSnapshot>>, OutputError> {
        let mut scope = Some(CaptureScope::new(request)?);
        let result = self.requests.snapshot_with_scope(limit, &mut scope)?;
        Ok(result.map(|rows| scope.take().expect("budgeted request scope").finish(rows)))
    }

    fn describe(&self, name: &KeyName, help: &str) {
        let mut all = lock(&self.help);
        let entry = all.entry(name.as_str().to_owned());
        entry.or_insert_with(|| help.to_owned());
    }
}

fn retain_handle<T: Clone>(
    scope: &mut Option<CaptureScope>,
    out: &mut Vec<(Key, T)>,
    key: &Key,
    value: &T,
) -> Result<(), OutputError> {
    let key = if let Some(scope) = scope {
        scope.grow_vector(out, 1)?;
        output::copy_key(scope, key)?
    } else {
        key.clone()
    };
    out.push((key, value.clone()));
    Ok(())
}

impl Recorder for &'static Source {
    fn describe_counter(&self, name: KeyName, _: Option<Unit>, help: SharedString) {
        self.describe(&name, &help);
    }
    fn describe_gauge(&self, name: KeyName, _: Option<Unit>, help: SharedString) {
        self.describe(&name, &help);
    }
    fn describe_histogram(&self, name: KeyName, _: Option<Unit>, help: SharedString) {
        self.describe(&name, &help);
    }
    fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
        let key = key.to_retained();
        self.registry
            .get_or_create_counter(&key, |c| c.clone().into())
    }
    fn register_gauge(&self, key: &Key, _: &Metadata<'_>) -> Gauge {
        let key = key.to_retained();
        self.registry
            .get_or_create_gauge(&key, |g| g.clone().into())
    }
    fn register_histogram(&self, key: &Key, _: &Metadata<'_>) -> Histogram {
        if key.name() == crate::telemetry::REQUEST_PHASE_DURATION {
            return self
                .requests
                .register(key.labels().map(|label| (label.key(), label.value())));
        }
        let key = key.to_retained();
        self.registry
            .get_or_create_histogram(&key, |h| h.clone().into())
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod histogram_fallback_tests {
    use super::*;

    #[test]
    fn inline_fallback_preserves_totals_and_rolls_quantiles_without_draining() {
        let width = Duration::from_secs(1);
        let buckets = std::num::NonZeroU32::new(3).unwrap();
        let source = Source::isolated(width, buckets, Duration::from_secs(60));
        let key = Key::from_name("histogram_fallback");
        let histogram = source
            .registry
            .get_or_create_histogram(&key, |h| Arc::clone(h.get_inner()));
        let start = Instant::now();

        histogram.record_at(9.0, start);
        assert_eq!(lock(&histogram.pending).len(), 1);
        source.enable_histogram_fallback();
        assert!(lock(&histogram.pending).is_empty());

        let later = start + 4 * width;
        for _ in 0..4096 {
            histogram.record_at(2.0, later);
        }

        assert_eq!(lock(&histogram.pending).capacity(), 0);
        let distributions = lock(&source.distributions);
        let rolling = &distributions[&key];
        assert_eq!(rolling.count, 4097);
        assert_eq!(rolling.sum, 8201.0);
        let window = rolling.window(later, width, buckets.get());
        assert_eq!(window.count(), 4096);
        assert_eq!(window.quantile(0.0), Some(2.0));
        assert_eq!(window.quantile(1.0), Some(2.0));
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "../tests/metrics_source_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "../tests/request_distribution_tests.rs"]
mod request_distribution_tests;
