// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! The host section: cold code for every busbar-kernel request-path module outside auth/.

// --- host_services: refusal text and rare first-sight paths of crate::host_services ---

/// A destination guard's refusal sentence for `host` (`DestJudge::judge_host`).
#[cold]
pub(crate) fn services_host_refused(host: &str) -> String {
    format!("host `{host}` was refused by the destination guard")
}

/// A demotion row's key: spelled for an admission replay, an operator trust decision, or a
/// sighting that changes trust state (`crate::host_services::demotion_key`).
#[cold]
pub(crate) fn services_demotion_key(instance: &str, counterparty: &str) -> String {
    format!(
        "{instance}{}{counterparty}",
        crate::host_services::DEMOTION_SEP
    )
}

// --- export::delivery: first-sight paths of crate::export::delivery ---

/// `export::delivery::count_custody`: the first custody answer of `level` an instance's `stream`
/// counts registers its counter, and the handle is kept once the process recorder is installed.
#[cold]
pub(crate) fn export_custody_first(instance: &str, stream: &'static str, level: &'static str) {
    let counter = metrics::counter!(
        crate::export::delivery::EXPORT_CUSTODY_TOTAL,
        "instance" => instance.to_owned(),
        "stream" => stream,
        "level" => level
    );
    counter.increment(1);
    if crate::snapshot::recorder_installed() {
        crate::export::delivery::CUSTODY_COUNTERS
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .entry(Box::from(instance))
            .or_default()
            .insert((stream, level), counter);
    }
}

// --- inbound: refusal text and refusal copies of crate::inbound ---

/// A refused request's target (`path?query`), rendered once into its refusal.
#[cold]
pub(crate) fn inbound_path_and_query(target: &str, query: Option<&str>) -> String {
    match query {
        Some(query) => format!("{target}?{query}"),
        None => target.to_owned(),
    }
}

/// A refusal response copied once into its owned wire refusal (`Refusal::of`).
#[cold]
pub(crate) fn inbound_refusal_of(resp: axum::response::Response) -> crate::inbound::Refusal {
    use futures::FutureExt as _;
    use http_body_util::BodyExt as _;
    let (parts, body) = resp.into_parts();
    let body = body
        .collect()
        .now_or_never()
        .and_then(Result::ok)
        .map(|c| c.to_bytes().to_vec())
        .unwrap_or_default();
    let fields = parts
        .headers
        .iter()
        .map(|(n, v)| (n.as_str().to_string(), v.as_bytes().to_vec()))
        .collect();
    crate::inbound::Refusal {
        status: u32::from(parts.status.as_u16()),
        fields,
        body,
    }
}

/// A unit refusal's wire refusal: its rendered challenge or producer answer, else a bare `status`
/// with no fields and no body, moved into the wire refusal. Each field name must be text.
#[cold]
pub(crate) fn inbound_unit_refusal(
    rendered: Option<crate::plane_driver::Rendered>,
    status: u32,
) -> Result<crate::inbound::Refusal, &'static str> {
    let rendered = rendered.unwrap_or_else(|| crate::plane_driver::Rendered {
        status,
        fields: Vec::new(),
        body: Vec::new(),
    });
    let crate::plane_driver::Rendered {
        status,
        fields: rendered_fields,
        body,
    } = rendered;
    let fields = rendered_fields
        .into_iter()
        .map(|(name, value)| {
            String::from_utf8(name)
                .map(|name| (name, value))
                .map_err(|_| "a unit refusal field name is not text")
        })
        .collect::<Result<_, _>>()?;
    Ok(crate::inbound::Refusal {
        status,
        fields,
        body,
    })
}

// --- telemetry ---

/// A thread's first emission into a counter chunk of its bank: build the chunk once.
#[cold]
pub(crate) fn telemetry_new_counter_chunk() -> Box<[std::sync::atomic::AtomicU64]> {
    (0..crate::telemetry::COUNTER_CHUNK)
        .map(|_| std::sync::atomic::AtomicU64::new(0))
        .collect()
}

/// A thread's first emission into a histogram chunk of its bank: build the chunk once.
#[cold]
pub(crate) fn telemetry_new_hist_chunk() -> crate::telemetry::HistChunk {
    (0..crate::telemetry::HIST_CHUNK)
        .map(|_| std::sync::Mutex::new(Vec::new()))
        .collect()
}

/// Keep an unbanked label set's counter handle, once the process recorder is installed (before
/// that a handle is the no-op one, so it is not kept).
#[inline(never)]
pub(crate) fn telemetry_keep_counter(
    cache: &crate::telemetry::Handles<crate::telemetry::LabelMap<metrics::Counter>>,
    first: &str,
    second: &str,
    counter: metrics::Counter,
) {
    if crate::snapshot::recorder_installed() {
        cache
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .entry(Box::from(first))
            .or_default()
            .insert(Box::from(second), counter);
    }
}

/// The first unbanked breaker trip for `(set, lane)`: register its counter and keep the handle.
#[cold]
pub(crate) fn telemetry_breaker_trip_first(plane: &str, set_label: &str, lane_label: &str) {
    let words = crate::telemetry::MetricWords::of_plane(plane);
    let counter = metrics::counter!(
        crate::snapshot::BREAKER_TRIPS_TOTAL,
        crate::telemetry::stated_labels([
            (words.member_set, set_label),
            (Some("lane"), lane_label)
        ])
    );
    counter.increment(1);
    if crate::telemetry::keeps(plane) {
        telemetry_keep_counter(
            &crate::telemetry::UNBANKED_BREAKER_TRIPS,
            set_label,
            lane_label,
            counter,
        );
    }
}

/// The first `busbar_unit_refusals_total` for `(instance, reason)`: register its counter and keep
/// the handle.
#[cold]
pub(crate) fn telemetry_unit_refusal_first(instance: &str, reason: &str) {
    let counter = metrics::counter!(
        crate::snapshot::UNIT_REFUSALS_TOTAL,
        "reason" => reason.to_owned(),
        "instance" => instance.to_owned()
    );
    counter.increment(1);
    telemetry_keep_counter(
        &crate::telemetry::UNBANKED_UNIT_REFUSALS,
        instance,
        reason,
        counter,
    );
}

/// The first unbanked failover for `(set, reason)`: register its counter and keep the handle.
#[cold]
pub(crate) fn telemetry_failover_first(plane: &str, set_label: &str, reason: &'static str) {
    let words = crate::telemetry::MetricWords::of_plane(plane);
    let counter = metrics::counter!(
        crate::snapshot::FAILOVERS_TOTAL,
        crate::telemetry::stated_labels([(words.member_set, set_label), (Some("reason"), reason)])
    );
    counter.increment(1);
    if crate::telemetry::keeps(plane) && crate::snapshot::recorder_installed() {
        crate::telemetry::UNBANKED_FAILOVERS
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .entry(Box::from(set_label))
            .or_default()
            .insert(reason, counter);
    }
}

/// Retain the series identity on first use. Gauge handles can be evicted while the key stays valid.
#[cold]
pub(crate) fn telemetry_member_set_queued_key(plane: &str, set_label: &str) -> metrics::Key {
    let words = crate::telemetry::MetricWords::of_plane(plane);
    let key = metrics::Key::from_parts(
        crate::snapshot::MEMBER_SET_QUEUED,
        crate::telemetry::stated_labels([(words.member_set, set_label)]),
    );
    if crate::telemetry::keeps(plane) && crate::snapshot::recorder_installed() {
        let key = key.to_retained();
        crate::telemetry::UNBANKED_MEMBER_SET_QUEUED
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .entry(Box::from(set_label))
            .or_insert_with(|| key.clone());
        return key;
    }
    key
}

/// Look up the current series on every update, including the first update after idle eviction.
#[inline]
pub(crate) fn set_member_set_queued(key: &metrics::Key, depth: i64) {
    const META: metrics::Metadata<'static> =
        metrics::Metadata::new(module_path!(), metrics::Level::INFO, Some(module_path!()));
    metrics::with_recorder(|recorder| recorder.register_gauge(key, &META).set(depth as f64));
}

/// The first unbanked translation for `(from, to)`: register its counter and keep the handle.
#[cold]
pub(crate) fn telemetry_translation_first(from: &str, to: &str) {
    let counter = metrics::counter!(
        crate::snapshot::TRANSLATIONS_TOTAL,
        "from" => from.to_owned(),
        "to" => to.to_owned()
    );
    counter.increment(1);
    telemetry_keep_counter(&crate::telemetry::UNBANKED_TRANSLATIONS, from, to, counter);
}

/// The first unbanked upstream attempt for `(set, lane)`: register its counter and keep the
/// handle.
#[cold]
pub(crate) fn telemetry_upstream_attempt_first(plane: &str, set_label: &str, lane_label: &str) {
    let words = crate::telemetry::MetricWords::of_plane(plane);
    let counter = metrics::counter!(
        crate::telemetry::UPSTREAM_ATTEMPTS_TOTAL,
        crate::telemetry::stated_labels([
            (words.member_set, set_label),
            (Some("lane"), lane_label)
        ])
    );
    counter.increment(1);
    if crate::telemetry::keeps(plane) {
        telemetry_keep_counter(
            &crate::telemetry::UNBANKED_ATTEMPTS,
            set_label,
            lane_label,
            counter,
        );
    }
}

/// The first unbanked upstream failure for `(set, lane, disposition)`: register its counter and
/// keep the handle.
#[cold]
pub(crate) fn telemetry_upstream_failure_first(
    plane: &str,
    set_label: &str,
    lane_label: &str,
    disposition: &'static str,
) {
    let words = crate::telemetry::MetricWords::of_plane(plane);
    let counter = metrics::counter!(
        crate::telemetry::UPSTREAM_FAILURES_TOTAL,
        crate::telemetry::stated_labels([
            (words.member_set, set_label),
            (Some("lane"), lane_label),
            (Some("disposition"), disposition),
        ])
    );
    counter.increment(1);
    if crate::telemetry::keeps(plane) && crate::snapshot::recorder_installed() {
        crate::telemetry::UNBANKED_FAILURES
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .entry(Box::from(set_label))
            .or_default()
            .entry(Box::from(lane_label))
            .or_default()
            .insert(disposition, counter);
    }
}

// --- router ---

/// A refused request's plain-text 413: when its body is the framework's own body-limit text, it
/// is answered as `render` spells the refusal; any other 413 keeps its bytes.
#[cold]
pub(crate) async fn router_reshape_413(
    render: impl FnOnce() -> axum::response::Response,
    resp: axum::response::Response,
) -> axum::response::Response {
    use http_body_util::BodyExt as _;
    let (parts, body) = resp.into_parts();
    let bytes = match body.collect().await {
        Ok(collected) => collected.to_bytes(),

        Err(_) => return axum::response::Response::from_parts(parts, axum::body::Body::empty()),
    };
    if !bytes
        .windows(crate::router::AXUM_BODY_LIMIT_413_MARKER.len())
        .any(|w| w == crate::router::AXUM_BODY_LIMIT_413_MARKER)
    {
        return axum::response::Response::from_parts(parts, axum::body::Body::from(bytes));
    }
    render()
}

/// Where a request's panic happened, as `file:line:column`, for its log line.
#[cold]
pub(crate) fn router_panic_location(location: Option<&std::panic::Location<'_>>) -> String {
    location.map_or_else(
        || "<no location>".to_owned(),
        |l| format!("{}:{}:{}", l.file(), l.line(), l.column()),
    )
}

/// A request panic's captured backtrace text; empty when none was captured.
#[cold]
pub(crate) fn router_panic_backtrace(captured: &std::backtrace::Backtrace) -> String {
    if captured.status() == std::backtrace::BacktraceStatus::Captured {
        captured.to_string()
    } else {
        String::new()
    }
}

/// The client-facing text of a limit refusal (a refused request), as the owned message its callers
/// carry.
#[cold]
pub(crate) fn ingress_refusal_text(text: &dyn std::fmt::Display) -> String {
    format!("{text}")
}

// --- door and json ---

/// door: a verify refusal's message, rendered once on the refusal path.
#[cold]
pub(crate) fn door_refusal_message(refusal: &crate::door::VerifyRefusal<'_>) -> String {
    format!("{refusal}")
}

/// json: the log line for an unparseable body, rendered once on the error path.
#[cold]
pub(crate) fn json_parse_err_log(bytes_len: usize) -> String {
    format!("invalid JSON ({bytes_len} bytes)")
}
