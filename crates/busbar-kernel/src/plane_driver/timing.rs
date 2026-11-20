// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! An attempt's span, carried by the existing bounded trace exporter. These are wall intervals,
//! not CPU time or token events. Missing fields remain unknown, never zero-filled.
//!
//! [`AttemptTiming`] records one send of the port walk (`port_egress`): its span's boundaries and
//! how it ended, and, while the per-request summary is enabled, its note for the unit's
//! `busbar::request` summary ([`summary`]). Below the hot-path level (and with the summary off) it
//! reads no clock and records nothing.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use busbar_contract::caps::ReasonCode;

use super::route::FarPiece;

/// The kernel's own `forward` span (docs/observability.md, the request path's spans): one per
/// session the driver dispatches once admitted, beneath the arrival's entry span where there is
/// one; each attempt's `forward_once` opens beneath it. `pool` is recorded once the walk has
/// resolved the member group it walked; a session that walked none records none. Below the
/// hot-path level it is disabled: no field is built and nothing is recorded.
pub(super) fn forward_span(request_id: u64) -> tracing::Span {
    tracing::span!(
        target: "busbar::proxy::engine::walk",
        crate::observability::HOTPATH_LEVEL,
        "forward",
        pool = tracing::field::Empty,
        request_id = request_id
    )
}

pub(super) fn attempt_span() -> tracing::Span {
    tracing::span!(
        target: "busbar::proxy::engine::walk",
        crate::observability::HOTPATH_LEVEL,
        "forward_once",
        lane = tracing::field::Empty,
        degraded = tracing::field::Empty,
        unit_id = tracing::field::Empty,
        attempt = tracing::field::Empty,
        retry_of_attempt = tracing::field::Empty,
        route_wait_us = tracing::field::Empty,
        response_ready_us = tracing::field::Empty,
        first_body_us = tracing::field::Empty,
        far_end_last_us = tracing::field::Empty,
        producer_complete_us = tracing::field::Empty,
        cancelled_us = tracing::field::Empty,
        cancel_reason = tracing::field::Empty,
        attempt_end_us = tracing::field::Empty,
        outcome = tracing::field::Empty,
        timing_profile = "observed-pump-v1",
        first_token = "unavailable",
        content_policy = "identity-and-timing-only",
        sampling = "all-enabled-attempts",
        delivery = "bounded-best-effort"
    )
}

/// Whether the per-request summary (`busbar::request` at DEBUG) is enabled: decided once per walk.
#[inline]
pub(super) fn summary_enabled() -> bool {
    tracing::enabled!(target: "busbar::request", tracing::Level::DEBUG)
}

/// A reading of the host monotonic clock (the node's one clock service), as an `Instant`.
pub(super) fn traced_now() -> Instant {
    busbar_contract::mono_instant::instant_at(crate::store::monotonic_ns())
}

fn micros(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

/// One attempt the walk made, as the unit's summary lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AttemptNote {
    /// The member (lane) the walk picked.
    pub(super) lane: Box<str>,
    /// The provider serving it.
    pub(super) provider: Box<str>,
    /// The first status the far end answered (`0`: none arrived).
    pub(super) status: u32,
    /// Attempt start to its end, microseconds.
    pub(super) elapsed_us: u64,
    /// How the attempt ended.
    pub(super) outcome: &'static str,
    /// Why the walk failed over from it, where it did and the far end named a reason.
    pub(super) failover: Option<&'static str>,
}

/// The attempts of one walk, shared with each attempt's timing while it runs.
pub(super) type AttemptLog = Arc<Mutex<Vec<AttemptNote>>>;

/// One send of the walk: its span, its boundaries, how it ended, and its summary note.
pub(super) struct AttemptTiming {
    span: tracing::Span,
    /// The attempt's start, read only when its span records or its note is kept.
    start: Option<Instant>,
    /// The request's deadline: an attempt dropped unfinished at or past it was cancelled by it.
    deadline: Option<Instant>,
    ready: bool,
    body: bool,
    /// The far end's reply ended whole, at this interval: the attempt completes unless the walk
    /// fails over from it.
    completed: Option<Option<u64>>,
    terminal: bool,
    note: Option<(AttemptLog, AttemptNote)>,
}

/// What the walk knows of an attempt when it is sent.
pub(super) struct AttemptOpen<'a> {
    pub(super) unit: Option<u64>,
    pub(super) attempt: u32,
    /// How long the pick that chose its member waited.
    pub(super) route_wait: Option<Duration>,
    pub(super) deadline: Option<Instant>,
    pub(super) lane: &'a str,
    pub(super) provider: &'a str,
    pub(super) log: Option<&'a AttemptLog>,
}

impl AttemptTiming {
    pub(super) fn new(span: tracing::Span, open: &AttemptOpen<'_>) -> Self {
        let recording = !span.is_disabled();
        if recording {
            if let Some(unit) = open.unit {
                span.record("unit_id", unit);
            }
            span.record("attempt", open.attempt);
            if open.attempt > 1 {
                span.record("retry_of_attempt", open.attempt - 1);
            }
            if let Some(wait) = open.route_wait {
                span.record("route_wait_us", micros(wait));
            }
        }
        let note = open.log.map(|log| {
            (
                Arc::clone(log),
                AttemptNote {
                    lane: open.lane.into(),
                    provider: open.provider.into(),
                    status: 0,
                    elapsed_us: 0,
                    outcome: "abandoned",
                    failover: None,
                },
            )
        });
        Self {
            start: (recording || note.is_some()).then(traced_now),
            span,
            deadline: open.deadline,
            ready: false,
            body: false,
            completed: None,
            terminal: false,
            note,
        }
    }

    /// The interval since the attempt's start at `now`; `None` when nothing records.
    fn since(&self, now: Instant) -> Option<u64> {
        self.start
            .map(|start| micros(now.saturating_duration_since(start)))
    }

    fn mark(&self, at: Option<u64>, field: &'static str) {
        if let Some(us) = at {
            self.span.record(field, us);
        }
    }

    /// One piece of the far end's reply.
    pub(super) fn piece(&mut self, piece: &FarPiece) {
        if self.terminal {
            return;
        }
        if let (Some((_, note)), Some((status, _))) = (self.note.as_mut(), piece.status) {
            if note.status == 0 {
                note.status = status;
            }
        }
        // A synthetic failure/completion without status or bytes is not response readiness.
        let ready = !self.ready && (piece.status.is_some() || !piece.bytes.is_empty());
        let body = !self.body && !piece.bytes.is_empty() && !piece.fields;
        let last = piece.last && !piece.cut && !piece.fail_over;
        let cut = piece.last && piece.cut;
        if !(ready || body || last || cut) || self.start.is_none() {
            return;
        }
        // One clock reading marks every boundary this piece crosses.
        let at = self.since(traced_now());
        if ready {
            self.mark(at, "response_ready_us");
            self.ready = true;
        }
        if body {
            self.mark(at, "first_body_us");
            self.body = true;
        }
        if last {
            self.mark(at, "far_end_last_us");
            self.mark(at, "producer_complete_us");
            self.completed = Some(at);
        }
        if cut {
            self.close(at, "cut");
        }
    }

    /// The walk is failing over from this attempt for `reason`: it ends as a retry, even after its
    /// far end answered whole.
    pub(super) fn retry(&mut self, reason: Option<&'static str>) {
        if self.terminal {
            return;
        }
        if let Some((_, note)) = self.note.as_mut() {
            note.failover = reason;
        }
        let at = self.start.and_then(|_| self.since(traced_now()));
        self.close(at, "retry");
    }

    /// The plane accepted the attempt's answer.
    pub(super) fn served(&mut self) {
        if let Some(at) = self.completed {
            self.close(at, "complete");
        }
    }

    fn close(&mut self, at: Option<u64>, outcome: &'static str) {
        if self.terminal {
            return;
        }
        self.terminal = true;
        self.mark(at, "attempt_end_us");
        self.span.record("outcome", outcome);
        if let Some((log, mut note)) = self.note.take() {
            note.outcome = outcome;
            note.elapsed_us = at.unwrap_or(0);
            log.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(note);
        }
    }
}

impl Drop for AttemptTiming {
    fn drop(&mut self) {
        if self.terminal {
            return;
        }
        if let Some(at) = self.completed {
            // Its far end answered whole and the walk did not fail over from it.
            self.close(at, "complete");
            return;
        }
        // Dropping an unfinished attempt establishes abandonment, not its cause, unless the
        // request's deadline had passed: one clock reading for that judgement and the close.
        let now = self.start.map(|_| traced_now());
        let past = match (now, self.deadline) {
            (Some(now), Some(deadline)) => now >= deadline,
            _ => false,
        };
        let at = now.and_then(|now| self.since(now));
        if past {
            self.mark(at, "cancelled_us");
            self.span
                .record("cancel_reason", ReasonCode::DeadlineExceeded.as_str());
            self.close(at, "cancelled");
        } else {
            self.close(at, "abandoned");
        }
    }
}

/// The attempt list as the summary renders it: `lane(provider) status latency outcome[:reason]`,
/// comma-separated; `-` for a walk that made no attempt.
struct Tried<'a>(&'a [AttemptNote]);

impl std::fmt::Display for Tried<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.0.is_empty() {
            return f.write_str("-");
        }
        for (i, a) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            f.write_str(&a.lane)?;
            if !a.provider.is_empty() {
                write!(f, "({})", a.provider)?;
            }
            if a.status != 0 {
                write!(f, " {}", a.status)?;
            }
            let ms = a.elapsed_us / 1000;
            if ms == 0 {
                write!(f, " {}us {}", a.elapsed_us, a.outcome)?;
            } else {
                write!(f, " {ms}ms {}", a.outcome)?;
            }
            if let Some(reason) = a.failover {
                write!(f, ":{reason}")?;
            }
        }
        Ok(())
    }
}

/// The walk's part of the unit's `request finished` summary (docs/observability.md): its attempts,
/// and the lane and provider of the last. Emitted once, as the walk ends, only when the summary was
/// enabled as it began. It carries names, statuses and durations only: no body, header or
/// credential.
pub(super) fn summary(unit: Option<u64>, pool: &str, log: &AttemptLog) {
    let notes = log.lock().unwrap_or_else(PoisonError::into_inner);
    let last = notes.last();
    tracing::debug!(
        target: "busbar::request",
        unit_id = unit,
        pool = (!pool.is_empty()).then_some(pool),
        lane = last.map(|a| &*a.lane),
        provider = last.map(|a| &*a.provider),
        attempts = notes.len(),
        tried = %Tried(&notes),
        "request finished"
    );
}
