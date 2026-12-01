// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! An attempt's span, carried by the existing bounded trace exporter. These are wall intervals,
//! not CPU time or token events. Missing fields remain unknown, never zero-filled.
//!
//! [`AttemptTiming`] records one send of the port walk (`port_egress`): its span's boundaries and
//! how it ended, and, while the per-request summary is enabled, its note for the unit's
//! `busbar::request` summary ([`UnitSummary`]). Below the hot-path level (and with the summary off)
//! it reads no clock and records nothing.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use busbar_contract::caps::ReasonCode;
use busbar_ports::FactVal;
use tracing::callsite::Callsite;
use tracing::field::Value;
use tracing::level_filters::{LevelFilter, STATIC_MAX_LEVEL};
use tracing::subscriber::Interest;
use tracing::{Metadata, Span};

use super::port_session::{ClientSink, ToClient};
use super::route::FarPiece;

/// The target of core's `forward` and `forward_once` spans.
pub(crate) const FORWARD_TARGET: &str = "busbar::proxy::engine::walk";
/// The target of a route's entry span: the module 1.5.5's entry spans were opened in.
pub(crate) const ENTRY_TARGET: &str = "busbar::route";
/// How many of `forward`'s fields are core's own, first in its callsite ([`forward_fields`]).
pub(crate) const FORWARD_CORE_FIELDS: usize = 2;
/// The name of core's correlation field, on `forward` and on the unit's summary.
const REQUEST_ID_FIELD: &str = "request_id";
/// The kind-level name core gives its member-set field where the plane states no word for core's
/// member-set label (`D_METRIC_LABEL`, slot `MEMBER_SET_LABEL`).
const MEMBER_SET_FIELD: &str = "member_set";
/// The target of the unit's per-request summary.
const SUMMARY_TARGET: &str = "busbar::request";

/// `forward`'s own fields, first in its callsite: the member set the walk resolved, named by the
/// word the plane states for core's member-set label (`member_set_label`, its `D_METRIC_LABEL`
/// word for `MEMBER_SET_LABEL`; core's kind word where it states none), then the request id. A
/// label fact under either name is not copied. Core spells no plane's word for the field.
pub(crate) fn forward_fields(
    member_set_label: Option<&'static str>,
) -> [&'static str; FORWARD_CORE_FIELDS] {
    [
        member_set_label.unwrap_or(MEMBER_SET_FIELD),
        REQUEST_ID_FIELD,
    ]
}
/// The spans core opens itself: never a route's entry span.
pub(crate) const CORE_SPANS: [&str; 2] = ["forward", "forward_once"];
/// The FK_LABEL facts `forward` carries, at most, in describe order (DESIGN-REFINE section 14).
pub(crate) const FORWARD_LABELS_MAX: usize = 28;
/// The fields a callsite core builds at bind carries, at most: tracing's own ceiling for one
/// value set (its macros build at most 32), which `forward`'s two fields and its labels meet.
pub(crate) const SPAN_FIELDS_MAX: usize = 32;

const NEVER: u8 = 0;
const SOMETIMES: u8 = 1;
const ALWAYS: u8 = 2;

/// A span callsite core builds when it binds a plane (`off_path::plane_port`): its name and field
/// names are data the plane stated, so it is made at bind, once per distinct shape, and kept for
/// the process, as tracing requires of every callsite. It caches the subscribers' interest as the
/// `span!` macro's callsites do.
pub(crate) struct Site {
    pub(crate) meta: OnceLock<Metadata<'static>>,
    interest: AtomicU8,
}

impl Site {
    pub(crate) const fn unset() -> Self {
        Self {
            meta: OnceLock::new(),
            interest: AtomicU8::new(SOMETIMES),
        }
    }

    /// The callsite's metadata when a span of it records now: the level test and the interest
    /// test, as tracing's own macros make them. Below the level nothing else is read.
    fn enabled(&'static self) -> Option<&'static Metadata<'static>> {
        let meta = self.meta.get()?;
        if !(*meta.level() <= STATIC_MAX_LEVEL && *meta.level() <= LevelFilter::current()) {
            return None;
        }
        match self.interest.load(Ordering::Relaxed) {
            NEVER => None,
            ALWAYS => Some(meta),
            _ => tracing::dispatcher::get_default(|d| d.enabled(meta)).then_some(meta),
        }
    }
}

impl Callsite for Site {
    fn set_interest(&self, interest: Interest) {
        let cached = if interest.is_never() {
            NEVER
        } else if interest.is_always() {
            ALWAYS
        } else {
            SOMETIMES
        };
        self.interest.store(cached, Ordering::Relaxed);
    }

    fn metadata(&self) -> &Metadata<'_> {
        self.meta
            .get()
            .expect("a bound span callsite's metadata is set before it is registered")
    }
}

/// What one head-field rule (D_HEAD_SPAN) decides on a route it is read on.
pub(crate) enum Pick {
    /// The route's own entry span (D_ROUTE_SPAN), where it states one.
    Own,
    /// This callsite; `None`: the arrival opens no entry span.
    Span(Option<&'static Site>),
}

/// One head-field rule as a route reads it: the field, the first bytes its value must start
/// with (empty: any value) and what it decides.
pub(crate) struct Head {
    pub(crate) field: Box<str>,
    pub(crate) prefix: Box<[u8]>,
    pub(crate) pick: Pick,
}

/// The spans one plane's driver opens, built when it binds (`off_path::plane_port`): its
/// `forward` callsite, with a field per label fact the plane declared, one entry callsite per
/// route that states D_ROUTE_SPAN and, per route, the head-field rules read before it.
pub(crate) struct Spans {
    pub(crate) forward: &'static Site,
    pub(crate) entries: BTreeMap<u32, &'static Site>,
    pub(crate) heads: BTreeMap<u32, Box<[Head]>>,
}

impl Spans {
    /// The kernel's own `forward` span (docs/observability.md, the request path's spans): one per
    /// session the driver dispatches once admitted, beneath the arrival's entry span where there
    /// is one; each attempt's `forward_once` opens beneath it. Its member-set field (the plane's
    /// word, [`forward_fields`]) is recorded once the walk has resolved the member group it walked
    /// ([`record_member_set`]); a session that walked none records none; each
    /// label field is recorded from the plane's request answer ([`record_labels`]). Below the
    /// hot-path level it is disabled: no field is built and nothing is recorded.
    pub(super) fn forward(&self, request_id: u64) -> Span {
        let Some(meta) = self.forward.enabled() else {
            return Span::none();
        };
        let fields = meta.fields();
        let mut values: [Option<&dyn Value>; SPAN_FIELDS_MAX] = [None; SPAN_FIELDS_MAX];
        values[1] = Some(&request_id as &dyn Value);
        Span::new(meta, &fields.value_set_all(&values[..fields.len()]))
    }

    /// The entry span of an arrival on `route` whose head field `name` reads as `field(name)` (its
    /// first value): head fields first, then the route (docs/observability.md). The first
    /// head-field rule read on the route whose field the arrival carries, its value starting with
    /// the rule's prefix, decides: its span, or none, or the route's own; no rule deciding, the
    /// span `route` states. It carries no field (the fields docs/observability.md documents for an
    /// entry span; a route's `{placeholder}` names are the route's, never the span's). A route that
    /// states none, or a span below the hot-path level, opens nothing; below the level no head
    /// field is read.
    pub(super) fn entry<'h>(&self, route: u32, field: impl Fn(&str) -> Option<&'h [u8]>) -> Span {
        let mut site = self.entries.get(&route).copied();
        if let Some(heads) = self.heads.get(&route) {
            let level = crate::observability::HOTPATH_LEVEL;
            if !(level <= STATIC_MAX_LEVEL && level <= LevelFilter::current()) {
                return Span::none();
            }
            let decided = heads.iter().find(|head| {
                field(&head.field).is_some_and(|value| value.starts_with(&head.prefix))
            });
            if let Some(Head {
                pick: Pick::Span(chosen),
                ..
            }) = decided
            {
                site = *chosen;
            }
        }
        let Some(meta) = site.and_then(Site::enabled) else {
            return Span::none();
        };
        Span::new(meta, &meta.fields().value_set_all(&[]))
    }
}

/// Copies the FK_LABEL facts of the plane's request answer onto the session's `forward` span, the
/// current span as the request is asked (`port::drive_session` runs the session inside it), each
/// under its declared name: a label `forward` declares no field for is not recorded, nor one named
/// as a field of core's own. Below the hot-path level, or with no label declared, nothing is read.
pub(super) fn record_labels(keys: &[(u32, u32, Box<str>)], facts: &[(u32, FactVal)]) {
    use busbar_plugin_sdk::plane::FK_LABEL;
    let level = crate::observability::HOTPATH_LEVEL;
    if facts.is_empty()
        || !(level <= STATIC_MAX_LEVEL && level <= LevelFilter::current())
        || !keys.iter().any(|(_, flags, _)| flags & FK_LABEL != 0)
    {
        return;
    }
    let span = Span::current();
    let Some(meta) = forward_meta(&span) else {
        return;
    };
    let core_field = |name: &str| {
        meta.fields()
            .iter()
            .take(FORWARD_CORE_FIELDS)
            .any(|field| field.name() == name)
    };
    for (key, value) in facts {
        let Some((_, _, name)) = keys.iter().find(|(declared, flags, name)| {
            declared == key && flags & FK_LABEL != 0 && !core_field(name)
        }) else {
            continue;
        };
        match value {
            FactVal::U(n) => span.record(&**name, *n),
            FactVal::Text(text) => span.record(&**name, &**text),
        };
    }
}

/// `span`'s metadata when it is a session's `forward` span.
fn forward_meta(span: &Span) -> Option<&'static Metadata<'static>> {
    span.metadata()
        .filter(|meta| meta.name() == "forward" && meta.target() == FORWARD_TARGET)
}

/// Records the member set the walk resolved on the session's `forward` span, under its first
/// field: the word the plane states for core's member-set label ([`forward_fields`]). Core names
/// no field: the callsite built at bind carries the plane's word. Any other span records nothing.
pub(super) fn record_member_set(span: &Span, member_set: &str) {
    let Some(field) = forward_meta(span).and_then(|meta| meta.fields().iter().next()) else {
        return;
    };
    span.record(&field, member_set);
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
pub(crate) struct AttemptNote {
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
pub(crate) type AttemptLog = Arc<Mutex<WalkNotes>>;

#[derive(Default)]
pub(crate) struct WalkNotes {
    attempts: Vec<AttemptNote>,
    pub(super) route_policy: Option<Arc<str>>,
    pub(super) walk_detail: Option<&'static str>,
    /// The unit's credential attribute: [`CREDENTIAL_NONE_UNCHALLENGED`] when a caller-mode member served the
    /// uncredentialed first contact without a challenge (IF §12.12 C1); `None` otherwise.
    pub(super) credential: Option<&'static str>,
}

/// The `credential` summary value of a unit a STYLE_CHALLENGE caller-mode member served anonymously: the caller held
/// no grant, core made the C1 first contact uncredentialed, and the member answered without a challenge.
pub(crate) const CREDENTIAL_NONE_UNCHALLENGED: &str = "none-unchallenged";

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
                .attempts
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

/// Why a unit was refused or failed, as its summary names it: a REFUSED code or a FAILED code
/// (`busbar_plugin_sdk::fail`), the two vocabularies kept apart because their numbers overlap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reason {
    Refused(u32),
    Failed(u32),
}

impl Reason {
    /// The code's ABI name, lowercased without its prefix; `None` for a kind's own code.
    fn word(self) -> Option<&'static str> {
        use busbar_plugin_sdk::fail::{failed as f, refused as r};
        Some(match self {
            Self::Refused(code) => match code {
                r::R_UNSUPPORTED => "unsupported",
                r::R_INVALID => "invalid",
                r::R_NOT_FOUND => "not_found",
                r::R_DENIED => "denied",
                r::R_CONFIG => "config",
                r::R_CONFLICT => "conflict",
                r::R_AUTH_REQUIRED => "auth_required",
                r::R_BAD_CREDENTIAL => "bad_credential",
                r::R_EXPIRED => "expired",
                r::R_RATE_LIMITED => "rate_limited",
                r::R_BUDGET => "budget",
                r::R_NO_ROUTE => "no_route",
                r::R_POLICY => "policy",
                r::R_CONNECT_REQUIRED => "connect_required",
                r::R_REPLAYED => "replayed",
                r::R_NOT_TRUSTED => "not_trusted",
                r::R_VERSION => "version",
                _ => return None,
            },
            Self::Failed(code) => match code {
                f::F_UNAVAILABLE => "unavailable",
                f::F_TIMEOUT => "timeout",
                f::F_PROTOCOL => "protocol",
                f::F_INTERNAL => "internal",
                f::F_LIMIT => "limit",
                f::F_BUSY => "busy",
                f::F_UPSTREAM => "upstream",
                _ => return None,
            },
        })
    }

    /// The ONE-PATH step a core refusal code belongs to; `None` for a code no step owns (a plane's
    /// own refusal, a failure).
    fn step(self) -> Option<&'static str> {
        use busbar_plugin_sdk::fail::refused as r;
        let Self::Refused(code) = self else {
            return None;
        };
        Some(match code {
            r::R_AUTH_REQUIRED | r::R_BAD_CREDENTIAL | r::R_EXPIRED => "authenticate",
            r::R_REPLAYED | r::R_NOT_TRUSTED => "verify",
            r::R_POLICY | r::R_CONNECT_REQUIRED => "approve",
            r::R_RATE_LIMITED | r::R_BUDGET => "admit",
            r::R_NO_ROUTE => "route",
            _ => return None,
        })
    }
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.word(), self) {
            (Some(word), _) => f.write_str(word),
            (None, Self::Refused(code)) => write!(f, "refused_{code}"),
            (None, Self::Failed(code)) => write!(f, "failed_{code}"),
        }
    }
}

/// The facts of a unit core holds as it ends, for its summary ([`UnitSummary::finish`]). A fact
/// the unit does not have is `None` and is omitted from the summary, never invented.
#[derive(Debug, Default)]
pub(super) struct UnitEnd<'a> {
    /// The correlation id the unit's `forward` span carries.
    pub(super) request_id: u64,
    /// The unit's key, where the request opened one.
    pub(super) unit_id: Option<u64>,
    /// The entry the request named (before any budget downgrade).
    pub(super) requested: Option<&'a str>,
    /// The member set it walked (after any budget downgrade).
    pub(super) member_set: Option<&'a str>,
    /// The governance key that admitted it (an id, never a credential).
    pub(super) key_id: Option<&'a str>,
    /// How governance decided: `admitted`, `downgraded`, `not_admitted`, `refused` or `off`.
    pub(super) governance: &'static str,
    /// The member group a budget downgrade moved it to.
    pub(super) downgraded_to: Option<&'a str>,
    /// How the walk ended: `done` (a member served) or `exhausted` (no member was left).
    pub(super) walk: Option<&'static str>,
    /// How the unit ended: `completed`, `refused` or `failed`.
    pub(super) outcome: &'static str,
    /// Why it was refused or failed.
    pub(super) reason: Option<Reason>,
    /// The status the caller was answered with, where no streamed head stated one.
    pub(super) status: Option<u16>,
}

/// ONE UNIT'S PER-REQUEST SUMMARY while it runs (docs/observability.md, "The per-request summary:
/// `busbar::request`"). Made only when the summary is enabled as the unit begins
/// ([`Self::start`]: one level comparison, and `None` below DEBUG, so nothing is allocated, timed
/// or formatted); the unit's walk keeps its attempts in [`Self::log`], a streamed answer's items
/// are watched as they go to the caller ([`Self::watch`]), and the unit's end emits one `request
/// finished` event ([`Self::finish`]). It carries names, codes, statuses and durations only: no
/// body, header, credential or hook message text.
pub(crate) struct UnitSummary {
    /// The plane instance: the operator's configured name.
    plane: Arc<str>,
    /// The unit's start: the summary's one reading at its beginning.
    started: Instant,
    /// The walk's attempts, in order.
    log: AttemptLog,
    /// The status of the first head a streamed answer handed the caller (`0`: none yet).
    status: AtomicU16,
    /// An answer byte went to the caller as the session decided it.
    streamed: AtomicBool,
}

impl UnitSummary {
    /// The summary of a unit of `plane` beginning now, when the summary is enabled; `None` otherwise.
    pub(super) fn start(plane: &Arc<str>) -> Option<Arc<Self>> {
        summary_enabled().then(|| {
            Arc::new(Self {
                plane: Arc::clone(plane),
                started: traced_now(),
                log: AttemptLog::default(),
                status: AtomicU16::new(0),
                streamed: AtomicBool::new(false),
            })
        })
    }

    /// Where the unit's walk notes its attempts.
    pub(super) fn log(&self) -> &AttemptLog {
        &self.log
    }

    /// `inner`, watched: each item the session hands the caller is noted (the first head's status,
    /// whether a body or message went out) before `inner` takes it.
    pub(super) fn watch(self: &Arc<Self>, inner: Arc<dyn ClientSink>) -> Arc<dyn ClientSink> {
        Arc::new(Watched {
            inner,
            summary: Arc::clone(self),
        })
    }

    fn note_streamed(&self, items: &[ToClient]) {
        // Both facts are monotonic. Once observed, body batches and repeated backpressure polls
        // have nothing left to add to the summary.
        if self.streamed.load(Ordering::Relaxed) && self.status.load(Ordering::Relaxed) != 0 {
            return;
        }
        for item in items {
            match item {
                ToClient::Head { status, .. } => {
                    let _ = self.status.compare_exchange(
                        0,
                        *status,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    );
                }
                ToClient::Body(bytes) if !bytes.is_empty() => {
                    self.streamed.store(true, Ordering::Relaxed);
                }
                ToClient::Msg { .. } => self.streamed.store(true, Ordering::Relaxed),
                _ => {}
            }
        }
    }

    /// The unit has ended as `end` states: its one `request finished` event, emitted in the current
    /// span (the unit's `forward`, whose label fields are the plane's own words). One clock reading
    /// ends its latency.
    pub(super) fn finish(&self, end: &UnitEnd<'_>) {
        let latency_us = micros(traced_now().saturating_duration_since(self.started));
        let notes = self.log.lock().unwrap_or_else(PoisonError::into_inner);
        let last = notes.attempts.last();
        let status = match self.status.load(Ordering::Relaxed) {
            0 => end.status,
            streamed => Some(streamed),
        };
        // The member set's field is the word this plane states for core's member-set label.
        let member_set_field = crate::telemetry::MetricWords::of_plane(&self.plane)
            .member_set
            .unwrap_or(MEMBER_SET_FIELD);
        let Some(meta) = summary_site(member_set_field).enabled() else {
            return;
        };
        let message = tracing::field::display("request finished");
        let plane: &str = &self.plane;
        let route_policy = notes.route_policy.as_deref();
        let lane = last.map(|a| &*a.lane);
        let provider = last.map(|a| &*a.provider);
        let attempts = notes.attempts.len();
        let tried = tracing::field::display(Tried(&notes.attempts));
        let step = end.reason.and_then(Reason::step);
        let reason = end.reason.map(tracing::field::display);
        let streamed = self.streamed.load(Ordering::Relaxed);
        let cut = last.is_some_and(|a| a.outcome == "cut");
        let latency_ms = latency_us / 1000;
        fn v(value: &dyn Value) -> Option<&dyn Value> {
            Some(value)
        }
        // In `SUMMARY_HEAD`, member set, `SUMMARY_TAIL` order.
        let values: [Option<&dyn Value>; SUMMARY_FIELDS] = [
            v(&message),
            v(&end.request_id),
            v(&end.unit_id),
            v(&plane),
            v(&end.requested),
            v(&end.member_set),
            v(&end.key_id),
            v(&end.governance),
            v(&end.downgraded_to),
            v(&route_policy),
            v(&lane),
            v(&provider),
            v(&attempts),
            v(&tried),
            v(&end.walk),
            v(&notes.walk_detail),
            v(&notes.credential),
            v(&end.outcome),
            v(&step),
            v(&reason),
            v(&status),
            v(&streamed),
            v(&cut),
            v(&latency_ms),
            v(&latency_us),
        ];
        tracing::Event::dispatch(meta, &meta.fields().value_set_all(&values));
    }
}

/// The summary's fields before the member set's, in order.
const SUMMARY_HEAD: [&str; 5] = ["message", REQUEST_ID_FIELD, "unit_id", "plane", "requested"];
/// The summary's fields after the member set's, in order.
const SUMMARY_TAIL: [&str; 19] = [
    "key_id",
    "governance",
    "downgraded_to",
    "route_policy",
    "lane",
    "provider",
    "attempts",
    "tried",
    "walk",
    "walk_detail",
    "credential",
    "outcome",
    "step",
    "reason",
    "status",
    "streamed",
    "cut",
    "latency_ms",
    "latency_us",
];
/// Every field of the summary: its head, the member set's, its tail.
const SUMMARY_FIELDS: usize = SUMMARY_HEAD.len() + 1 + SUMMARY_TAIL.len();

/// The summary event callsites built so far, one per member-set field name.
static SUMMARY_SITES: Mutex<Vec<&'static Site>> = Mutex::new(Vec::new());

/// The `request finished` event callsite whose member-set field is named `member_set`: the word
/// the unit's plane states for core's member-set label, so the field reads as the plane names it.
/// Built the first time a plane's word is seen and kept for the process, as tracing requires of
/// every callsite; a DEBUG event of [`SUMMARY_TARGET`], as the `debug!` macro would make it.
fn summary_site(member_set: &'static str) -> &'static Site {
    use tracing::callsite::Identifier;
    use tracing::field::FieldSet;
    use tracing::metadata::Kind;
    let mut sites = SUMMARY_SITES.lock().unwrap_or_else(PoisonError::into_inner);
    let same = |site: &&'static Site| {
        site.meta
            .get()
            .and_then(|meta| meta.fields().iter().nth(SUMMARY_HEAD.len()))
            .is_some_and(|field| field.name() == member_set)
    };
    if let Some(site) = sites.iter().copied().find(same) {
        return site;
    }
    let mut names: Vec<&'static str> = Vec::with_capacity(SUMMARY_FIELDS);
    names.extend(SUMMARY_HEAD);
    names.push(member_set);
    names.extend(SUMMARY_TAIL);
    let names: &'static [&'static str] = names.leak();
    let site: &'static Site = Box::leak(Box::new(Site::unset()));
    let meta = Metadata::new(
        concat!("event ", file!(), ":", line!()),
        SUMMARY_TARGET,
        tracing::Level::DEBUG,
        Some(file!()),
        Some(line!()),
        Some(module_path!()),
        FieldSet::new(names, Identifier(site)),
        Kind::EVENT,
    );
    if site.meta.set(meta).is_ok() {
        tracing::callsite::register(site);
    }
    sites.push(site);
    site
}

/// A caller's sink, watched for its unit's summary ([`UnitSummary::watch`]).
struct Watched {
    inner: Arc<dyn ClientSink>,
    summary: Arc<UnitSummary>,
}

impl ClientSink for Watched {
    // The end core decided (CLOSE-REASON): a held session reads its reason here, as it reads the cut.
    fn ending(
        &self,
    ) -> Option<tokio::sync::watch::Receiver<Option<super::port_session::SessionEnding>>> {
        self.inner.ending()
    }

    fn poll_items(&self, cx: &mut Context<'_>, items: &mut Vec<ToClient>) -> Poll<bool> {
        self.summary.note_streamed(items);
        self.inner.poll_items(cx, items)
    }

    fn messages(&self) -> Option<&super::port_duplex::ClientMessages> {
        self.inner.messages()
    }

    fn routed(&self, member: Option<&str>) {
        self.inner.routed(member);
    }

    fn cut(&self) -> Option<tokio_util::sync::CancellationToken> {
        self.inner.cut()
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/request_summary_tests.rs"]
mod request_summary_tests;
