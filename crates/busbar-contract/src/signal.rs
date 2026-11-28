// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The "decision observability" signal CATALOG: a single, append-only

use serde::{Deserialize, Serialize};
use std::borrow::Cow;

/// One entry per observable busbar can produce about a request, organized by the PHASE it is
/// available at (the doc-comment groups below — Request / Candidate / Routing / Response — mirror
/// the decision-observability phase vocabulary; the underlying wire `HookStage` enum keeps its
/// existing `Request|Route|Attempt|Completion` variant names unchanged, see
/// `crate::hooks`/`busbar::config::HookStage`'s own doc comment).
///
/// 1.6.0 renamed the 1.5.5 bits that carried a plugin word (the member and usage-output signals), retired the turn
/// count and system chars (accepted and dropped at load), and removed the declared-definition count (a plane states a
/// count of its own declared definitions as its own projection field); every later bit moved down by one. The
/// 1.5.5 to 1.6.0 table is `docs/migration-1.6.md`.
///
/// Append-only: adding a variant is a strictly additive change to every consumer — an old wire
/// payload that never named the new entry is unaffected, and a hook binary that doesn't reference
/// it needs no recompile. `#[non_exhaustive]` so no downstream `match` can be exhaustive over this
/// type (a new variant can never be a downstream compile break).
///
/// Each variant is a pure enumeration KEY, not a payload: its wire name comes from [`Signal::name`]
/// (a fixed data table, `signal_names.txt`, never a `Display`/`Debug` derive, so the wire name is
/// stable independent of Rust enum internals/renames) and its VALUE is produced by a phase-specific compute function
/// that lives in busbar core (`busbar::proxy::signals`) — never here, since a compute fn reads
/// engine-internal state (`&dyn Store`, the pristine ingress body) this crate does not have.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Signal {
    /// The member the caller asked for (the projection key PJ_MEMBER); listed so an outcome/log
    /// consumer can declare it by name.
    RequestedMember,
    /// The request's screenable text chars, a size (the projection key PJ_TOTAL_CHARS); listed so a
    /// consumer that gets the request projection some other way can ask for it by name.
    RequestTotalChars,
    /// Retired (F35): 1.5.5's conversation turn count. No kind vocabulary; a plane that has one states it as
    /// its own projection field. The name and bit stay (append-only) so an old config still loads.
    RequestMessageCount,
    /// Retired (F35): 1.5.5's system text chars, as [`Signal::RequestMessageCount`].
    RequestSystemChars,

    /// The circuit breaker's current FSM state for this candidate lane in this member set
    /// (`closed`/`open`/`half_open`) — a PURE projection of an already-maintained atomic (no new
    /// tracking; see `busbar::store::LaneRuntime::breaker_state_snapshot_in`). O(1), always
    /// computable when declared.
    CandidateBreakerState,
    /// This candidate lane's recent error rate (errors / total outcomes) over the breaker's
    /// existing sliding outcome window — the SAME window the breaker trip decision already
    /// consults (`busbar::store::in_memory::breaker::OutcomeWindow`), so this is a projection of
    /// already-tracked state, not new collection. `None`-shaped (absent from the wire) when the
    /// lane has served no outcomes in the window yet.
    CandidateErrorRate,
    /// p95 end-to-end latency (time to response headers, whole milliseconds rounded up) for this
    /// candidate lane: nearest-rank p95 over a bounded reservoir of the lane's recent samples, held
    /// by the plane's lane table for the config generation. Collection is gated like the projection:
    /// the reservoir is allocated and written only while some consumer declares this signal, so a
    /// deployment that never asks pays nothing per request. Absent from the wire until the lane has
    /// served a request since the signal was declared (never a fabricated `0`). Unlike the EWMA the
    /// `fastest` policy reads, a p95 surfaces the slow tail.
    CandidateLatencyP95Ms,

    /// The resolved policy's stable name (`policy.name()` — already a `&'static str` in hand at
    /// decision time; free to project). Reserved for the request-log/decision-observability
    /// consumer, which is not wired yet.
    RoutingPolicy,

    /// Retired output-token signal. Its slot remains reserved for compatibility.
    ResponseUnitsOut,
    /// The plane's routing-cost recipe and this candidate's prices. Repeated scalar entries
    /// form the typed stream described by [`route_cost`], over the existing signal array.
    CandidateRouteCost,
    /// True only when the owning plane attests that the content document it lends carries the
    /// whole request content and the host lends that document. Unknown is false or absent.
    RequestTextComplete,
}

/// The wire/config names, one row per [`Signal::ALL`] entry in the same order. Data, not code:
/// the rows are the 1.6.0 hook signal names, each 1.5.5 name (`busbar-plugin-sdk` fixture
/// `abi-1.5.5.tsv`, `signal` rows) mapped by `abi-1.5.5-to-1.6.0.tsv`, plus later appends; a row
/// is never reordered or respelled.
static NAMES: std::sync::LazyLock<Vec<&'static str>> = std::sync::LazyLock::new(|| {
    include_str!("signal_names.txt")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
});

impl Signal {
    /// Every catalog entry, in wire-id order. New entries append; existing positions are stable.
    pub const ALL: &'static [Signal] = &[
        Signal::RequestedMember,
        Signal::RequestTotalChars,
        Signal::RequestMessageCount,
        Signal::RequestSystemChars,
        Signal::CandidateBreakerState,
        Signal::CandidateErrorRate,
        Signal::CandidateLatencyP95Ms,
        Signal::RoutingPolicy,
        Signal::ResponseUnitsOut,
        Signal::CandidateRouteCost,
        Signal::RequestTextComplete,
    ];

    /// The stable wire/config key for this signal: snake_case, the row of the name table
    /// (`NAMES`, data in `signal_names.txt`) at this signal's [`Signal::bit`]. The table, not the
    /// Rust variant name, is the wire spelling, so a variant rename never moves the wire.
    pub fn name(self) -> &'static str {
        NAMES
            .get(self.bit() as usize)
            .copied()
            .expect("signal_names.txt must name every Signal::ALL entry")
    }

    /// The signal whose wire/config key is `name` ([`Signal::name`]), or `None` for no signal.
    pub fn from_name(name: &str) -> Option<Signal> {
        Self::ALL
            .iter()
            .copied()
            .find(|signal| signal.name() == name)
    }

    /// A dense, stable bit position for this signal — the `RequestedSignals` bitmask's index.
    pub fn bit(self) -> u32 {
        Self::ALL
            .iter()
            .position(|s| *s == self)
            .expect("Signal::ALL must list every variant") as u32
    }

    /// Whether hook 2.0 retired this signal: the kernel sends it to no hook, whatever a hook's
    /// `signals:` asks for. The entry keeps its name and its bit (the catalog is append-only), so
    /// an old config that names it still parses; config load then drops it ([`configured`]).
    ///
    /// `request_message_count` and `request_system_chars` (a conversation request's shape, which a plane
    /// states as its own projection fields, F35) and `response_units_out` (a plane's usage, not
    /// core vocabulary). `candidate_error_rate`
    /// is core's own breaker fact about a member, names no plane, and is a live signal (owner
    /// decision UD-07).
    pub fn retired(self) -> bool {
        matches!(
            self,
            Signal::RequestMessageCount | Signal::RequestSystemChars | Signal::ResponseUnitsOut
        )
    }
}

impl Serialize for Signal {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for Signal {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ByName;
        impl serde::de::Visitor<'_> for ByName {
            type Value = Signal;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("variant identifier")
            }
            fn visit_str<E: serde::de::Error>(self, name: &str) -> Result<Signal, E> {
                Signal::from_name(name).ok_or_else(|| E::unknown_variant(name, NAMES.as_slice()))
            }
            fn visit_u64<E: serde::de::Error>(self, index: u64) -> Result<Signal, E> {
                usize::try_from(index)
                    .ok()
                    .and_then(|i| Signal::ALL.get(i).copied())
                    .ok_or_else(|| {
                        E::invalid_value(
                            serde::de::Unexpected::Unsigned(index),
                            &format!("variant index 0 <= i < {}", Signal::ALL.len()).as_str(),
                        )
                    })
            }
        }
        deserializer.deserialize_identifier(ByName)
    }
}

/// A hook's `signals:` as config load keeps it: `stated` less the retired signal(s)
/// ([`Signal::retired`]), in the stated order. `dropped` is told each retired signal that was
/// stated, once per statement.
pub fn keep_live(stated: Vec<Signal>, mut dropped: impl FnMut(Signal)) -> Vec<Signal> {
    if !stated.iter().any(|signal| signal.retired()) {
        return stated;
    }
    stated
        .into_iter()
        .filter(|signal| {
            if signal.retired() {
                dropped(*signal);
            }
            !signal.retired()
        })
        .collect()
}

/// The line config load logs for a retired signal a hook's `signals:` still names.
pub fn retired_warning(signal: Signal) -> String {
    format!(
        "hook setting `signals`: `{}` is retired (hook 2.0 sends it to no hook) and was dropped at load; remove it from the hook's `signals:`",
        signal.name()
    )
}

/// `#[serde(deserialize_with)]` for a hook's `signals:` in a config document. A name that is no
/// signal is refused, as before. A retired signal ([`Signal::retired`]) is accepted, DROPPED,
/// and a warning naming the setting and the signal is logged ([`retired_warning`]): an old
/// config is migrated, never refused, and a setting is never kept that silently does nothing.
///
/// # Errors
/// The document's `signals` is not a list of signal names.
pub fn configured<'de, D>(deserializer: D) -> Result<Vec<Signal>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let stated = Vec::<Signal>::deserialize(deserializer)?;
    Ok(keep_live(stated, |signal| {
        tracing::warn!(
            setting = "signals",
            signal = signal.name(),
            "{}",
            retired_warning(signal)
        );
    }))
}

/// The typed, plane-neutral routing-cost signal carried by a candidate.
pub mod route_cost;

/// A compact, closed scalar wire value — deliberately NOT `serde_json::Value`: a `Value` admits
/// nested objects/arrays, which would let a compute fn accidentally emit an unbounded structure
/// onto the hot decide/tap path. Every variant here is O(1) to construct. `Str` is a `Cow<'static,
/// str>` so the common case (a fixed label like a breaker-state name) allocates nothing.
#[derive(Debug, Clone, PartialEq)]
pub enum SignalValue {
    /// An unsigned integer (counts, sizes, millisecond durations).
    U64(u64),
    /// A signed integer.
    I64(i64),
    /// A real number (rates, ratios).
    F64(f64),
    /// A label. `Cow<'static, str>` so a fixed label allocates nothing.
    Str(Cow<'static, str>),
    /// A flag.
    Bool(bool),
}

impl Serialize for SignalValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            SignalValue::U64(v) => serializer.serialize_u64(*v),
            SignalValue::I64(v) => serializer.serialize_i64(*v),
            SignalValue::F64(v) => serializer.serialize_f64(*v),
            SignalValue::Str(v) => serializer.serialize_str(v),
            SignalValue::Bool(v) => serializer.serialize_bool(*v),
        }
    }
}

/// The inline-capacity-4 backing store: the common case (0-4 signals declared for a given
type SignalBagInner = smallvec::SmallVec<[(Signal, SignalValue); 4]>;

/// The signal bag a projection (`RoutingRequest`, `Candidate`, and the response stage tap's
/// request projection) carries. `#[serde(flatten)]`-compatible: [`SignalBag`]
/// implements [`Serialize`] as a MAP keyed by [`Signal::name`], so on the wire its entries render
/// as flat top-level keys alongside the projection's own fields (`{"candidate_breaker_state": ...}` sits next
/// to `request_id`, not nested under a `signals` key) — and an EMPTY bag serializes as zero
/// additional keys, i.e. `#[serde(flatten)]` on an empty bag is byte-identical to the field not
/// existing at all. Default (no signals declared anywhere) never allocates: `SmallVec::new()` is a
/// stack-only empty state.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SignalBag(SignalBagInner);

impl SignalBag {
    /// An empty bag — the zero-cost default every projection starts from.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the bag carries no entries — the default, nothing-declared state.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// How many signals have been pushed.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Append a requested signal value. Repeated signals retain push order.
    pub fn push(&mut self, signal: Signal, value: SignalValue) {
        self.0.push((signal, value));
    }

    /// Read the first value pushed for a signal.
    pub fn get(&self, signal: Signal) -> Option<&SignalValue> {
        self.0.iter().find(|(s, _)| *s == signal).map(|(_, v)| v)
    }

    /// The pushed `(signal, value)` pairs in push order — what the [`Serialize`] impl walks.
    pub fn iter(&self) -> impl Iterator<Item = &(Signal, SignalValue)> {
        self.0.iter()
    }

    /// Whether the bag has spilled its inline `SmallVec` capacity onto the heap. Test/proof aid
    pub fn spilled(&self) -> bool {
        self.0.spilled()
    }
}

/// A repeated signal's values, written in push order directly into the output sequence.
struct RepeatedSignal<'a> {
    signal: Signal,
    count: usize,
    bag: &'a SignalBag,
}

impl Serialize for RepeatedSignal<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.count))?;
        for (signal, value) in self.bag.iter() {
            if *signal == self.signal {
                seq.serialize_element(value)?;
            }
        }
        seq.end()
    }
}

impl Serialize for SignalBag {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeMap;
        // A signal pushed more than once (the routing-cost recipe) is one key whose value is the
        // array of its values in push order, so a last-wins JSON reader loses nothing.
        let mut counts = [0usize; Signal::ALL.len()];
        let mut distinct = 0;
        for (signal, _) in &self.0 {
            let count = &mut counts[signal.bit() as usize];
            distinct += usize::from(*count == 0);
            *count += 1;
        }
        let mut map = serializer.serialize_map(Some(distinct))?;
        for (signal, value) in &self.0 {
            let count = std::mem::take(&mut counts[signal.bit() as usize]);
            if count == 0 {
                continue;
            }
            if count > 1 {
                map.serialize_entry(
                    signal.name(),
                    &RepeatedSignal {
                        signal: *signal,
                        count,
                        bag: self,
                    },
                )?;
            } else {
                map.serialize_entry(signal.name(), value)?;
            }
        }
        map.end()
    }
}

#[cfg(test)]
#[path = "tests/signal_tests.rs"]
mod tests;
