// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE EGRESS MODULES' COLD TEXT: a failed or capped
//! name lookup's sentence, a proxy's refusal of a CONNECT, a crossing refused for want of the host
//! clock, and the rate-limited BUSBAR-5051 / BUSBAR-5047 lines and audit records of a refused dial
//! or a TLS verification failure (`egress_audit`). Each is built only when a dial is refused or
//! fails, out of line.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use busbar_kernel::diagnostics as diag;
use foldhash::HashMap;

/// A failed system lookup, answered with its sentence.
#[cold]
pub(crate) fn lookup_failed(e: &std::io::Error) -> String {
    e.to_string()
}

/// A lookup refused at the in-flight cap `cap`, answered with its sentence.
#[cold]
pub(crate) fn lookups_in_flight(cap: usize) -> String {
    format!("name lookup: {cap} lookups already in flight")
}

/// The proxy refused the tunnel to `addr`; the refusal quotes its status `line`.
#[cold]
pub(crate) fn proxy_refused_connect(addr: &str, line: &[u8]) -> String {
    format!(
        "proxy refused CONNECT {addr}: {}",
        String::from_utf8_lossy(line)
    )
}

/// The audit action of a refused dial.
const AUDIT_DIAL_REFUSED: &str = "egress.dial_refused";
/// The audit action of an outbound TLS verification failure.
const AUDIT_TLS_FAILED: &str = "egress.tls_verification_failed";
/// The limiter's reason word for a TLS verification failure (one key per host).
const TLS: &str = "tls";

/// How often one key writes a line and a record.
const EVERY: Duration = Duration::from_secs(60);
/// The most keys the limiter remembers.
pub(crate) const REMEMBERED: usize = 4096;

/// Which record a limiter key writes: BUSBAR-5047's or BUSBAR-5051's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Action {
    /// A refused upstream handshake (`egress.tls_verification_failed`).
    Tls,
    /// A refused dial (`egress.dial_refused`).
    Dial,
}

impl Action {
    const fn at(self) -> usize {
        match self {
            Self::Tls => 0,
            Self::Dial => 1,
        }
    }
}

/// What the limiter held that no row of its own key states, per action: the repeats of the keys it
/// forgot, and the rows its budget refused. Written as one `dest:*` summary record per action
/// ([`summarize`]), so no held repeat is lost silently.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Tally {
    suppressed: [u64; 2],
    over_budget: [u64; 2],
}

impl Tally {
    fn add_suppressed(&mut self, action: Action, n: u64) {
        let at = &mut self.suppressed[action.at()];
        *at = at.saturating_add(n);
    }

    /// The held repeats of `action`'s forgotten keys this tally reports.
    #[must_use]
    pub(crate) fn suppressed(&self, action: Action) -> u64 {
        self.suppressed[action.at()]
    }

    /// The rows of `action` the budget refused, this tally reports.
    #[must_use]
    pub(crate) fn over_budget(&self, action: Action) -> u64 {
        self.over_budget[action.at()]
    }
}

/// One remembered key: when its last line and record were written, and how many repeats the
/// limiter has held since.
struct Held {
    at: Instant,
    suppressed: u64,
}

/// THE COUNTING LIMITER of the BUSBAR-5047 and BUSBAR-5051 lines and records, one value: its keys
/// are `(host, action, reason)`. The process holds one ([`admit`]); a test holds its own.
#[derive(Default)]
pub(crate) struct Limiter {
    keys: HashMap<(String, Action, String), Held>,
}

impl Limiter {
    /// One refusal of `(host, action, why)` at `now`: `Some(n)` when its line and record are due, `n`
    /// the repeats held for that key since the previous one; `None` when this one is held (and
    /// counted). The tally is what must be summarized now: the counts of keys forgotten to stay
    /// within [`REMEMBERED`].
    pub(crate) fn admit(
        &mut self,
        host: &str,
        action: Action,
        why: &str,
        now: Instant,
    ) -> (Option<u64>, Tally) {
        let mut forgotten = Tally::default();
        let key = (host.to_owned(), action, why.to_owned());
        if let Some(held) = self.keys.get_mut(&key) {
            if now.saturating_duration_since(held.at) < EVERY {
                held.suppressed = held.suppressed.saturating_add(1);
                return (None, forgotten);
            }
        }
        // The key's own count is taken first, so forgetting below never loses it.
        let own = self.keys.remove(&key).map_or(0, |held| held.suppressed);
        if self.keys.len() >= REMEMBERED {
            self.keys.retain(|(_, action, _), held| {
                let kept = now.saturating_duration_since(held.at) < EVERY;
                if !kept {
                    forgotten.add_suppressed(*action, held.suppressed);
                }
                kept
            });
            if self.keys.len() >= REMEMBERED {
                for ((_, action, _), held) in self.keys.drain() {
                    forgotten.add_suppressed(action, held.suppressed);
                }
            }
        }
        self.keys.insert(
            key,
            Held {
                at: now,
                suppressed: 0,
            },
        );
        (Some(own), forgotten)
    }

    /// The limiter's pass at `now` off any refusal (the root's timer, `shutdown` = the orderly
    /// shutdown's last one): what it hands back is summarized at once. Nothing surfaces here yet.
    pub(crate) fn flush(&mut self, now: Instant, shutdown: bool) -> Tally {
        let _ = (now, shutdown);
        Tally::default()
    }
}

static LIMITER: Mutex<Option<Limiter>> = Mutex::new(None);

/// Whether the limiter lets a line for the refused dial `(host, why)` through now: judged by the
/// op's one clock reading, `now` (the op's memo: the clock is read here only if the op has not read
/// it yet). Only the limiter's own tests ask it bare; every writer takes its count ([`admit`]).
#[cfg(test)]
pub(crate) fn due(host: &str, why: &str, now: &mut Option<Instant>) -> bool {
    admit(host, Action::Dial, why, now).is_some()
}

/// THE PROCESS'S LIMITER, COUNTING ([`Limiter::admit`]), by the op's clock memo `now`; what it
/// forgot is summarized here.
#[cold]
fn admit(host: &str, action: Action, why: &str, now: &mut Option<Instant>) -> Option<u64> {
    let now = crate::clock::memo(now);
    let (due, tally) = LIMITER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get_or_insert_with(Limiter::default)
        .admit(host, action, why, now);
    summarize(tally);
    due
}

/// THE LIMITER'S PASS off any refusal ([`Limiter::flush`]): the root's timer tick, and the orderly
/// shutdown (`shutdown`) before its last audit drain. What it hands back is summarized.
#[cold]
pub(crate) fn flush_held(now: &mut Option<Instant>, shutdown: bool) {
    let now = crate::clock::memo(now);
    let tally = LIMITER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get_or_insert_with(Limiter::default)
        .flush(now, shutdown);
    summarize(tally);
}

/// One `dest:*` summary record per action that `tally` holds a count for: the held repeats of the
/// keys the limiter forgot (`suppressed=<n>`) and the rows its budget refused (`over_budget=<n>`).
#[cold]
fn summarize(tally: Tally) {
    let (held, over) = (
        tally.suppressed(Action::Tls),
        tally.over_budget(Action::Tls),
    );
    if held > 0 || over > 0 {
        busbar_kernel::audit_ring::AUDIT.record_by(
            AUDIT_TLS_FAILED,
            &format!("dest:*:trigger=-:matched=-:anchors=-:suppressed={held}:over_budget={over}"),
            busbar_kernel::audit_ring::OUTCOME_REJECTED,
            "system",
        );
    }
    let (held, over) = (
        tally.suppressed(Action::Dial),
        tally.over_budget(Action::Dial),
    );
    if held > 0 || over > 0 {
        busbar_kernel::audit_ring::AUDIT.record_by(
            AUDIT_DIAL_REFUSED,
            &format!("dest:*:-:suppressed={held}:over_budget={over}"),
            busbar_kernel::audit_ring::OUTCOME_REJECTED,
            "system",
        );
    }
}

/// A REFUSED DIAL of `host` (as a record may name it): one BUSBAR-5051 line and one audit record,
/// rate-limited per host and reason by the op's clock memo `now` through the same counting limiter
/// as BUSBAR-5047: the record (`dest:<host>:<reason>:suppressed=<n>`) and the line state the repeats
/// held since the previous one.
#[cold]
pub(crate) fn dial_refused(
    host: &str,
    class: Option<u32>,
    why: &str,
    owner: Option<(u64, u32)>,
    now: &mut Option<Instant>,
) {
    let Some(suppressed) = admit(host, Action::Dial, why, now) else {
        return;
    };
    let owner_text =
        owner.map_or_else(|| "-".to_owned(), |(i, n)| format!("instance {i} need {n}"));
    tracing::warn!(
        diag = %diag::EGRESS_DIAL_REFUSED.banner(),
        host = %host,
        reason = why,
        class = class.map_or(-1, i64::from),
        owner = %owner_text,
        suppressed = suppressed,
        "outbound dial to {host} refused: {why}"
    );
    busbar_kernel::audit_ring::AUDIT.record_by(
        AUDIT_DIAL_REFUSED,
        &format!("dest:{host}:{why}:suppressed={suppressed}"),
        busbar_kernel::audit_ring::OUTCOME_REJECTED,
        "system",
    );
}

/// A REFUSED UPSTREAM HANDSHAKE of `host` (as a record may name it), judged by `store`: one
/// BUSBAR-5047 line and the ONE durable `egress.tls_verification_failed` record, naming `trigger`,
/// the matched `advanced.tls.destinations` entries, the operator anchors in force and the repeats
/// the limiter held since the previous record for `host`, rate-limited by the op's clock memo `now`.
/// The handshake's words `why` go on the line only, bounded (`busbar_kernel::diagnostics::bounded_words`).
#[cold]
pub(crate) fn tls_failed(
    host: &str,
    trigger: &'static str,
    why: &str,
    store: Option<&crate::tls::store::TrustStore>,
    now: &mut Option<Instant>,
) {
    let Some(suppressed) = admit(host, Action::Tls, TLS, now) else {
        return;
    };
    let (matched, anchors) = store
        .map(|s| (s.matched(host), s.fingerprints_for(host)))
        .unwrap_or_default();
    let matched = if matched.is_empty() {
        "-".to_owned()
    } else {
        matched.join(",")
    };
    let anchors = if anchors.is_empty() {
        "roots".to_owned()
    } else {
        anchors.join(",")
    };
    let why = busbar_kernel::diagnostics::bounded_words(why);
    busbar_kernel::diag_warn!(
        diag::EGRESS_TLS_VERIFICATION_FAILED,
        host = %host,
        trigger = %trigger,
        matched = %matched,
        anchors = %anchors,
        suppressed = suppressed,
        reason = %why,
        "outbound TLS to {host} failed verification ({trigger}): {why}"
    );
    busbar_kernel::audit_ring::AUDIT.record_by(
        AUDIT_TLS_FAILED,
        &format!(
            "dest:{host}:trigger={trigger}:matched={matched}:anchors={anchors}:suppressed={suppressed}"
        ),
        busbar_kernel::audit_ring::OUTCOME_REJECTED,
        "system",
    );
}
