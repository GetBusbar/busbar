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
use foldhash::{HashMap, HashMapExt as _};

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

/// How often one (host, reason) pair writes a line and a record.
const EVERY: Duration = Duration::from_secs(60);
/// The most (host, reason) pairs the limiter remembers; past it the oldest are forgotten.
const REMEMBERED: usize = 4096;

/// One remembered (host, reason): when its last line and record were written, and how many
/// repeats the limiter has held since.
struct Held {
    at: Instant,
    suppressed: u64,
}

static LAST: Mutex<Option<HashMap<(String, String), Held>>> = Mutex::new(None);

/// Whether the limiter lets a line for `(host, why)` through now: judged by the op's one clock
/// reading, `now` (the op's memo: the clock is read here only if the op has not read it yet).
/// Only the limiter's own tests ask it bare; every writer takes its count ([`admit`]).
#[cfg(test)]
pub(crate) fn due(host: &str, why: &str, now: &mut Option<Instant>) -> bool {
    admit(host, why, now).is_some()
}

/// THE LIMITER, COUNTING: `Some(n)` when a line and a record for `(host, why)` are due now, `n` the
/// repeats it held for that key since the previous one; `None` when this one is held (and counted).
/// Keys forgotten to stay within [`REMEMBERED`] while still holding a count are reported in one
/// summary record per action as they go (BUSBAR-5047 and BUSBAR-5051 alike), so no held repeat is
/// lost silently.
#[cold]
fn admit(host: &str, why: &str, now: &mut Option<Instant>) -> Option<u64> {
    let now = crate::clock::memo(now);
    // The held repeats of forgotten keys: (TLS verification failures, refused dials).
    let mut forgotten: (u64, u64) = (0, 0);
    let suppressed = {
        let mut last = LAST
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let map = last.get_or_insert_with(HashMap::new);
        let key = (host.to_owned(), why.to_owned());
        if let Some(held) = map.get_mut(&key) {
            if now.duration_since(held.at) < EVERY {
                held.suppressed = held.suppressed.saturating_add(1);
                return None;
            }
        }
        // The key's own count is taken first, so forgetting below never loses it.
        let own = map.remove(&key).map_or(0, |held| held.suppressed);
        if map.len() >= REMEMBERED {
            let mut tally = |(_, reason): &(String, String), held: &Held| {
                if reason == TLS {
                    forgotten.0 = forgotten.0.saturating_add(held.suppressed);
                } else {
                    forgotten.1 = forgotten.1.saturating_add(held.suppressed);
                }
            };
            map.retain(|key, held| {
                let kept = now.duration_since(held.at) < EVERY;
                if !kept {
                    tally(key, held);
                }
                kept
            });
            if map.len() >= REMEMBERED {
                for (key, held) in map.iter() {
                    tally(key, held);
                }
                map.clear();
            }
        }
        map.insert(
            key,
            Held {
                at: now,
                suppressed: 0,
            },
        );
        own
    };
    if forgotten.0 > 0 {
        busbar_kernel::audit_ring::AUDIT.record_by(
            AUDIT_TLS_FAILED,
            &format!(
                "dest:*:trigger=-:matched=-:anchors=-:suppressed={}",
                forgotten.0
            ),
            busbar_kernel::audit_ring::OUTCOME_REJECTED,
            "system",
        );
    }
    if forgotten.1 > 0 {
        busbar_kernel::audit_ring::AUDIT.record_by(
            AUDIT_DIAL_REFUSED,
            &format!("dest:*:-:suppressed={}", forgotten.1),
            busbar_kernel::audit_ring::OUTCOME_REJECTED,
            "system",
        );
    }
    Some(suppressed)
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
    let Some(suppressed) = admit(host, why, now) else {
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
    let Some(suppressed) = admit(host, TLS, now) else {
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
