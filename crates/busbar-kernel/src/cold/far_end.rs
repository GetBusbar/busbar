// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! The `plane_driver::far_end` section: refusal text the egress far end spells only when it refuses.

/// The audit resource of an upstream dial no `insecure_transport` acceptance covers
/// (`dest:<host>:<instance>`, as the connector writes for a Need), spelled only on that refusal.
#[cold]
pub(crate) fn insecure_dial_resource(destination: &str, member_set: &str) -> String {
    format!("dest:{destination}:{member_set}")
}

/// The audit action of a passthrough attempt refused at use (SEC-01, LOCK 1 or LOCK 2).
pub(crate) const PASSTHROUGH_REFUSED: &str = "egress.passthrough_refused";

/// How long one route's refusal holds its line and audit row: one of each per route per window.
const PASSTHROUGH_REFUSAL_WINDOW_NS: u64 = 60 * 1_000_000_000;
/// The most routes the window remembers; past it the expired are forgotten, then all.
const PASSTHROUGH_REFUSALS_REMEMBERED: usize = 4096;

/// SEC-01: a passthrough attempt the far end refused before anything was dialled, by `lock`
/// (`plane`: the plane does not admit passthrough; `credential`: the credential is not marked
/// foreign to Busbar), on the route of `member_set` served by `provider`, at the host clock's
/// monotonic `now_ns`. Counted every time; said at WARN and audited once per route per window, so a
/// caller retrying a refused route floods neither the log nor the audit chain.
#[cold]
pub(crate) fn passthrough_refused(
    lock: &'static str,
    member_set: &str,
    provider: &str,
    now_ns: u64,
) {
    metrics::counter!(crate::snapshot::PASSTHROUGH_REFUSED_TOTAL, "lock" => lock).increment(1);
    if !passthrough_refusal_due(lock, member_set, provider, now_ns) {
        return;
    }
    tracing::warn!(
        action = PASSTHROUGH_REFUSED,
        lock,
        member_set,
        provider,
        "a passthrough attempt was refused: the caller's credential is relayed only on a plane \
         admitted for passthrough, and only when it is marked foreign to Busbar (said once per \
         route per minute; busbar_passthrough_refused_total counts every refusal)"
    );
    crate::audit_ring::AUDIT.record_by(
        PASSTHROUGH_REFUSED,
        &format!("passthrough:{lock}:{member_set}:{provider}"),
        crate::audit_ring::OUTCOME_REJECTED,
        "system",
    );
}

/// Whether the route `(lock, member_set, provider)` is due its line and audit row at `now_ns`: its
/// first refusal, or its first since its window ([`PASSTHROUGH_REFUSAL_WINDOW_NS`]) ran out.
#[cold]
pub(crate) fn passthrough_refusal_due(
    lock: &'static str,
    member_set: &str,
    provider: &str,
    now_ns: u64,
) -> bool {
    type Seen = foldhash::HashMap<(&'static str, String, String), u64>;
    static LAST: std::sync::Mutex<Option<Seen>> = std::sync::Mutex::new(None);
    let mut last = LAST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let seen = last.get_or_insert_with(Seen::default);
    let held = |at: &u64| now_ns.saturating_sub(*at) < PASSTHROUGH_REFUSAL_WINDOW_NS;
    let key = (lock, member_set.to_owned(), provider.to_owned());
    if seen.get(&key).is_some_and(held) {
        return false;
    }
    if seen.len() >= PASSTHROUGH_REFUSALS_REMEMBERED {
        seen.retain(|_, at| held(at));
        if seen.len() >= PASSTHROUGH_REFUSALS_REMEMBERED {
            seen.clear();
        }
    }
    seen.insert(key, now_ns);
    true
}

/// The words `/stats` names a member by while its last dial was refused as not trusted
/// (`untrusted (<trigger>): <the handshake's own words>`), spelled only on that refusal.
#[cold]
pub(crate) fn untrusted_reason(why: busbar_contract::conn::Untrusted, text: &str) -> String {
    format!("untrusted ({}): {text}", why.word())
}

/// The words `/stats` names `destination` by while its last dial was refused as not trusted, copied out
/// of `held` for an admin read (never the request path).
#[cold]
pub(crate) fn untrusted_held(
    held: &foldhash::HashMap<busbar_kernel_egress::ports::DestinationId, String>,
    destination: busbar_kernel_egress::ports::DestinationId,
) -> Option<String> {
    held.get(&destination).cloned()
}
