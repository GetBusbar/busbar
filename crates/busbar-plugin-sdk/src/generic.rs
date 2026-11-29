// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The generic part of the ABI (rc.2 HANDSHAKE, owner ruling "a plugin is generic + kind"): the one loading
//! conversation every plugin of every kind speaks identically, before any kind call.
//!
//! 1. **who**: the stamp (`stamp::Stamp`: name, kind, version, fingerprints) and the header's `former_names`.
//! 2. **what**: the `describe` entry: D_METHODS, D_FACTS, D_SCHEMA, D_METRIC, D_ERRORS, D_FORMATS, the
//!    settings positions (D_SECRET_PATH, D_TRUST_PATH, D_REF_PATH, D_ENDPOINT_PATH), then the kind's items.
//! 3. **settings**: the `open` entry with `OPEN_DRY_RUN` (`check`, and `narrate` with `OPEN_NARRATE`): blob 0
//!    is the whole bound settings subtree, which the plugin alone interprets.
//! 4. **lifecycle**: start (`open`: INSTANCE, then CONFIG / CORE_CFG*), health (`health`: one HEALTH),
//!    drain (`drain`: DrainHead, OK), stop (`close`).
//! 5. then the kind's calls (the kind table).
//!
//! The records and header entries are declared in the core contract blocks (`records`, busbar-ffi `header`);
//! this module holds the generic part's codec both sides use: core reads a HEALTH answer here, the plugin side
//! writes it through `plugin::health`. Core-private and not ABI: opening the file, trust, policy.

pub use crate::records::{
    DrainHead, HEALTH_DEGRADED, HEALTH_DOWN, HEALTH_OK, HEALTH_REASON_MAX, HealthRec,
};
use crate::records::{RecErr, Records, tag};
use crate::types::KindCode;

/// A `health` answer as core reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HealthAnswer<'a> {
    /// HEALTH_OK, HEALTH_DEGRADED or HEALTH_DOWN.
    pub state: u32,
    /// The plugin's fixed reason text (empty for HEALTH_OK by default).
    pub reason: &'a str,
}

/// Reads a `health` answer: exactly one record, HEALTH, whose HealthRec has a known state and `_r` 0 and whose
/// tail is UTF-8 of at most HEALTH_REASON_MAX bytes. Anything else is the `RecErr` it breaks.
pub fn decode_health(answer: &[u8]) -> Result<HealthAnswer<'_>, RecErr> {
    let mut recs = Records::new(answer);
    let rec = recs.next().ok_or(RecErr::Truncated)??;
    if rec.tag != tag::HEALTH {
        return Err(RecErr::Unknown(rec.tag));
    }
    if let Some(next) = recs.next() {
        return Err(RecErr::Unknown(next?.tag));
    }
    let (head, tail) = rec.pod_tail::<HealthRec>()?;
    if head._r != 0 {
        return Err(RecErr::Reserved);
    }
    if head.state > HEALTH_DOWN || tail.len() > HEALTH_REASON_MAX {
        return Err(RecErr::Size);
    }
    let reason = core::str::from_utf8(tail).map_err(|_| RecErr::Utf8)?;
    Ok(HealthAnswer {
        state: head.state,
        reason,
    })
}

/// The kind records an `open` answer may carry after the generic INSTANCE, CONFIG and CORE_CFG* part: the kind's
/// own START_FACTS, declared in its kind part (export: its AUDIT_HEAD run then a last CUSTODY; auth: its
/// AUTHORIZATION_ENDPOINT; every other kind none). This is the one place the generic part reads them; it names no
/// kind tag.
pub fn start_facts(kind: KindCode) -> &'static [u16] {
    match kind {
        KindCode::Export => crate::export::START_FACTS,
        KindCode::Auth => crate::auth::START_FACTS,
        KindCode::Store
        | KindCode::Secret
        | KindCode::Hook
        | KindCode::Plane
        | KindCode::Transport => &[],
    }
}

/// Whether `tag` is a START_FACT of `kind`; `None` is the kind-blind reading (a limits read of an answer whose kind
/// the caller does not name) and admits any kind's.
pub fn is_start_fact(kind: Option<KindCode>, tag: u16) -> bool {
    match kind {
        Some(kind) => start_facts(kind).contains(&tag),
        None => [
            KindCode::Store,
            KindCode::Secret,
            KindCode::Auth,
            KindCode::Hook,
            KindCode::Export,
            KindCode::Plane,
            KindCode::Transport,
        ]
        .into_iter()
        .any(|kind| start_facts(kind).contains(&tag)),
    }
}

/// The `drain` call's head bytes for `deadline_ms` (what busbar-ffi's `Instance::drain` sends).
pub fn drain_head(deadline_ms: u64) -> [u8; 8] {
    deadline_ms.to_le_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::{Reply, Writer};

    fn answer(tag: u16, state: u32, r: u32, reason: &[u8]) -> Reply {
        let mut out = Reply::new();
        out.put_pod_tail(tag, &HealthRec { state, _r: r }, reason)
            .expect("fits");
        out
    }

    #[test]
    fn a_health_answer_is_one_health_record() {
        let ok = answer(tag::HEALTH, HEALTH_DEGRADED, 0, b"warming");
        assert_eq!(
            decode_health(ok.as_bytes()),
            Ok(HealthAnswer {
                state: HEALTH_DEGRADED,
                reason: "warming"
            })
        );
        assert_eq!(
            decode_health(&[]),
            Err(RecErr::Truncated),
            "an empty answer"
        );
        let other = answer(tag::TEXT, HEALTH_OK, 0, b"");
        assert_eq!(
            decode_health(other.as_bytes()),
            Err(RecErr::Unknown(tag::TEXT))
        );
        let reserved = answer(tag::HEALTH, HEALTH_OK, 1, b"");
        assert_eq!(decode_health(reserved.as_bytes()), Err(RecErr::Reserved));
        let unknown = answer(tag::HEALTH, HEALTH_DOWN + 1, 0, b"");
        assert_eq!(decode_health(unknown.as_bytes()), Err(RecErr::Size));
        let long = answer(tag::HEALTH, HEALTH_DOWN, 0, &[b'a'; HEALTH_REASON_MAX + 1]);
        assert_eq!(decode_health(long.as_bytes()), Err(RecErr::Size));
        let bad = answer(tag::HEALTH, HEALTH_DOWN, 0, &[0xFF]);
        assert_eq!(decode_health(bad.as_bytes()), Err(RecErr::Utf8));
        let mut two = answer(tag::HEALTH, HEALTH_OK, 0, b"");
        two.put_text(tag::TEXT, "x").expect("fits");
        assert_eq!(
            decode_health(two.as_bytes()),
            Err(RecErr::Unknown(tag::TEXT))
        );
        assert_eq!(drain_head(250), 250u64.to_le_bytes());
    }
}
