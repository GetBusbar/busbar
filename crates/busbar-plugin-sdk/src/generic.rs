// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Generic ABI handshake and lifecycle codec shared by every plugin kind:
//! `describe`, dry-run/narrate `open`, `health`, `drain`, `close`, and kind `START_FACTS` lookup.

pub use crate::records::{
    DrainHead, HEALTH_DEGRADED, HEALTH_DOWN, HEALTH_OK, HEALTH_REASON_MAX, HealthRec,
};
use crate::records::{RecErr, Records, tag};
use crate::types::KindCode;

/// Validated `health` answer (`HEALTH_OK`, `HEALTH_DEGRADED`, or `HEALTH_DOWN`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HealthAnswer<'a> {
    pub state: u32,
    pub reason: &'a str,
}

/// Decodes a `health` answer: one `HEALTH` record with valid state, `_r == 0`, and UTF-8 reason <= `HEALTH_REASON_MAX`.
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

/// Kind-specific `START_FACTS` tags allowed after generic `INSTANCE`/`CONFIG`/`CORE_CFG*` in an `open` answer.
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
