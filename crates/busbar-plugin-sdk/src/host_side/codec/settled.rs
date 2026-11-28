// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The host's half of the settled start facts (see [`super`]): the settled part of an `open` answer, every kind
//! (IF §8.8, round 31 §47, round 33 §49): INSTANCE, then an optional CONFIG and CORE_CFG*. The decoder is
//! kind-blind: it names no kind tag. It stops before the opening kind's first START_FACT
//! ([`crate::generic::start_facts`], each kind part's own list: export's AUDIT_HEAD run and last CUSTODY, auth's
//! AUTHORIZATION_ENDPOINT), which that kind's decoder reads (`decode_audit_heads`, `decode_ceiling`,
//! `decode_authorization_statement`); only start facts may follow the first, and any other record there is
//! `RecErr::Unknown`.

use crate::generic::is_start_fact;
use crate::host_side::answer::Answer;
use crate::records::{core_cfg, tag, CoreCfgRec, Rec, RecErr, Records};
use crate::types::KindCode;

/// The optional settled part of an `open` answer, borrowed from the answer buffer. `core_cfg` = the CORE_CFG
/// records (CoreCfgRec + name + value), validated by the decoder.
pub struct Settled<'o> {
    pub config: &'o [u8],
    pub core_cfg: Records<'o>,
}

/// Kind-blind extraction for limits; admission must use [`for_purpose`] with the opening kind.
pub fn decode_settled<'o>(a: &Answer<'o>) -> Result<Option<Settled<'o>>, RecErr> {
    settled_records(a.records(), None)
}

/// The value (a JSON object) of the answer's first LIMITS CORE_CFG record (the old bag's timeout and concurrency,
/// handed back by a migrating `open`); None when the answer has none, does not decode, or the record's name runs
/// past its body. Core applies it to its limits.
pub fn limits_json<'o>(a: &Answer<'o>) -> Option<&'o [u8]> {
    let Ok(Some(out)) = decode_settled(a) else {
        return None;
    };
    for rec in out.core_cfg {
        let Ok(rec) = rec else { continue };
        let Ok((head, tail)) = rec.pod_tail::<CoreCfgRec>() else {
            continue;
        };
        if head.section != core_cfg::LIMITS {
            continue;
        }
        return usize::try_from(head.name_len)
            .ok()
            .and_then(|name_len| tail.get(name_len..));
    }
    None
}

/// One CORE_CFG record read as its parts: the section, the name and the value (JSON, core's to parse). A name
/// longer than the record is `RecErr::Size`.
pub fn core_cfg_record<'a>(rec: &Rec<'a>) -> Result<(u32, &'a [u8], &'a [u8]), RecErr> {
    let (head, tail) = rec.pod_tail::<CoreCfgRec>()?;
    let name_len = usize::try_from(head.name_len).map_err(|_| RecErr::Size)?;
    let (name, value) = tail.split_at_checked(name_len).ok_or(RecErr::Size)?;
    Ok((head.section, name, value))
}

/// `[a-z0-9_.-]{1,64}`, except LIMITS and LIFT, which are always the opening instance's own (empty name).
fn name_ok(section: u32, name: &[u8]) -> bool {
    if matches!(section, core_cfg::LIMITS | core_cfg::LIFT) {
        return name.is_empty();
    }
    (1..=64).contains(&name.len())
        && name
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'))
}

/// One CORE_CFG record: its name follows the grammar and its value is UTF-8 (JSON is core's to parse).
fn core_cfg_ok(rec: &Rec<'_>) -> Result<(), RecErr> {
    let (head, tail) = rec.pod_tail::<CoreCfgRec>()?;
    let name_len = usize::try_from(head.name_len).map_err(|_| RecErr::Size)?;
    let (name, value) = tail.split_at_checked(name_len).ok_or(RecErr::Size)?;
    if !name_ok(head.section, name) {
        return Err(RecErr::Size);
    }
    core::str::from_utf8(value).map_err(|_| RecErr::Utf8)?;
    Ok(())
}

/// The grammar behind [`decode_settled`], over the answer's records (TOKEN already excluded). `kind` is the opening
/// kind; None (kind-blind, for limits only) admits every kind's trailing record.
fn settled_records(
    mut recs: Records<'_>,
    kind: Option<KindCode>,
) -> Result<Option<Settled<'_>>, RecErr> {
    match recs.next_rec().transpose()? {
        Some(rec) if rec.tag == tag::INSTANCE => {}
        Some(rec) => return Err(RecErr::Unknown(rec.tag)),
        None => return Err(RecErr::Truncated),
    }
    let mut config = None;
    // The answer's bytes from the first CORE_CFG on, and how many of them the CORE_CFG run takes.
    let mut core: Option<(&[u8], usize)> = None;
    loop {
        let before = recs.rest();
        let Some(rec) = recs.next_rec().transpose()? else {
            break;
        };
        match rec.tag {
            tag::CONFIG if config.is_none() && core.is_none() => {
                core::str::from_utf8(rec.body).map_err(|_| RecErr::Utf8)?;
                config = Some(rec.body);
            }
            tag::CORE_CFG if config.is_some() => {
                core_cfg_ok(&rec)?;
                let used = before.len() - recs.rest().len();
                core = Some(match core {
                    Some((start, taken)) => (start, taken + used),
                    None => (before, used),
                });
            }
            // The kind's START_FACTS ([`crate::generic::start_facts`], declared by the kind part) end the settled
            // part; the kind's own decoder (`decode_ceiling`, `decode_audit_heads`, `decode_authorization_statement`)
            // judges them and everything after them. Only start facts may follow the first one: a CONFIG or CORE_CFG
            // there is out of place.
            other if is_start_fact(kind, other) => {
                while let Some(rest) = recs.next_rec() {
                    let rest = rest?;
                    if !is_start_fact(kind, rest.tag) {
                        return Err(RecErr::Unknown(rest.tag));
                    }
                }
                break;
            }
            other => return Err(RecErr::Unknown(other)),
        }
    }
    Ok(config.map(|config| Settled {
        config,
        core_cfg: match core {
            Some((start, taken)) => Records::new(start.get(..taken).unwrap_or_default()),
            None => Records::new(&[]),
        },
    }))
}

/// The settled part judged against the open's purpose and kind. Only an exporter may end in CUSTODY, and only an
/// auth open in AUTHORIZATION_ENDPOINT (INTERFACE-MOVE row 26). Their adapters validate those records separately.
/// A canonical open may answer no CORE_CFG but TRUST_APPROVAL: a plane converting an older section of a stamped
/// document (the operator's root written inline) hands the root back for core to file, and core files it only
/// beside that conversion (`busbar_migrate::apply_settled`); every other section refuses. A converting open that
/// answers no CONFIG is "unchanged" (#432): `Ok(None)`, and the caller settles the bag as bound.
pub fn for_purpose<'a>(
    recs: Records<'a>,
    converting: bool,
    kind: KindCode,
) -> Result<Option<Settled<'a>>, RecErr> {
    let out = settled_records(recs, Some(kind))?;
    if let (Some(settled), false) = (&out, converting) {
        for rec in Records::new(settled.core_cfg.rest()) {
            let rec = rec?;
            let (head, _) = rec.pod_tail::<CoreCfgRec>()?;
            if head.section != core_cfg::TRUST_APPROVAL {
                return Err(RecErr::Unknown(tag::CORE_CFG));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
#[path = "settled_tests.rs"]
mod tests;
