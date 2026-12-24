// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-side decoders for plane `PUSH`, `PUSH_TARGET`, and `PUSH_TRUST` records.

use crate::plane;
use crate::records::{Rec, Records, Reply, U32Rec, Writer, tag as g};

/// Whether a queued push is a held push (its records open with PUSH_REF; an addressed push opens with H_METHOD).
pub fn is_held(recs: &[u8]) -> bool {
    Records::new(recs)
        .next()
        .and_then(Result::ok)
        .is_some_and(|rec| rec.tag == plane::tag::PUSH_REF)
}

/// The PUSH_REF a DELETE (or a held push) opens with.
pub fn held_ref(recs: &[u8]) -> Option<&str> {
    Records::new(recs)
        .map_while(Result::ok)
        .next()
        .filter(|rec| rec.tag == plane::tag::PUSH_REF)
        .and_then(|rec| rec.text().ok())
}

/// A held push as a plane states it: PUSH_REF (the reference and task), then BODY.
pub fn held_take(recs: &[u8]) -> Option<(&str, &[u8])> {
    let mut records = Records::new(recs).map_while(Result::ok);
    let named = records
        .next()
        .filter(|rec| rec.tag == plane::tag::PUSH_REF)
        .and_then(|rec| rec.text().ok())?;
    let body = records
        .next()
        .filter(|rec| rec.tag == plane::tag::BODY)?
        .body;
    Some((named, body))
}

/// A queued held push as core kept it: the text of the PUSH_REF it opens with and its first BODY. None unless every
/// record is well framed.
pub fn held_named_body(recs: &[u8]) -> Option<(&str, &[u8])> {
    let mut records = Records::new(recs);
    let first = records.next()?.ok()?;
    if first.tag != plane::tag::PUSH_REF {
        return None;
    }
    let named = first.text().ok()?;
    let mut body = None;
    for rec in records {
        let rec = rec.ok()?;
        if rec.tag == plane::tag::BODY && body.is_none() {
            body = Some(rec.body);
        }
    }
    Some((named, body?))
}

/// A PUSH_TARGET set's records (after its PUSH_TRUST was taken out): method, address, task, headers.
pub struct PushSet<'r> {
    pub method: &'r str,
    pub url: &'r str,
    pub task: &'r str,
    /// The PAIR headers, re-framed (a Reply wipes on drop: they may hold credentials).
    pub headers: Reply,
}

/// The records of a PUSH_TARGET set: H_METHOD, PUSH_URL, PUSH_REF once each, PAIR headers (at most `headers_max`,
/// named, at most `header_bytes_max` bytes framed), nothing else; the method 1..=16 upper-case letters, the address
/// not empty, the task 1..=`task_max` bytes. `Err` is the host's Invalid.
pub fn read_set(
    recs: &[u8],
    headers_max: usize,
    header_bytes_max: usize,
    task_max: usize,
) -> Result<PushSet<'_>, crate::host_side::codec::Invalid> {
    let mut method = None;
    let mut url = None;
    let mut task = None;
    let mut headers = Reply::new();
    let mut count = 0;
    for rec in Records::new(recs) {
        let rec = rec.map_err(|_| crate::host_side::codec::Invalid)?;
        match rec.tag {
            g::H_METHOD if method.is_none() => {
                method = Some(rec.text().map_err(|_| crate::host_side::codec::Invalid)?);
            }
            plane::tag::PUSH_URL if url.is_none() => {
                url = Some(rec.text().map_err(|_| crate::host_side::codec::Invalid)?);
            }
            plane::tag::PUSH_REF if task.is_none() => {
                task = Some(rec.text().map_err(|_| crate::host_side::codec::Invalid)?);
            }
            g::PAIR => {
                let (name, value) = rec.pair().map_err(|_| crate::host_side::codec::Invalid)?;
                count += 1;
                if count > headers_max || name.is_empty() {
                    return Err(crate::host_side::codec::Invalid);
                }
                headers
                    .put_pair(g::PAIR, name, value)
                    .map_err(|_| crate::host_side::codec::Invalid)?;
                if headers.as_bytes().len() > header_bytes_max {
                    return Err(crate::host_side::codec::Invalid);
                }
            }
            _ => return Err(crate::host_side::codec::Invalid),
        }
    }
    let method = method
        .filter(|m| !m.is_empty() && m.len() <= 16 && m.bytes().all(|b| b.is_ascii_uppercase()))
        .ok_or(crate::host_side::codec::Invalid)?;
    let task = task
        .filter(|t| !t.is_empty() && t.len() <= task_max)
        .ok_or(crate::host_side::codec::Invalid)?;
    let url = url
        .filter(|url| !url.is_empty())
        .ok_or(crate::host_side::codec::Invalid)?;
    Ok(PushSet {
        method,
        url,
        task,
        headers,
    })
}

/// An addressed push as core delivers it: H_METHOD, PUSH_URL (both non-empty), then PAIR headers and core's own
/// PUSH_REF in any order, then one BODY, last.
pub struct PushRead<'r> {
    pub method: &'r str,
    pub url: &'r str,
    /// The PAIR headers, re-framed (a Reply wipes on drop: they may hold credentials).
    pub headers: Reply,
    pub body: &'r [u8],
}

/// Reads an addressed push. `Err` is the host's invalid push.
pub fn read_push(recs: &[u8]) -> Result<PushRead<'_>, crate::host_side::codec::Invalid> {
    let mut records = Records::new(recs);
    let method = records
        .next()
        .ok_or(crate::host_side::codec::Invalid)?
        .map_err(|_| crate::host_side::codec::Invalid)?;
    if method.tag != g::H_METHOD {
        return Err(crate::host_side::codec::Invalid);
    }
    let method = method
        .text()
        .map_err(|_| crate::host_side::codec::Invalid)?;
    let url = records
        .next()
        .ok_or(crate::host_side::codec::Invalid)?
        .map_err(|_| crate::host_side::codec::Invalid)?;
    if url.tag != plane::tag::PUSH_URL {
        return Err(crate::host_side::codec::Invalid);
    }
    let url = url.text().map_err(|_| crate::host_side::codec::Invalid)?;
    if method.is_empty() || url.is_empty() {
        return Err(crate::host_side::codec::Invalid);
    }
    let mut headers = Reply::new();
    let mut body = None;
    for rec in records {
        let rec = rec.map_err(|_| crate::host_side::codec::Invalid)?;
        if body.is_some() {
            return Err(crate::host_side::codec::Invalid);
        }
        match rec.tag {
            g::PAIR => {
                let (name, value) = rec.pair().map_err(|_| crate::host_side::codec::Invalid)?;
                headers
                    .put_pair(g::PAIR, name, value)
                    .map_err(|_| crate::host_side::codec::Invalid)?;
            }
            // Core's own bookkeeping (the outcome is reported under it); never sent.
            plane::tag::PUSH_REF => {}
            plane::tag::BODY => body = Some(rec.body),
            _ => return Err(crate::host_side::codec::Invalid),
        }
    }
    Ok(PushRead {
        method,
        url,
        headers,
        body: body.ok_or(crate::host_side::codec::Invalid)?,
    })
}

/// One step of a push tail with its PUSH_TRUST taken out: the operator CA handle, or a record to keep as it is.
pub enum TrustStep<'o> {
    Trust(u32),
    Keep(Rec<'o>),
}

/// A push tail, its PUSH_TRUST (at most one, and only after PUSH_URL) handed to `f` as its handle and every other
/// record as it stands, in order. A framing or placement fault is `invalid()`; `f`'s own error ends the walk.
pub fn trust_steps<'o, E>(
    recs: &'o [u8],
    invalid: impl Fn() -> E,
    f: &mut dyn FnMut(TrustStep<'o>) -> Result<(), E>,
) -> Result<(), E> {
    let mut named = false;
    let mut url = false;
    for rec in Records::new(recs) {
        let rec = rec.map_err(|_| invalid())?;
        if rec.tag == plane::tag::PUSH_TRUST {
            if named || !url {
                return Err(invalid());
            }
            named = true;
            let handle = rec.pod::<U32Rec>().map_err(|_| invalid())?.value;
            f(TrustStep::Trust(handle))?;
            continue;
        }
        url |= rec.tag == plane::tag::PUSH_URL;
        f(TrustStep::Keep(rec))?;
    }
    Ok(())
}
