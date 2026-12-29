// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Pre-verification refusal envelopes (`D_REFUSAL_ENVELOPE`) for 401 and 503 responses.
//!
//! Planes receive only route, method, and path (no headers, query, identity, or request id), and rejected
//! credentials collapse to absent so unverified callers see uniform bytes. Core retains status and framing headers.

use busbar_host::carriers::Respond;
use busbar_host::kinds::Plane;
use busbar_plugin_sdk::fail::refused;
use busbar_plugin_sdk::host_side::codec::plane::answer::Call;
use busbar_plugin_sdk::host_side::codec::plane::encode_refusal;
use busbar_plugin_sdk::host_side::codec::plane::out::PlaneOut;
use busbar_plugin_sdk::plane::{self as p, PlaneReq};
use busbar_plugin_sdk::records::Reply;
use busbar_plugin_sdk::types::{Bytes, Slice, Str};

use crate::pipeline::{answer_core, whole, Serving};
use crate::snapshot::Route;

const ROWS: [(u16, u32, &str); 2] = [
    (401, refused::R_AUTH_REQUIRED, "authentication required"),
    (503, refused::R_POLICY, "service temporarily unavailable"),
];

const CORE_FIELDS: [&str; 3] = ["content-length", "transfer-encoding", "www-authenticate"];

struct Rendered {
    status: u16,
    fields: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

/// Renders a pre-verification refusal in the route's `D_REFUSAL_ENVELOPE` format, falling back to core's answer.
pub(crate) fn refuse<R: Respond>(
    matched: Option<(&Serving, &Route)>,
    (method, path): (&str, &str),
    out: &mut R,
    (status, body): (u16, &str),
    extra: &[(&str, &[u8])],
) {
    let rendered = matched
        .filter(|(serving, route)| serving.snapshot.enveloped.contains(&route.id))
        .and_then(|(serving, route)| render(serving, route, method, path, status))
        .filter(|r| r.status == status || (status == 401 && (400..500).contains(&r.status)));
    let Some(rendered) = rendered else {
        return answer_core(out, status, body, extra);
    };
    let Ok(text) = std::str::from_utf8(&rendered.body) else {
        return answer_core(out, status, body, extra);
    };
    let mut kind: &[u8] = b"application/json";
    let mut fields: Vec<(&str, &[u8])> = extra.to_vec();
    for (name, value) in &rendered.fields {
        if name.eq_ignore_ascii_case("content-type") {
            kind = value.as_slice();
        } else if !CORE_FIELDS.iter().any(|f| f.eq_ignore_ascii_case(name))
            && !extra.iter().any(|(f, _)| f.eq_ignore_ascii_case(name))
        {
            fields.push((name.as_str(), value.as_slice()));
        }
    }
    whole(out, rendered.status, kind, text, &fields);
}

fn render(
    serving: &Serving,
    route: &Route,
    method: &str,
    path: &str,
    status: u16,
) -> Option<Rendered> {
    let (_, code, text) = ROWS.iter().find(|(s, _, _)| *s == status)?;
    let mut arg = Reply::new();
    encode_refusal(&mut arg, status, *code, text).ok()?;
    let req = PlaneReq {
        route: route.id,
        flags: 0,
        auth: if route.caller == 0 {
            p::CALLER_HOLDER
        } else {
            route.caller & route.caller.wrapping_neg()
        },
        _r: 0,
        method: Str::new(method),
        path: Str::new(path),
        query: Str::EMPTY,
        headers: Slice::EMPTY,
        identity: Bytes::EMPTY,
        request_id: 0,
        carrier: 0,
        work: Str::EMPTY,
        ticket_record: Bytes::EMPTY,
    };
    let mut buf = Plane::buffer();
    let answer = serving
        .plane
        .render(&mut buf, &req, p::RENDER_REFUSAL, arg.as_bytes())
        .ok()?;
    let mut rendered: Option<Rendered> = None;
    let mut usable = true;
    let mut ended = false;
    crate::exchange::walk(
        &serving.plane,
        Call::Render,
        &answer,
        &mut |item| match item {
            PlaneOut::Respond { status } if rendered.is_none() => {
                rendered = Some(Rendered {
                    status,
                    fields: Vec::new(),
                    body: Vec::new(),
                });
            }
            PlaneOut::Header(name, value) => match rendered.as_mut() {
                Some(r) if r.body.is_empty() && !ended => {
                    r.fields.push((name.to_owned(), value.to_vec()));
                }
                _ => usable = false,
            },
            PlaneOut::Body(piece) => match rendered.as_mut() {
                Some(r) if !ended => r.body.extend_from_slice(piece),
                _ => usable = false,
            },
            PlaneOut::End if rendered.is_some() => ended = true,
            _ => usable = false,
        },
    )
    .ok()?;
    rendered.filter(|r| usable && !r.body.is_empty())
}
