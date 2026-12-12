// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The refusals core decides before the caller is verified (rc1's admission rows 2 and 2a: the one 401, the
//! verifier's 503), in the route's wire format where its plane declares it renders every refusal there
//! (D_REFUSAL_ENVELOPE). The plane is lent the route, its method and its path alone (no header field, no query, no
//! identity, no request id) and a rejected credential is handed over as an absent one, so every unverified caller of
//! the route is given the same bytes. The status, the challenge and every field core fixes stay core's; the body and
//! its content type are the plane's. A route with no envelope, no route at all, or a rendering core cannot use gets
//! core's own answer.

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

/// The record a plane renders for each refusal decided before verification, by core's status: rc1's row 2 (a
/// rejected credential recorded as an absent one, R_AUTH_REQUIRED) and row 2a (R_POLICY, rc1's UNAVAILABLE code).
const ROWS: [(u16, u32, &str); 2] = [
    (401, refused::R_AUTH_REQUIRED, "authentication required"),
    (503, refused::R_POLICY, "service temporarily unavailable"),
];

/// The fields core writes itself, whatever the plane states.
const CORE_FIELDS: [&str; 3] = ["content-length", "transfer-encoding", "www-authenticate"];

/// A plane's rendering: its status, head fields and body.
struct Rendered {
    status: u16,
    fields: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

/// Core's answer `status`/`body` (with `extra` fields) to a caller not verified, on the route `matched` names, when
/// one does: in its plane's wire format where the plane declares D_REFUSAL_ENVELOPE for it.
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

/// The plane's `render(RENDER_REFUSAL)` of core's row for `status`, lent the route, its method and its path alone;
/// `None` when it renders nothing core can use (anything but RESPOND, its fields, body pieces and the end, or no
/// body).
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
