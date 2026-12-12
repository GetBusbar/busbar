// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The rate-card history verbs (rc1's units admin): `GET /ledger/rate-history`, one page of the history as the store
//! holds it, and `POST /ledger/amend-rate-history`, a dated correction laid over the rate card in force over its
//! window. The engine's ledger keeps the history and judges a correction against it; here the body is judged as rc1's
//! verb judges it, and the history's refusals answer as rc1's root answers them.

use busbar_engine::audit::Correction;
use busbar_engine::Node;
use busbar_host::carriers::Request;
use busbar_host::kinds::method_and_target;
use busbar_plugin_sdk::records::Records;
use busbar_plugin_sdk::yaml::prelude::*;

use crate::trust::{replayable, By, Held};
use crate::{header, object, quote, Answer};

/// rc1's malformed-body answer of this verb (`AMEND_RATE_HISTORY_SHAPE`).
const SHAPE: &str = "amend-rate-history: body must carry effective_from, reason, and rates and/or per_request_fee; \
                     rate_card/window is the pre-1.6.0 shape";
/// The most `rates` rows one correction names (rc1's `MAX_AMEND_RATES`).
const MAX_AMEND_RATES: usize = 1024;
/// rc1's list page sizes.
const LIMIT_DEFAULT: usize = 200;
const LIMIT_MAX: usize = 1000;
/// The audit action of the verb (rc1's verb name).
const ACTION: &str = "amend_rate_history";
/// The audit row's resource: the verb's path template, as rc1's root audit names it.
const TEMPLATE: &str = "/api/v1/admin/ledger/amend-rate-history";

/// rc1's `exact_nano_rate`: a decimal micro-unit rate (an exponent allowed) as whole nano-units, `None` when it is
/// negative, not a number, or finer than a nano-unit.
pub(crate) fn nanos(text: &str) -> Option<u64> {
    let (mantissa, exponent) = match text.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<i32>().ok()?),
        None => (text, 0),
    };
    let (negative, mantissa) = match mantissa.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, mantissa),
    };
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if whole.is_empty()
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let joined = format!("{whole}{fraction}");
    let digits = joined.trim_start_matches('0');
    if digits.is_empty() {
        return Some(0);
    }
    if negative {
        return None;
    }
    let shift = i64::from(exponent) + 3 - i64::try_from(fraction.len()).ok()?;
    let digits = if shift < 0 {
        let keep = digits.len().checked_sub(usize::try_from(-shift).ok()?)?;
        if !digits.get(keep..)?.bytes().all(|b| b == b'0') {
            return None;
        }
        digits.get(..keep)?
    } else {
        digits
    };
    let mut value: u64 = if digits.is_empty() {
        0
    } else {
        digits.parse().ok()?
    };
    for _ in 0..shift.max(0) {
        value = value.checked_mul(10)?;
    }
    Some(value)
}

/// A JSON number's text (rc1 reads the number's own spelling).
fn number(value: &Value) -> Option<String> {
    match value {
        Value::Integer(n) => Some(i128::from(*n).to_string()),
        Value::Float(f) => Some(f.to_string()),
        _ => None,
    }
}

/// The correction `body` states, judged as rc1's verb judges it at `now_ms` (`Err`: rc1's Validation).
pub(crate) fn correction(body: &[u8], now_ms: u64) -> Result<Correction, ()> {
    let doc = object(body).ok_or(())?;
    let field = |name: &str| doc.get(name).filter(|v| !v.is_null());
    let from_ms = field("effective_from").and_then(Value::as_u64).ok_or(())?;
    let until_ms = field("effective_until")
        .map(|v| v.as_u64().ok_or(()))
        .ok_or(())??;
    if until_ms <= from_ms || from_ms > now_ms || until_ms > now_ms {
        return Err(());
    }
    let reason = field("reason")
        .and_then(Value::as_str)
        .filter(|r| !r.is_empty())
        .ok_or(())?;
    if doc.get("currency").is_some() {
        return Err(());
    }
    let per_request_fee = match field("per_request_fee") {
        None => None,
        Some(v) => Some(v.as_i64().filter(|fee| *fee >= 0).ok_or(())?),
    };
    let plane = match field("plane") {
        None => None,
        Some(v) => Some(
            v.as_str()
                .filter(|p| {
                    !p.is_empty() && !p.contains('\u{1f}') && !p.starts_with("\u{1e}measurement:")
                })
                .ok_or(())?
                .to_owned(),
        ),
    };
    if plane.is_some() && per_request_fee.is_none() {
        return Err(());
    }
    let mut cells: Vec<(String, String, u64)> = Vec::new();
    if let Some(rates) = doc.get("rates") {
        let rows = rates.as_sequence().ok_or(())?;
        if rows.len() > MAX_AMEND_RATES {
            return Err(());
        }
        for row in rows {
            let text = |name: &str| {
                row.get(name)
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            };
            let (lane, class) = (text("lane").ok_or(())?, text("class").ok_or(())?);
            let rate = row
                .get("micro_per_unit")
                .and_then(number)
                .and_then(|n| nanos(&n))
                .ok_or(())?;
            if cells.iter().any(|(l, c, _)| l == lane && c == class) {
                return Err(());
            }
            cells.push((lane.to_owned(), class.to_owned(), rate));
        }
    }
    if cells.is_empty() && per_request_fee.is_none() {
        return Err(());
    }
    Ok(Correction {
        from_ms,
        until_ms,
        reason: reason.to_owned(),
        per_request_fee,
        plane,
        cells,
    })
}

/// rc1's answer to a refusal of this verb: its Validation is the verb's shape, NotFound 404, Conflict (the slot busy)
/// 429, Store 503; each message the code itself, as rc1's root answers them.
fn refused(word: &str) -> Answer {
    match word {
        "no_history" => Answer::refuse(404, "unknown_resource", "not_found"),
        "stale_base" | "already_applied" => Answer::refuse(429, "mutation_budget", "rate_limited"),
        "store_unavailable" => Answer::refuse(503, "service_unavailable", "unavailable"),
        _ => Answer::refuse(400, "malformed_body", SHAPE),
    }
}

/// A replayed amend's audit row.
fn replayed(by: &By<'_>, _verb: &str, first: &Held) {
    let outcome = if (200..300).contains(&first.status) {
        "applied"
    } else {
        "rejected"
    };
    by.node.ledger().admin(ACTION, TEMPLATE, outcome, by.actor);
}

/// The answer to `method` on `route` when it is a rate-history verb, for the admin principal `actor` (`full`: of full
/// admin scope; a correction needs it).
pub(crate) async fn route(
    node: &Node,
    (actor, full): (&str, bool),
    method: &str,
    route: &str,
    request: &Request,
) -> Option<Answer> {
    let head = Records::new(&request.head);
    match (method, route) {
        ("GET" | "HEAD", "/ledger/rate-history") => {
            let (_, target) = method_and_target(head);
            let query = target.split_once('?').map_or("", |(_, query)| query);
            let param = |name: &str| {
                query
                    .split('&')
                    .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
            };
            let limit = match param("limit") {
                None => LIMIT_DEFAULT,
                Some(raw) if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) => raw
                    .parse::<usize>()
                    .unwrap_or(LIMIT_MAX)
                    .clamp(1, LIMIT_MAX),
                Some(_) => {
                    return Some(Answer::refuse(
                        400,
                        "invalid_query_value",
                        format!("invalid `limit`: expected an integer (max {LIMIT_MAX})"),
                    ))
                }
            };
            let Some(store) = node.store() else {
                return Some(refused("store_unavailable"));
            };
            Some(
                match node
                    .ledger()
                    .price_history_page(store, param("cursor"), limit)
                    .await
                {
                    Ok(page) => Answer::new(200, page),
                    Err("invalid_cursor") => {
                        Answer::refuse(400, "malformed_cursor", "invalid pagination cursor")
                    }
                    Err(word) => refused(word),
                },
            )
        }
        ("POST", "/ledger/amend-rate-history") => {
            if !full {
                return Some(Answer::new(403, ""));
            }
            let by = By {
                node,
                actor,
                operation: header(head, "idempotency-key").filter(|key| !key.is_empty()),
            };
            let decide = async {
                let answer = match (correction(&request.body, crate::now_ms()), node.store()) {
                    (Err(()), _) => refused("invalid"),
                    (Ok(_), None) => refused("store_unavailable"),
                    (Ok(c), Some(store)) => {
                        match node.ledger().amend_prices(store, &c, actor).await {
                            Ok(done) => Answer::new(
                                200,
                                format!(
                                    r#"{{"history_seq":{},"effective_from":{},"effective_until":{},"amended_at":{},"reason_sha256":{}}}"#,
                                    done.seq,
                                    c.from_ms,
                                    c.until_ms,
                                    done.amended_at_ms,
                                    quote(&done.reason_sha256_hex)
                                ),
                            ),
                            Err(word) => refused(word),
                        }
                    }
                };
                let applied = answer.status < 300;
                let outcome = if applied { "applied" } else { "rejected" };
                node.ledger().admin(ACTION, TEMPLATE, outcome, actor);
                (answer, applied)
            };
            Some(replayable(&by, ACTION, &request.body, decide, replayed).await)
        }
        _ => None,
    }
}
