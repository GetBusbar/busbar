// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Rate-card history admin routes (`GET /ledger/rate-history`, `POST /ledger/amend-rate-history`).

use busbar_engine::audit::Correction;
use busbar_engine::Node;
use busbar_host::carriers::Request;
use busbar_plugin_sdk::json;
use busbar_plugin_sdk::records::Records;

use crate::trust::{replayable, By, Held};
use crate::{quote, Answer};

const MAX_AMEND_RATES: usize = 1024;
/// What every `GET /ledger/rate-history` cursor starts with.
const CURSOR: &str = "k1.ledger-rate-history..";
const ACTION: &str = "amend_rate_history";
const TEMPLATE: &str = "/api/v1/admin/ledger/amend-rate-history";

/// Parses a non-negative decimal micro-unit rate (optional exponent) into whole nano-units.
/// Returns `None` if negative, malformed, or finer than a nano-unit.
pub(crate) fn nanos(text: &str) -> Option<u64> {
    let (mantissa, exponent) = match text.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<i32>().ok()?),
        None => (text, 0),
    };
    let (negative, mantissa) = mantissa
        .strip_prefix('-')
        .map_or((false, mantissa), |r| (true, r));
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

/// Parses and validates an `amend-rate-history` request body at `now_ms`; the refusal names what is wrong.
pub(crate) fn correction(body: &[u8], now_ms: u64) -> Result<Correction, String> {
    let doc = json::parse_value(body)
        .ok()
        .filter(|v| v.is_object())
        .ok_or("the body must be a JSON object")?;
    if doc.get("rate_card").is_some() || doc.get("window").is_some() {
        return Err("`rate_card` and `window` are the pre-1.6.0 shape; send `effective_from`, `effective_until` and `rates` or `per_request_fee`".into());
    }
    if doc.get("currency").is_some() {
        return Err("`currency` is not accepted: a correction keeps the cost unit in force".into());
    }
    let field = |name: &str| doc.get(name).filter(|v| !v.is_null());
    let instant = |name: &str| {
        field(name)
            .and_then(|v| v.as_u64())
            .ok_or_else(|| format!("`{name}` is required: a Unix time in milliseconds"))
    };
    let (from_ms, until_ms) = (instant("effective_from")?, instant("effective_until")?);
    if until_ms <= from_ms {
        return Err("`effective_until` must be after `effective_from`".into());
    }
    if until_ms > now_ms {
        return Err(
            "the corrected window must already have ended: `effective_until` is in the future"
                .into(),
        );
    }
    let reason = field("reason")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .ok_or("`reason` is required and must not be blank")?;
    let per_request_fee = field("per_request_fee")
        .map(|v| {
            v.as_i64()
                .filter(|f| *f >= 0)
                .ok_or("`per_request_fee` must be a non-negative whole number of minor units")
        })
        .transpose()?;
    let plane = field("plane")
        .map(|v| {
            v.as_str()
                .filter(|p| {
                    !p.is_empty() && !p.contains('\u{1f}') && !p.starts_with("\u{1e}measurement:")
                })
                .map(str::to_owned)
                .ok_or("`plane` must name a plane")
        })
        .transpose()?;
    if plane.is_some() && per_request_fee.is_none() {
        return Err(
            "`plane` names whose fee is corrected, so it requires `per_request_fee`".into(),
        );
    }
    let mut cells: Vec<(String, String, u64)> = Vec::new();
    if let Some(rates) = doc.get("rates") {
        for row in rates
            .as_array()
            .filter(|r| r.len() <= MAX_AMEND_RATES)
            .ok_or_else(|| format!("`rates` must be a list of at most {MAX_AMEND_RATES} rows"))?
            .iter()
        {
            let text = |k| {
                row.get(k)
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
            };
            let (Some(lane), Some(class)) = (text("lane"), text("class")) else {
                return Err("each `rates` row must name a `lane` and a `class`".into());
            };
            let rate = row
                .get("micro_per_unit")
                .and_then(json::number_text)
                .and_then(|n| nanos(&n))
                .ok_or_else(|| {
                    format!("the rate of `{lane}` `{class}` needs a non-negative `micro_per_unit` no finer than 0.001")
                })?;
            if cells.iter().any(|(l, c, _)| l == lane && c == class) {
                return Err(format!("`rates` states `{lane}` `{class}` twice"));
            }
            cells.push((lane.to_owned(), class.to_owned(), rate));
        }
    }
    if cells.is_empty() && per_request_fee.is_none() {
        return Err("a correction must state `rates` or `per_request_fee`".into());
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

busbar_engine::impl_one! {
    fn refused(word: &str) -> Answer { let bad = |why: &str| Answer::bad("malformed_body", format!("amend-rate-history: {why}")); match word { "no_history" => Answer::unknown("there is no rate history to correct"), "already_applied" => Answer::conflict("state_conflict", "this correction is already in the rate history; nothing was changed"), "stale_base" => Answer::conflict("state_conflict", "the rate history changed while this correction was judged; read GET /ledger/rate-history again before resending it"), "store_unavailable" => Answer::refuse(503, "service_unavailable", "the rate history cannot be read or written now"), "not_day_boundary" => bad("the window must start and end at UTC midnight"), "no_flat_fee" => bad("this rate card holds no flat fee; name the `plane` whose fee is corrected"), "no_plane" => bad("the rate card in force over this window holds nothing for `plane`"), "unknown_unit" => bad("a `rates` row names a lane and class no rate card or plane declares"), "no_sole_price_table" => bad("no rate card was in force at the start of this window"), other => bad(other), } }
}

busbar_engine::impl_one! {
    fn replayed(by: &By<'_>, _verb: &str, first: &Held) { let outcome = if (200..300).contains(&first.status) { "applied" } else { "rejected" }; by.node.ledger().admin(ACTION, TEMPLATE, outcome, by.actor); }
}

/// Dispatches rate-history routes for `actor`; `full` requires full admin scope for mutations.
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
            let query = crate::query_of(head);
            let limit = match crate::parse_page_query(query, CURSOR, 200, &[]) {
                Ok((limit, _)) => limit,
                Err(refused) => return Some(refused),
            };
            let Some(store) = node.store() else {
                return Some(refused("store_unavailable"));
            };
            Some(
                match node
                    .ledger()
                    .price_history_page(store, crate::query_param(query, "cursor"), limit)
                    .await
                {
                    Ok(page) => Answer::new(200, page),
                    Err("invalid_cursor") => {
                        Answer::bad("malformed_cursor", "invalid pagination cursor")
                    }
                    Err(word) => refused(word),
                },
            )
        }
        ("POST", "/ledger/amend-rate-history") => {
            if !full {
                return Some(Answer::new(403, ""));
            }
            let by = By::of(node, actor, request);
            let decide = async {
                let answer = match (correction(&request.body, crate::now_ms()), node.store()) {
                    (Err(why), _) => refused(&why),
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
                if applied {
                    node.ledger().admin(ACTION, TEMPLATE, "applied", actor);
                }
                (answer, applied)
            };
            Some(replayable(&by, ACTION, request, decide, replayed).await)
        }
        _ => None,
    }
}
