// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The typed hook adapter is the legacy wire, byte for byte: each pair below is one hook written twice, once on the
//! legacy `Open` + `Hook` traits and records (as the rc.2 hooks are) and once on `typed`, and the golden recorder's
//! transcripts of the two images (describe, check, open, every `on` and `on_io` with its NEED steps) are equal.

use busbar_plugin_sdk::hook as wire;
use busbar_plugin_sdk::hook::{tag as htag, BudgetRec, CandidateRec, CostTermRec};
use busbar_plugin_sdk::need::{need_status, op};
use busbar_plugin_sdk::records::{Reply, Writer};
use busbar_plugin_test::golden::{hook as transcript, need_res};

const SCHEMA: &str = r#"{"type":"object","maxProperties":0}"#;
const ERRORS: &[u16] = &[7150];

fn opened(settings: &[u8]) -> Result<(), busbar_plugin_sdk::fail::Fail> {
    match settings {
        b"" | b"{}" => Ok(()),
        _ => Err(busbar_plugin_sdk::fail::Fail::refused_because(
            busbar_plugin_sdk::fail::refused::R_CONFIG,
            "takes no settings",
        )),
    }
}

fn candidate(
    w: &mut Reply,
    index: u32,
    flags: u32,
    latency_ms: u64,
    member: &str,
    cost: Option<f64>,
) {
    let head = CandidateRec {
        index,
        flags,
        latency_ms,
        budget_remaining_micros: 9,
        error_rate_ppm: 0,
        breaker: 0,
        rate_headroom_ppm: 250_000,
        latency_p95_ms: 0,
        weight: 3,
        available_concurrency: 7 - index,
    };
    w.put_pod_nested(htag::CANDIDATE, &head, |n| {
        n.put_text(htag::C_MEMBER, member)?;
        n.put_text(htag::C_PROVIDER, "prov")?;
        n.put_text(htag::C_TAG, "fast")?;
        n.put_pair(htag::C_TAG_PAIR, "region", b"eu")?;
        if let Some(price) = cost {
            let term = CostTermRec {
                price_per_unit: price,
                expected_units: 2.0,
                flags: if price < 0.0 { wire::COST_UNPRICED } else { 0 },
                _r: 0,
            };
            n.put_pod_tail(htag::C_COST_TERM, &term, b"input")?;
        }
        Ok(())
    })
    .expect("a candidate");
}

/// The views both images are called with: a route view by latency, one by cost, one with no word, a projection
/// with content and a budget, and a view that does not frame.
fn views() -> Vec<(u32, Vec<u8>)> {
    let mut fastest = Reply::new();
    fastest
        .put_fact_text(wire::S_ROUTING_POLICY, "fastest")
        .unwrap();
    fastest.put_fact(wire::S_ATTEMPT, 2).unwrap();
    candidate(&mut fastest, 0, wire::C_HAS_LATENCY, 40, "a", None);
    candidate(&mut fastest, 1, wire::C_HAS_LATENCY, 10, "b", None);
    candidate(&mut fastest, 2, 0, 0, "c", None);
    let mut cheapest = Reply::new();
    cheapest
        .put_fact_text(wire::S_ROUTING_POLICY, "cheapest")
        .unwrap();
    candidate(&mut cheapest, 0, 0, 0, "a", Some(3.0));
    candidate(&mut cheapest, 1, 0, 0, "b", Some(-1.0));
    candidate(&mut cheapest, 2, 0, 0, "c", Some(1.0));
    let mut none = Reply::new();
    candidate(&mut none, 0, 0, 0, "a", None);
    let mut projection = Reply::new();
    projection
        .put_fact_text(wire::S_CONTENT_TYPE, "application/json")
        .unwrap();
    projection
        .put_pair(htag::P_FIELD, "tool_count", b"0")
        .unwrap();
    projection.put(htag::CONTENT, br#"{"q":1}"#).unwrap();
    projection
        .put_pod_nested(
            htag::BUDGET,
            &BudgetRec {
                remaining_micros: 5,
                spend_micros_at_current_rate: 1,
                window_start_s: 60,
                flags: wire::B_HAS_SPEND,
                _r: 0,
            },
            |n| {
                n.put_text(htag::B_ID, "b1")?;
                n.put_text(htag::B_PERIOD, "day")
            },
        )
        .unwrap();
    candidate(&mut projection, 0, wire::C_HAS_LATENCY, 5, "a", Some(2.0));
    let mut malformed = fastest.as_bytes().to_vec();
    malformed.truncate(malformed.len() - 3);
    vec![
        (wire::POINT_ROUTE, fastest.as_bytes().to_vec()),
        (wire::POINT_ROUTE, cheapest.as_bytes().to_vec()),
        (wire::POINT_ROUTE, none.as_bytes().to_vec()),
        (wire::POINT_ROUTE, projection.as_bytes().to_vec()),
        (wire::POINT_REWRITE, projection.as_bytes().to_vec()),
        (wire::POINT_NOTIFY, projection.as_bytes().to_vec()),
        (wire::POINT_ROUTE, malformed),
        (9, Vec::new()),
    ]
}

/// The sync hook's one decision, legacy side: by the routing word, an order over the candidates (latency, or a
/// cost's bits), abstain when nothing ranks.
mod legacy_sync {
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::hook::{self, tag, CandidateRec, CostTermRec, Verdict};
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{tag::FACT_TEXT, FactTextRec, Out, RecErr, Records, Writer};
    use busbar_plugin_sdk::types::Bytes;

    pub struct H;
    impl Open for H {
        async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            config.with(super::opened)?;
            Ok(H)
        }
        fn check(_h: &'static Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            super::opened(config)
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(hook::M_ON);
            d.schema(super::SCHEMA);
            d.errors(super::ERRORS);
            let points = hook::Points {
                mask: 1 << hook::POINT_ROUTE,
                _r: 0,
            };
            d.item_pod_nested(tag::D_POINTS, &points, |_| Ok(()));
            for word in ["fastest", "cheapest"] {
                d.item_text(tag::D_WORD, word);
            }
        }
    }
    impl busbar_plugin_sdk::Hook for H {
        fn on(
            &self,
            _h: &Host,
            point: u32,
            view: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            let abstain = Verdict {
                verb: hook::VERB_ABSTAIN,
                reject_status: 0,
            };
            if point != hook::POINT_ROUTE {
                return Ok(out.put_pod(tag::VERDICT, &abstain)?);
            }
            let (mut word, mut ranked) = (None, Vec::new());
            for rec in Records::new(view.get()) {
                let rec = rec?;
                match rec.tag {
                    FACT_TEXT => {
                        let (f, text) = rec.pod_tail::<FactTextRec>()?;
                        let text = core::str::from_utf8(text).map_err(|_| RecErr::Utf8)?;
                        if f.key == hook::S_ROUTING_POLICY {
                            word = Some(text == "fastest");
                        }
                    }
                    tag::CANDIDATE => {
                        let (c, parts) = rec.pod_tail::<CandidateRec>()?;
                        let mut cost = None;
                        for part in Records::new(parts) {
                            let part = part?;
                            match part.tag {
                                tag::C_MEMBER | tag::C_PROVIDER | tag::C_TIER | tag::C_TAG => {
                                    part.text()?;
                                }
                                tag::C_TAG_PAIR => {
                                    let (_, v) = part.pair()?;
                                    core::str::from_utf8(v).map_err(|_| RecErr::Utf8)?;
                                }
                                tag::C_COST_TERM => {
                                    let (t, class) = part.pod_tail::<CostTermRec>()?;
                                    core::str::from_utf8(class).map_err(|_| RecErr::Utf8)?;
                                    if t.flags & hook::COST_UNPRICED == 0 {
                                        cost = Some(t.price_per_unit * t.expected_units);
                                    }
                                }
                                _ => {}
                            }
                        }
                        let key = match word {
                            Some(true) => {
                                (c.flags & hook::C_HAS_LATENCY != 0).then_some(c.latency_ms)
                            }
                            Some(false) => cost.map(f64::to_bits),
                            None => None,
                        };
                        if let Some(key) = key {
                            ranked.push((key, c.index));
                        }
                    }
                    _ => {}
                }
            }
            if ranked.is_empty() {
                return Ok(out.put_pod(tag::VERDICT, &abstain)?);
            }
            ranked.sort_unstable();
            out.put_pod(
                tag::VERDICT,
                &Verdict {
                    verb: hook::VERB_PREFER,
                    reject_status: 0,
                },
            )?;
            out.put_u32s(tag::ORDER, |w| {
                ranked.iter().try_for_each(|(_, i)| w.push(*i))
            })?;
            Ok(())
        }
    }
    busbar_plugin_sdk::plugin!(Hook, H, name: "twin");
}

mod typed_sync {
    use busbar_plugin_sdk::typed::hook::{
        Hook, HookDescribe, Item, Opinion, Part, Point, Signal, View,
    };
    use busbar_plugin_sdk::typed::{Ctx, Describe, Fail, Plugin};

    pub struct H;
    impl Plugin for H {
        const SCHEMA: &'static str = super::SCHEMA;
        fn open(_cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
            super::opened(settings).map(|()| H)
        }
        fn describe(d: &mut Describe<'_>) {
            d.errors(super::ERRORS)
                .points(&[Point::ROUTE])
                .word("fastest")
                .word("cheapest");
        }
    }
    impl Hook for H {
        fn on(
            &self,
            _cx: Ctx<'_>,
            point: Point,
            view: View<'_>,
            out: &mut Opinion<'_, '_>,
        ) -> Result<(), Fail> {
            if point != Point::ROUTE {
                return Ok(out.abstain()?);
            }
            let (mut word, mut ranked) = (None, Vec::new());
            for item in view.items() {
                match item? {
                    Item::Text(Signal::ROUTING_POLICY, t) => word = Some(t == "fastest"),
                    Item::Candidate(c) => {
                        let mut cost = None;
                        for part in c.parts() {
                            if let Part::Cost(t) = part? {
                                cost = t.price_per_unit.map(|p| p * t.expected_units);
                            }
                        }
                        let key = match word {
                            Some(true) => c.latency_ms(),
                            Some(false) => cost.map(f64::to_bits),
                            None => None,
                        };
                        if let Some(key) = key {
                            ranked.push((key, c.index()));
                        }
                    }
                    _ => {}
                }
            }
            if ranked.is_empty() {
                return Ok(out.abstain()?);
            }
            ranked.sort_unstable();
            Ok(out.prefer(ranked.iter().map(|(_, i)| *i))?)
        }
    }
    busbar_plugin_sdk::typed_plugin!(Hook, H, name: "twin");
}

/// The I/O hook, legacy side: ROUTE asks the CHILD route with the content (200: prioritize candidate 0, else
/// reject 503), REWRITE POSTs the content (a 2xx body is the rewrite; restricts otherwise), NOTIFY a status-only
/// FETCH, then abstains whatever it answers.
mod legacy_io {
    use busbar_plugin_sdk::fail::{refused, Fail};
    use busbar_plugin_sdk::hook::{self, tag, Verdict};
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::need::{child, fetch, fetch_status, Fetch};
    use busbar_plugin_sdk::need::{egress, ChainBytes, TrustHandle};
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{Records, Reply, Writer};

    fn content(view: &[u8]) -> Result<Vec<u8>, Fail> {
        for rec in Records::new(view) {
            let rec = rec?;
            if rec.tag == tag::CONTENT {
                return Ok(rec.body.to_vec());
            }
        }
        Ok(Vec::new())
    }

    fn verdict(verb: u32, reject_status: u32) -> Result<Reply, Fail> {
        let mut r = Reply::new();
        r.put_pod(
            tag::VERDICT,
            &Verdict {
                verb,
                reject_status,
            },
        )?;
        Ok(r)
    }

    pub struct H;
    impl Open for H {
        async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            config.with(super::opened)?;
            Ok(H)
        }
        fn check(_h: &'static Host, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            ends.fetch("https://hook.example/", egress::LOOPBACK_ALLOWED);
            super::opened(config)
        }
        fn describe(d: &mut Describe<'_>) {
            let mut points = [0u8; 8];
            points[..4].copy_from_slice(&0b1110u32.to_le_bytes());
            d.methods(hook::M_ON_IO)
                .facts(hook::FB_WANTS_CONTENT)
                .schema(super::SCHEMA)
                .ref_path("/url")
                .item(tag::D_POINTS, &points)
                .item_text(tag::D_WORD, "io");
        }
    }
    impl busbar_plugin_sdk::Hook for H {
        async fn on_io(
            &self,
            _h: &'static Host,
            point: u32,
            view: ChainBytes,
        ) -> Result<Reply, Fail> {
            let body = view.with(content)?;
            let req = Fetch {
                method: "POST",
                url: "https://hook.example/",
                headers: &[("content-type", &b"application/json"[..])],
                body: &body,
                max_body: 4096,
                trust: TrustHandle::NONE,
                cert: None,
                egress: egress::LOOPBACK_ALLOWED,
            };
            match point {
                hook::POINT_ROUTE => match child(&body).await {
                    Ok(a) if a.status == 200 => {
                        let mut r = verdict(hook::VERB_PRIORITIZE, 0)?;
                        r.put_u32s(tag::ORDER, |w| w.push(0))?;
                        Ok(r)
                    }
                    _ => {
                        let mut r = verdict(hook::VERB_REJECT, 503)?;
                        r.put_text(tag::MESSAGE, "classifier down")?;
                        Ok(r)
                    }
                },
                hook::POINT_REWRITE => {
                    let got = fetch(&req).await?;
                    if got.status / 100 == 2 {
                        let mut r = verdict(hook::VERB_REWRITE, 0)?;
                        r.put(tag::REWRITE, &got.body)?;
                        Ok(r)
                    } else {
                        let mut r = verdict(hook::VERB_RESTRICT, 0)?;
                        for t in ["fast", "cheap"] {
                            r.put_text(tag::RESTRICT, t)?;
                        }
                        Ok(r)
                    }
                }
                hook::POINT_NOTIFY => {
                    let _ = fetch_status(&req).await;
                    verdict(hook::VERB_ABSTAIN, 0)
                }
                _ => Err(Fail::refused_because(
                    refused::R_UNSUPPORTED,
                    format!("no such point ({point})"),
                )),
            }
        }
    }
    busbar_plugin_sdk::plugin!(Hook, H, name: "twin-io");
}

mod typed_io {
    use busbar_plugin_sdk::typed::hook::{Hook, HookDescribe, Item, Lent, OpinionIo, Point, View};
    use busbar_plugin_sdk::typed::{
        egress, refused, Child, Ctx, Describe, Endpoints, Fail, Fetch, FetchHead, Plugin,
        TrustHandle,
    };

    fn content(view: View<'_>) -> Result<Vec<u8>, Fail> {
        for item in view.items() {
            if let Item::Content(c) = item? {
                return Ok(c.to_vec());
            }
        }
        Ok(Vec::new())
    }

    pub struct H;
    impl Plugin for H {
        const SCHEMA: &'static str = super::SCHEMA;
        fn open(_cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
            super::opened(settings).map(|()| H)
        }
        fn check(_cx: Ctx<'static>, settings: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            ends.fetch("https://hook.example/", egress::LOOPBACK_ALLOWED);
            super::opened(settings)
        }
        fn describe(d: &mut Describe<'_>) {
            d.ref_path("/url");
            d.points(&[Point::ROUTE, Point::REWRITE, Point::NOTIFY])
                .word("io");
        }
    }
    impl Hook for H {
        const IO: bool = true;
        const WANTS_CONTENT: bool = true;
        async fn on_io(
            &self,
            cx: Ctx<'static>,
            point: Point,
            view: Lent,
            out: &mut OpinionIo,
        ) -> Result<(), Fail> {
            let body = view.read(content)?;
            let req = Fetch {
                method: "POST",
                url: "https://hook.example/",
                headers: &[("content-type", &b"application/json"[..])],
                body: &body,
                max_body: 4096,
                trust: TrustHandle::NONE,
                cert: None,
                egress: egress::LOOPBACK_ALLOWED,
            };
            match point {
                Point::ROUTE => match cx.need(Child(&body)).await {
                    Ok(a) if a.status == 200 => Ok(out.prioritize([0])?),
                    _ => Ok(out.reject(Some(503), "classifier down")?),
                },
                Point::REWRITE => {
                    let got = cx.need(&req).await?;
                    if got.status / 100 == 2 {
                        Ok(out.rewrite(&got.body)?)
                    } else {
                        Ok(out.restrict(["fast", "cheap"])?)
                    }
                }
                Point::NOTIFY => {
                    let _ = cx.need(FetchHead(&req)).await;
                    Ok(out.abstain()?)
                }
                _ => Err(Fail::refused_because(
                    refused::R_UNSUPPORTED,
                    format!("no such point ({})", point.number()),
                )),
            }
        }
    }
    busbar_plugin_sdk::typed_plugin!(Hook, H, name: "twin-io");
}

/// The NEED answers both I/O images get, in order: per call a CHILD (200, then refused) or a FETCH (a 2xx body, a
/// 500, a status).
fn answers() -> impl FnMut(&[u8]) -> Vec<u8> {
    let mut canned = vec![
        need_res(op::FETCH, 0, 500, b"no", &[]),
        need_res(op::CHILD, need_status::DENIED, 0, b"", &[]),
        need_res(op::FETCH, 0, 204, b"", &[]),
        need_res(op::FETCH, 0, 200, br#"{"q":2}"#, &[("x-a", b"1")]),
        need_res(op::CHILD, 0, 200, b"simple", &[]),
    ];
    move |_need| canned.pop().unwrap_or_default()
}

#[test]
fn a_typed_sync_hook_is_the_legacy_wire_byte_for_byte() {
    let views = views();
    let calls: Vec<(u32, &[u8])> = views.iter().map(|(p, v)| (*p, v.as_slice())).collect();
    let legacy = transcript(&legacy_sync::PLUGIN, b"{}", &calls, |_| Vec::new());
    let typed = transcript(&typed_sync::PLUGIN, b"{}", &calls, |_| Vec::new());
    assert!(
        legacy.contains("on.0 0 "),
        "the first view is answered:\n{legacy}"
    );
    assert_eq!(typed, legacy);
    assert_eq!(
        transcript(&typed_sync::PLUGIN, br#"{"x":1}"#, &[], |_| Vec::new()),
        transcript(&legacy_sync::PLUGIN, br#"{"x":1}"#, &[], |_| Vec::new())
    );
}

#[test]
fn a_typed_hook_over_host_io_is_the_legacy_wire_byte_for_byte() {
    let views = views();
    let calls: Vec<(u32, &[u8])> = views[3..6]
        .iter()
        .map(|(p, v)| (*p, v.as_slice()))
        .collect();
    let mut calls = calls;
    calls.push((wire::POINT_ROUTE, &views[3].1));
    calls.push((wire::POINT_REWRITE, &views[3].1));
    calls.push((9, &[]));
    let legacy = transcript(&legacy_io::PLUGIN, b"{}", &calls, answers());
    let typed = transcript(&typed_io::PLUGIN, b"{}", &calls, answers());
    assert!(
        legacy.contains("on_io.0.1 0 "),
        "a NEED step, then the opinion:\n{legacy}"
    );
    assert_eq!(typed, legacy);
}
