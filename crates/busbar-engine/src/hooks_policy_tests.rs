// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What a gate's failure, scope, order and answer come to, and what a tap is shown.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use busbar_host::kinds::Transport;
use busbar_host::needs::Opening;
use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::hook::{self, Verdict};
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::codec::hook::{CandidateIn, ViewFact};
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{
    tag as g, FactRec, FactTextRec, Out, Records, Reply, Writer as _,
};
use busbar_plugin_sdk::types::Bytes;
use busbar_plugin_sdk::Hook;

use crate::hooks::{HookMeta, HookReject, HookRuntime, Rewrites, RouteView};

/// The raw view each call of a `shape_` hook was shown, by the hook's `as`.
static SIGNAL_VIEWS: Mutex<Vec<(String, Vec<u8>)>> = Mutex::new(Vec::new());

/// What each hook call was shown: `(the hook's `as`, its point, its stage, its content)`.
static CALLS: Mutex<Vec<(String, u32, u64, String)>> = Mutex::new(Vec::new());

/// The calls made so far of the hooks whose `as` starts with `of`.
pub(crate) fn calls(of: &str) -> Vec<(String, u32, u64, String)> {
    let all = crate::lock_of(&CALLS);
    all.iter()
        .filter(|c| c.0.starts_with(of))
        .cloned()
        .collect()
}

/// The raw views the calls so far of the `shape_` hook `of` were shown.
pub(crate) fn views(of: &str) -> Vec<Vec<u8>> {
    let all = crate::lock_of(&SIGNAL_VIEWS);
    let own = all.iter().filter(|(named, _)| named == of);
    own.map(|(_, view)| view.clone()).collect()
}

struct Listener;

impl Open for Listener {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(Self)
    }
    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }
}

impl busbar_plugin_sdk::Transport for Listener {
    type Session = Listener;
    fn begin(
        &self,
        _h: &Host,
        _conn: &busbar_plugin_sdk::transport::ConnInfo<'_>,
        _out: &mut Out<'_>,
    ) -> Result<Self::Session, Fail> {
        Ok(Listener)
    }
}

mod listener_fx {
    use super::*;
    busbar_plugin_sdk::plugin!(Transport, Listener, name: "hooks-policy-listener");
}

fn points() -> [u8; 8] {
    let mask =
        (1u32 << hook::POINT_ROUTE) | (1u32 << hook::POINT_REWRITE) | (1u32 << hook::POINT_NOTIFY);
    let mut points = [0u8; 8];
    points[..4].copy_from_slice(&mask.to_le_bytes());
    points
}

/// Answers as its settings say: `do` one of `pass`, `fail`, `restrict`, `reverse` or a refusal status, and records each
/// call under `as`.
struct Judge {
    does: String,
    named: String,
}

impl Open for Judge {
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        config.with(|settings: &[u8]| {
            let text = String::from_utf8_lossy(settings).into_owned();
            let word = |key: &str| {
                let rest = text.split_once(&format!("\"{key}\":\""));
                let value = rest.and_then(|(_, rest)| rest.split_once('"'));
                value.map_or_else(String::new, |(value, _)| value.to_owned())
            };
            Ok(Self {
                does: word("do"),
                named: word("as"),
            })
        })
    }
    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }
    fn describe(d: &mut Describe<'_>) {
        d.schema(r#"{"type":"object"}"#);
        d.methods(hook::M_ON);
        d.item(hook::tag::D_POINTS, &points());
    }
}

impl Hook for Judge {
    fn on(&self, _h: &Host, point: u32, view: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
        if self.named.starts_with("shape_") {
            crate::lock_of(&SIGNAL_VIEWS).push((self.named.clone(), view.get().to_vec()));
        }
        let (mut stage, mut content) = (0, String::new());
        for rec in Records::new(view.get()).flatten() {
            match rec.tag {
                g::FACT => {
                    if let Ok(fact) = rec.pod::<FactRec>() {
                        if fact.key == hook::S_STAGE {
                            stage = fact.value;
                        }
                    }
                }
                hook::tag::CONTENT => content = String::from_utf8_lossy(rec.body).into_owned(),
                _ => {}
            }
        }
        crate::lock_of(&CALLS).push((self.named.clone(), point, stage, content));
        if self.does == "fail" {
            return Err(Fail::refused_because(9001, "no route to db.internal"));
        }
        let status = self.does.parse().unwrap_or(0);
        let verb = match self.does.as_str() {
            "restrict" => hook::VERB_RESTRICT,
            "reverse" => hook::VERB_PRIORITIZE,
            _ if status > 0 => hook::VERB_REJECT,
            _ => hook::VERB_ABSTAIN,
        };
        let verdict = Verdict {
            verb,
            reject_status: status,
        };
        out.put_pod(hook::tag::VERDICT, &verdict)
            .map_err(Fail::from)?;
        match verb {
            hook::VERB_RESTRICT => out.put(hook::tag::RESTRICT, b"gold"),
            hook::VERB_PRIORITIZE => out.put(hook::tag::ORDER, &[1, 0, 0, 0, 0, 0, 0, 0]),
            hook::VERB_REJECT => {
                let said = format!("card\nseen {}", "x".repeat(600));
                out.put(hook::tag::MESSAGE, said.as_bytes())
            }
            _ => Ok(()),
        }
        .map_err(Fail::from)
    }
}

mod judge_fx {
    use super::*;
    busbar_plugin_sdk::plugin!(Hook, Judge, name: "hooks-policy-judge");
}

/// Never answers.
struct Silent;

impl Open for Silent {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(Self)
    }
    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }
    fn describe(d: &mut Describe<'_>) {
        d.schema(r#"{"type":"object"}"#);
        d.methods(hook::M_ON_IO);
        d.item(hook::tag::D_POINTS, &points());
    }
}

impl Hook for Silent {
    async fn on_io(&self, _h: &'static Host, _p: u32, _view: ChainBytes) -> Result<Reply, Fail> {
        std::thread::sleep(Duration::from_millis(70));
        Err(Fail::failed_because(0, "timed out"))
    }
}

mod silent_fx {
    use super::*;
    busbar_plugin_sdk::plugin!(Hook, Silent, name: "hooks-policy-silent");
}

/// Records each call as `late`, and never answers four of its first five: two in a row, then the two after an answer.
struct Late;

impl Open for Late {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(Self)
    }
    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }
    fn describe(d: &mut Describe<'_>) {
        d.schema(r#"{"type":"object"}"#);
        d.methods(hook::M_ON_IO);
        d.item(hook::tag::D_POINTS, &points());
    }
}

impl Hook for Late {
    async fn on_io(&self, _h: &'static Host, p: u32, _view: ChainBytes) -> Result<Reply, Fail> {
        crate::lock_of(&CALLS).push(("late".to_owned(), p, 0, String::new()));
        if matches!(calls("late").len(), 1 | 2 | 4 | 5) {
            std::thread::sleep(Duration::from_millis(70));
            return Err(Fail::failed_because(0, "timed out"));
        }
        Ok(Reply::new())
    }
}

mod late_fx {
    use super::*;
    busbar_plugin_sdk::plugin!(Hook, Late, name: "hooks-policy-late");
}

/// A strategy that answers the routing word `testrank`: two candidates change places.
struct Ranker;

impl Open for Ranker {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(Self)
    }
    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }
    fn describe(d: &mut Describe<'_>) {
        d.schema(r#"{"type":"object"}"#);
        d.methods(hook::M_ON);
        d.item(hook::tag::D_POINTS, &points());
        d.item_text(hook::tag::D_WORD, "testrank");
    }
}

impl Hook for Ranker {
    fn on(&self, _h: &Host, _p: u32, _view: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
        let verdict = Verdict {
            verb: hook::VERB_PRIORITIZE,
            reject_status: 0,
        };
        out.put_pod(hook::tag::VERDICT, &verdict)
            .map_err(Fail::from)?;
        out.put(hook::tag::ORDER, &[1, 0, 0, 0, 0, 0, 0, 0])
            .map_err(Fail::from)
    }
}

mod ranker_fx {
    use super::*;
    busbar_plugin_sdk::plugin!(Hook, Ranker, name: "hooks-policy-ranker");
}

/// The fixture hook plugins, and the settled configuration of the `hooks:` definitions `defs`.
pub(crate) fn configured(defs: &str) -> ([busbar_host::Image; 4], busbar_config::Settled) {
    let admit = |alias, plugin, n| {
        busbar_host::admit(busbar_host::Linked { alias, plugin }, n).expect("admit fixture")
    };
    let images = [
        admit("hooks-policy-judge", &judge_fx::PLUGIN, 1),
        admit("hooks-policy-silent", &silent_fx::PLUGIN, 2),
        admit("hooks-policy-ranker", &ranker_fx::PLUGIN, 3),
        admit("hooks-policy-late", &late_fx::PLUGIN, 4),
    ];
    let yaml = format!(
        "config_version: 1\nlisten: 127.0.0.1:8080\nauth:\n  chain: [anonymous]\nhooks:\n{defs}"
    );
    let settled = busbar_config::load::read(&yaml).expect("config");
    assert!(settled.refusals.is_empty(), "{:?}", settled.refusals);
    (images, settled)
}

/// The hook runtime of the `hooks:` definitions `defs`, or why it is refused.
pub(crate) fn opened(defs: &str) -> Result<HookRuntime, String> {
    let (images, settled) = configured(defs);
    let listener = busbar_host::Linked {
        alias: "hooks-policy-listener",
        plugin: &listener_fx::PLUGIN,
    };
    let listener = busbar_host::admit(listener, 0).expect("admit fixture");
    let transport = Arc::new(Transport::open(&listener, "listen").expect("transport"));
    let opening = Opening::new(transport, Arc::new(settled.outbound.clone()), None);
    HookRuntime::open(&images, &settled, &opening, None).map_err(|refusal| refusal.to_string())
}

/// One `hooks.<name>` line of a gate that does `does`, with the keys `more`.
pub(crate) fn gate(name: &str, does: &str, more: &str) -> String {
    format!(
        "  {name}: {{ module: hooks-policy-judge, kind: gate, settings: {{ do: \"{does}\", as: {name} }}, {more} }}\n"
    )
}

fn run<T>(call: impl std::future::Future<Output = T>) -> T {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio");
    rt.block_on(call)
}

/// Asks the request-stage gates `attached` over one candidate per entry of `tags`, each named `gold`.
fn ranked(
    hooks: &HookRuntime,
    (attached, group): (&[&str], Option<&str>),
    tags: &[&[&str]],
) -> Result<Vec<usize>, HookReject> {
    ranked_by(hooks, (None, attached, group), tags)
}

/// [`ranked`] for a set whose own `policy:` is `strategy`.
fn ranked_by(
    hooks: &HookRuntime,
    (strategy, attached, group): (Option<&str>, &[&str], Option<&str>),
    tags: &[&[&str]],
) -> Result<Vec<usize>, HookReject> {
    let candidates: Vec<CandidateIn<'_>> = tags
        .iter()
        .enumerate()
        .map(|(at, tags)| CandidateIn {
            rec: hook::CandidateRec {
                index: u32::try_from(at).expect("few"),
                flags: 0,
                latency_ms: 0,
                budget_remaining_micros: 0,
                error_rate_ppm: 0,
                breaker: hook::BREAKER_CLOSED,
                rate_headroom_ppm: 0,
                latency_p95_ms: 0,
                weight: 1,
                available_concurrency: 1,
            },
            member: "gold",
            provider: "p",
            tier: None,
            tags,
            capacity: &[],
            cost_terms: &[],
        })
        .collect();
    let order: Vec<usize> = (0..tags.len()).collect();
    let view = RouteView {
        candidates: &candidates,
        signals: &[],
        content: Some((b"{}", None)),
        project_facts: &[],
        project_fields: &[],
        child: None,
        group,
        skip_gates: None,
        identity: None,
        order: &order,
    };
    let mut eligible = order.clone();
    run(hooks.rank_route((strategy, attached), &view, &mut eligible))?;
    Ok(eligible)
}

/// Runs the gate `g` at `stage` and answers how it was refused.
fn at_stage(hooks: &HookRuntime, stage: &str) -> Option<HookReject> {
    let (scope, mut body) = ((&["g"][..], None), b"{}".to_vec());
    match stage {
        "request" => ranked(hooks, scope, &[&[]]).err(),
        "rewrite" => {
            let mut done = Rewrites::default();
            run(hooks.rewrite_request(scope, &[], (b"{}", None), &mut done)).err()
        }
        "send" => {
            let meta = HookMeta::send("pools", "p", "upstream", None);
            let line = ("POST", "/v1/x", "pools");
            run(hooks.gate_send(scope, line, &mut body, false, meta)).err()
        }
        _ => {
            let meta = HookMeta::output("pools", "p", None);
            let line = ("pools", "application/json", "/v1/x");
            run(hooks.gate_output(scope, line, &[], &mut body, true, meta)).err()
        }
    }
}

#[test]
fn a_gate_that_errors_or_never_answers_fails_closed_at_every_stage_and_says_why_to_no_caller() {
    let silent = |more: &str| {
        format!("  g: {{ module: hooks-policy-silent, kind: gate, timeout_ms: 50, {more} }}\n")
    };
    for (stage, more) in [
        ("request", "prompt: ro, phase: [request]"),
        ("rewrite", "prompt: rw, phase: [request]"),
        ("send", "prompt: ro, phase: [send]"),
        ("output", "prompt: ro, phase: [output]"),
    ] {
        for def in [gate("g", "fail", more), silent(more)] {
            let hooks = opened(&def).expect("opens");
            let refused = at_stage(&hooks, stage).expect(&def);
            assert_eq!(refused.status, 503, "{def}");
            assert_eq!(
                refused.message,
                "a required policy check could not be completed"
            );
        }
        let open = gate("g", "fail", &format!("{more}, on_error: weighted"));
        let passes = at_stage(&opened(&open).expect("opens"), stage).is_none();
        assert_eq!(
            passes,
            stage != "output",
            "{open}: an output gate always fails closed"
        );
    }
}

#[test]
fn a_refusal_keeps_a_4xx_or_5xx_status_and_only_an_exposed_message_is_appended() {
    let refused = |does: &str, more: &str| {
        let def = gate("g", does, &format!("prompt: ro, phase: [request]{more}"));
        at_stage(&opened(&def).expect("opens"), "request").expect("refused")
    };
    assert_eq!(refused("429", "").status, 429);
    assert_eq!(refused("503", "").status, 503, "5xx load-shed is permitted");
    assert_eq!(refused("200", "").status, 403, "non-4xx/5xx clamps to 403");
    assert_eq!(refused("600", "").status, 403, "out-of-range clamps to 403");
    let core = "the request was refused by policy";
    assert_eq!(refused("422", "").message, core);
    let exposed = refused("422", ", expose_message: true").message;
    let said = exposed
        .strip_prefix(&format!("{core}: "))
        .expect("core's sentence first");
    assert!(
        said.starts_with("card seen x") && said.chars().count() <= 300,
        "{said}"
    );
}

#[test]
fn a_gate_scoped_to_groups_is_asked_for_those_groups_alone() {
    let hooks = opened(&gate("g", "422", "phase: [request], groups: [eng]")).expect("opens");
    let asked = |group| ranked(&hooks, (&["g"], group), &[&[]]).is_err();
    assert!(asked(Some("eng")));
    assert!(!asked(Some("sales")) && !asked(None));
}

#[test]
fn a_restriction_keeps_the_candidates_that_carry_its_tag_never_one_named_like_it() {
    let hooks = |more: &str| opened(&gate("g", "restrict", more)).expect("opens");
    let strict = hooks("phase: [request]");
    let of = |hooks: &HookRuntime, tags: &[&[&str]]| {
        ranked(hooks, (&["g"], None), tags).expect("ranked")
    };
    assert_eq!(of(&strict, &[&["eu"], &["eu", "gold"], &[]]), [1]);
    assert_eq!(
        ranked(&strict, (&["g"], None), &[&["eu"], &[]])
            .expect_err("empty restrict refuses")
            .status,
        503
    );
    let loose = hooks("phase: [request], on_empty: weighted");
    assert_eq!(of(&loose, &[&["eu"], &[]]), [0, 1]);
}

#[test]
fn empty_restrict_gate_refuses_with_503_instead_of_returning_empty_list() {
    let strict = opened(&gate("g", "restrict", "phase: [request]")).expect("opens");
    let err = ranked(&strict, (&["g"], None), &[&["eu"], &[]])
        .expect_err("empty restrict without keep_on_empty must refuse");
    assert_eq!((err.status, err.hook.as_deref()), (503, Some("g")));
}

#[test]
fn gates_run_in_priority_order_and_a_failed_one_hands_over_to_its_fallback() {
    let defs = [
        gate("prio_late", "pass", "phase: [request], priority: 5"),
        gate("prio_first", "pass", "phase: [request], priority: -1"),
        gate(
            "prio_mid",
            "fail",
            "phase: [request], on_error: { hook: prio_spare }",
        ),
        gate("prio_spare", "422", "phase: [request], priority: 9"),
    ];
    let hooks = opened(&defs.concat()).expect("opens");
    let scope = (&["prio_late", "prio_mid", "prio_first"][..], None);
    let refused = ranked(&hooks, scope, &[&[]]).expect_err("the fallback refuses");
    assert_eq!(
        (refused.status, refused.hook.as_deref()),
        (422, Some("prio_spare"))
    );
    let asked: Vec<String> = calls("prio_").into_iter().map(|c| c.0).collect();
    assert_eq!(asked, ["prio_first", "prio_mid", "prio_spare"]);
}

#[test]
fn a_gate_bound_at_the_response_too_still_decides_the_request() {
    let user = "phase: [request, response], user: ro";
    let hooks = opened(&gate("g", "pass", user)).expect("opens");
    assert!(hooks.wants_user(&["g"]), "it is granted the caller");

    let defs = [
        gate("g", "fail", "phase: [request], on_error: { hook: spare }"),
        gate("spare", "422", "phase: [request, response]"),
    ];
    let hooks = opened(&defs.concat()).expect("opens");
    let refused = at_stage(&hooks, "request").expect("the fallback refuses");
    assert_eq!(
        (refused.status, refused.hook.as_deref()),
        (422, Some("spare"))
    );
}

#[test]
fn a_fallback_that_boot_refuses_is_refused_by_validate_in_the_same_words() {
    let more = "prompt: rw, phase: [request], on_error: { hook: b }";
    let defs = gate("a", "pass", more) + &gate("b", "pass", "phase: [request]");
    let boot = opened(&defs).expect_err("`b` rewrites nothing");
    let (images, settled) = configured(&defs);
    let said = HookRuntime::check(&images, &settled);
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].starts_with("hooks.a: "), "{said:?}");
    assert!(boot.contains(&said[0]), "{boot} / {said:?}");
}

#[test]
fn a_definition_lends_a_routing_word_its_settings_and_not_its_scope() {
    let defs = "  premium: { module: hooks-policy-ranker, kind: gate, phase: [request], groups: [premium] }\n  \
                note: { module: hooks-policy-judge, kind: gate, phase: [request], settings: { as: testrank } }\n";
    let hooks = opened(defs).expect("opens");
    let order = |group| ranked_by(&hooks, (Some("testrank"), &[], group), &[&[], &[]]);
    assert_eq!(order(Some("premium")).expect("ranked"), [1, 0]);
    assert_eq!(order(None).expect("ranked"), [1, 0], "outside its groups");
}

#[test]
fn a_restriction_over_no_candidates_refuses_nothing() {
    let hooks = opened(&gate("g", "restrict", "phase: [request]")).expect("opens");
    let kept = ranked(&hooks, (&["g"], None), &[]).expect("nothing to restrict");
    assert!(kept.is_empty(), "{kept:?}");
}

#[test]
fn on_error_first_puts_the_candidates_back_in_config_order() {
    let defs = [
        gate("a", "reverse", "phase: [request], priority: 1"),
        gate(
            "b",
            "fail",
            "phase: [request], priority: 2, on_error: first",
        ),
    ];
    let hooks = opened(&defs.concat()).expect("opens");
    let order = |attached: &[&str]| ranked(&hooks, (attached, None), &[&[], &[]]).expect("ranked");
    assert_eq!(order(&["a"]), [1, 0]);
    assert_eq!(order(&["a", "b"]), [0, 1]);
}

#[test]
fn a_tap_sees_the_request_once_and_the_outcome_once_and_content_only_when_granted() {
    let tap = |name: &str, more: &str| {
        format!(
            "  {name}: {{ module: hooks-policy-judge, kind: tap, settings: {{ do: pass, as: {name} }}, phase: [request, response]{more} }}\n"
        )
    };
    let defs = format!("{}{}", tap("tap_ro", ", prompt: ro"), tap("tap_no", ""));
    let hooks = opened(&defs).expect("opens");
    let scope = (&["tap_ro", "tap_no"][..], None);
    let signals = [(hook::S_SET, ViewFact::Text("s"))];
    hooks.notify_request(scope, &signals, Some((b"{\"q\":1}", None)));
    hooks.notify_exchange(scope, 200, Some("m"), "ok");
    let mut left = 200;
    while calls("tap_").len() < 4 && left > 0 {
        std::thread::sleep(Duration::from_millis(10));
        left -= 1;
    }
    let shown =
        |of: &str| -> Vec<(u64, String)> { calls(of).into_iter().map(|c| (c.2, c.3)).collect() };
    let outcome = (hook::STAGE_RESPONSE, String::new());
    assert_eq!(
        shown("tap_ro"),
        [(0, "{\"q\":1}".to_owned()), outcome.clone()]
    );
    assert_eq!(shown("tap_no"), [(0, String::new()), outcome]);
}

#[test]
fn requested_shape_signals_project_without_widening_content_or_identity_grants() {
    use crate::hooks::ProjectFact;
    use busbar_plugin_sdk::fail::fact::{PJ_END_USER, PJ_STREAM, PJ_TEXT_COMPLETE, PJ_TOTAL_CHARS};
    for (name, grant, prompt, user) in [
        ("shape_none", "", false, false),
        ("shape_prompt", "prompt: ro,", true, false),
        ("shape_user", "user: ro,", false, true),
    ] {
        let hooks = opened(&gate(
            name,
            "pass",
            &format!(
                "phase: [request], {grant} signals: [total_chars, stream, request_text_complete]"
            ),
        ))
        .expect("opens");
        assert!(
            hooks.has_project_work(&[name]),
            "signals must request projection"
        );
        assert!(
            !hooks.has_project_work(&[]),
            "unattached hook requests nothing"
        );
        let facts = [
            (PJ_TOTAL_CHARS, ProjectFact::U(42)),
            (PJ_STREAM, ProjectFact::U(1)),
            (PJ_TEXT_COMPLETE, ProjectFact::U(1)),
            (PJ_END_USER, ProjectFact::Text("private-end-user".into())),
        ];
        let fields = [
            ("end_user".into(), "private-field-user".into()),
            (
                "request_text_complete".into(),
                "private-completeness".into(),
            ),
        ];
        let view = RouteView {
            candidates: &[],
            signals: &[],
            content: Some((b"private-prompt", None)),
            project_facts: &facts,
            project_fields: &fields,
            child: None,
            group: None,
            skip_gates: None,
            identity: Some(("private-key-id", "private-key-name")),
            order: &[],
        };
        run(hooks.rank_route((None, &[name]), &view, &mut Vec::new())).expect("rank");
        let views = crate::lock_of(&SIGNAL_VIEWS);
        let raw = &views
            .iter()
            .find(|(n, _)| n == name)
            .expect("view captured")
            .1;
        let has = |text: &str| raw.windows(text.len()).any(|part| part == text.as_bytes());
        let facts: Vec<_> = Records::new(raw)
            .flatten()
            .filter(|r| r.tag == g::FACT)
            .filter_map(|r| r.pod::<FactRec>().ok().map(|f| (f.key, f.value)))
            .collect();
        assert!(facts.contains(&(PJ_TOTAL_CHARS, 42)));
        assert!(facts.contains(&(PJ_STREAM, 1)));
        assert_eq!(facts.contains(&(PJ_TEXT_COMPLETE, 1)), prompt);
        for text in ["private-prompt", "private-completeness"] {
            assert_eq!(has(text), prompt, "{name}: {text}");
        }
        for text in [
            "private-end-user",
            "private-field-user",
            "private-key-id",
            "private-key-name",
        ] {
            assert_eq!(has(text), user, "{name}: {text}");
        }
    }
    let hooks = opened(&gate("no_signals", "pass", "phase: [request]")).expect("opens");
    assert!(!hooks.has_project_work(&["no_signals"]));
}

/// A send gate matches on the path it is shown: the query, which may carry a key, is not part of it.
#[test]
fn a_send_gate_is_shown_the_path_without_its_query() {
    let hooks = opened(&gate("shape_path", "pass", "prompt: ro, phase: [send]")).expect("opens");
    let meta = HookMeta::send("pools", "p", "upstream", None);
    let line = ("POST", "/chat?api-version=1&key=k", "pools");
    let (scope, mut body) = ((&["shape_path"][..], None), b"{}".to_vec());
    run(hooks.gate_send(scope, line, &mut body, false, meta)).expect("passes");
    let view = views("shape_path").pop().expect("the gate was asked");
    let path = Records::new(&view).flatten().find_map(|rec| {
        let text = rec.pod_tail::<FactTextRec>().ok();
        let (_, path) = text.filter(|(f, _)| rec.tag == g::FACT_TEXT && f.key == hook::S_PATH)?;
        Some(path.to_vec())
    });
    assert_eq!(path.as_deref(), Some(&b"/chat"[..]));
}

/// What `busbar_tap_notifications_dropped_total` stands at.
fn taps_dropped() -> f64 {
    let families = crate::metrics::registry().default_families();
    let named = |f: &&crate::metrics::Family| f.name == "busbar_tap_notifications_dropped_total";
    let family = families.iter().find(named);
    family.map_or(0.0, |f| f.samples.iter().map(|s| s.value).sum())
}

/// A tap whose runtime was replaced is let go once it stopped answering, and what it was not told is counted.
#[test]
fn a_replaced_tap_that_stopped_answering_is_let_go() {
    let hung =
        "  hung: { module: hooks-policy-silent, kind: tap, timeout_ms: 50, phase: [response] }\n";
    let hooks = opened(hung).expect("opens");
    let before = taps_dropped();
    for _ in 0..100 {
        hooks.notify_exchange((&["hung"], None), 200, Some("m"), "ok");
    }
    drop(hooks);
    let mut left = 200;
    while taps_dropped() - before < 90.0 && left > 0 {
        std::thread::sleep(Duration::from_millis(10));
        left -= 1;
    }
    assert!(left > 0, "it still waits out a timeout for each one");
}

/// A replaced tap that still answers is told everything it was sent, though it is late with some of it.
#[test]
fn a_replaced_tap_that_still_answers_is_told_everything() {
    let late =
        "  late: { module: hooks-policy-late, kind: tap, timeout_ms: 50, phase: [response] }\n";
    let hooks = opened(late).expect("opens");
    for _ in 0..20 {
        hooks.notify_exchange((&["late"], None), 200, Some("m"), "ok");
    }
    drop(hooks);
    let mut left = 200;
    while calls("late").len() < 20 && left > 0 {
        std::thread::sleep(Duration::from_millis(10));
        left -= 1;
    }
    assert_eq!(calls("late").len(), 20);
}

/// A routing word whose definition is granted the caller may be asked in any walk, attached to it or not.
#[test]
fn a_routing_word_granted_the_caller_wants_the_caller() {
    let word = "  mine: { module: hooks-policy-ranker, kind: gate, phase: [request], user: ro }\n";
    assert!(opened(word).expect("opens").wants_user(&[]));
    let unattached = gate("g", "pass", "phase: [request], user: ro");
    assert!(!opened(&unattached).expect("opens").wants_user(&[]));
}
