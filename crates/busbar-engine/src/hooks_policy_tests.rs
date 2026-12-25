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
use busbar_plugin_sdk::records::{tag as g, FactRec, Out, Records, Reply, Writer as _};
use busbar_plugin_sdk::types::Bytes;
use busbar_plugin_sdk::Hook;

use crate::hooks::{HookMeta, HookReject, HookRuntime, Rewrites, RouteView};

/// What each hook call was shown: `(the hook's `as`, its point, its stage, its content)`.
static SIGNAL_VIEWS: Mutex<Vec<(String, Vec<u8>)>> = Mutex::new(Vec::new());

static CALLS: Mutex<Vec<(String, u32, u64, String)>> = Mutex::new(Vec::new());

/// The calls made so far of the hooks whose `as` starts with `of`.
fn calls(of: &str) -> Vec<(String, u32, u64, String)> {
    let all = crate::lock_of(&CALLS);
    all.iter()
        .filter(|c| c.0.starts_with(of))
        .cloned()
        .collect()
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
        std::future::pending().await
    }
}

mod silent_fx {
    use super::*;
    busbar_plugin_sdk::plugin!(Hook, Silent, name: "hooks-policy-silent");
}

/// The hook runtime of the `hooks:` definitions `defs`, or why it is refused.
fn opened(defs: &str) -> Result<HookRuntime, String> {
    let admit = |alias, plugin, n| {
        busbar_host::admit(busbar_host::Linked { alias, plugin }, n).expect("admit fixture")
    };
    let listener = admit("hooks-policy-listener", &listener_fx::PLUGIN, 0);
    let images = [
        admit("hooks-policy-judge", &judge_fx::PLUGIN, 1),
        admit("hooks-policy-silent", &silent_fx::PLUGIN, 2),
    ];
    let yaml = format!(
        "config_version: 1\nlisten: 127.0.0.1:8080\nauth:\n  chain: [anonymous]\nhooks:\n{defs}"
    );
    let settled = busbar_config::load::read(&yaml).expect("config");
    assert!(settled.refusals.is_empty(), "{:?}", settled.refusals);
    let transport = Arc::new(Transport::open(&listener, "listen").expect("transport"));
    let opening = Opening::new(transport, Arc::new(settled.outbound.clone()), None);
    HookRuntime::open(&images, &settled, &opening, None).map_err(|refusal| refusal.to_string())
}

/// One `hooks.<name>` line of a gate that does `does`, with the keys `more`.
fn gate(name: &str, does: &str, more: &str) -> String {
    format!("  {name}: {{ module: hooks-policy-judge, kind: gate, settings: {{ do: \"{does}\", as: {name} }}, {more} }}\n")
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
    run(hooks.rank_route((None, attached), &view, &mut eligible))?;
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
fn a_refusal_keeps_a_4xx_status_and_only_an_exposed_message_is_appended() {
    let refused = |does: &str, more: &str| {
        let def = gate("g", does, &format!("prompt: ro, phase: [request]{more}"));
        at_stage(&opened(&def).expect("opens"), "request").expect("refused")
    };
    assert_eq!(refused("429", "").status, 429);
    assert_eq!(refused("503", "").status, 403, "a 5xx is core's alone");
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
        format!("  {name}: {{ module: hooks-policy-judge, kind: tap, settings: {{ do: pass, as: {name} }}, phase: [request, response]{more} }}\n")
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
