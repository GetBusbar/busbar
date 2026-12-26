// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Walks through a real node over loopback upstreams: what a fallback set's hooks screen, which members a forward may
//! reach, what a reload keeps, and what core's own endpoints answer.

use super::*;

use busbar_host::needs::Opening;

use crate::authn::{Chain, Link};
use crate::hooks::{HookRuntime, Rewrites};
use crate::snapshot::Walk;

/// Refuses every body shown to it at `send`, and marks every request document it rewrites with `#`.
mod screen {
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::hook::{self, Verdict};
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{tag as g, FactRec, Out, Records, Writer as _};
    use busbar_plugin_sdk::types::Bytes;
    use busbar_plugin_sdk::Hook;

    pub(super) struct Screen;

    impl Open for Screen {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            let mut points = [0u8; 8];
            let mask = (1u32 << hook::POINT_ROUTE)
                | (1u32 << hook::POINT_NOTIFY)
                | (1u32 << hook::POINT_REWRITE);
            points[..4].copy_from_slice(&mask.to_le_bytes());
            d.schema(r#"{"type":"object"}"#);
            d.methods(hook::M_ON);
            d.item(hook::tag::D_POINTS, &points);
        }
    }

    impl Hook for Screen {
        fn on(
            &self,
            _h: &Host,
            point: u32,
            view: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            let (mut stage, mut content) = (0, &[][..]);
            for rec in Records::new(view.get()).flatten() {
                match rec.tag {
                    g::FACT => {
                        if let Ok(fact) = rec.pod::<FactRec>() {
                            if fact.key == hook::S_STAGE {
                                stage = fact.value;
                            }
                        }
                    }
                    hook::tag::CONTENT => content = rec.body,
                    _ => {}
                }
            }
            let (verb, reject_status) = match point {
                hook::POINT_REWRITE => (hook::VERB_REWRITE, 0),
                hook::POINT_ROUTE if stage == hook::STAGE_SEND => (hook::VERB_REJECT, 451),
                _ => (hook::VERB_ABSTAIN, 0),
            };
            let verdict = Verdict {
                verb,
                reject_status,
            };
            out.put_pod(hook::tag::VERDICT, &verdict)
                .map_err(Fail::from)?;
            if verb == hook::VERB_REWRITE {
                let marked = [content, b"#"].concat();
                out.put(hook::tag::REWRITE, &marked).map_err(Fail::from)?;
            }
            Ok(())
        }
    }

    busbar_plugin_sdk::plugin!(Hook, Screen, name: "engine-audit-screen");
}

const HOOKS: &str = "\
config_version: 1
auth:
  chain: [anonymous]
hooks:
  deny:
    module: engine-audit-screen
    kind: gate
    stages: [send]
    prompt: ro
  redact:
    module: engine-audit-screen
    kind: gate
    stages: [route]
    prompt: rw
    on_error: reject
";

fn hooks_on(serving: &Serving) -> HookRuntime {
    let image = admit(
        Linked {
            alias: "engine-audit-screen",
            plugin: &screen::PLUGIN,
        },
        7,
    )
    .expect("hook fixture admitted");
    let settled = busbar_config::load::read(HOOKS).expect("config");
    let outbound = Arc::new(settled.outbound.clone());
    let opening = Opening::new(Arc::clone(&serving.transport), outbound, None);
    HookRuntime::open(&[image], &settled, &opening, None).expect("hooks open")
}

/// `a`, a set of `primary` alone, falling back to `b`, a set of `backup` alone that lists the hook `deny`.
fn screened_fallback(primary: u16, backup: u16) -> Serving {
    let a = Set {
        fallback: Some("b".to_owned()),
        ..make_set("a", vec![0])
    };
    let b = Set {
        hooks: vec!["deny".to_owned()],
        ..make_set("b", vec![1])
    };
    let members = vec![
        loopback_member("primary", primary),
        loopback_member("backup", backup),
    ];
    let serving = build_serving(members, vec![a, b], true);
    let hooks = Arc::new(hooks_on(&serving));
    serving.with_hooks(hooks)
}

#[test]
fn a_fallback_sets_send_gate_screens_what_the_fallback_would_send() {
    let primary = MockUpstream::start(200, &[], "primary");
    let backup = MockUpstream::start(200, &[], "backup");
    let node = build_node(screened_fallback(primary.port, backup.port));
    let served = send_on_node(&node, "a", &[]);
    assert_eq!(served.status, 200, "the primary set lists no gate");
    assert_eq!(served.body, b"primary");

    let servings = node.servings();
    servings[0].lanes[0]
        .unhealthy
        .store(true, Ordering::Release);
    let refused = send_on_node(&node, "a", &[]);
    assert_eq!(refused.status, 451, "the fallback set's gate refused it");
    assert_eq!(backup.hits(), 0, "nothing unscreened reaches its provider");
}

#[test]
fn every_sets_rewrite_hook_runs_once_a_request_on_the_document_so_far() {
    let hooks = hooks_on(&build_serving(Vec::new(), Vec::new(), true));
    let rt = busbar_host::rt::current_thread().expect("rt");
    let mut done = Rewrites::default();
    let doc = (&b"card"[..], None);
    let mut run = |attached: &[&str]| {
        let ran = hooks.rewrite_request((attached, None), &[], doc, &mut done);
        let changed = rt.block_on(ran).expect("no hook refuses");
        (changed, done.doc.as_deref().map(<[u8]>::to_vec))
    };
    let marked = Some(b"card#".to_vec());
    assert_eq!(run(&[]), (false, None), "the first set lists no such hook");
    assert_eq!(
        run(&["redact"]),
        (true, marked.clone()),
        "the next one's runs"
    );
    assert_eq!(run(&["redact"]), (false, marked), "and once a request");
}

#[test]
fn only_a_walk_no_hook_acts_on_takes_the_flat_path() {
    let plain = build_serving(
        vec![loopback_member("m", 1)],
        vec![make_set("s", vec![0])],
        true,
    )
    .with_hooks(Arc::new(HookRuntime::default()));
    assert!(!plain.walk_is_hooked(Walk::Set(&plain.snapshot.sets[0])));
    assert!(!plain.walk_is_hooked(Walk::Member(0)));

    let screened = screened_fallback(1, 1);
    let sets = &screened.snapshot.sets;
    assert!(
        screened.walk_is_hooked(Walk::Set(&sets[0])),
        "its fallback's gate may yet act on the walk"
    );
    assert!(screened.walk_is_hooked(Walk::Set(&sets[1])));
    assert!(!screened.walk_is_hooked(Walk::Member(0)));
}

/// `pool`: `one` of the provider `other`, then `two` of `wanted`.
fn two_providers(one: u16, two: u16) -> Node {
    let of = |name: &str, provider: &str, port| Member {
        provider: provider.to_owned(),
        ..loopback_member(name, port)
    };
    let members = vec![of("one", "other", one), of("two", "wanted", two)];
    build_node(build_serving(
        members,
        vec![make_set("pool", vec![0, 1])],
        true,
    ))
}

#[test]
fn a_stated_provider_is_the_only_one_walked() {
    let (one, two) = (
        MockUpstream::start(200, &[], "one"),
        MockUpstream::start(200, &[], "two"),
    );
    let node = two_providers(one.port, two.port);
    let served = send_on_node(&node, "pool", &[(PROVIDER_HEADER, "wanted")]);
    assert_eq!((served.status, one.hits(), two.hits()), (200, 0, 1));
    assert_eq!(served.body, b"two");

    // Its only member down, the walk ends: no other provider's stands in.
    let servings = node.servings();
    servings[0].lanes[1]
        .unhealthy
        .store(true, Ordering::Release);
    let refused = send_on_node(&node, "pool", &[(PROVIDER_HEADER, "wanted")]);
    assert_eq!((refused.status, one.hits()), (503, 0));

    let unserved = send_on_node(&node, "pool", &[(PROVIDER_HEADER, "absent")]);
    assert_eq!((unserved.status, one.hits(), two.hits()), (404, 0, 1));
}

#[test]
fn a_pinned_forward_reaches_its_upstream_or_none() {
    let (one, two) = (
        MockUpstream::start(200, &[], "one"),
        MockUpstream::start(200, &[], "two"),
    );
    let node = two_providers(one.port, two.port);
    let served = send_on_node(&node, "pool", &[(UPSTREAM_HEADER, "two")]);
    assert_eq!((served.status, one.hits(), two.hits()), (200, 0, 1));
    let gone = send_on_node(&node, "pool", &[(UPSTREAM_HEADER, "gone")]);
    assert_eq!((gone.status, one.hits(), two.hits()), (404, 0, 1));
}

#[test]
fn a_reload_keeps_the_lane_of_a_member_that_still_dials_the_same_place() {
    let serving = |port| build_serving(vec![loopback_member("m", port)], Vec::new(), true);
    let node = build_node(serving(1));
    let old = node.servings();
    old[0].lanes[0]
        .retry_after_until_ms
        .store(u64::MAX, Ordering::Release);
    old[0].lanes[0].unhealthy.store(true, Ordering::Release);

    node.swap(vec![serving(1)]);
    let kept = node.servings();
    assert!(Arc::ptr_eq(&old[0].lanes[0], &kept[0].lanes[0]));
    assert!(!kept[0].lane_open(0), "its Retry-After floor still holds");
    assert!(
        !kept[0].lanes[0].unhealthy.load(Ordering::Acquire),
        "with no probe configured nothing would ever lift a probe's verdict"
    );
    assert!(Arc::ptr_eq(&old[0].signals, &kept[0].signals));

    node.swap(vec![serving(2)]);
    let moved = node.servings();
    assert!(
        moved[0].lane_open(0),
        "a member dialled elsewhere starts new"
    );
}

#[test]
fn a_benched_members_share_is_split_by_weight_across_the_rest() {
    let set = Set {
        weights: vec![8, 1, 1],
        explicit_weights: true,
        ..make_set("pool", vec![0, 1, 2])
    };
    let members = (0..3).map(|n| loopback_member(&format!("m{n}"), 1));
    let serving = build_serving(members.collect(), vec![set], true);
    let walk = Walk::Set(&serving.snapshot.sets[0]);
    let leads = |turns: usize| {
        let mut seen = [0usize; 3];
        for _ in 0..turns {
            let mut order = serving.order(walk, &mut None);
            let at = order.find(|&at| serving.lane_usable(at)).expect("a member");
            seen[at] += 1;
        }
        seen
    };
    assert_eq!(leads(100), [80, 10, 10]);
    serving.lanes[0].unhealthy.store(true, Ordering::Release);
    assert_eq!(leads(100), [0, 50, 50]);
}

fn request_on(node: &Node, method: &str, path: &str) -> Capture {
    let mut head = Reply::new();
    head.put_text(g::H_METHOD, method).expect("method fits");
    head.put_text(g::H_PATH, path).expect("path fits");
    let req = Request {
        head: head.as_bytes().to_vec(),
        ..Request::default()
    };
    let mut cap = Capture::default();
    busbar_host::carriers::complete(node.serve(&req, &mut cap)).expect("runtime");
    cap
}

#[test]
fn stats_lists_the_lanes_a_caller_reaches_through_its_sets() {
    let members = vec![loopback_member("held", 1), loopback_member("apart", 1)];
    let serving = build_serving(members, vec![make_set("smart", vec![0])], true);
    let node = Node::new(vec![serving])
        .authenticating(Chain(vec![Link::Anonymous]))
        .granting(&[busbar_config::Binding {
            member: "anonymous".to_owned(),
            role: "*".to_owned(),
            grants: vec![("allowed_pools".to_owned(), vec!["smart".to_owned()])],
            group: None,
            admin_scope: None,
        }]);
    let stats = request_on(&node, "GET", "/stats");
    assert_eq!(stats.status, 200);
    let body = String::from_utf8(stats.body).expect("utf-8");
    let lanes = body.split(']').next().unwrap_or_default();
    assert!(lanes.contains(r#""held""#), "{body}");
    assert!(!lanes.contains(r#""apart""#), "{body}");
}

#[test]
fn a_wrong_method_on_the_connect_path_states_the_right_one() {
    let node = Node::default().authenticating(Chain(vec![Link::Anonymous]));
    let refused = request_on(&node, "POST", crate::connections::CONNECT_PATH);
    assert_eq!(refused.status, 405);
    assert_eq!(refused.values("allow"), ["GET"]);
}

#[test]
fn the_route_target_names_only_a_member_that_answered() {
    let served = MockUpstream::start(200, &[], "ok");
    let node = build_node(build_serving(
        vec![loopback_member("m", served.port)],
        Vec::new(),
        true,
    ))
    .route_headers(true);
    let ok = send_on_node(&node, "m", &[]);
    assert_eq!(ok.values("x-busbar-route-policy"), ["1"]);
    assert_eq!(ok.values("x-busbar-route-target"), ["m"]);

    let node = build_node(build_serving(
        vec![refused_plaintext_member("m")],
        Vec::new(),
        true,
    ))
    .route_headers(true);
    let failed = send_on_node(&node, "m", &[]);
    assert_eq!(failed.status, 503);
    assert_eq!(failed.values("x-busbar-route-policy"), ["1"]);
    assert!(failed.values("x-busbar-route-target").is_empty());
}
