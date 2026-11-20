// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DESIGN-REFINE section 23: the CHILD arm. No grant, no unit, another instance or an anonymous
//! parent is DENIED; a payload over the grant is LIMIT before anything opens; the nest carries the
//! grant, one deadline and the parent's cancellation; a second ask answers the first child and the
//! nest route is called once.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use busbar_contract::records::VirtualKey;
use busbar_kernel::hook_child::{self, ChildParent, ChildReply, ChildRoute, Grant};
use busbar_kernel::host_services::{Nest, NestDone, NestReply};
use busbar_plugin_abi::host_side::caller::{CallStack, Caller, InstanceLimits};
use busbar_plugin_abi::host_side::needs::NeedErr;
use busbar_plugin_abi::types::KindCode;

use super::child_answer;

const HOOK: &str = "complexity";
const ANSWER: &[u8] = b"{\"label\":\"easy\",\"confidence\":0.9}";

fn grant() -> Grant {
    Grant {
        revision: 3,
        plane: "decisions".into(),
        operation: "POST".into(),
        target: "/classify".into(),
        target_binding: "classifier".into(),
        max_input_bytes: 64,
        max_output_bytes: 64,
        max_children: 1,
        timeout_ms: 1000,
        max_budget_micros: 1_000_000,
    }
}

/// The parent unit's nested dispatch: counts its calls, keeps every nest, and answers `reply`
/// (`None`: holds `done` unanswered).
struct Route {
    calls: AtomicUsize,
    nests: Mutex<Vec<Nest>>,
    held: Mutex<Vec<NestDone>>,
    reply: Option<NestReply>,
}

impl Route {
    fn answering(reply: Option<NestReply>) -> Arc<Self> {
        Arc::new(Route {
            calls: AtomicUsize::new(0),
            nests: Mutex::new(Vec::new()),
            held: Mutex::new(Vec::new()),
            reply,
        })
    }

    fn ok() -> Arc<Self> {
        Self::answering(Some(NestReply::Answered {
            status: 200,
            fields: Vec::new(),
            body: ANSWER.to_vec(),
        }))
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn release(&self, reply: NestReply) {
        let held: Vec<NestDone> =
            std::mem::take(&mut *self.held.lock().unwrap_or_else(PoisonError::into_inner));
        for done in held {
            done(reply.clone());
        }
    }
}

impl ChildRoute for Route {
    fn nest(&self, nest: Nest, done: NestDone) {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.nests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(nest);
        match &self.reply {
            Some(reply) => done(reply.clone()),
            None => self
                .held
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(done),
        }
    }
}

fn parent(route: &Arc<Route>, grant: Option<Grant>, principal: bool) -> Arc<ChildParent> {
    Arc::new(unit(route, grant, principal))
}

fn unit(route: &Arc<Route>, grant: Option<Grant>, principal: bool) -> ChildParent {
    ChildParent {
        hook: Arc::from(HOOK),
        grant: grant.map(Arc::new),
        unit: 41,
        depth: 0,
        principal: principal.then(|| {
            Arc::new(VirtualKey {
                id: "key-1".into(),
                enabled: true,
                ..VirtualKey::default()
            })
        }),
        ancestry: Vec::new(),
        cancellation: Arc::default(),
        children: Arc::default(),
        route: Arc::clone(route) as Arc<dyn ChildRoute>,
    }
}

fn caller(name: &'static str, kind: KindCode, deadline: Instant) -> Caller<'static> {
    Caller {
        plugin: "complexity",
        kind,
        name,
        instance: 7,
        slot: 0,
        chain: 1,
        deadline,
        stack: CallStack::default(),
        out_of_process: false,
        limits: InstanceLimits::default(),
    }
}

fn hook() -> Caller<'static> {
    caller(HOOK, KindCode::Hook, Instant::now() + Duration::from_secs(30))
}

fn answered() -> Result<ChildReply, NeedErr> {
    Ok(ChildReply {
        status: 200,
        body: Arc::from(ANSWER),
    })
}

#[tokio::test]
async fn no_grant_is_denied_and_nothing_opens() {
    let route = Route::ok();
    let got = hook_child::serving(
        Some(parent(&route, None, true)),
        child_answer(&hook(), b"classify"),
    )
    .await;
    assert_eq!(got, Err(NeedErr::Denied));
    assert_eq!(route.calls(), 0);
}

#[tokio::test]
async fn outside_a_unit_is_denied() {
    assert_eq!(
        child_answer(&hook(), b"classify").await,
        Err(NeedErr::Denied),
        "no hook call bound a parent"
    );
    assert_eq!(
        hook_child::serving(None, child_answer(&hook(), b"classify")).await,
        Err(NeedErr::Denied),
        "a hook call that serves no unit"
    );
}

#[tokio::test]
async fn another_instance_or_kind_is_denied() {
    let route = Route::ok();
    let p = parent(&route, Some(grant()), true);
    let deadline = Instant::now() + Duration::from_secs(30);
    for cx in [
        caller("pii", KindCode::Hook, deadline),
        caller(HOOK, KindCode::Plane, deadline),
    ] {
        let got = hook_child::serving(Some(Arc::clone(&p)), child_answer(&cx, b"classify")).await;
        assert_eq!(got, Err(NeedErr::Denied));
    }
    assert_eq!(route.calls(), 0);
}

#[tokio::test]
async fn an_anonymous_parent_is_denied() {
    let route = Route::ok();
    let got = hook_child::serving(
        Some(parent(&route, Some(grant()), false)),
        child_answer(&hook(), b"classify"),
    )
    .await;
    assert_eq!(got, Err(NeedErr::Denied));
    assert_eq!(route.calls(), 0);
}

#[tokio::test]
async fn a_grant_outside_its_bounds_is_denied() {
    let route = Route::ok();
    let wide = Grant {
        max_children: 2,
        ..grant()
    };
    let got = hook_child::serving(
        Some(parent(&route, Some(wide), true)),
        child_answer(&hook(), b"classify"),
    )
    .await;
    assert_eq!(got, Err(NeedErr::Denied));
    assert_eq!(route.calls(), 0);
}

#[tokio::test]
async fn payload_over_the_grant_is_limit_before_anything_opens() {
    let route = Route::ok();
    let p = parent(&route, Some(grant()), true);
    let over = vec![b'x'; 65];
    let got = hook_child::serving(Some(Arc::clone(&p)), child_answer(&hook(), &over)).await;
    assert_eq!(got, Err(NeedErr::Limit));
    assert_eq!(route.calls(), 0, "nothing opened");
    // Nothing ran: the hook's one child is still to be asked.
    let exact = vec![b'x'; 64];
    let got = hook_child::serving(Some(p), child_answer(&hook(), &exact)).await;
    assert_eq!(got, answered());
    assert_eq!(route.calls(), 1);
}

#[tokio::test]
async fn second_ask_returns_the_first_answer_and_the_nest_route_is_called_once() {
    let route = Route::ok();
    let p = parent(&route, Some(grant()), true);
    let cx = hook();
    let first = hook_child::serving(Some(Arc::clone(&p)), child_answer(&cx, b"first")).await;
    let second = hook_child::serving(Some(Arc::clone(&p)), child_answer(&cx, b"second")).await;
    assert_eq!(first, answered());
    assert_eq!(second, first, "the second ask answers the first child");
    assert_eq!(route.calls(), 1, "the nest route is called once");

    let nests = route.nests.lock().unwrap_or_else(PoisonError::into_inner);
    let nest = &nests[0];
    assert_eq!(nest.parent, 41);
    assert_eq!(nest.depth, 1);
    assert_eq!(nest.ask.verb, "POST");
    assert_eq!(nest.ask.target, "/classify");
    assert_eq!(nest.ask.body, b"first");
    assert_eq!(
        nest.principal.as_ref().map(|key| key.id.as_str()),
        Some("key-1"),
        "the child's caller is the parent's verified principal"
    );
    assert_eq!(
        nest.ancestry.iter().map(|h| &**h).collect::<Vec<_>>(),
        [HOOK]
    );
    let constraints = nest.constraints.as_ref().expect("a constrained nest");
    assert_eq!(*constraints.grant, grant());
    assert!(constraints.deadline <= cx.deadline);
    assert!(Arc::ptr_eq(&constraints.cancellation, &p.cancellation));
}

#[tokio::test]
async fn concurrent_asks_share_the_one_child() {
    let route = Route::answering(None);
    let p = parent(&route, Some(grant()), true);
    let cx = hook();
    let (a, b, ()) = hook_child::serving(Some(Arc::clone(&p)), async {
        tokio::join!(
            child_answer(&cx, b"a"),
            child_answer(&cx, b"b"),
            async {
                tokio::task::yield_now().await;
                route.release(NestReply::Answered {
                    status: 200,
                    fields: Vec::new(),
                    body: ANSWER.to_vec(),
                });
            }
        )
    })
    .await;
    assert_eq!(a, answered());
    assert_eq!(b, answered());
    assert_eq!(route.calls(), 1);
}

#[tokio::test]
async fn an_answer_over_the_grant_is_limit_and_stands() {
    let route = Route::answering(Some(NestReply::Answered {
        status: 200,
        fields: Vec::new(),
        body: vec![b'y'; 65],
    }));
    let p = parent(&route, Some(grant()), true);
    for _ in 0..2 {
        let got = hook_child::serving(Some(Arc::clone(&p)), child_answer(&hook(), b"x")).await;
        assert_eq!(got, Err(NeedErr::Limit));
    }
    assert_eq!(route.calls(), 1);
}

#[tokio::test]
async fn a_child_past_its_deadline_is_timeout_and_a_late_answer_changes_nothing() {
    let route = Route::answering(None);
    let quick = Grant {
        timeout_ms: 20,
        ..grant()
    };
    let p = parent(&route, Some(quick), true);
    let got = hook_child::serving(Some(Arc::clone(&p)), child_answer(&hook(), b"x")).await;
    assert_eq!(got, Err(NeedErr::Timeout));
    route.release(NestReply::Answered {
        status: 200,
        fields: Vec::new(),
        body: ANSWER.to_vec(),
    });
    let again = hook_child::serving(Some(p), child_answer(&hook(), b"x")).await;
    assert_eq!(again, Err(NeedErr::Timeout), "the first outcome stands");
    assert_eq!(route.calls(), 1);
}

#[tokio::test]
async fn an_unserved_child_is_denied() {
    let route = Route::answering(Some(NestReply::Unserved("refused at approve")));
    let got = hook_child::serving(
        Some(parent(&route, Some(grant()), true)),
        child_answer(&hook(), b"x"),
    )
    .await;
    assert_eq!(got, Err(NeedErr::Denied));
}

#[tokio::test]
async fn a_hook_asking_from_a_unit_it_initiated_is_denied() {
    let route = Route::ok();
    let p = Arc::new(ChildParent {
        ancestry: vec![Arc::from(HOOK)],
        ..Arc::try_unwrap(parent(&route, Some(grant()), true)).unwrap_or_else(|_| unreachable!())
    });
    let got = hook_child::serving(Some(p), child_answer(&hook(), b"x")).await;
    assert_eq!(got, Err(NeedErr::Denied));
    assert_eq!(route.calls(), 0);
}
