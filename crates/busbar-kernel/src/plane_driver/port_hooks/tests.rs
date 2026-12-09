// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_contract::kept::Text;
use busbar_plugin_sdk::kinds::hook::hook as abi;
use busbar_ports::hook::{HookAnswer, HookCall, HookView};
use busbar_ports::CallCx;
use std::sync::Mutex;

struct NoChildren;
impl crate::host_services::NestRoute for NoChildren {
    fn nest(
        &self,
        _: crate::host_services::InvocationContext,
        _: crate::host_services::Nest,
        _: crate::host_services::NestDone,
    ) {
        panic!("this hook test has no child operation")
    }
}
pub(crate) struct Fixture {
    pub(crate) context: crate::host_services::InvocationContext,
    _admission: crate::host_services::NativeInvocationAdmission,
    pub(crate) selected: Selected,
}
impl Fixture {
    pub(crate) fn new() -> Self {
        Self::with_bound(16)
    }
    fn with_bound(bound: usize) -> Self {
        use crate::host_services::{InvocationContext, KernelServices, ServingGeneration};
        let core = Arc::new(KernelServices::new().with_workers(Arc::new(
            crate::host_services::OffloadWorkers::new(tokio::runtime::Handle::current(), bound),
        )));
        let caller = busbar_contract::services::Caller::for_test(
            Arc::from("native-test"),
            busbar_contract::kinds::codes::KindCode::Plane,
        );
        let admission = core.admit_native_invocation(&caller).unwrap();
        core.units()
            .admitted_for(7, &caller, crate::host_units::UnitRecord::default());
        let generation = Arc::new(ServingGeneration::new(core, Arc::new(NoChildren)));
        Self {
            context: InvocationContext::new(generation, caller, 7).unwrap(),
            _admission: admission,
            selected: Selected {
                rewrites: Arc::default(),
                gates: Arc::default(),
                policy: None,
                taps: Taps::default(),
                key: None,
                budget: Vec::new(),
                rate_headroom: None,
                cost: Arc::new(CostBasis::resolve_parts(None, 0, &Default::default())),
                reads: Arc::new(|_, _, _, _| Box::pin(async { Ok(()) })),
                counters: None,
                output: Arc::default(),
                allow_unread_output: false,
            },
        }
    }
    /// The fixture with the node's own access recorder: every read a call confirms is sealed on
    /// the returned journal exactly as `NativeHookBindings` has it sealed.
    async fn recording() -> (Self, Arc<crate::audit::amend::NodeAmendments>) {
        let journal = Arc::new(crate::audit::amend::NodeAmendments::new());
        journal
            .bind(
                Some(Arc::new(Durable)),
                0,
                &crate::teller::Kernel::new().durability_token(),
            )
            .await
            .unwrap();
        let mut fixture = Self::new();
        fixture.selected.reads = {
            let journal = journal.clone();
            Arc::new(move |names, principal, dialect, access| {
                let journal = journal.clone();
                Box::pin(async move {
                    crate::audit::amend::hook_reads(&journal, names, principal, dialect, access)
                        .await
                })
            })
        };
        (fixture, journal)
    }
    async fn invoke(
        &self,
        call: &Arc<Call>,
        projection: &Projection,
    ) -> Result<call::Reply, call::Failed> {
        let lent = Lent::of(self, Vec::new(), Vec::new());
        let input = lent.input(projection, self);
        call::one(call, abi::POINT_ROUTE, &input).await
    }
}
/// An amendment sink that confirms every amendment at once.
struct Durable;
impl crate::audit::amend::AmendSink for Durable {
    fn sealed(
        &self,
        _: &crate::audit::amend::Amendment,
    ) -> Result<
        busbar_kernel_audit::amend::AmendCommit,
        busbar_kernel_audit::amend::AmendPersistError,
    > {
        Ok(Box::pin(async { Ok(()) }))
    }
}
/// What a hook input shares, owned by the test: the fixture's selection as it stands, member set
/// `pool`, protocol `test`, no principal, request 7.
struct Lent {
    selected: Arc<Selected>,
    scope: Arc<crate::plane_driver::RoutedScope>,
    protocol: Arc<str>,
    candidates: Candidates,
    quantities: Arc<Quantities>,
}
impl Lent {
    fn of(
        fixture: &Fixture,
        candidates: Vec<CandidateView>,
        quantities: Vec<(Box<str>, f64)>,
    ) -> Self {
        Self {
            selected: Arc::new(fixture.selected.clone()),
            scope: Arc::new(crate::plane_driver::RoutedScope {
                member_set: Text::fixed("pool"),
                container: Text::EMPTY,
            }),
            protocol: Arc::from("test"),
            candidates: Candidates::new(candidates),
            quantities: Arc::new(Quantities(quantities)),
        }
    }
    fn input<'a>(&'a self, projection: &'a Projection, fixture: &'a Fixture) -> call::Input<'a> {
        call::Input {
            projection,
            selected: &self.selected,
            scope: &self.scope,
            protocol: &self.protocol,
            principal: None,
            request_id: 7,
            grant: None,
            candidates: &self.candidates,
            quantities: &self.quantities,
            stage: None,
            context: &fixture.context,
            output: None,
        }
    }
}
#[derive(Default, Debug)]
struct Seen {
    prompt: bool,
    body: bool,
    identity: bool,
    end_user: bool,
    costs: Vec<Vec<(String, f64, Option<f64>)>>,
}
struct Spy {
    facts: u64,
    seen: Mutex<Vec<Seen>>,
}
impl HookPort for Spy {
    fn points(&self) -> u32 {
        (1 << abi::POINT_ROUTE) | (1 << abi::POINT_REWRITE) | (1 << abi::POINT_NOTIFY)
    }
    fn facts(&self) -> u64 {
        self.facts
    }
    fn on<'a>(&'a self, _: CallCx, _: u32, view: &'a HookView<'a>) -> HookCall<'a> {
        self.seen.lock().unwrap().push(Seen {
            prompt: view.conversation.is_some(),
            body: view.body.is_some(),
            identity: view.identity.is_some(),
            end_user: view
                .signals
                .iter()
                .any(|(key, _)| *key == busbar_plugin_sdk::fail::fact::PJ_END_USER),
            costs: view
                .candidates
                .iter()
                .map(|candidate| {
                    candidate
                        .cost_terms
                        .iter()
                        .map(|term| {
                            (
                                term.class.to_owned(),
                                term.expected_units,
                                term.price_per_unit,
                            )
                        })
                        .collect()
                })
                .collect(),
        });
        HookCall::Done(Ok(abstain()))
    }
}
fn abstain() -> HookAnswer {
    HookAnswer {
        verb: abi::VERB_ABSTAIN,
        reject_status: None,
        order: Vec::new(),
        restrict: Vec::new(),
        message: None,
        rewrite: None,
    }
}
pub(crate) fn configured(
    port: Arc<dyn HookPort>,
    prompt: PromptAccess,
    user: UserAccess,
) -> Arc<Call> {
    Arc::new(Call {
        name: Arc::from("configured-name"),
        port,
        timeout: Duration::from_secs(1),
        output_window: crate::config::DEFAULT_OUTPUT_WINDOW_BYTES,
        prompt,
        user,
        signals: RequestedSignals::default(),
        on_error: PolicyOnError::Weighted,
        on_empty: PolicyOnError::Reject,
        fallbacks: Vec::new(),
        strategy: None,
        child_dispatch: None,
        meter: Default::default(),
    })
}
fn projection() -> Projection {
    Projection {
        facts: vec![(
            busbar_plugin_sdk::fail::fact::PJ_END_USER,
            FactVal::Text("private-user".into()),
        )],
        fields: Vec::new(),
        conversation: Some(Arc::new(b"generic-conversation".to_vec().into())),
        content_type: None,
    }
}

/// Hook 3.0, what one call is lent. The conversation: the operator's `prompt` grant AND the
/// image's `FB_WANTS_CONTENT`. The caller (here the end user the plane projected): the
/// operator's `user` grant alone, as v1.5.5 gave it; an image has no bit to ask for it (bit 4,
/// the retired `FB_WANTS_IDENTITY`, changes nothing set or clear), which is what lets
/// `hook-webrequest`, which declares `FB_WANTS_CONTENT` only, forward the caller a `user: ro`
/// grant gives it. The raw body and the verified identity records: never, whatever is granted
/// or declared.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_is_lent_the_prompt_by_grant_and_demand_and_the_caller_by_the_operators_grant_alone()
{
    /// The fact bits hook 2.0 retired: 2 (`FB_WANTS_BODY`) and 4 (`FB_WANTS_IDENTITY`).
    const RETIRED: u64 = 2 | 4;
    assert_eq!(abi::FB_RETIRED, RETIRED);
    for prompt in [PromptAccess::No, PromptAccess::Ro, PromptAccess::Rw] {
        for user in [UserAccess::No, UserAccess::Ro] {
            for demand in [
                0,
                abi::FB_WANTS_CONTENT,
                RETIRED,
                abi::FB_WANTS_CONTENT | RETIRED,
            ] {
                let fixture = Fixture::new();
                let spy = Arc::new(Spy {
                    facts: demand,
                    seen: Mutex::default(),
                });
                let call = configured(spy.clone(), prompt, user);
                assert!(fixture.invoke(&call, &projection()).await.is_ok());
                let seen = spy.seen.lock().unwrap();
                assert_eq!(seen.len(), 1);
                assert_eq!(
                    seen[0].prompt,
                    prompt.sends_prompt() && demand & abi::FB_WANTS_CONTENT != 0
                );
                assert_eq!(
                    seen[0].end_user,
                    user.sends_user(),
                    "the operator's `user` grant, and only it, lends the caller (demand {demand:#x})"
                );
                assert!(
                    !seen[0].identity,
                    "the verified identity records are not part of a hook 2.0 view"
                );
                assert!(!seen[0].body, "BODY has no operator grant");
            }
        }
    }
}

/// THE RECORD NAMES WHAT CROSSED, AND ONLY IT. At every point a hook is heard (a decision, a
/// rewrite, a tap), with and without the `prompt` grant and with and without the `user` grant, the
/// node's journal seals one access for the call naming `content` when it was lent the
/// conversation and `identity` when it was shown the caller, and nothing when it was handed
/// neither. RED: a hook granted `user` and not `prompt` was recorded as having read the content
/// too (v1.5.5 recorded nothing for it), so the audit said content crossed when it did not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hook_access_is_recorded_as_exactly_what_the_call_was_handed() {
    for point in [abi::POINT_ROUTE, abi::POINT_REWRITE, abi::POINT_NOTIFY] {
        for prompt in [PromptAccess::No, PromptAccess::Ro, PromptAccess::Rw] {
            for user in [UserAccess::No, UserAccess::Ro] {
                let (fixture, journal) = Fixture::recording().await;
                let spy = Arc::new(Spy {
                    facts: abi::FB_WANTS_CONTENT,
                    seen: Mutex::default(),
                });
                let call = configured(spy.clone(), prompt, user);
                let projection = projection();
                let lent = Lent::of(&fixture, Vec::new(), Vec::new());
                let input = lent.input(&projection, &fixture);
                let case = format!(
                    "point {point}, prompt {}, user {}",
                    prompt.sends_prompt(),
                    user.sends_user()
                );
                assert!(call::one(&call, point, &input).await.is_ok(), "{case}");
                let seen = spy.seen.lock().unwrap();
                assert_eq!(seen.len(), 1, "{case}");
                assert_eq!(seen[0].prompt, prompt.sends_prompt(), "{case}");
                assert_eq!(seen[0].end_user, user.sends_user(), "{case}");
                let mut crossed = Vec::new();
                if seen[0].prompt {
                    crossed.push("content".to_owned());
                }
                if seen[0].end_user {
                    crossed.push("identity".to_owned());
                }
                let expected = if crossed.is_empty() {
                    Vec::new()
                } else {
                    vec![crossed]
                };
                let recorded: Vec<Vec<String>> = journal
                    .recent()
                    .iter()
                    .map(|amendment| match &amendment.body {
                        crate::audit::amend::AmendBody::Access(access) => {
                            assert_eq!(access.name, "configured-name", "{case}");
                            access.fields.clone()
                        }
                        other => panic!("{case}: a hook read sealed as {other:?}"),
                    })
                    .collect();
                assert_eq!(
                    recorded, expected,
                    "{case}: the record names what crossed, and only it"
                );
            }
        }
    }
}

/// A hook is heard in two places and nowhere else: once the request's walk is resolved and
/// before its money is asked, and while its unit runs. RED before hooks ran on the native path:
/// a request whose money was not yet admitted could call no hook at all, so a hook could only be
/// heard after the unit was opened and the money held.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hook_is_heard_once_the_walk_is_resolved_and_never_before() {
    use crate::host_services::{InvocationContext, KernelServices, ServingGeneration};
    use crate::plane_driver::request_admission::{RequestAllocation, RequestRoutes};
    let core = Arc::new(KernelServices::new().with_workers(Arc::new(
        crate::host_services::OffloadWorkers::new(tokio::runtime::Handle::current(), 16),
    )));
    let caller = busbar_contract::services::Caller::for_test(
        Arc::from("seat"),
        busbar_contract::kinds::codes::KindCode::Plane,
    );
    let _admission = core.admit_native_invocation(&caller).unwrap();
    assert!(core.units().pre_admitted_for(
        41,
        &caller,
        crate::host_units::UnitRecord {
            principal: Some(Arc::new(busbar_contract::records::VirtualKey {
                id: "payer".into(),
                enabled: true,
                ..Default::default()
            })),
            depth: 0,
            delegate: None,
        }
    ));
    let context = InvocationContext::new(
        Arc::new(ServingGeneration::new(core, Arc::new(NoChildren))),
        caller,
        41,
    )
    .unwrap();
    let mut fixture = Fixture::new();
    fixture.context = context.clone();
    let spy = Arc::new(Spy {
        facts: 0,
        seen: Mutex::default(),
    });
    let call = configured(spy.clone(), PromptAccess::No, UserAccess::No);
    let projection = Projection::default();

    // Registered, nothing resolved: the key's grant of the walk is not judged yet.
    assert!(!context.hooks_allowed());
    assert!(context.hook_grant().is_none());
    assert!(matches!(
        fixture.invoke(&call, &projection).await,
        Err(call::Failed::Port)
    ));
    let allocation = RequestAllocation::new(
        context.clone(),
        Arc::new(CostBasis::resolve_parts(None, 0, &Default::default())),
        100,
    )
    .unwrap();
    assert!(matches!(
        fixture.invoke(&call, &projection).await,
        Err(call::Failed::Port)
    ));
    assert!(
        spy.seen.lock().unwrap().is_empty(),
        "no hook is shown a request whose walk is not resolved"
    );

    // The walk is resolved and the money not asked: the hook is heard, and no effect is allowed.
    let receipt = allocation
        .local(&RequestRoutes::new("seat", None, None, None).unwrap())
        .unwrap();
    assert!(context.hooks_allowed());
    assert!(!context.effects_allowed());
    assert!(fixture.invoke(&call, &projection).await.is_ok());
    assert_eq!(spy.seen.lock().unwrap().len(), 1);

    // A notification fired now is handed over after the request has ended; nothing else is.
    let grant = context
        .hook_grant()
        .expect("a resolved request allows hooks");
    drop(receipt);
    assert!(!context.hooks_allowed(), "the admission ended unpaid");
    assert!(matches!(
        fixture.invoke(&call, &projection).await,
        Err(call::Failed::Port)
    ));
    let other = Fixture::new();
    let foreign = other.context.hook_grant().expect("an admitted unit");
    let lent = Lent::of(&fixture, Vec::new(), Vec::new());
    let mut input = lent.input(&projection, &fixture);
    input.grant = Some(&grant);
    assert!(call::one(&call, abi::POINT_NOTIFY, &input).await.is_ok());
    assert_eq!(spy.seen.lock().unwrap().len(), 2);

    // Another request's grant hands nothing over for this one.
    input.grant = Some(&foreign);
    assert!(matches!(
        call::one(&call, abi::POINT_NOTIFY, &input).await,
        Err(call::Failed::Port)
    ));
    assert_eq!(spy.seen.lock().unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unconfirmed_content_read_cannot_escape_through_weighted_fallback() {
    let mut fixture = Fixture::new();
    fixture.selected.reads = Arc::new(|_, _, _, _| Box::pin(std::future::pending()));
    let spy = Arc::new(Spy {
        facts: abi::FB_WANTS_CONTENT,
        seen: Mutex::default(),
    });
    let mut call = configured(spy.clone(), PromptAccess::Ro, UserAccess::No);
    Arc::get_mut(&mut call).unwrap().timeout = Duration::from_millis(20);
    let projection = projection();
    let lent = Lent::of(&fixture, Vec::new(), Vec::new());
    let input = lent.input(&projection, &fixture);
    let mut ran = Vec::new();
    let answer = call::chain(&call, abi::POINT_ROUTE, &input, &mut ran).await;
    assert!(matches!(answer, Err(call::Failed::Unconfirmed)));
    assert!(spy.seen.lock().unwrap().is_empty());
    assert_eq!(ran.len(), 1);
    assert!(ran[0].failed);
}

#[test]
fn rewrites_drop_stale_shape_and_overlay_only_actual_plane_facts() {
    use busbar_plugin_sdk::fail::fact::*;
    let mut projected = projection();
    projected.facts.extend([
        (PJ_TOTAL_CHARS, FactVal::U(900)),
        (PJ_TEXT_COMPLETE, FactVal::U(1)),
        (PJ_MEMBER, FactVal::Text("m".into())),
    ]);
    let mut answer = Answer::default();
    answer.facts = vec![(PJ_TOTAL_CHARS, FactVal::U(3))];
    projected.rewritten(b"new".to_vec().into(), &mut answer);
    assert_eq!(
        projected.conversation.as_deref().map(|bytes| &**bytes),
        Some(&b"new"[..])
    );
    assert!(projected.facts.contains(&(PJ_TOTAL_CHARS, FactVal::U(3))));
    assert!(!projected
        .facts
        .iter()
        .any(|(key, _)| *key == PJ_TEXT_COMPLETE));
    assert!(projected
        .facts
        .contains(&(PJ_MEMBER, FactVal::Text("m".into()))));
    projected.shape();
    assert!(projected.conversation.is_none());
    assert!(!projected.facts.iter().any(|(key, _)| *key == PJ_END_USER));
}

/// E01 phase 2 item 5 (ARCH-E13): the plane's PROJECT_FIELDs are kept by the names it declared (a
/// later statement of a name replaces the earlier one) and its CONTENT with its declared type; the
/// shaped projection keeps neither the content nor the plane's `end_user`.
#[test]
fn a_plane_stated_projection_is_kept_by_name_and_type_and_shaped_off_with_the_end_user() {
    let mut answer = Answer::default();
    answer.fields = vec![
        ("turns".into(), "1".into()),
        (FIELD_END_USER.into(), "someone".into()),
    ];
    answer.content = Some(("chat1".into(), b"doc".to_vec().into()));
    let mut projected = Projection::default();
    projected.absorb(&mut answer);
    let mut again = Answer::default();
    again.fields = vec![("turns".into(), "2".into())];
    projected.absorb(&mut again);
    assert_eq!(
        projected.fields,
        vec![
            (
                Box::<str>::from(FIELD_END_USER),
                Box::<str>::from("someone")
            ),
            (Box::<str>::from("turns"), Box::<str>::from("2")),
        ]
    );
    assert_eq!(projected.content_type.as_deref(), Some("chat1"));
    assert_eq!(
        projected.conversation.as_deref().map(|bytes| &**bytes),
        Some(&b"doc"[..])
    );
    projected.shape();
    assert!(!projected
        .fields
        .iter()
        .any(|(name, _)| &**name == FIELD_END_USER));
    assert!(projected.conversation.is_none() && projected.content_type.is_none());
}

#[test]
fn quantities_are_the_operators_expectations_without_fabricating_zero() {
    let classes = vec![
        UsageClass {
            class: "explicit".into(),
            expected_units: Some(99.0),
        },
        UsageClass {
            class: "default".into(),
            expected_units: Some(4.0),
        },
        UsageClass {
            class: "missing".into(),
            expected_units: None,
        },
        UsageClass {
            class: "bad".into(),
            expected_units: Some(f64::NAN),
        },
    ];
    let mut out = Vec::new();
    quantities(&classes, &mut out);
    assert_eq!(
        out,
        vec![("explicit".into(), 99.0), ("default".into(), 4.0)]
    );
}

/// The stage narrows its candidate list in place while it is the list's only holder, copies the
/// kept members only when a hook call or a tap still holds the list and a member is really
/// removed, and leaves the holder's list as it was.
#[test]
fn candidates_narrow_in_place_and_copy_only_for_a_live_holder() {
    let view = |idx| CandidateView {
        facts: CandidateFacts {
            idx,
            ..Default::default()
        },
        lane: Text::from(Arc::<str>::from(format!("lane-{idx}"))),
    };
    let idxs = |list: &Candidates| list.iter().map(|c| c.facts.idx).collect::<Vec<_>>();
    let mut list = Candidates::new((0..4).map(view).collect());
    let first = Arc::as_ptr(&list.all);
    list.keep_only(|c| [0, 1, 2, 3].contains(&c.facts.idx));
    assert_eq!(Arc::as_ptr(&list.all), first);
    assert_eq!(idxs(&list), [0, 1, 2, 3]);
    // The only holder: narrowed in place, in the list's order.
    list.keep_only(|c| [3, 1].contains(&c.facts.idx));
    assert_eq!(Arc::as_ptr(&list.all), first);
    assert_eq!(idxs(&list), [1, 3]);
    let held = list.clone();
    // Held, but nothing removed: no copy.
    list.keep_only(|c| [1, 3].contains(&c.facts.idx));
    assert_eq!(Arc::as_ptr(&list.all), first);
    // Held, and a member removed: the stage copies what it keeps; the holder's list is untouched.
    list.keep_only(|c| [3].contains(&c.facts.idx));
    assert_ne!(Arc::as_ptr(&list.all), first);
    assert_eq!(idxs(&list), [3]);
    assert_eq!(idxs(&held), [1, 3]);
    assert_eq!(Arc::strong_count(&held.all), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_cost_terms_price_exact_lanes_and_keep_unpriced_expectations() {
    let mut fixture = Fixture::new();
    let card=serde_json::from_value(serde_json::json!({"plane/lane-a":{"units":{"units":"0.5"}},"plane/lane-b":{"units":{"units":2}}})).unwrap();
    fixture.selected.cost = Arc::new(CostBasis::resolve_parts(
        Some(&card),
        0,
        &Default::default(),
    ));
    let spy = Arc::new(Spy {
        facts: 0,
        seen: Mutex::default(),
    });
    let mut call = configured(spy.clone(), PromptAccess::No, UserAccess::No);
    Arc::get_mut(&mut call)
        .unwrap()
        .signals
        .insert(busbar_contract::signal::Signal::CandidateRouteCost);
    let candidates = ["plane/lane-a", "plane/lane-b", "unknown"]
        .into_iter()
        .enumerate()
        .map(|(idx, lane)| CandidateView {
            facts: CandidateFacts {
                idx,
                wire_name: Text::fixed("same-display-name"),
                ..Default::default()
            },
            lane: Text::fixed(lane),
        })
        .collect::<Vec<_>>();
    let projection = Projection::default();
    let quantities = vec![("units".into(), 3.0)];
    let lent = Lent::of(&fixture, candidates, quantities);
    let input = lent.input(&projection, &fixture);
    assert!(call::one(&call, abi::POINT_ROUTE, &input).await.is_ok());
    let seen = spy.seen.lock().unwrap();
    assert_eq!(
        seen[0].costs,
        vec![
            vec![("units".into(), 3.0, Some(0.5))],
            vec![("units".into(), 3.0, Some(2.0))],
            vec![("units".into(), 3.0, None)]
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_native_calls_do_not_block_each_others_deadlines() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;

    struct Slow {
        entered: Arc<tokio::sync::Notify>,
        release: Mutex<mpsc::Receiver<()>>,
        finished: Arc<AtomicBool>,
    }
    impl HookPort for Slow {
        fn points(&self) -> u32 {
            1 << abi::POINT_ROUTE
        }
        fn facts(&self) -> u64 {
            0
        }
        fn on<'a>(&'a self, _: CallCx, _: u32, _: &'a HookView<'a>) -> HookCall<'a> {
            self.entered.notify_one();
            let released = self
                .release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5));
            self.finished.store(true, Ordering::Release);
            released.expect("the test releases the slow hook");
            HookCall::Done(Ok(abstain()))
        }
    }
    let fixture = Fixture::new();
    let entered = Arc::new(tokio::sync::Notify::new());
    let finished = Arc::new(AtomicBool::new(false));
    let (release, waiting) = mpsc::channel();
    let mut slow = configured(
        Arc::new(Slow {
            entered: entered.clone(),
            release: Mutex::new(waiting),
            finished: finished.clone(),
        }),
        PromptAccess::No,
        UserAccess::No,
    );
    Arc::get_mut(&mut slow).unwrap().timeout = Duration::from_millis(250);
    let spy = Arc::new(Spy {
        facts: 0,
        seen: Mutex::default(),
    });
    let fast = configured(spy.clone(), PromptAccess::No, UserAccess::No);
    let projection = Projection::default();
    let (slow_result, fast_result) = tokio::join!(fixture.invoke(&slow, &projection), async {
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .expect("the slow hook entered");
        fixture.invoke(&fast, &projection).await
    });
    let was_blocked = !finished.load(Ordering::Acquire);
    let _ = release.send(());
    assert!(
        was_blocked,
        "both results arrived while the slow hook waited"
    );
    assert!(matches!(slow_result, Err(call::Failed::Port)));
    assert!(fast_result.is_ok());
    assert_eq!(spy.seen.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fallbacks_reapply_their_own_grants_and_report_their_configured_names() {
    struct Unavailable;
    impl HookPort for Unavailable {
        fn points(&self) -> u32 {
            1 << abi::POINT_ROUTE
        }
        fn facts(&self) -> u64 {
            abi::FB_WANTS_CONTENT
        }
        fn on<'a>(&'a self, _: CallCx, _: u32, view: &'a HookView<'a>) -> HookCall<'a> {
            assert!(view.conversation.is_none());
            assert!(view.identity.is_none());
            assert!(
                !view
                    .signals
                    .iter()
                    .any(|(key, _)| *key == busbar_plugin_sdk::fail::fact::PJ_END_USER),
                "a call granted no `user` is shown no caller, whatever its fallback is granted"
            );
            HookCall::Done(Err(busbar_ports::PortError::Refused {
                code: busbar_plugin_sdk::fail::refused::R_UNSUPPORTED,
                text: "unavailable".into(),
                error: None,
            }))
        }
    }
    let mut fixture = Fixture::new();
    let reads = Arc::new(Mutex::new(Vec::new()));
    fixture.selected.reads = {
        let reads = reads.clone();
        Arc::new(move |names, _, _, access| {
            reads
                .lock()
                .unwrap()
                .extend(names.iter().map(|name| (name.to_string(), access)));
            Box::pin(async { Ok(()) })
        })
    };
    let spy = Arc::new(Spy {
        facts: abi::FB_WANTS_CONTENT,
        seen: Mutex::default(),
    });
    let mut fallback = configured(spy.clone(), PromptAccess::Ro, UserAccess::Ro);
    Arc::get_mut(&mut fallback).unwrap().name = Arc::from("fallback-configured-name");
    let mut primary = configured(Arc::new(Unavailable), PromptAccess::No, UserAccess::No);
    Arc::get_mut(&mut primary).unwrap().fallbacks.push(fallback);
    let projection = projection();
    let lent = Lent::of(&fixture, Vec::new(), Vec::new());
    let input = lent.input(&projection, &fixture);
    let mut ran = Vec::new();
    let result = call::chain(&primary, abi::POINT_ROUTE, &input, &mut ran).await;
    let Ok((called, answer)) = result else {
        panic!("the bounded fallback should answer")
    };
    assert_eq!(&*called.name, "fallback-configured-name");
    assert_eq!(answer.verb, abi::VERB_ABSTAIN);
    assert_eq!(
        *reads.lock().unwrap(),
        vec![(
            "fallback-configured-name".into(),
            crate::audit::amend::HookAccess {
                content: true,
                identity: true
            }
        )]
    );
    assert_eq!(
        ran.iter()
            .map(|record| (record.hook.as_str(), record.failed))
            .collect::<Vec<_>>(),
        vec![
            ("configured-name", true),
            ("fallback-configured-name", false)
        ]
    );
    let seen = spy.seen.lock().unwrap();
    assert!(seen[0].prompt && seen[0].end_user);
    assert!(!seen[0].identity && !seen[0].body);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_retained_generation_pool_refuses_the_hook_without_starting_it() {
    let fixture = Fixture::with_bound(1);
    let (entered, started) = tokio::sync::oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    fixture
        .context
        .offload_hook(Box::new(move || {
            let _ = entered.send(());
            let _ = blocked.recv();
        }))
        .unwrap();
    started.await.unwrap();
    let spy = Arc::new(Spy {
        facts: 0,
        seen: Mutex::default(),
    });
    let call = configured(spy.clone(), PromptAccess::No, UserAccess::No);
    let result = fixture.invoke(&call, &Projection::default()).await;
    let _ = release.send(());
    assert!(
        matches!(result, Err(call::Failed::Port)),
        "a hook cannot bypass its generation's full offload pool"
    );
    assert!(spy.seen.lock().unwrap().is_empty());
}

/// Records every candidate record a native hook call is shown (DES-NATIVE-HOOKS-PARITY r3 §E).
struct RecSpy(Mutex<Vec<abi::CandidateRec>>);
impl HookPort for RecSpy {
    fn points(&self) -> u32 {
        1 << abi::POINT_ROUTE
    }
    fn facts(&self) -> u64 {
        0
    }
    fn on<'a>(&'a self, _: CallCx, _: u32, view: &'a HookView<'a>) -> HookCall<'a> {
        self.0
            .lock()
            .unwrap()
            .extend(view.candidates.iter().map(|candidate| candidate.rec));
        HookCall::Done(Ok(abstain()))
    }
}

/// The candidate records one route call shows a hook that requested `signals`, over one member
/// with a sample of every opt-in signal: error rate 25%, breaker open, p95 120 ms.
async fn recs_shown(signals: &[busbar_contract::signal::Signal]) -> Vec<abi::CandidateRec> {
    recs_shown_with(signals, Some(0.25)).await
}

/// [`recs_shown`] over a member whose breaker holds `error_rate` (`None`: no outcome yet).
async fn recs_shown_with(
    signals: &[busbar_contract::signal::Signal],
    error_rate: Option<f64>,
) -> Vec<abi::CandidateRec> {
    recs_of(
        signals,
        CandidateFacts {
            idx: 0,
            wire_name: Text::fixed("m"),
            error_rate,
            breaker_state: Some("open"),
            latency_p95_ms: Some(120),
            ..Default::default()
        },
    )
    .await
}

/// The candidate records one route call shows a hook that requested `signals`, over one member
/// standing as `facts` states.
async fn recs_of(
    signals: &[busbar_contract::signal::Signal],
    facts: CandidateFacts,
) -> Vec<abi::CandidateRec> {
    let fixture = Fixture::new();
    let spy = Arc::new(RecSpy(Mutex::default()));
    let mut call = configured(spy.clone(), PromptAccess::No, UserAccess::No);
    for &signal in signals {
        Arc::get_mut(&mut call).unwrap().signals.insert(signal);
    }
    let candidates = [CandidateView {
        facts,
        lane: Text::fixed("plane/lane-a"),
    }];
    let projection = Projection::default();
    let lent = Lent::of(&fixture, candidates.into(), Vec::new());
    let input = lent.input(&projection, &fixture);
    assert!(call::one(&call, abi::POINT_ROUTE, &input).await.is_ok());
    let recs = spy.0.lock().unwrap().clone();
    recs
}

/// A hook that keeps each candidate's capacities as its view lent them.
struct CapacitySpy(Mutex<Vec<Vec<(String, u64)>>>);
impl HookPort for CapacitySpy {
    fn points(&self) -> u32 {
        1 << abi::POINT_ROUTE
    }
    fn facts(&self) -> u64 {
        0
    }
    fn on<'a>(&'a self, _: CallCx, _: u32, view: &'a HookView<'a>) -> HookCall<'a> {
        self.0
            .lock()
            .unwrap()
            .extend(view.candidates.iter().map(|candidate| {
                candidate
                    .capacity
                    .iter()
                    .map(|(name, amount)| ((*name).to_owned(), *amount))
                    .collect()
            }));
        HookCall::Done(Ok(abstain()))
    }
}

/// PT2b F5 (red before): a hook is shown each member's capacities as the member states them
/// (generic named amounts, core reads none of their names), in name order, and nothing for a
/// member that states none. Core holds no context window or price of its own to show.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hook_is_shown_each_members_stated_capacities() {
    let fixture = Fixture::new();
    let spy = Arc::new(CapacitySpy(Mutex::default()));
    let call = configured(spy.clone(), PromptAccess::No, UserAccess::No);
    let stated = Arc::new(std::collections::BTreeMap::from([
        (Box::<str>::from("window"), 4000),
        (Box::<str>::from("depth"), 1),
    ]));
    let candidates = vec![
        CandidateView {
            facts: CandidateFacts {
                idx: 0,
                capacity: Arc::clone(&stated),
                ..Default::default()
            },
            lane: Text::fixed("plane/lane-a"),
        },
        CandidateView {
            facts: CandidateFacts {
                idx: 1,
                ..Default::default()
            },
            lane: Text::fixed("plane/lane-b"),
        },
    ];
    let projection = Projection::default();
    let lent = Lent::of(&fixture, candidates, Vec::new());
    let input = lent.input(&projection, &fixture);
    assert!(call::one(&call, abi::POINT_ROUTE, &input).await.is_ok());
    let seen = spy.0.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec![
            vec![("depth".to_owned(), 1), ("window".to_owned(), 4000)],
            Vec::new()
        ]
    );
}

/// RED before §E (#459): a hook that did not request `candidate_error_rate` was shown it anyway
/// (the error_rate leak); nor is it shown the breaker or the p95.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_non_requesting_hook_sees_no_error_rate_breaker_or_p95() {
    let recs = recs_shown(&[]).await;
    assert_eq!(recs.len(), 1);
    let rec = recs[0];
    assert_eq!(
        rec.flags & C_HAS_ERROR_RATE,
        0,
        "the error rate is shown only to a hook that asked for it"
    );
    assert_eq!(rec.error_rate_ppm, 0);
    assert_eq!(rec.flags & abi::C_HAS_BREAKER, 0, "no breaker unasked");
    assert_eq!(rec.breaker, 0);
    assert_eq!(rec.flags & abi::C_HAS_LATENCY_P95, 0, "no p95 unasked");
    assert_eq!(rec.latency_p95_ms, 0);
}

/// Presence bit 32 of `CandidateRec.flags`: `error_rate_ppm` holds a breaker sample (the owner's
/// UD-07 restored the signal under the number hook 2.0 had retired; the ABI names it again).
const C_HAS_ERROR_RATE: u32 = abi::C_HAS_ERROR_RATE;

/// RED before §E (#459): a hook that requested all three opt-in candidate signals (1.5.5 sent the
/// breaker state; p95 was accepted) is shown each with its presence bit: the error rate as ppm,
/// the breaker as BREAKER_OPEN, the p95 in whole milliseconds. Before, the breaker and the p95
/// never reached a native hook (the configuration was refused at boot).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_requesting_hook_sees_latency_p95_breaker_and_error_rate_with_presence_bits() {
    use busbar_contract::signal::Signal;
    let recs = recs_shown(&[
        Signal::CandidateErrorRate,
        Signal::CandidateBreakerState,
        Signal::CandidateLatencyP95Ms,
    ])
    .await;
    assert_eq!(recs.len(), 1);
    let rec = recs[0];
    let opt_in = C_HAS_ERROR_RATE | abi::C_HAS_BREAKER | abi::C_HAS_LATENCY_P95;
    assert_eq!(rec.flags & opt_in, opt_in);
    assert_eq!(rec.error_rate_ppm, 250_000);
    assert_eq!(rec.breaker, abi::BREAKER_OPEN);
    assert_eq!(rec.latency_p95_ms, 120);

    // Each signal is its own opt-in: asking for one moves only its own bit.
    let breaker_only = recs_shown(&[Signal::CandidateBreakerState]).await;
    assert_eq!(breaker_only[0].flags & opt_in, abi::C_HAS_BREAKER);
    assert_eq!(breaker_only[0].latency_p95_ms, 0);
    assert_eq!(breaker_only[0].error_rate_ppm, 0);
    let p95_only = recs_shown(&[Signal::CandidateLatencyP95Ms]).await;
    assert_eq!(p95_only[0].flags & opt_in, abi::C_HAS_LATENCY_P95);
    assert_eq!(p95_only[0].breaker, 0);
}

/// The breaker word maps onto BREAKER_*; a member with no breaker, or a p95 with no sample, keeps
/// its bit clear (no sample is never a made-up value).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn breaker_states_map_and_an_absent_sample_keeps_its_bit_clear() {
    use busbar_contract::signal::Signal;
    let asked = [Signal::CandidateBreakerState, Signal::CandidateLatencyP95Ms];
    for (word, code) in [
        ("closed", abi::BREAKER_CLOSED),
        ("open", abi::BREAKER_OPEN),
        ("half_open", abi::BREAKER_HALF_OPEN),
    ] {
        let facts = CandidateFacts {
            breaker_state: Some(word),
            ..Default::default()
        };
        let rec = recs_of(&asked, facts).await[0];
        assert_eq!(rec.flags & abi::C_HAS_BREAKER, abi::C_HAS_BREAKER, "{word}");
        assert_eq!(rec.breaker, code, "{word}");
        assert_eq!(rec.flags & abi::C_HAS_LATENCY_P95, 0, "no p95 sample");
        assert_eq!(rec.latency_p95_ms, 0);
    }
    let rec = recs_of(&asked, CandidateFacts::default()).await[0];
    assert_eq!(rec.flags & (abi::C_HAS_BREAKER | abi::C_HAS_LATENCY_P95), 0);
    assert_eq!(rec.breaker, 0);
}

/// The p95 is whole milliseconds and saturates at u32::MAX rather than wrapping.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn latency_p95_saturates_at_u32_max() {
    let asked = [busbar_contract::signal::Signal::CandidateLatencyP95Ms];
    for (sample, shown) in [
        (0, 0),
        (1, 1),
        (u64::from(u32::MAX), u32::MAX),
        (u64::from(u32::MAX) + 1, u32::MAX),
        (u64::MAX, u32::MAX),
    ] {
        let facts = CandidateFacts {
            latency_p95_ms: Some(sample),
            ..Default::default()
        };
        let rec = recs_of(&asked, facts).await[0];
        assert_eq!(rec.flags & abi::C_HAS_LATENCY_P95, abi::C_HAS_LATENCY_P95);
        assert_eq!(rec.latency_p95_ms, shown, "{sample}");
    }
}

/// PT2b F5: the record holds only generic member facts. The context window and the per-token
/// price are gone from it (a member's capacities travel as named attributes, its price as its cost
/// terms), so the record is 48 bytes; their presence bits 8 and 16 are retired, never reused.
#[test]
fn candidate_rec_layout_holds_no_window_or_price() {
    use std::mem::{offset_of, size_of};
    type R = abi::CandidateRec;
    assert_eq!(size_of::<R>(), 48);
    assert_eq!(offset_of!(R, index), 0);
    assert_eq!(offset_of!(R, flags), 4);
    assert_eq!(offset_of!(R, latency_ms), 8);
    assert_eq!(offset_of!(R, budget_remaining_micros), 16);
    assert_eq!(offset_of!(R, error_rate_ppm), 24);
    assert_eq!(offset_of!(R, breaker), 28);
    assert_eq!(offset_of!(R, rate_headroom_ppm), 32);
    assert_eq!(offset_of!(R, latency_p95_ms), 36);
    assert_eq!(offset_of!(R, weight), 40);
    assert_eq!(offset_of!(R, available_concurrency), 44);
    // The presence bits are distinct and none is a retired one.
    let bits = [
        abi::C_HAS_LATENCY,
        abi::C_HAS_BUDGET,
        abi::C_HAS_RATE_HEADROOM,
        abi::C_HAS_ERROR_RATE,
        abi::C_HAS_BREAKER,
        abi::C_HAS_LATENCY_P95,
    ];
    let all = bits.iter().fold(0, |all, bit| all | bit);
    assert_eq!(all.count_ones(), 6);
    assert!(abi::RETIRED_VALUES.contains(&("C_HAS_CONTEXT_MAX", 8)));
    assert!(abi::RETIRED_VALUES.contains(&("C_HAS_COST", 16)));
    assert_eq!(all & (8 | 16), 0);
    // The content statement keeps its number: a rename moves no number.
    assert_eq!(abi::FB_WANTS_CONTENT, 1);
}

/// RED before UD-07 (the owner: "restore core hook signal candidate_error_rate (plane-neutral)";
/// 1.6.0 had retired it, so a 1.5.5 hook that ranked on it silently lost it): a hook that asks
/// for `candidate_error_rate` is shown, per candidate, the error rate core's breaker holds for
/// that member (25% here, as 250_000 ppm, with its presence bit). A member the breaker holds no
/// outcome for yields 0 with the bit clear: no sample, never a made-up rate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hook_that_asks_for_candidate_error_rate_is_shown_the_breakers_rate() {
    let asked = recs_shown(&[busbar_contract::signal::Signal::CandidateErrorRate]).await;
    assert_eq!(asked.len(), 1);
    assert_eq!(
        asked[0].flags & C_HAS_ERROR_RATE,
        C_HAS_ERROR_RATE,
        "the breaker's rate is a sample"
    );
    assert_eq!(asked[0].error_rate_ppm, 250_000);

    let fresh = recs_shown_with(&[busbar_contract::signal::Signal::CandidateErrorRate], None).await;
    assert_eq!(fresh.len(), 1);
    assert_eq!(
        fresh[0].flags & C_HAS_ERROR_RATE,
        0,
        "no history, no sample"
    );
    assert_eq!(fresh[0].error_rate_ppm, 0);
}

/// Rewritten by UD-07 (it asserted the retirement: the bit clear and the field 0 for a hook that
/// asked). Asking for `candidate_error_rate` now moves its own presence bit and no other one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hook_that_asks_for_candidate_error_rate_moves_no_other_presence_bit() {
    let plain = recs_shown(&[]).await;
    let asked = recs_shown(&[busbar_contract::signal::Signal::CandidateErrorRate]).await;
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].flags, plain[0].flags | C_HAS_ERROR_RATE);
    assert_eq!(asked[0].breaker, plain[0].breaker);
}

/// What a hook's CHILD step finds bound to its call: the hook's name, its grant and the parent
/// unit, or nothing.
type Bound = Option<(Arc<str>, Option<crate::hook_child::Grant>, u64)>;

/// A hook whose call is out (`HookCall::Io`) while it looks for the parent its CHILD step would ask
/// under ([`crate::hook_child::parent`]).
struct SeesParent(Mutex<Vec<Bound>>);
impl HookPort for SeesParent {
    fn points(&self) -> u32 {
        1 << abi::POINT_ROUTE
    }
    fn facts(&self) -> u64 {
        0
    }
    fn on<'a>(&'a self, _: CallCx, _: u32, _: &'a HookView<'a>) -> HookCall<'a> {
        HookCall::Io(Box::pin(async move {
            let bound = crate::hook_child::parent().map(|parent| {
                (
                    Arc::clone(&parent.hook),
                    parent.grant.as_deref().cloned(),
                    parent.unit,
                )
            });
            self.0.lock().unwrap().push(bound);
            Ok(abstain())
        }))
    }
}

/// DESIGN-REFINE section 23: a hook holding a `child_dispatch` grant is, while its call is out,
/// bound to the unit the call was made for, under the hook's own name and grant, so its CHILD step
/// asks as that unit's child. A hook holding no grant is bound to nothing (its CHILD step is
/// DENIED). RED before the binding: no hook call was bound, so every CHILD step was DENIED, a
/// granted one included.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_holding_a_child_grant_is_bound_to_its_unit_as_the_childs_parent() {
    let grant = crate::hook_child::Grant {
        revision: 1,
        plane: "pools".into(),
        operation: "POST".into(),
        target: "/v1/classify".into(),
        target_binding: "m1".into(),
        max_input_bytes: 1024,
        max_output_bytes: 1024,
        max_children: 1,
        timeout_ms: 1_000,
        max_budget_micros: 1,
    };
    let fixture = Fixture::new();
    let seen = Arc::new(SeesParent(Mutex::default()));
    let mut granted = configured(seen.clone(), PromptAccess::No, UserAccess::No);
    Arc::get_mut(&mut granted)
        .expect("the call is not shared yet")
        .child_dispatch = Some(Arc::new(grant.clone()));
    let ungranted = configured(seen.clone(), PromptAccess::No, UserAccess::No);
    assert!(fixture.invoke(&granted, &projection()).await.is_ok());
    assert!(fixture.invoke(&ungranted, &projection()).await.is_ok());
    assert!(fixture.invoke(&granted, &projection()).await.is_ok());
    let seen = seen.0.lock().unwrap();
    let parent: Bound = Some((Arc::from("configured-name"), Some(grant), 7));
    assert_eq!(
        seen.as_slice(),
        &[parent.clone(), None, parent],
        "a granted call is bound to unit 7, under its own name and grant, every time it is made; \
         an ungranted one to nothing"
    );
}

/// Counts what a hook call registers: counter series by name and labels, and how many values each
/// histogram series took.
#[derive(Default)]
pub(crate) struct Meter(
    Mutex<std::collections::BTreeMap<String, Arc<std::sync::atomic::AtomicU64>>>,
);
impl Meter {
    pub(crate) fn get(&self, series: &str) -> u64 {
        self.0
            .lock()
            .unwrap()
            .get(series)
            .map_or(0, |n| n.load(std::sync::atomic::Ordering::Relaxed))
    }
    fn cell(&self, key: &metrics::Key) -> Arc<std::sync::atomic::AtomicU64> {
        let labels = key
            .labels()
            .map(|l| format!("{}={}", l.key(), l.value()))
            .collect::<Vec<_>>()
            .join(",");
        Arc::clone(
            self.0
                .lock()
                .unwrap()
                .entry(format!("{}{{{labels}}}", key.name()))
                .or_default(),
        )
    }
}
struct Observed(Arc<std::sync::atomic::AtomicU64>);
impl metrics::HistogramFn for Observed {
    fn record(&self, _: f64) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}
impl metrics::Recorder for Meter {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        metrics::Counter::from_arc(self.cell(key))
    }
    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }
    fn register_histogram(
        &self,
        key: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::from_arc(Arc::new(Observed(self.cell(key))))
    }
}

struct Failing;
impl HookPort for Failing {
    fn points(&self) -> u32 {
        1 << abi::POINT_ROUTE
    }
    fn facts(&self) -> u64 {
        0
    }
    fn on<'a>(&'a self, _: CallCx, _: u32, _: &'a HookView<'a>) -> HookCall<'a> {
        HookCall::Done(Err(busbar_ports::PortError::Failed {
            code: busbar_plugin_sdk::fail::failed::F_LIMIT,
            text: "no".into(),
            retry_after_s: None,
            backend_status: None,
            error: None,
        }))
    }
}

/// HOOK-CALL-COUNTERS: every hook call is counted and timed by the hook's configured name and its
/// call point, and one that produced no answer is also counted as a failure with its reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_hook_call_is_counted_and_timed_and_a_failure_is_named() {
    // The test body runs on the test's own thread and each call is awaited inline on it, so the
    // series a call resolves are resolved against the recorder that thread holds.
    let meter = Meter::default();
    {
        let _recorder = metrics::set_default_local_recorder(&meter);
        let fixture = Fixture::new();
        let spy = Arc::new(Spy {
            facts: 0,
            seen: Mutex::default(),
        });
        let fine = configured(spy, PromptAccess::No, UserAccess::No);
        let failing = configured(Arc::new(Failing), PromptAccess::No, UserAccess::No);
        for _ in 0..3 {
            assert!(fixture.invoke(&fine, &projection()).await.is_ok());
        }
        assert!(fixture.invoke(&failing, &projection()).await.is_err());
    }
    let route = "{hook=configured-name,point=route}";
    assert_eq!(meter.get(&format!("busbar_hook_calls_total{route}")), 4);
    assert_eq!(
        meter.get(&format!("busbar_hook_call_duration_seconds{route}")),
        4
    );
    assert_eq!(
        meter.get("busbar_hook_call_failures_total{hook=configured-name,point=route,reason=port}"),
        1
    );
}

/// What is left of each unit's budgets is lent as `budget.<unit>.remaining`: the least count left
/// over the chain's states of that unit, a money row stating none. It is lent to a call granted
/// nothing, and core's statement replaces a field of the same name a plane stated, so a plane
/// cannot state a hook its own budget.
#[test]
fn each_units_least_remaining_budget_is_lent_by_name_and_no_plane_can_state_it() {
    use busbar_contract::count::Count;
    use busbar_contract::hooks::BudgetBucketState;
    let row = |bucket: &str, unit: Option<&str>, remaining: Option<u64>| BudgetBucketState {
        bucket_id: bucket.into(),
        budget_group: Some("g".into()),
        member_set: None,
        spend_micros_at_current_rate: 0,
        remaining_micros: unit.is_none().then_some(5),
        window_start: 0,
        budget_period: "month".into(),
        unit: unit.map(String::from),
        used: remaining.map(|_| Count::from(1u64)),
        remaining: remaining.map(Count::from),
    };
    let budget = [
        row("group:g@month", None, None),
        row("group:g@month", Some("widget_points"), Some(40)),
        row("group:g@day", Some("widget_points"), Some(460)),
        row("group:g@day", Some("gadgets"), Some(3)),
    ];
    let mut answer = Answer::default();
    answer.fields = vec![("budget.widget_points.remaining".into(), "999".into())];
    let mut projected = Projection::default();
    projected.absorb(&mut answer);
    lend_unit_facts(
        &mut projected,
        &crate::plane_driver::usage::UnitEstimates::default(),
        "",
        &budget,
    );
    assert_eq!(
        projected.fields,
        vec![
            (
                Box::<str>::from("budget.widget_points.remaining"),
                Box::<str>::from("40")
            ),
            (
                Box::<str>::from("budget.gadgets.remaining"),
                Box::<str>::from("3")
            ),
        ]
    );
    assert!(projected
        .fields
        .iter()
        .all(|(name, _)| view::lends_field(name, false, false)));
}

/// 0x16 was the client output cap (`PJ_MAX_TOKENS`): retired. A plane answering it states a fact core
/// copies nowhere; the plane states the cap under its own `PROJECT_FIELD` name.
#[test]
fn a_retired_projection_key_is_not_absorbed() {
    use busbar_plugin_sdk::fail::fact::*;
    let (_, retired) = RETIRED_VALUES[0];
    let mut projected = projection();
    let mut answer = Answer::default();
    answer.facts = vec![(retired, FactVal::U(64)), (PJ_TOTAL_CHARS, FactVal::U(3))];
    projected.absorb(&mut answer);
    assert!(projected.facts.contains(&(PJ_TOTAL_CHARS, FactVal::U(3))));
    assert!(!projected.facts.iter().any(|(key, _)| *key == retired));
}

/// MET-05 (designer 2 point 6): the projection takes an answer's document by MOVE, never by a copy,
/// so a request holds at most two copies of a document (the plugin's answer buffer, wiped at its
/// release, and the one wiping buffer the projection shares): the answer is left without it.
#[test]
fn a_projection_takes_the_answer_document_by_move() {
    let mut projected = Projection::default();
    let mut answer = Answer::default();
    answer.conversation = Some(b"turns".to_vec().into());
    projected.absorb(&mut answer);
    assert!(answer.conversation.is_none(), "the CONVERSATION is moved");
    assert_eq!(
        projected.conversation.as_deref().map(|bytes| &**bytes),
        Some(&b"turns"[..])
    );
    let mut answer = Answer::default();
    answer.content = Some(("chat1".into(), b"doc".to_vec().into()));
    projected.absorb(&mut answer);
    assert!(answer.content.is_none(), "the CONTENT is moved");
    assert_eq!(projected.content_type.as_deref(), Some("chat1"));
    assert_eq!(
        projected.conversation.as_deref().map(|bytes| &**bytes),
        Some(&b"doc"[..])
    );
    let mut answer = Answer::default();
    answer.conversation = Some(b"restated".to_vec().into());
    projected.rewritten(b"hook".to_vec().into(), &mut answer);
    assert!(
        answer.conversation.is_none(),
        "a rewrite's answer is moved too"
    );
    assert_eq!(
        projected.conversation.as_deref().map(|bytes| &**bytes),
        Some(&b"restated"[..])
    );
}

/// A hook whose instance is OPEN: its port answers `Quarantined` before the plugin runs.
struct OpenHook;
impl HookPort for OpenHook {
    fn points(&self) -> u32 {
        1 << abi::POINT_ROUTE
    }
    fn facts(&self) -> u64 {
        0
    }
    fn on<'a>(&'a self, _: CallCx, _: u32, _: &'a HookView<'a>) -> HookCall<'a> {
        HookCall::Done(Err(busbar_ports::PortError::Call(
            busbar_plugin_sdk::fail::CallError::Quarantined,
        )))
    }
}

/// PLUGIN-FAULT-POLICY v3 N7, hook: an open hook instance is a failed call, so the hook's configured `on_error`
/// decides, as for any failure: `reject` refuses the request; the shipped default `nothing` (abstain) passes it
/// unchecked, and the failure is recorded (designer 2A point 5: the default is not changed).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_hook_instance_applies_its_on_error_policy() {
    let fixture = Fixture::new();
    let projection = projection();
    let lent = Lent::of(&fixture, Vec::new(), Vec::new());
    let input = lent.input(&projection, &fixture);

    let mut rejecting = configured(Arc::new(OpenHook), PromptAccess::No, UserAccess::No);
    Arc::get_mut(&mut rejecting).unwrap().on_error = PolicyOnError::Reject;
    let mut ran = Vec::new();
    assert!(
        matches!(
            call::chain(&rejecting, abi::POINT_ROUTE, &input, &mut ran).await,
            Err(call::Failed::Port)
        ),
        "on_error: reject refuses the request while the hook is open"
    );
    assert_eq!(
        ran.iter().map(|r| r.failed).collect::<Vec<_>>(),
        vec![true],
        "the open hook's call is recorded as failed"
    );

    let passing = configured(Arc::new(OpenHook), PromptAccess::No, UserAccess::No);
    let mut ran = Vec::new();
    let Ok((_, answer)) = call::chain(&passing, abi::POINT_ROUTE, &input, &mut ran).await else {
        panic!("on_error: nothing passes the request while the hook is open")
    };
    assert_eq!(
        answer.verb,
        abi::VERB_ABSTAIN,
        "the request passes unchecked"
    );
    assert_eq!(
        ran.iter().map(|r| r.failed).collect::<Vec<_>>(),
        vec![true],
        "and the pass is counted as the hook's failure"
    );
}

/// F4: 0x12 (the wire turn count), 0x13 (the declared-definition count) and 0x14 (the system text's
/// chars) were chat-request shape, not kind vocabulary: retired, never reused. A plane that still
/// states one states a fact core copies nowhere (so no hook is shown it); a plane that has such a
/// count states it under its own `PROJECT_FIELD` name.
#[test]
fn the_chat_shape_projection_keys_are_retired_and_not_absorbed() {
    use busbar_plugin_sdk::fail::fact::*;
    for retired in [0x12_u32, 0x13, 0x14] {
        assert!(
            RETIRED_VALUES.iter().any(|(_, value)| *value == retired),
            "{retired:#x} is on the retired list"
        );
        let mut projected = projection();
        let mut answer = Answer::default();
        answer.facts = vec![(retired, FactVal::U(7)), (PJ_TOTAL_CHARS, FactVal::U(3))];
        projected.absorb(&mut answer);
        assert!(projected.facts.contains(&(PJ_TOTAL_CHARS, FactVal::U(3))));
        assert!(
            !projected.facts.iter().any(|(key, _)| *key == retired),
            "{retired:#x} is not absorbed"
        );
    }
}

/// F4 (lead ruling): a rewrite replaces the content, and core cannot tell which of the plane's own
/// fields (PROJECT_FIELD) were derived from it, so it drops every one of them: no stale count
/// survives a rewrite. A field the plane restates in its rewrite answer stands.
#[test]
fn a_rewrite_drops_every_plane_field_the_plane_does_not_restate() {
    let mut projected = projection();
    projected.fields = vec![
        ("message_count".into(), "7".into()),
        ("system_chars".into(), "4".into()),
        ("max_tokens".into(), "64".into()),
    ];
    let mut answer = Answer::default();
    answer.fields = vec![("max_tokens".into(), "32".into())];
    projected.rewritten(b"new".to_vec().into(), &mut answer);
    assert_eq!(
        projected
            .fields
            .iter()
            .map(|(name, value)| (&**name, &**value))
            .collect::<Vec<_>>(),
        [("max_tokens", "32")]
    );
}

/// Every event that carries a `diag` field (the BUSBAR-NNNN banner the diagnostic macros attach),
/// with its level, in the order emitted: what an operator's log shows of the registered codes.
#[derive(Clone, Default)]
pub(crate) struct Diags(Arc<Mutex<Vec<(tracing::Level, String)>>>);
impl Diags {
    /// A subscriber that records into this capture and nothing else.
    pub(crate) fn subscriber(&self) -> impl tracing::Subscriber + Send + Sync + 'static {
        use tracing_subscriber::layer::SubscriberExt as _;
        tracing_subscriber::registry().with(self.clone())
    }
    /// The levels `diagnostic` was logged at, in order.
    pub(crate) fn of(&self, diagnostic: &crate::diagnostics::Diagnostic) -> Vec<tracing::Level> {
        let banner = diagnostic.banner().to_string();
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, code)| *code == banner)
            .map(|(level, _)| *level)
            .collect()
    }
    /// Every code captured, in order.
    pub(crate) fn codes(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|(_, code)| code.clone())
            .collect()
    }
}
impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Diags {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        struct Code(Option<String>);
        impl tracing::field::Visit for Code {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "diag" {
                    self.0 = Some(format!("{value:?}"));
                }
            }
        }
        let mut code = Code(None);
        event.record(&mut code);
        if let Some(code) = code.0 {
            self.0
                .lock()
                .unwrap()
                .push((*event.metadata().level(), code));
        }
    }
}

/// A routing hook that is down: every decision it is asked for is an error.
struct Down;
impl HookPort for Down {
    fn points(&self) -> u32 {
        1 << abi::POINT_ROUTE
    }
    fn facts(&self) -> u64 {
        0
    }
    fn on<'a>(&'a self, _: CallCx, _: u32, _: &'a HookView<'a>) -> HookCall<'a> {
        HookCall::Done(Err(busbar_ports::PortError::Refused {
            code: busbar_plugin_sdk::fail::refused::R_UNSUPPORTED,
            text: "the hook is down".into(),
            error: None,
        }))
    }
}

/// A routing hook that abstains, but only after 300 ms: past a 20 ms timeout.
struct Slow;
impl HookPort for Slow {
    fn points(&self) -> u32 {
        1 << abi::POINT_ROUTE
    }
    fn facts(&self) -> u64 {
        0
    }
    fn on<'a>(&'a self, _: CallCx, _: u32, _: &'a HookView<'a>) -> HookCall<'a> {
        std::thread::sleep(Duration::from_millis(300));
        HookCall::Done(Ok(abstain()))
    }
}

/// `port` configured as the routing hook `name` (`on_error: weighted`, the default) with `timeout`.
fn routing_hook(port: Arc<dyn HookPort>, name: &str, timeout: Duration) -> Arc<Call> {
    let mut call = configured(port, PromptAccess::No, UserAccess::No);
    let held = Arc::get_mut(&mut call).unwrap();
    held.name = Arc::from(name);
    held.timeout = timeout;
    call
}

/// One route decision of `primary` (and its fallbacks), with every registered code it logged.
async fn decide_logging(primary: &Arc<Call>, diags: &Diags) -> Result<Arc<Call>, call::Failed> {
    use tracing::instrument::WithSubscriber as _;
    let fixture = Fixture::new();
    let projection = Projection::default();
    let lent = Lent::of(&fixture, Vec::new(), Vec::new());
    let input = lent.input(&projection, &fixture);
    let mut ran = Vec::new();
    call::chain(primary, abi::POINT_ROUTE, &input, &mut ran)
        .with_subscriber(diags.subscriber())
        .await
        .map(|(called, _)| called)
}

/// BUSBAR-5005: a routing hook that returns an error is logged under its code, at WARN the first
/// time (its fault window opens) and at debug while the window stays open; `on_error` decides.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn err_busbar_5005_a_failing_routing_hook_warns_its_code_once_then_logs_at_debug() {
    use crate::diagnostics::ROUTING_POLICY_FAILED_ON_ERROR_FALLBACK as CODE;
    let gate = routing_hook(Arc::new(Down), "err5005-gate", Duration::from_secs(1));
    let diags = Diags::default();
    for _ in 0..2 {
        let decided = decide_logging(&gate, &diags).await;
        assert!(
            decided.is_ok(),
            "on_error: weighted passes the request on its own terms"
        );
    }
    assert_eq!(CODE.banner().to_string(), "BUSBAR-5005");
    assert_eq!(
        diags.of(&CODE),
        vec![tracing::Level::WARN, tracing::Level::DEBUG],
        "warned once per fault window, at debug after: {:?}",
        diags.codes()
    );
}

/// BUSBAR-5006: a routing hook that does not answer within its timeout is logged under the
/// deadline code (not 5005) at WARN.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn err_busbar_5006_a_routing_hook_past_its_timeout_warns_its_code() {
    use crate::diagnostics::ROUTING_POLICY_DEADLINE_EXCEEDED as CODE;
    let gate = routing_hook(Arc::new(Slow), "err5006-gate", Duration::from_millis(20));
    let diags = Diags::default();
    assert!(decide_logging(&gate, &diags).await.is_ok());
    assert_eq!(CODE.banner().to_string(), "BUSBAR-5006");
    assert_eq!(
        diags.of(&CODE),
        vec![tracing::Level::WARN],
        "{:?}",
        diags.codes()
    );
    assert!(
        diags
            .of(&crate::diagnostics::ROUTING_POLICY_FAILED_ON_ERROR_FALLBACK)
            .is_empty(),
        "a timeout is not logged as an error answer"
    );
}

/// BUSBAR-5007: after the routing hook failed, its on_error fallback that answers is logged under
/// the recovery code (at debug: benign recurring) and decides the request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn err_busbar_5007_an_answering_fallback_hook_logs_its_code() {
    use crate::diagnostics::ON_ERROR_FALLBACK_ANSWERED as CODE;
    let mut gate = routing_hook(Arc::new(Down), "err5007-gate", Duration::from_secs(1));
    let spy = Arc::new(Spy {
        facts: 0,
        seen: Mutex::default(),
    });
    Arc::get_mut(&mut gate)
        .unwrap()
        .fallbacks
        .push(routing_hook(
            spy,
            "err5007-fallback",
            Duration::from_secs(1),
        ));
    let diags = Diags::default();
    let Ok(called) = decide_logging(&gate, &diags).await else {
        panic!("the fallback answers for the failed gate")
    };
    assert_eq!(&*called.name, "err5007-fallback");
    assert_eq!(CODE.banner().to_string(), "BUSBAR-5007");
    assert_eq!(
        diags.of(&CODE),
        vec![tracing::Level::DEBUG],
        "{:?}",
        diags.codes()
    );
    assert_eq!(
        diags.of(&crate::diagnostics::ROUTING_POLICY_FAILED_ON_ERROR_FALLBACK),
        vec![tracing::Level::WARN],
        "the failed primary is named under its own code"
    );
}

/// BUSBAR-5008: an on_error fallback hook that itself returns an error is logged under its code
/// at WARN, after the primary's 5005; the chain then ends at `on_error`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn err_busbar_5008_a_failing_fallback_hook_warns_its_code() {
    use crate::diagnostics::ON_ERROR_FALLBACK_HOOK_FAILED as CODE;
    let mut gate = routing_hook(Arc::new(Down), "err5008-gate", Duration::from_secs(1));
    Arc::get_mut(&mut gate)
        .unwrap()
        .fallbacks
        .push(routing_hook(
            Arc::new(Down),
            "err5008-fallback",
            Duration::from_secs(1),
        ));
    let diags = Diags::default();
    let Ok(called) = decide_logging(&gate, &diags).await else {
        panic!("on_error: weighted decides once the chain is spent")
    };
    assert_eq!(
        &*called.name, "err5008-gate",
        "on_error answers as the gate"
    );
    assert_eq!(CODE.banner().to_string(), "BUSBAR-5008");
    assert_eq!(
        diags.codes(),
        vec!["BUSBAR-5005".to_string(), "BUSBAR-5008".to_string()]
    );
    assert_eq!(diags.of(&CODE), vec![tracing::Level::WARN]);
}

/// BUSBAR-5009: an on_error fallback hook past its timeout is logged under the fallback deadline
/// code at WARN, after the primary's 5005.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn err_busbar_5009_a_fallback_hook_past_its_timeout_warns_its_code() {
    use crate::diagnostics::ON_ERROR_FALLBACK_DEADLINE_EXCEEDED as CODE;
    let mut gate = routing_hook(Arc::new(Down), "err5009-gate", Duration::from_secs(1));
    Arc::get_mut(&mut gate)
        .unwrap()
        .fallbacks
        .push(routing_hook(
            Arc::new(Slow),
            "err5009-fallback",
            Duration::from_millis(20),
        ));
    let diags = Diags::default();
    assert!(decide_logging(&gate, &diags).await.is_ok());
    assert_eq!(CODE.banner().to_string(), "BUSBAR-5009");
    assert_eq!(
        diags.codes(),
        vec!["BUSBAR-5005".to_string(), "BUSBAR-5009".to_string()]
    );
    assert_eq!(diags.of(&CODE), vec![tracing::Level::WARN]);
}

/// A hook that holds its worker until the test lets go, so its call outlasts the deadline it is given.
struct Stalls(Mutex<std::sync::mpsc::Receiver<()>>);
impl HookPort for Stalls {
    fn points(&self) -> u32 {
        1 << abi::POINT_ROUTE
    }
    fn facts(&self) -> u64 {
        0
    }
    fn on<'a>(&'a self, _: CallCx, _: u32, _: &'a HookView<'a>) -> HookCall<'a> {
        let _ = self.0.lock().unwrap().recv_timeout(Duration::from_secs(5));
        HookCall::Done(Ok(abstain()))
    }
}

/// `port` as a routing call under `name`, heard for at most `timeout`.
fn routing_call(name: &'static str, port: Arc<dyn HookPort>, timeout: Duration) -> Arc<Call> {
    let mut call = configured(port, PromptAccess::No, UserAccess::No);
    let held = Arc::get_mut(&mut call).unwrap();
    held.name = Arc::from(name);
    held.timeout = timeout;
    call
}

/// A routing chain's outcome: the name of the call that answered, whether it abstained, and how many
/// calls were attempted.
async fn route_chain(primary: &Arc<Call>) -> (String, bool, usize) {
    let fixture = Fixture::new();
    let projection = projection();
    let lent = Lent::of(&fixture, Vec::new(), Vec::new());
    let input = lent.input(&projection, &fixture);
    let mut ran = Vec::<busbar_kernel_audit::record::HookApplied>::new();
    let Ok((called, answer)) = call::chain(primary, abi::POINT_ROUTE, &input, &mut ran).await
    else {
        panic!("the chain ends in on_error's answer, not a failure")
    };
    (
        called.name.to_string(),
        answer.verb == abi::VERB_ABSTAIN,
        ran.len(),
    )
}

/// BUSBAR-5005: a routing hook that fails (without running out its deadline) under the default `on_error`
/// is warned once under 5005, naming the hook, and the request goes on with the weighted answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_route_hook_with_on_error_fallback_logs_busbar_5005() {
    let (lines, _guard) = crate::tests::diag_lines::record();
    let primary = routing_call(
        "errk2-route-5005",
        Arc::new(Failing),
        Duration::from_secs(30),
    );
    let (answered, abstained, attempted) = route_chain(&primary).await;
    assert_eq!(answered, "errk2-route-5005");
    assert!(abstained, "on_error's fallback answer applies");
    assert_eq!(attempted, 1);
    let logged = lines.with("BUSBAR-5005");
    assert_eq!(logged.len(), 1, "{:?}", lines.all());
    assert_eq!(logged[0].level, tracing::Level::WARN);
    assert!(logged[0].text.contains("errk2-route-5005"), "{logged:?}");
    assert!(logged[0].text.contains("timed_out=false"), "{logged:?}");
    assert!(lines.with("BUSBAR-5006").is_empty());
}

/// BUSBAR-5006: a routing hook that runs past its deadline is warned once under 5006 (timed out), and the
/// request goes on with `on_error`'s answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_route_hook_past_its_deadline_logs_busbar_5006() {
    let (lines, _guard) = crate::tests::diag_lines::record();
    let (release, waiting) = std::sync::mpsc::channel();
    let primary = routing_call(
        "errk2-route-5006",
        Arc::new(Stalls(Mutex::new(waiting))),
        Duration::from_millis(50),
    );
    let (answered, abstained, attempted) = route_chain(&primary).await;
    drop(release);
    assert_eq!(answered, "errk2-route-5006");
    assert!(abstained, "on_error's fallback answer applies");
    assert_eq!(attempted, 1);
    let logged = lines.with("BUSBAR-5006");
    assert_eq!(logged.len(), 1, "{:?}", lines.all());
    assert_eq!(logged[0].level, tracing::Level::WARN);
    assert!(logged[0].text.contains("errk2-route-5006"), "{logged:?}");
    assert!(logged[0].text.contains("timed_out=true"), "{logged:?}");
    assert!(lines.with("BUSBAR-5005").is_empty());
}

/// BUSBAR-5007: an `on_error` fallback hook that answers for the failed routing hook is noted under 5007
/// naming both hooks, and its answer is the one used.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_on_error_fallback_hook_that_answers_logs_busbar_5007() {
    let (lines, _guard) = crate::tests::diag_lines::record();
    let spy = Arc::new(Spy {
        facts: 0,
        seen: Mutex::default(),
    });
    let fallback = routing_call("errk2-fallback-5007", spy.clone(), Duration::from_secs(30));
    let mut primary = routing_call(
        "errk2-gate-5007",
        Arc::new(Failing),
        Duration::from_secs(30),
    );
    Arc::get_mut(&mut primary).unwrap().fallbacks.push(fallback);
    let (answered, _, attempted) = route_chain(&primary).await;
    assert_eq!(
        answered, "errk2-fallback-5007",
        "the fallback's answer is used"
    );
    assert_eq!(attempted, 2);
    assert_eq!(spy.seen.lock().unwrap().len(), 1, "the fallback was heard");
    let logged = lines.with("BUSBAR-5007");
    assert_eq!(logged.len(), 1, "{:?}", lines.all());
    assert!(logged[0].text.contains("errk2-fallback-5007"), "{logged:?}");
    assert!(logged[0].text.contains("errk2-gate-5007"), "{logged:?}");
}

/// BUSBAR-5008: an `on_error` fallback hook that itself fails is warned once under 5008 and the walk
/// continues down the chain to the next fallback, which answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_on_error_fallback_hook_logs_busbar_5008_and_continues_down_the_chain() {
    let (lines, _guard) = crate::tests::diag_lines::record();
    let spy = Arc::new(Spy {
        facts: 0,
        seen: Mutex::default(),
    });
    let failing = routing_call(
        "errk2-fallback-5008",
        Arc::new(Failing),
        Duration::from_secs(30),
    );
    let last = routing_call("errk2-last-5008", spy.clone(), Duration::from_secs(30));
    let mut primary = routing_call(
        "errk2-gate-5008",
        Arc::new(Failing),
        Duration::from_secs(30),
    );
    let held = Arc::get_mut(&mut primary).unwrap();
    held.fallbacks.push(failing);
    held.fallbacks.push(last);
    let (answered, _, attempted) = route_chain(&primary).await;
    assert_eq!(
        answered, "errk2-last-5008",
        "the walk continued past the failed fallback"
    );
    assert_eq!(attempted, 3);
    let logged = lines.with("BUSBAR-5008");
    assert_eq!(logged.len(), 1, "{:?}", lines.all());
    assert_eq!(logged[0].level, tracing::Level::WARN);
    assert!(logged[0].text.contains("errk2-fallback-5008"), "{logged:?}");
    assert!(logged[0].text.contains("timed_out=false"), "{logged:?}");
}

/// BUSBAR-5009: an `on_error` fallback hook that runs past its deadline is warned once under 5009 (timed
/// out), and the chain goes on to `on_error`'s answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_on_error_fallback_hook_past_its_deadline_logs_busbar_5009() {
    let (lines, _guard) = crate::tests::diag_lines::record();
    let (release, waiting) = std::sync::mpsc::channel();
    let stalled = routing_call(
        "errk2-fallback-5009",
        Arc::new(Stalls(Mutex::new(waiting))),
        Duration::from_millis(50),
    );
    let mut primary = routing_call(
        "errk2-gate-5009",
        Arc::new(Failing),
        Duration::from_secs(30),
    );
    Arc::get_mut(&mut primary).unwrap().fallbacks.push(stalled);
    let (answered, abstained, attempted) = route_chain(&primary).await;
    drop(release);
    assert_eq!(answered, "errk2-gate-5009", "on_error answers for the gate");
    assert!(abstained);
    assert_eq!(attempted, 2);
    let logged = lines.with("BUSBAR-5009");
    assert_eq!(logged.len(), 1, "{:?}", lines.all());
    assert_eq!(logged[0].level, tracing::Level::WARN);
    assert!(logged[0].text.contains("errk2-fallback-5009"), "{logged:?}");
    assert!(logged[0].text.contains("timed_out=true"), "{logged:?}");
}

/// Records the conversation, if any, each call is lent.
struct ReadsConversation(Mutex<Vec<Option<Vec<u8>>>>);
impl HookPort for ReadsConversation {
    fn points(&self) -> u32 {
        1 << abi::POINT_ROUTE
    }
    fn facts(&self) -> u64 {
        abi::FB_WANTS_CONTENT
    }
    fn on<'a>(&'a self, _: CallCx, _: u32, view: &'a HookView<'a>) -> HookCall<'a> {
        self.0
            .lock()
            .unwrap()
            .push(view.conversation.map(<[u8]>::to_vec));
        HookCall::Done(Ok(abstain()))
    }
}

/// HOOK-Q2: a hook granted `prompt` is lent the conversation whole: a tool call's arguments and its result are in
/// what it sees. A hook granted no prompt is lent none of it (the mutation: with `prompt: none` neither shows).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_prompt_ro_hook_projection_includes_tool_call_arguments_and_results() {
    const CONVERSATION: &[u8] = br#"{"messages":[{"role":"user","content":"weather in Oslo?"},{"role":"assistant","tool_calls":[{"id":"c1","function":{"name":"forecast","arguments":"{\"city\":\"Oslo-arg-7731\"}"}}]},{"role":"tool","tool_call_id":"c1","content":"result-4412-sunny"}]}"#;
    let projected = Projection {
        facts: Vec::new(),
        fields: Vec::new(),
        conversation: Some(Arc::new(CONVERSATION.to_vec().into())),
        content_type: None,
    };
    for (prompt, sees) in [
        (PromptAccess::Ro, true),
        (PromptAccess::Rw, true),
        (PromptAccess::No, false),
    ] {
        let fixture = Fixture::new();
        let port = Arc::new(ReadsConversation(Mutex::default()));
        let call = configured(port.clone(), prompt, UserAccess::No);
        assert!(fixture.invoke(&call, &projected).await.is_ok());
        let lent = port.0.lock().unwrap();
        assert_eq!(lent.len(), 1);
        match (&lent[0], sees) {
            (Some(bytes), true) => {
                let text = String::from_utf8_lossy(bytes);
                assert!(
                    text.contains("Oslo-arg-7731"),
                    "the tool call's arguments are shown: {text}"
                );
                assert!(
                    text.contains("result-4412-sunny"),
                    "the tool call's result is shown: {text}"
                );
            }
            (None, false) => {}
            (shown, _) => panic!("{prompt:?}: lent {shown:?}"),
        }
    }
}
