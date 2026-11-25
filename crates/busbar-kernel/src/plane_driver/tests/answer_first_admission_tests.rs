// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! INTERFACE-MOVE row 25 (MEDIA-ANSWER-FIRST, ruling SDP-NO-TICKET-WALK): a pending admission whose answers accept
//! an offer (RENDEZVOUS RV_ACCEPT) and state no FORWARD admits the walk the session will forward with the request,
//! once. Its member is the one the plane states beside the accept (the W_* wants of that walk): the key's grant
//! and the money are judged on that member at the one admission, and an issued credential still walks only the
//! member it was issued for. Nothing else names it: core never admits an unpinned walk and then accepts a named one.
//!
//! Each test drives one whole session (`port_serve::run_session`) over a real pending admission on a seat whose
//! catalog holds two models (`m`, `n`), so a walk that names no member has no default and is refused (Route). The
//! money callback records the walk it was asked for and refuses, so "the money was asked, on that walk" is what
//! the test reads; no rendezvous is resolved and no member is dialled.

use super::*;
use crate::host_services::{
    InvocationContext, KernelServices, Nest, NestDone, NestRoute, ServingGeneration,
};
use crate::plane_driver::port_admission::Pending;
use crate::plane_driver::port_session::Violation;
use crate::plane_driver::request_admission::{RequestAllocation, RequestRoutes, RequestWalk};
use crate::plane_grants::grant::ALL_ITEMS;
use crate::refusal::RefusalMap as _;
use busbar_plugin_abi::fail::refused::{R_BAD_CREDENTIAL, R_RATE_LIMITED};
use busbar_plugin_abi::plane::RV_ACCEPT;

struct NoChildren;
impl NestRoute for NoChildren {
    fn nest(&self, _: InvocationContext, _: Nest, _: NestDone) {
        panic!("no child before admission");
    }
}

/// The effects of a pending admission, issued for `issued` (an issued credential's member; `None`: a key's own
/// request).
struct Admitting<'a> {
    pending: &'a Pending,
    issued: Option<&'static str>,
}

impl Effects for Admitting<'_> {
    fn admission(&self) -> Option<&Pending> {
        Some(self.pending)
    }
    fn invocation(&self) -> Option<&InvocationContext> {
        Some(self.pending.context())
    }
    fn issued_member(&self) -> Option<&str> {
        self.issued
    }
    fn emit(&self, _: u64, _: &[u8]) {}
}

/// A carrier that counts its dials.
struct Dialled(usize);
impl UpSend for Dialled {
    type Rest<'a> = Whole;

    async fn open<'a>(
        &'a mut self,
        _: &'a Candidate,
        _: crate::plane_driver::port_session::UpExchange,
    ) -> Result<UpOpen<Whole>, SendFailed> {
        self.0 += 1;
        Err(SendFailed)
    }
}

/// What one admission came to: the session's result, the walks the money was asked for (`domain/walk`, in order)
/// and the dials the far end took.
struct Admitted {
    ran: Result<super::super::Ran, SessionError>,
    asked: Vec<String>,
    dials: usize,
}

/// One session whose request answer is `request`, over a pending admission for a key granted every model of the
/// seat's pool, under an issued credential for `issued` (or none).
fn admit(request: Vec<It>, issued: Option<&'static str>) -> Admitted {
    admit_on(
        Plane {
            request,
            media: true,
            ..Plane::default()
        },
        issued,
        ALL_ITEMS,
    )
}

/// [`admit`] of `plane` (its request answer and the answers to core's pieces before admission), for a key granted
/// `granted` of the seat's pool (`ALL_ITEMS`: every model).
fn admit_on<K: Calls>(plane: K, issued: Option<&'static str>, granted: &str) -> Admitted {
    let core = Arc::new(KernelServices::new());
    let caller = busbar_contract::services::Caller::for_test(
        Arc::from("seat"),
        busbar_contract::kinds::codes::KindCode::Plane,
    );
    let _lease = core.admit_native_invocation(&caller).unwrap();
    assert!(core.units().pre_admitted_for(
        41,
        &caller,
        crate::host_units::UnitRecord {
            principal: Some(Arc::new(busbar_contract::records::VirtualKey {
                id: "caller".into(),
                enabled: true,
                allowed_scopes: Some(vec![busbar_contract::records::ScopeRef::of(
                    "pool", granted,
                )]),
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
    let request_walk = RequestWalk::new(&context).unwrap();
    let routes = {
        use crate::config::{self, providers};
        use crate::plane_driver::provider_catalog::ProviderPlane;
        let grammar = crate::tests::pools_grammar("seat");
        let definitions = providers::catalog_from_str(
            "provider:\n  protocol: wire\n  base_url: https://upstream.example\n",
            &grammar,
        )
        .unwrap();
        let deployment = config::deploy_from_yaml_str(
            "providers:\n  provider: {api_key: none}\npools:\n  models:\n    m:\n      provider: provider\n      upstream_model: wire-m\n    n:\n      provider: provider\n      upstream_model: wire-n\n",
            &grammar,
        )
        .unwrap();
        let mut resolved = config::resolve_with_provider_planes(
            &deployment,
            &definitions,
            &[ProviderPlane {
                instance: "seat".into(),
                image: "image".into(),
                protocols: ["wire".into()].into(),
                schema: r#"{"type":"object","additionalProperties":false}"#.into(),
                member_paths: vec!["/models/*".into()],
                group_paths: vec!["/*".into()],
                words: busbar_contract::member_set::MemberSetWords {
                    set: "pool",
                    sets: "pools",
                    member: "model",
                    members: "models",
                },
                want_keys: vec!["context_max".into()],
                settings_schema: Some(LLM_SETTINGS_SCHEMA.into()),
                caller_carriers: Vec::new(),
            }],
        )
        .unwrap();
        RequestRoutes::new(
            "seat",
            Some(Arc::from("pool")),
            Some(Arc::new(resolved.catalogs.remove("seat").unwrap())),
            None,
        )
        .unwrap()
    };
    let allocation = RequestAllocation::new(
        context,
        Arc::new(crate::cost::CostBasis::resolve_parts(
            None,
            0,
            &Default::default(),
        )),
        100,
    )
    .unwrap();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let said = Arc::clone(&asked);
    let pending = Pending::new(allocation, Arc::new(routes), None, move |receipt| {
        said.lock().unwrap().push(format!(
            "{}/{}",
            receipt.domain().name(),
            receipt.walk_key().unwrap_or("-")
        ));
        Err(CoreRefusals::new().for_core(0, R_RATE_LIMITED))
    });
    let store = Store;
    let resolver = Resolver::new(&store, None);
    let refusals = CoreRefusals::new();
    let effects = Admitting {
        pending: &pending,
        issued,
    };
    let mut walk = Walk {
        queue: [candidate()].into(),
        request: Some(request_walk),
        ..Walk::default()
    };
    let mut far = Dialled(0);
    let ran = run_walked(
        &plane,
        &req(),
        b"{}",
        Drive {
            resolver: &resolver,
            members: Some(&mut walk),
            send: Some(&mut far),
            protocol: "test",
            refusals: &refusals,
            effects: &effects,
            books: &pending,
            carrier: None,
        },
    );
    let asked = asked.lock().unwrap().clone();
    Admitted {
        ran,
        asked,
        dials: far.0,
    }
}

fn accept_naming(member: &'static str) -> Vec<It> {
    vec![It::Rendezvous(RV_ACCEPT), It::Want(W_MEMBER, member)]
}

/// The accept's W_MEMBER pins the walk: the money is asked once, on exactly the walk a FORWARD naming the same
/// member resolves to (the key's grant of it judged first), and nothing is dialled before the answer.
#[test]
fn an_accept_carrying_w_member_admits_that_member_and_judges_its_money() {
    let forwarded = admit(vec![It::Forward, It::Want(W_MEMBER, "m")], None);
    assert_eq!(forwarded.asked.len(), 1, "the control: {:?}", forwarded.ran);
    let accepted = admit(accept_naming("m"), None);
    assert_eq!(
        accepted.asked, forwarded.asked,
        "the accept's walk is the member it named, judged once: {:?}",
        accepted.ran
    );
    assert!(
        matches!(accepted.ran, Err(SessionError::AdmissionRefused(_))),
        "the money (refused here) is what ends it: {:?}",
        accepted.ran
    );
    assert_eq!(accepted.dials, 0);
    // The other member is another walk, judged on its own.
    let other = admit(accept_naming("n"), None);
    assert_eq!(other.asked.len(), 1);
    assert_ne!(other.asked, accepted.asked);
}

/// An accept that names no member admits no walk: with two models there is no default, so the request is refused
/// before the money (it never admits an unpinned walk to accept a named FORWARD later).
#[test]
fn an_accept_naming_no_member_is_refused_before_any_money() {
    let unnamed = admit(vec![It::Rendezvous(RV_ACCEPT)], None);
    assert!(unnamed.ran.is_err(), "{:?}", unnamed.ran);
    assert!(
        unnamed.asked.is_empty(),
        "no money is asked: {:?}",
        unnamed.asked
    );
    assert_eq!(unnamed.dials, 0);
}

/// An issued credential walks only its member: an accept naming another member, or none, is refused with the one
/// 401 before the walk resolves and before any money; one naming its member is admitted on it.
#[test]
fn an_accept_naming_a_member_the_credential_was_not_issued_for_is_refused() {
    for request in [accept_naming("n"), vec![It::Rendezvous(RV_ACCEPT)]] {
        let refused = admit(request, Some("m"));
        assert!(
            matches!(refused.ran, Err(SessionError::CoreRefused(code)) if code == R_BAD_CREDENTIAL),
            "{:?}",
            refused.ran
        );
        assert!(
            refused.asked.is_empty(),
            "no money is asked: {:?}",
            refused.asked
        );
        assert_eq!(refused.dials, 0);
    }
    let issued = admit(accept_naming("m"), Some("m"));
    let forwarded = admit(vec![It::Forward, It::Want(W_MEMBER, "m")], None);
    assert_eq!(issued.asked, forwarded.asked, "{:?}", issued.ran);
}

/// The plane broke the accept's one statement of its walk (INTERFACE-MOVE row 25): a plane fault (charged to its
/// image), the session cut before its walk resolves, nothing asked of the money and nothing dialled.
fn faulted(admitted: &Admitted) -> bool {
    matches!(
        admitted.ran,
        Err(SessionError::Violation(Violation::AcceptWalk))
    ) && admitted.asked.is_empty()
        && admitted.dials == 0
}

/// A plane whose request answer also states one ENTITLE beside its own: a request answer that reads twice (a
/// LOOKUP and an ENTITLE) is handed two pieces before admission (P_LOOKUP, then P_ENTITLE), so two answers of the
/// plane reach core there, one after the other. An accept never rides beside a read before admission: the
/// admission screen holds a RENDEZVOUS as a write no read may pass (`port_intents` `HeldWrites`, refused
/// `HookPrerequisite`), so two pieces of one read-only answer are how a later accept reaches the session.
struct ReadsTwice(Plane);

impl Calls for ReadsTwice {
    type Session = Live;

    fn usage_metadata(&self) -> (u64, Arc<[busbar_ports::plane::UsageClass]>, Arc<[Box<str>]>) {
        self.0.usage_metadata()
    }

    fn resource_scoped(&self, route: u32) -> bool {
        self.0.resource_scoped(route)
    }

    fn fact_keys(&self) -> &[(u32, u32, Box<str>)] {
        self.0.fact_keys()
    }

    fn route_media(&self, route: u32) -> crate::plane_driver::port_session::MediaRule {
        self.0.route_media(route)
    }

    fn request(
        &self,
        req: &PlaneIn<'_>,
        body: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<Live, PortError> {
        let live = self.0.request(req, body, sink)?;
        sink(PlaneOut::Entitle {
            check: 1,
            grant: "m",
        });
        Ok(live)
    }

    fn piece(
        &self,
        s: &mut Live,
        from: u32,
        exchange: u32,
        flags: u32,
        bytes: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.0.piece(s, from, exchange, flags, bytes, sink)
    }

    fn rewrite(
        &self,
        s: &mut Live,
        conversation: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.0.rewrite(s, conversation, sink)
    }

    fn end(&self, s: Live, sink: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        self.0.end(s, sink)
    }

    fn render(
        &self,
        req: &PlaneIn<'_>,
        what: u32,
        arg: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.0.render(req, what, arg, sink)
    }

    fn probe(
        &self,
        t: &TargetIn<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<Live, PortError> {
        self.0.probe(t, sink)
    }

    fn upstream(
        &self,
        s: &mut Live,
        t: &TargetIn<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.0.upstream(s, t, sink)
    }
}

/// One session whose route declares two accepts, whose request answer reads twice (a LOOKUP and an ENTITLE,
/// [`ReadsTwice`]) and whose answers to those two pieces before admission are `pieces`, for a key granted every
/// model.
fn admit_two_accepts(pieces: Vec<Vec<It>>) -> Admitted {
    admit_on(
        ReadsTwice(Plane {
            request: vec![It::Lookup(b"k")],
            pieces: Mutex::new(VecDeque::from(pieces)),
            media: true,
            media_accepts: 2,
            ..Plane::default()
        }),
        None,
        ALL_ITEMS,
    )
}

/// M1: only the session's first accept states the walk. The wants of a later accept, after one that named no member
/// or one that named another, are a second statement: the plane's fault, never the first or the last one winning.
/// The two accepts answer the two pieces of one request answer (designer 2A-move 16:06, M1: "second accept across
/// answers ... a charged AcceptWalk fault, nothing asked of the money, nothing dialled").
#[test]
fn the_wants_of_a_later_accept_are_a_plane_fault() {
    for first in [
        vec![It::Rendezvous(RV_ACCEPT)],
        vec![It::Rendezvous(RV_ACCEPT), It::Want(W_MEMBER, "n")],
    ] {
        let later = admit_two_accepts(vec![
            first,
            vec![It::Rendezvous(RV_ACCEPT), It::Want(W_MEMBER, "m")],
        ]);
        assert!(faulted(&later), "{:?} asked {:?}", later.ran, later.asked);
    }
}

/// M3: the accept's member is judged against the key's grant at the one admission, as a FORWARD naming it is: a key
/// granted `m` alone is refused the walk of `n` with the FORWARD's own refusal, before any money and before any dial,
/// and is admitted on `m`.
#[test]
fn an_accept_naming_a_member_the_key_is_not_granted_is_refused_at_its_walk() {
    let narrow = |request: Vec<It>| {
        admit_on(
            Plane {
                request,
                media: true,
                ..Plane::default()
            },
            None,
            "m",
        )
    };
    let granted = narrow(accept_naming("m"));
    assert_eq!(granted.asked.len(), 1, "{:?}", granted.ran);
    assert_eq!(
        granted.asked,
        narrow(vec![It::Forward, It::Want(W_MEMBER, "m")]).asked
    );
    let refused = narrow(accept_naming("n"));
    let forwarded = narrow(vec![It::Forward, It::Want(W_MEMBER, "n")]);
    for (what, outcome) in [("accept", &refused), ("forward", &forwarded)] {
        assert!(
            outcome.asked.is_empty(),
            "{what}: no money is asked: {:?}",
            outcome.asked
        );
        assert_eq!(outcome.dials, 0, "{what}");
    }
    match (&refused.ran, &forwarded.ran) {
        (
            Err(SessionError::AdmissionRefused(accept)),
            Err(SessionError::AdmissionRefused(forward)),
        ) => {
            assert_eq!(
                (accept.status, accept.code),
                (forward.status, forward.code),
                "the FORWARD's own refusal"
            );
        }
        other => panic!("both are refused at the walk: {other:?}"),
    }
}

/// MC5 (designer 2A-move 16:06): an accept's walk never stands beside an ATTEMPT, so the kernel skips none. An ATTEMPT
/// in the `request` answer that accepts and states the walk is out of place (`AttemptOutOfPlace`, the adapter's
/// placement too): the plane is faulted before its walk resolves, nothing asked of the money, nothing dialled.
#[test]
fn an_accepts_walk_beside_an_attempt_is_a_plane_fault() {
    for verdict in [
        busbar_plugin_abi::plane::ATT_OK,
        busbar_plugin_abi::plane::ATT_RETRY,
        busbar_plugin_abi::plane::ATT_HARD,
    ] {
        let beside = admit(
            vec![
                It::Rendezvous(RV_ACCEPT),
                It::Want(W_MEMBER, "m"),
                It::Attempt(verdict),
            ],
            None,
        );
        assert!(
            matches!(
                beside.ran,
                Err(SessionError::Violation(Violation::AttemptOutOfPlace(_)))
            ),
            "{verdict}: {:?}",
            beside.ran
        );
        assert!(beside.asked.is_empty(), "{verdict}: {:?}", beside.asked);
        assert_eq!(beside.dials, 0, "{verdict}");
    }
}

/// MC6: a FORWARD's wants are read once, whatever the session does with them (the check of its walk against the
/// admitted accept, the admission's walk): one `Wants::from_facts` per FORWARD.
#[test]
fn a_forwards_wants_are_read_once() {
    use crate::plane_driver::port_upstream::FROM_FACTS_READS;
    FROM_FACTS_READS.with(|reads| reads.set(0));
    let forwarded = admit(vec![It::Forward, It::Want(W_MEMBER, "m")], None);
    assert_eq!(forwarded.asked.len(), 1, "{:?}", forwarded.ran);
    assert_eq!(
        FROM_FACTS_READS.with(std::cell::Cell::get),
        1,
        "the FORWARD's wants are read once"
    );
}
