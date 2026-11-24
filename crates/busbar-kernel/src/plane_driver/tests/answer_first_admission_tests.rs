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
use crate::plane_driver::request_admission::{RequestAllocation, RequestRoutes, RequestWalk};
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
                    "pool",
                    crate::plane_grants::grant::ALL_ITEMS,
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
    let plane = Plane {
        request,
        media: true,
        ..Plane::default()
    };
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
