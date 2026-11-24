// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! IF §12.23, C-LINE-CARRIER: what core does with one line's `PlaneOut` items and with the end of a carrier.
//! The plane itself is exercised by the image arms; these run the part core owns.

use std::sync::{Arc, Mutex};

use busbar_contract::kinds::codes::KindCode;
use busbar_contract::services::{Caller, Incarnation};
use busbar_plugin_abi::records::{tag as g, Records, U64Rec};
use busbar_ports::plane::PlaneOut;

use busbar_plugin_abi::fail::refused::R_AUTH_REQUIRED;
use busbar_ports::plane::route_who::{OPTIONAL, PRINCIPAL, PUBLIC, TICKET};
use busbar_ports::PortError;

use super::{admit_line, carrier_end_arg, refusal_of, LineCaller, LineEffects, LineRefused};
use crate::channels::line_carriers::{CarrierSink, LineCarriers};
use crate::plane_driver::port_session::{Answer, Once, Origin, SessionError};
use crate::refusal::CoreRefusals;

fn owner(name: &str) -> Incarnation {
    Caller::for_test(Arc::from(name), KindCode::Plane)
        .incarnation()
        .clone()
}

#[test]
fn selected_current_refusals_keep_auth_expiry_and_group_policy_distinct() {
    use crate::governance::current_credential::CurrentCredentialRefusal as Credential;
    use crate::governance::selected_policy::SelectedPolicyRefusal as Policy;
    use crate::plane_driver::port_egress::SelectedFailure;
    use busbar_contract::caps::ReasonCode;
    use busbar_plugin_abi::fail::{failed::F_INTERNAL, refused::*};

    let refusals = CoreRefusals::default();
    for (reason, code) in [
        (Policy::CurrentAuthority(Credential::Expired), R_EXPIRED),
        (Policy::CurrentAuthority(Credential::KeyExpired), R_EXPIRED),
        (
            Policy::CurrentAuthority(Credential::Revoked),
            R_BAD_CREDENTIAL,
        ),
        (
            Policy::CurrentAuthority(Credential::SigningUnavailable),
            R_BAD_CREDENTIAL,
        ),
        (Policy::CurrentGroup(ReasonCode::GroupFrozen), R_POLICY),
        (Policy::CurrentGroup(ReasonCode::ScopeDenied), R_POLICY),
        (Policy::InvalidBinding, F_INTERNAL),
        (
            Policy::CurrentAuthority(Credential::ForeignAuthority),
            F_INTERNAL,
        ),
    ] {
        assert_eq!(
            super::selected_refusal(7, &SelectedFailure::Policy(reason), &refusals)
                .0
                .code,
            code
        );
    }
}

fn recording() -> (CarrierSink, Arc<Mutex<Vec<Vec<u8>>>>) {
    let seen: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let into = Arc::clone(&seen);
    let sink: CarrierSink = Arc::new(move |b: &[u8]| {
        into.lock().unwrap().push(b.to_vec());
        true
    });
    (sink, seen)
}

/// One request answer as a line session reads it.
fn answered(
    items: Vec<PlaneOut<'_>>,
    carriers: &LineCarriers,
    me: &Incarnation,
) -> Result<Vec<u8>, LineRefused> {
    let effects = LineEffects {
        carriers,
        owner: me,
    };
    let mut once = Once::default();
    let mut answer = Answer::default();
    for item in items {
        answer.take(&item, Origin::Request, &mut once, &effects);
    }
    super::LineBody::empty(None)?
        .finish(answer.seal().client)
        .map(|body| body.to_vec())
}

#[test]
fn body_pieces_are_one_line_and_respond_and_head_are_not_written() {
    let carriers = LineCarriers::new();
    let me = owner("tools");
    let line = answered(
        vec![
            PlaneOut::Respond { status: 200 },
            PlaneOut::Header("content-type", b"application/json"),
            PlaneOut::Body(b"{\"a\":"),
            PlaneOut::Body(b"1}"),
            PlaneOut::End,
            PlaneOut::Finish,
        ],
        &carriers,
        &me,
    );
    assert_eq!(line.unwrap(), b"{\"a\":1}".to_vec());
}

#[test]
fn an_answer_with_no_body_writes_no_line() {
    let carriers = LineCarriers::new();
    let me = owner("tools");
    let line = answered(
        vec![PlaneOut::Respond { status: 202 }, PlaneOut::End],
        &carriers,
        &me,
    );
    assert!(line.unwrap().is_empty());
}

#[test]
fn an_emit_goes_to_its_carrier_at_once_not_into_the_response_line() {
    let carriers = LineCarriers::new();
    let me = owner("tools");
    let (sink, seen) = recording();
    let id = carriers.open(&me, Arc::from("anon"), sink).get();
    let line = answered(
        vec![
            PlaneOut::Emit {
                carrier: id,
                bytes: b"{\"ask\":1}",
            },
            PlaneOut::Body(b"{\"r\":1}"),
        ],
        &carriers,
        &me,
    );
    assert_eq!(*seen.lock().unwrap(), vec![b"{\"ask\":1}".to_vec()]);
    assert_eq!(line.unwrap(), b"{\"r\":1}".to_vec());
    assert_eq!(carriers.dropped(), 0);
}

#[test]
fn an_emit_to_a_carrier_another_instance_owns_is_dropped_and_counted() {
    let carriers = LineCarriers::new();
    let (sink, seen) = recording();
    let id = carriers
        .open(&owner("other"), Arc::from("anon"), sink)
        .get();
    let line = answered(
        vec![PlaneOut::Emit {
            carrier: id,
            bytes: b"x",
        }],
        &carriers,
        &owner("tools"),
    );
    assert!(seen.lock().unwrap().is_empty());
    assert_eq!(carriers.dropped(), 1);
    assert!(line.unwrap().is_empty());
}

#[test]
fn a_message_item_has_no_line_form() {
    let carriers = LineCarriers::new();
    let me = owner("tools");
    let line = answered(
        vec![PlaneOut::Msg {
            flags: 1,
            bytes: b"x",
        }],
        &carriers,
        &me,
    );
    assert!(matches!(
        line,
        Err(LineRefused::Session(SessionError::NotDriven))
    ));
}

#[test]
fn the_carrier_end_argument_is_one_u64_record_holding_the_id() {
    let arg = carrier_end_arg(42);
    let mut recs = Records::new(arg.as_bytes());
    let rec = recs.next().unwrap().unwrap();
    assert_eq!(rec.tag, g::TEXT);
    assert_eq!(rec.pod::<U64Rec>().unwrap().value, 42);
    assert!(recs.next().is_none());
}

fn carrier(authenticated: bool) -> LineCaller {
    LineCaller {
        principal: Arc::from("ada"),
        authenticated,
        admitted: None,
    }
}

#[test]
fn credential_admission_keeps_the_verified_delegation_class() {
    for delegated in [true, false] {
        let mut admitted =
            super::Admitted::verified(PRINCIPAL, busbar_ports::auth::Identity::of_subject("ada"));
        admitted.delegated = delegated;
        assert_eq!(
            super::ServingAdmission::Credentials(Ok(admitted)).delegated(),
            delegated
        );
    }
}

#[test]
fn line_authority_projects_the_class_verified_for_the_session() {
    for delegated in [true, false] {
        let from = super::AdmittedLineCaller {
            caller: carrier(true),
            delegated,
        };
        let admitted =
            super::Admitted::verified(PRINCIPAL, busbar_ports::auth::Identity::of_subject("ada"));
        assert_eq!(
            super::LineAuthority::Admitted(&from)
                .project(admitted)
                .delegated,
            delegated
        );
    }
}

#[tokio::test]
async fn a_line_on_a_principal_route_carries_the_carrier_principal_as_its_identity() {
    let a = admit_line(3, PRINCIPAL, &carrier(true), &CoreRefusals::new())
        .await
        .unwrap();
    assert_eq!(a.auth, PRINCIPAL);
    let mut recs = Records::new(a.identity_records());
    let first = recs.next().unwrap().unwrap();
    assert_eq!((first.tag, first.text().unwrap()), (g::ID_SUBJECT, "ada"));
}

#[tokio::test]
async fn a_line_of_an_unauthenticated_carrier_on_a_principal_route_is_refused() {
    let refusal = admit_line(3, PRINCIPAL, &carrier(false), &CoreRefusals::new())
        .await
        .unwrap_err();
    assert_eq!((refusal.status, refusal.code), (401, R_AUTH_REQUIRED));
}

#[tokio::test]
async fn a_public_line_route_has_no_identity_and_an_optional_one_follows_the_carrier() {
    let refusals = CoreRefusals::new();
    let public = admit_line(3, PUBLIC, &carrier(true), &refusals)
        .await
        .unwrap();
    assert!(public.identity_records().is_empty());
    let optional = admit_line(3, OPTIONAL, &carrier(true), &refusals)
        .await
        .unwrap();
    assert!(!optional.identity_records().is_empty());
    let optional = admit_line(3, OPTIONAL, &carrier(false), &refusals)
        .await
        .unwrap();
    assert!(optional.identity_records().is_empty());
}

#[tokio::test]
async fn a_mask_holding_principal_and_ticket_runs_principal_on_a_line() {
    // No credential header exists on a line, so the ticket class never applies.
    let a = admit_line(3, PRINCIPAL | TICKET, &carrier(true), &CoreRefusals::new())
        .await
        .unwrap();
    assert_eq!(a.auth, PRINCIPAL);
}

#[test]
fn a_port_failure_on_a_line_maps_to_core_s_refusal() {
    let refusal = refusal_of(
        3,
        &PortError::Failed {
            code: 0x1234,
            text: "backend said x".into(),
            retry_after_s: None,
            backend_status: None,
            error: None,
        },
        &CoreRefusals::new(),
    );
    assert_eq!(refusal.status, 502);
    assert!(refusal.code < 0x100);
    assert!(!refusal.text.contains("backend said x"));
}

/// OUTPUT-GATE (pm/OUTPUT-GATE-DESIGN.md section 3): a unit whose output gates refused what its member answered
/// ends `rejected_by_gate` in its summary, named by the refusal's code, never `completed`.
#[test]
fn a_unit_its_output_gates_refused_ends_rejected_by_gate() {
    use crate::plane_driver::port_serve::Ran;
    use crate::plane_driver::timing::Reason;
    use busbar_plugin_abi::fail::refused::R_POLICY;
    let ending = super::session_ending(&Ok(Ran {
        member: Some("a".into()),
        attempts: 1,
        rejected_by_gate: Some(R_POLICY),
        ..Ran::default()
    }));
    assert_eq!(ending.outcome, "rejected_by_gate");
    assert_eq!(ending.reason, Some(Reason::Refused(R_POLICY)));
    assert!(!ending.admission_refused);
    let served = super::session_ending(&Ok(Ran {
        member: Some("a".into()),
        attempts: 1,
        ..Ran::default()
    }));
    assert_eq!(
        served.outcome, "completed",
        "control: an allowed unit completes"
    );
    assert_eq!(served.reason, None);
}

/// MEDIA-ANSWER-FIRST R6: a session that answered its caller first and that core ended after (a walk that
/// served no member, or no FORWARD within the window) is one line: the delivered answer as delivered (its
/// status) and the walk's outcome as the unit's, elected once. A served answer-first walk completes.
#[test]
fn an_answer_first_unit_states_the_delivered_answer_and_the_walks_outcome() {
    use crate::plane_driver::port_serve::Ran;
    use crate::plane_driver::port_session::ToClient;
    use crate::plane_driver::timing::Reason;
    use busbar_plugin_abi::fail::{failed::F_TIMEOUT, refused::R_BUDGET};
    let answered = || {
        vec![
            ToClient::Head {
                status: 201,
                fields: Vec::new(),
            },
            ToClient::End,
        ]
    };
    for (after, outcome) in [
        (Reason::Refused(R_BUDGET), "refused"),
        (Reason::Failed(F_TIMEOUT), "failed"),
    ] {
        let ran = Ok(Ran {
            client: answered(),
            after_answer: Some(after),
            ..Ran::default()
        });
        let ending = super::session_ending(&ran);
        assert_eq!(ending.outcome, outcome);
        assert_eq!(ending.reason, Some(after));
        if let Ok(ran) = &ran {
            assert_eq!(super::first_status(&ran.client), Some(201), "as delivered");
        }
    }
    let served = super::session_ending(&Ok(Ran {
        client: answered(),
        member: Some("member".into()),
        ..Ran::default()
    }));
    assert_eq!(served.outcome, "completed");
}

#[test]
fn a_walk_refusal_keeps_its_code_and_outcome() {
    use crate::plane_driver::port_serve::Ran;
    use crate::plane_driver::timing::Reason;
    use busbar_plugin_abi::fail::refused::{R_CONNECT_REQUIRED, R_RATE_LIMITED};
    for (code, exhausted, outcome) in [
        (R_RATE_LIMITED, true, "failed"),
        (R_CONNECT_REQUIRED, false, "refused"),
    ] {
        let ending = super::session_ending(&Ok(Ran {
            exhausted,
            walk_refusal: Some(code),
            ..Ran::default()
        }));
        assert_eq!(ending.outcome, outcome);
        assert_eq!(ending.reason, Some(Reason::Refused(code)));
    }
}

#[tokio::test]
async fn an_empty_end_reports_completion_while_the_line_session_is_held() {
    use crate::plane_driver::port_session::{ClientSink, ToClient};
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let sink = super::LineAnswer::new(sender, super::LineBody::empty(None).unwrap());
    assert!(std::future::poll_fn(|cx| sink.poll_items(cx, &mut vec![ToClient::End])).await);
    let mut called = false;
    super::deliver_line(receiver, |line| {
        assert!(line.is_empty());
        called = true;
        std::future::ready(())
    })
    .await;
    assert!(called);
    sink.discard_unpublished();
    assert!(sink.close().is_none());
}

#[tokio::test]
async fn a_buffered_line_keeps_its_credit_until_the_writer_drops_it() {
    use crate::limits::process_admission::{AdmissionClass, ProcessAdmission};
    use crate::plane_driver::port_session::{ClientSink, ToClient};
    let budget = ProcessAdmission::with_limits(1, 64, 8);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let sink = super::LineAnswer::new(sender, super::LineBody::empty(Some(&request)).unwrap());
    let mut items = vec![
        ToClient::Body(vec![1; 8]),
        ToClient::Body(vec![2; 8]),
        ToClient::End,
    ];
    assert!(std::future::poll_fn(|cx| sink.poll_items(cx, &mut items)).await);
    let line = receiver.await.unwrap();
    assert_eq!(line.len(), 16);
    drop(request);
    assert_eq!(budget.used(), (16, 16));
    drop(line);
    assert_eq!(budget.used(), (0, 0));
}

#[tokio::test]
async fn a_line_that_runs_out_of_credit_never_publishes_its_prefix() {
    use crate::limits::process_admission::{AdmissionClass, ProcessAdmission};
    use crate::plane_driver::port_session::{ClientSink, ToClient};
    let budget = ProcessAdmission::with_limits(2, 64, 8);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let sink = super::LineAnswer::new(sender, super::LineBody::empty(Some(&request)).unwrap());
    let mut items = vec![
        ToClient::Body(vec![1; 40]),
        ToClient::Body(vec![2; 40]),
        ToClient::End,
    ];
    assert!(!std::future::poll_fn(|cx| sink.poll_items(cx, &mut items)).await);
    assert!(receiver.await.is_err());
    sink.discard_unpublished();
    assert!(matches!(
        sink.close(),
        Some(Err(super::LineRefused::Capacity))
    ));
    assert_eq!(budget.used(), (0, 0));
}
