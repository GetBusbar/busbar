// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLANE-BOOT-MOUNT: what the HTTP mount of a MIN-3 plane's data routes makes of a route table and of the
//! session's client items. The plane itself is an ffi handle, so the request path runs in the image suite
//! (W2-SW-PLANE e2e); these are the pure seams between axum and `PortDriver::serve`.

use axum::http::{HeaderMap, HeaderValue};
use busbar_contract::route::{RouteAuth, RouteMethod};
use busbar_contract::route::{
    METHOD_DELETE, METHOD_GET, METHOD_HEAD, METHOD_PATCH, METHOD_POST, METHOD_PUT,
};
use busbar_kernel::plane_driver::port_session::ToClient;
use busbar_ports::plane::route_who::{OPTIONAL, PRINCIPAL, PUBLIC, TICKET};

use super::*;

#[test]
fn the_method_mask_mounts_the_five_verbs_and_drops_the_rest() {
    let all = METHOD_GET | METHOD_HEAD | METHOD_POST | METHOD_PUT | METHOD_PATCH | METHOD_DELETE;
    assert_eq!(
        methods_of(all),
        [
            RouteMethod::Get,
            RouteMethod::Post,
            RouteMethod::Put,
            RouteMethod::Patch,
            RouteMethod::Delete
        ]
    );
    assert_eq!(methods_of(METHOD_HEAD), []);
    assert_eq!(methods_of(METHOD_POST), [RouteMethod::Post]);
}

#[test]
fn only_a_principal_only_route_is_behind_the_data_auth_chain() {
    assert_eq!(auth_of(PRINCIPAL), RouteAuth::Key);
    // Core classifies these itself, per request (§12.11): the data chain must not refuse them first.
    for classes in [
        OPTIONAL,
        PUBLIC,
        TICKET,
        PRINCIPAL | TICKET,
        PRINCIPAL | OPTIONAL,
    ] {
        assert_eq!(auth_of(classes), RouteAuth::None, "{classes:#x}");
    }
}

#[test]
fn only_the_authorization_bearer_is_the_credential() {
    let mut h = HeaderMap::new();
    h.insert("authorization", HeaderValue::from_static("Bearer tok-a"));
    assert_eq!(bearer_of(&h).as_deref(), Some("tok-a"));
    h.insert("authorization", HeaderValue::from_static("Basic abc"));
    assert_eq!(bearer_of(&h), None);
}

#[test]
fn client_items_become_one_response_in_the_order_the_plane_wrote_them() {
    let items = vec![
        ToClient::Head {
            status: 201,
            fields: vec![(b"content-type".to_vec(), b"text/plain".to_vec())],
        },
        ToClient::Body(bytes::Bytes::from_static(b"he")),
        ToClient::Msg {
            flags: 0,
            bytes: bytes::Bytes::from_static(b"llo"),
        },
        ToClient::End,
    ];
    let (status, fields, body) = port_admin::joined(items);
    assert_eq!(status, 201);
    assert_eq!(fields, [(b"content-type".to_vec(), b"text/plain".to_vec())]);
    assert_eq!(body, b"hello");
}

#[test]
fn a_session_that_wrote_no_head_is_a_gateway_failure_not_a_200() {
    let (status, fields, body) = port_admin::joined(vec![
        ToClient::Body(bytes::Bytes::from_static(b"x")),
        ToClient::End,
    ]);
    assert_eq!((status, fields.len(), body), (502, 0, Vec::new()));
}

fn pipe() -> (Counted, oneshot::Receiver<(u16, HeadFields)>, PipeBody) {
    streamed(Arc::new(AtomicU16::new(0)))
}

/// Hands `items` to `sink` as its body takes them; `false` = the client went away.
async fn write(sink: &Counted, items: Vec<ToClient>) -> bool {
    let mut items = items;
    std::future::poll_fn(|cx| sink.poll_items(cx, &mut items)).await
}

async fn frames(mut body: PipeBody) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(frame) =
        std::future::poll_fn(|cx| http_body::Body::poll_frame(std::pin::Pin::new(&mut body), cx))
            .await
    {
        out.push(frame.unwrap().into_data().unwrap().to_vec());
    }
    out
}

#[tokio::test]
async fn a_streamed_reply_decides_its_head_first_and_streams_the_body_in_the_order_written() {
    let (pipe, head, body) = pipe();
    assert!(
        write(
            &pipe,
            vec![ToClient::Head {
                status: 201,
                fields: vec![(b"content-type".to_vec(), b"text/event-stream".to_vec())],
            }]
        )
        .await
    );
    // The head is available before any body was written: the response can begin.
    let (status, fields) = head.await.unwrap();
    assert_eq!(status, 201);
    assert_eq!(
        fields,
        [(b"content-type".to_vec(), b"text/event-stream".to_vec())]
    );
    let writer = async {
        assert!(
            write(
                &pipe,
                vec![
                    ToClient::Body(bytes::Bytes::from_static(b"one")),
                    ToClient::Msg {
                        flags: 0,
                        bytes: bytes::Bytes::from_static(b"two"),
                    },
                    ToClient::Body(bytes::Bytes::new()),
                    ToClient::Trailers(Vec::new()),
                    ToClient::End,
                ]
            )
            .await
        );
    };
    let ((), read) = tokio::join!(writer, frames(body));
    assert_eq!(read, vec![b"one".to_vec(), b"two".to_vec()]);
}

#[tokio::test]
async fn a_second_head_changes_nothing_once_the_response_began() {
    let (pipe, head, _body) = pipe();
    let head_of = |status| ToClient::Head {
        status,
        fields: Vec::new(),
    };
    assert!(write(&pipe, vec![head_of(200), head_of(500)]).await);
    assert_eq!(head.await.unwrap().0, 200);
}

#[tokio::test]
async fn a_client_that_went_away_tells_the_session_to_stop() {
    let ok = || ToClient::Head {
        status: 200,
        fields: Vec::new(),
    };
    let (gone_body, _head, body) = pipe();
    drop(body);
    assert!(
        !write(
            &gone_body,
            vec![ok(), ToClient::Body(bytes::Bytes::from_static(b"x"))]
        )
        .await
    );
    let (gone_head, head, _body) = pipe();
    drop(head);
    assert!(
        !write(&gone_head, vec![ok()]).await,
        "the response was dropped before its head: nothing more is wanted"
    );
    let (headless, _head, _body) = pipe();
    assert!(
        !write(
            &headless,
            vec![ToClient::Body(bytes::Bytes::from_static(b"x"))]
        )
        .await,
        "a body before any head has no response to carry it"
    );
}

/// STREAM-PIPE-BOUND (GetBusbar/busbar#392, P-05): a streamed reply's body is a window of one. Past the item the
/// client has not read yet, the sink takes nothing more: the session's write waits (`Pending`) and the items it
/// could not hand over stay the session's, so a client that stops reading cannot make core retain an upstream's
/// whole stream. The client going away ends the waiting session.
mod bounded_stream {
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use super::super::*;

    fn head(status: u16) -> ToClient {
        ToClient::Head {
            status,
            fields: Vec::new(),
        }
    }

    async fn next_frame(body: &mut PipeBody) -> Option<Vec<u8>> {
        std::future::poll_fn(|cx| http_body::Body::poll_frame(std::pin::Pin::new(&mut *body), cx))
            .await
            .map(|frame| frame.unwrap().into_data().unwrap().to_vec())
    }

    #[tokio::test]
    async fn an_unread_body_holds_one_item_and_the_session_waits_for_the_client() {
        let (sink, head_rx, mut body) = streamed(Arc::new(AtomicU16::new(0)));
        let mut cx = Context::from_waker(Waker::noop());
        let mut items = vec![
            head(200),
            ToClient::Body(bytes::Bytes::from_static(b"a")),
            ToClient::Body(bytes::Bytes::from_static(b"b")),
            ToClient::Body(bytes::Bytes::from_static(b"c")),
        ];
        assert_eq!(
            sink.poll_items(&mut cx, &mut items),
            Poll::Pending,
            "the client read nothing: the session waits past the first body item"
        );
        assert_eq!(
            items.len(),
            2,
            "the sink took the head and exactly one body item; the rest stay the session's"
        );
        assert_eq!(head_rx.await.unwrap().0, 200);
        assert_eq!(next_frame(&mut body).await, Some(b"a".to_vec()));
        assert_eq!(sink.poll_items(&mut cx, &mut items), Poll::Pending);
        assert_eq!(items.len(), 1, "one read made room for exactly one item");
        assert_eq!(next_frame(&mut body).await, Some(b"b".to_vec()));
        drop(body);
        assert_eq!(
            sink.poll_items(&mut cx, &mut items),
            Poll::Ready(false),
            "the client went away: the session is told to stop"
        );
    }

    #[tokio::test]
    async fn a_client_that_stops_reading_bounds_what_an_endless_upstream_retains() {
        let (sink, head_rx, body) = streamed(Arc::new(AtomicU16::new(0)));
        let sink = Arc::new(sink);
        let writer = {
            let sink = Arc::clone(&sink);
            tokio::spawn(async move {
                let mut items = vec![head(200)];
                if !std::future::poll_fn(|cx| sink.poll_items(cx, &mut items)).await {
                    return false;
                }
                for _ in 0..1000 {
                    let mut items = vec![ToClient::Body(bytes::Bytes::from(vec![0u8; 1024]))];
                    if !std::future::poll_fn(|cx| sink.poll_items(cx, &mut items)).await {
                        return false;
                    }
                }
                true
            })
        };
        assert_eq!(head_rx.await.unwrap().0, 200);
        let mut writer = writer;
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut writer)
                .await
                .is_err(),
            "the upstream's writes wait for a client that reads nothing"
        );
        assert!(
            body.0.len() <= 1,
            "an unread body retains at most one item, not {}",
            body.0.len()
        );
        drop(body);
        let ended = tokio::time::timeout(Duration::from_secs(5), writer)
            .await
            .expect("the waiting session ends once its client is gone")
            .unwrap();
        assert!(!ended, "the client went away: the session stops writing");
    }
}

mod optional_principal {
    use busbar_contract::auth::Principal;

    use super::super::*;

    fn principal(id: &str) -> Principal {
        Principal {
            id: id.into(),
            name: None,
            roles: Vec::new(),
            ttl_secs: None,
        }
    }

    #[test]
    fn a_credential_the_native_chain_identifies_is_the_verified_principal() {
        assert_eq!(
            seen_of(Some(principal("alice")), true, false),
            Seen::Verified(principal("alice"))
        );
    }

    #[test]
    fn no_credential_or_an_open_chain_is_anonymous_and_an_unresolved_credential_is_rejected() {
        assert_eq!(seen_of(None, false, false), Seen::Anonymous);
        assert_eq!(seen_of(None, true, true), Seen::Anonymous);
        // A presented credential the native chain did not resolve is never downgraded to anonymous.
        assert_eq!(seen_of(None, true, false), Seen::Rejected);
    }

    #[test]
    fn a_route_the_data_chain_does_not_gate_resolves_the_credential_itself() {
        use busbar_ports::plane::route_who::{OPTIONAL, PRINCIPAL, PUBLIC, TICKET};
        // OPTIONAL takes the principal when a credential names one; PRINCIPAL beside another class is chosen per
        // request (a ticket or a key), so the key must be resolved here, as the chain does not gate the route.
        assert!(resolves_credential(OPTIONAL));
        assert!(resolves_credential(OPTIONAL | PUBLIC));
        assert!(resolves_credential(PRINCIPAL | OPTIONAL));
        assert!(resolves_credential(PRINCIPAL | TICKET));
        // PRINCIPAL alone runs behind the data chain (`auth_of`); PUBLIC and TICKET never need a key.
        assert!(!resolves_credential(PRINCIPAL));
        assert!(!resolves_credential(PUBLIC));
        assert!(!resolves_credential(TICKET));
        assert!(!resolves_credential(PUBLIC | TICKET));
    }
}

#[test]
fn a_blocked_admission_is_answered_with_its_status_and_the_wait_it_names() {
    use busbar_kernel::governance::LimitBlocked;
    let limit = |metric, retry_after| LimitBlocked::Limit {
        group: busbar_contract::kept::Text::fixed("g"),
        metric,
        window: None,
        scope: None,
        downgrade_to: None,
        retry_after,
        of: None,
    };
    let rate = blocked_response(&limit("concurrent", None));
    assert_eq!(rate.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(rate.headers().get(header::RETRY_AFTER).is_none());
    let waited = blocked_response(&limit("requests", Some(30)));
    assert_eq!(waited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(waited.headers()[header::RETRY_AFTER], "30");
    let frozen = blocked_response(&LimitBlocked::Disabled(busbar_contract::kept::Text::fixed(
        "g",
    )));
    assert_eq!(frozen.status(), StatusCode::FORBIDDEN);
}

/// OWED-095 F:3 (cut-root/TESTS.tsv:272): a blocked admission is refused with the reason its
/// limit names, as the budget unit's door rendered it. A `budget` limit is over budget (402,
/// R_BUDGET) and carries the wait it names; a `requests`, `tokens` or `concurrent` limit is rate
/// limited (R_RATE_LIMITED); a disabled group is frozen (403, R_POLICY). A key whose group is not
/// configured is v1.5.5's quota refusal (crates/busbar/src/ingress/mod.rs:299-310 `MissingGroup`:
/// the protocol's quota status, `insufficient_quota`): R_BUDGET in 1.5.5's words naming the group,
/// with no Retry-After, never a permission refusal and never rate limited.
#[test]
fn a_blocked_admission_renders_as_the_budget_units_door_does() {
    use busbar_kernel::governance::LimitBlocked;
    use busbar_plugin_sdk::fail::refused::{R_BUDGET, R_POLICY, R_RATE_LIMITED};
    let limit = |metric: &'static str, retry_after| LimitBlocked::Limit {
        group: busbar_contract::kept::Text::fixed("g"),
        metric,
        window: Some("day"),
        scope: None,
        downgrade_to: None,
        retry_after,
        of: None,
    };

    let (budget, wait) = blocked_client(&limit("budget", Some(30)));
    assert_eq!(
        (budget.code, budget.status, wait),
        (R_BUDGET, 402, Some(30)),
        "a budget limit is over budget, with its wait"
    );

    for metric in ["requests", "tokens", "concurrent"] {
        let (rate, _) = blocked_client(&limit(metric, None));
        assert_eq!(
            (rate.code, rate.status),
            (R_RATE_LIMITED, 429),
            "{metric}: rate limited"
        );
    }
    let (_, wait) = blocked_client(&limit("requests", Some(12)));
    assert_eq!(wait, Some(12), "a rate limit carries the wait it names");

    let (frozen, wait) = blocked_client(&LimitBlocked::Disabled(
        busbar_contract::kept::Text::fixed("g"),
    ));
    assert_eq!(
        (frozen.code, frozen.status, wait),
        (R_POLICY, 403, None),
        "a disabled group is frozen"
    );

    let (missing, wait) = blocked_client(&LimitBlocked::MissingGroup(
        busbar_contract::kept::Text::fixed("g"),
    ));
    assert_eq!(
        (missing.code, missing.status),
        (R_BUDGET, 402),
        "a missing group is the quota refusal (v1.5.5 MissingGroup: the protocol's quota status, \
         insufficient_quota), so each plane answers it in its caller's quota terms"
    );
    assert_ne!(
        missing.code, R_POLICY,
        "a missing group is never a permission refusal"
    );
    assert_ne!(
        missing.code, R_RATE_LIMITED,
        "a missing group is never rate limited"
    );
    assert_eq!(
        missing.text,
        "Your quota configuration is incomplete (group 'g' is not configured). Please contact \
         your administrator.",
        "1.5.5's words, naming the missing group"
    );
    assert_eq!(wait, None, "a missing group names no wait");
    let rendered = blocked_response(&LimitBlocked::MissingGroup(
        busbar_contract::kept::Text::fixed("g"),
    ));
    assert!(
        rendered.headers().get(header::RETRY_AFTER).is_none(),
        "a missing group is answered with no Retry-After"
    );
}

/// An accounting store that cannot be read is an outage, never a quota fact: it is not a missing
/// group and never says one is. It is refused (fail closed) with the documented unavailable answer,
/// 503 `durability_unavailable` (docs/errors/1.6/BUSBAR-2060.md), with no wait, and only a group
/// the config truly lacks is the quota refusal.
#[test]
fn an_unreadable_accounting_store_is_unavailable_never_a_missing_group() {
    use busbar_kernel::governance::LimitBlocked;
    use busbar_plugin_sdk::fail::failed::F_UNAVAILABLE;
    use busbar_plugin_sdk::fail::refused::R_BUDGET;
    let (down, wait) = blocked_client(&LimitBlocked::AccountingUnavailable);
    assert_eq!(
        (down.code, down.status),
        (F_UNAVAILABLE, 503),
        "an unreadable accounting store is unavailable: {down:?}"
    );
    assert_ne!(down.code, R_BUDGET, "an outage is never a quota refusal");
    assert!(
        !down.text.contains("is not configured") && !down.text.contains("quota"),
        "an outage names no group and no quota: {down:?}"
    );
    assert_eq!(wait, None, "an outage states no window to wait for");
}

#[tokio::test]
async fn the_planes_end_closes_the_response_body_while_the_session_goes_on() {
    let status = Arc::new(AtomicU16::new(0));
    let (sink, head, body) = streamed(Arc::clone(&status));
    assert!(
        write(
            &sink,
            vec![
                ToClient::Head {
                    status: 201,
                    fields: Vec::new(),
                },
                ToClient::Body(bytes::Bytes::from_static(b"answer")),
                ToClient::End,
            ]
        )
        .await
    );
    assert_eq!(
        status.load(Ordering::Relaxed),
        201,
        "the unit settles by what the client was told"
    );
    assert_eq!(head.await.unwrap().0, 201);
    // The sink is still alive (a held channel or media bridge keeps the session going), yet the body is complete.
    assert_eq!(frames(body).await, vec![b"answer".to_vec()]);
    assert!(
        write(
            &sink,
            vec![ToClient::Body(bytes::Bytes::from_static(b"late"))]
        )
        .await,
        "a write after the end has no client to reach, and the client is not gone"
    );
}

/// E9a: the route-level rules of a ROUTE_UPGRADE route (§12.27). Its auth step and the custody of
/// core's answer are proved in the kernel (`auth/tests/native_upgrade_tests.rs`).
mod upgrade {
    use busbar_contract::kinds::codes::KindCode;
    use busbar_contract::route::{METHOD_GET, METHOD_POST, PATH_EXACT};
    use busbar_contract::services::Caller;
    use busbar_kernel::guest::{Claimant, Line, LineAuth, Route};
    use busbar_kernel::inbound::native::RouteBinding;
    use busbar_kernel::plane_driver::port_routes::Mounted;
    use busbar_kernel::plane_driver::port_session::ToClient;
    use busbar_plugin_sdk::fail::refused::{R_INVALID, R_UNSUPPORTED};
    use busbar_plugin_sdk::plane::ROUTE_UPGRADE;
    use busbar_ports::plane::route_who::PRINCIPAL;

    use super::super::*;
    use crate::root::min3_boot::transports::tests::framer;
    use crate::root::min3_boot::transports::ServedTransport;

    /// The header test against a listener whose upgrade transport declares the word `websocket`.
    fn asks(fields: &[(&str, &str)]) -> bool {
        let carrier = ServedTransport {
            instance: Arc::from("transport-ws"),
            port: crate::root::min3_boot::transports::tests::upgrader(&["websocket"]),
        };
        asks_upgrade(
            fields.iter().map(|(name, value)| (*name, value.as_bytes())),
            Some(&carrier),
        )
    }

    #[test]
    fn only_a_request_that_asks_to_switch_to_websocket_is_an_upgrade_request() {
        assert!(asks(&[("connection", "Upgrade"), ("upgrade", "websocket")]));
        assert!(asks(&[
            ("Connection", "keep-alive, Upgrade"),
            ("Upgrade", "WebSocket")
        ]));
        assert!(!asks(&[]), "a plain GET on the route");
        assert!(!asks(&[("upgrade", "websocket")]), "no connection token");
        assert!(!asks(&[("connection", "upgrade")]), "no upgrade protocol");
        assert!(!asks(&[("connection", "upgrade"), ("upgrade", "h2c")]));
        assert!(!asks(&[
            ("connection", "upgraded"),
            ("upgrade", "websocket")
        ]));
    }

    #[test]
    fn with_no_websocket_instance_an_upgrade_request_is_answered_501_r_unsupported() {
        let UpgradeStep::Refuse(refusal) = upgrade_step(true, None) else {
            panic!("no instance can carry it")
        };
        assert_eq!(
            (refusal.status, refusal.code, refusal.text.as_ref()),
            (501, R_UNSUPPORTED, NO_UPGRADE_TRANSPORT)
        );
        // Core's fallback when the plane cannot render it: a plain status response with body.
        let items = port_auth::plain_refusal(&refusal);
        assert!(matches!(
            items.first(),
            Some(ToClient::Head { status: 501, .. })
        ));
        assert!(
            matches!(items.get(1), Some(ToClient::Body(body)) if &body[..] == NO_UPGRADE_TRANSPORT.as_bytes())
        );
    }

    #[test]
    fn a_request_that_does_not_ask_for_websocket_is_the_routes_400_even_with_an_instance() {
        let websocket = ServedTransport {
            instance: Arc::from("transport-ws"),
            port: framer(&["websocket"]),
        };
        for carrier in [None, Some(&websocket)] {
            let UpgradeStep::Refuse(refusal) = upgrade_step(false, carrier) else {
                panic!("not an upgrade request")
            };
            assert_eq!(
                (refusal.status, refusal.code, refusal.text.as_ref()),
                (400, R_INVALID, NOT_AN_UPGRADE)
            );
        }
    }

    #[test]
    fn with_an_admitted_websocket_instance_the_request_goes_to_that_exact_instance() {
        let websocket = ServedTransport {
            instance: Arc::from("transport-ws"),
            port: framer(&["websocket"]),
        };
        let UpgradeStep::HandOver(carrier) = upgrade_step(true, Some(&websocket)) else {
            panic!("an instance can carry it")
        };
        assert!(Arc::ptr_eq(&carrier.port, &websocket.port));
    }

    fn binding(route: u32, methods: u32, flags: u32, path: &str) -> RouteBinding {
        let caller = Caller::issue(
            &busbar_kernel::seal::acquire(),
            Arc::from("plane/test"),
            KindCode::Plane,
        );
        let line = Line {
            route: Route {
                methods,
                path_form: PATH_EXACT,
                path: path.into(),
                fields: Vec::new(),
                rung: route,
            },
            claimant: Claimant::Plane("plane/test".into()),
            auth: LineAuth::Chain(
                vec!["provider".into()],
                busbar_contract::route::AuthPoints::EMPTY,
            ),
            upgrade: None,
            offered: busbar_contract::route::AuthPoints::EMPTY,
        };
        let mounted = Mounted {
            record: busbar_kernel::auth::route_record::RouteRecord::stated(
                busbar_kernel::auth::route_record::RouteClass::from_flags(flags)
                    .expect("one class"),
                busbar_kernel::auth::route_record::Who::PRINCIPAL,
                busbar_kernel::auth::route_record::Scope::none(),
                busbar_kernel::auth::route_record::Money::Unit,
            ),
            route,
            methods,
            flags,
            auth: PRINCIPAL,
            effective: PRINCIPAL,
            pattern: path.into(),
            resource_kinds: Default::default(),
            catalog: false,
        };
        RouteBinding::plane(line, caller, mounted, vec!["provider".into()]).unwrap()
    }

    #[test]
    fn only_the_upgrade_route_takes_the_upgrade_path_and_the_planes_other_routes_stay_data() {
        use crate::root::min3_physical::is_upgrade;
        assert!(is_upgrade(&binding(
            6,
            METHOD_GET,
            ROUTE_UPGRADE,
            "/v1/realtime"
        )));
        assert!(!is_upgrade(&binding(
            2,
            METHOD_POST,
            0,
            "/v1/realtime/calls"
        )));
    }
}

/// P095-17: the native routes and mounts of seated planes. The data listener's route plan is the one
/// `serve::data_mounts` seals for a serving generation (the guest list the native listener matches a
/// head against, and the refusals it renders by path); the admin routes are the ones the candidate
/// publishes with its seats (`export::plugin::assemble_routes`); the catalog is what core lists for a
/// ROUTE_CATALOG route (`members_of`).
mod native_route_plan {
    use std::sync::{Arc, Mutex};

    use busbar_contract::caps::ReasonCode;
    use busbar_contract::kinds::codes::KindCode;
    use busbar_contract::records::{ScopeRef, VirtualKey};
    use busbar_contract::route::{METHOD_GET, METHOD_POST};
    use busbar_contract::services::Caller;
    use busbar_kernel::governance::GovCtx;
    use busbar_kernel::guest::{Claimant, Matched};
    use busbar_kernel::host_services::KernelServices;
    use busbar_kernel::plane_driver::port::{PortDriver, PortSeat};
    use busbar_kernel::plane_driver::port_intents::{IntentHost, Looked, Namespace};
    use busbar_kernel::plane_driver::route_input::{
        LaneInput, MemberSetInput, OnExhaustedInput, SetMemberInput,
    };
    use busbar_kernel::plane_driver::route_tables::ConfigTables;
    use busbar_kernel::plane_routes::KernelRefusal;
    use busbar_kernel::plugin_records::{CommitOp, CommitOutcome, RecordsDenied, Scope};
    use busbar_plugin_sdk::fail::FaultReason;
    use busbar_plugin_sdk::host_side::caller::BoxFut;
    use busbar_plugin_sdk::plane::{RENDER_REFUSAL, ROUTE_ADMIN};
    use busbar_plugin_sdk::records::Reply;
    use busbar_ports::plane::route_who::{OPERATOR, PRINCIPAL};
    use busbar_ports::plane::{
        PlaneIn, PlaneOut, PlanePort, PlaneSession, RouteInfo, TargetIn, UsageClass,
    };
    use busbar_ports::{CallCx, PortError};

    use crate::root::serve::{data_mounts, DataMounts, Served};

    /// The tools plane's dialect: a JSON-RPC 2.0 error with a numeric `error.code`.
    const JSON_RPC: &[u8] =
        br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"request refused"}}"#;
    /// The residual plane's dialect: its own error envelope, no JSON-RPC member.
    const ENVELOPE: &[u8] = br#"{"error":{"type":"invalid_request_error","message":"refused"}}"#;

    fn refused() -> PortError {
        PortError::Refused {
            code: 1,
            text: "refused".into(),
            error: None,
        }
    }

    /// A plane that states its routes (scope none, no money, shared callers) and renders every
    /// refusal it is handed in its own dialect, recording (route, what, arg) of each render.
    struct Plane {
        routes: Vec<RouteInfo>,
        openapi: Option<String>,
        protocol: &'static [u8],
        rendered: Mutex<Vec<(u32, u32, Vec<u8>)>>,
    }

    impl Plane {
        fn new(routes: &[(u32, u32, u32, &str)], protocol: &'static [u8]) -> Arc<Self> {
            let admin = routes.iter().any(|(_, flags, _, _)| *flags == ROUTE_ADMIN);
            Arc::new(Self {
                routes: routes
                    .iter()
                    .map(|(route, flags, methods, pattern)| RouteInfo {
                        route: *route,
                        methods: *methods,
                        flags: *flags,
                        auth: if *flags == ROUTE_ADMIN {
                            OPERATOR
                        } else {
                            PRINCIPAL
                        },
                        pattern: (*pattern).into(),
                        cred_header: None,
                        resource_kinds: Default::default(),
                    })
                    .collect(),
                openapi: admin.then(|| "{}".to_owned()),
                protocol,
                rendered: Mutex::default(),
            })
        }

        /// A plane of data routes `(route, methods, pattern)`.
        fn data(routes: &[(u32, u32, &str)], protocol: &'static [u8]) -> Arc<Self> {
            let routes: Vec<_> = routes
                .iter()
                .map(|(route, methods, pattern)| (*route, 0, *methods, *pattern))
                .collect();
            Self::new(&routes, protocol)
        }

        /// A plane of operator admin routes `(route, methods, pattern)`.
        fn admin(routes: &[(u32, u32, &str)]) -> Arc<Self> {
            let routes: Vec<_> = routes
                .iter()
                .map(|(route, methods, pattern)| (*route, ROUTE_ADMIN, *methods, *pattern))
                .collect();
            Self::new(&routes, ENVELOPE)
        }
    }

    impl PlanePort for Plane {
        fn route_admission(&self, route: u32) -> Option<(u32, u32, u32, &str)> {
            use busbar_plugin_sdk::plane::{CALLERS_SHARED, MONEY_NONE, SCOPE_NONE};
            self.routes.iter().any(|r| r.route == route).then_some((
                SCOPE_NONE,
                MONEY_NONE,
                CALLERS_SHARED,
                "",
            ))
        }
        fn routes(&self) -> &[RouteInfo] {
            &self.routes
        }
        fn protocols(&self) -> &[Box<str>] {
            &[]
        }
        fn usage_classes(&self) -> &[UsageClass] {
            &[]
        }
        fn usage_shared(&self) -> Arc<[UsageClass]> {
            Default::default()
        }
        fn facts(&self) -> u64 {
            0
        }
        fn tick_s(&self) -> Option<u64> {
            None
        }
        fn admin_openapi(&self) -> Option<&str> {
            self.openapi.as_deref()
        }
        fn charge(&self, _: FaultReason) {}
        fn request(
            &self,
            _: &PlaneIn<'_>,
            _: &[u8],
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<PlaneSession, PortError> {
            Err(refused())
        }
        fn upstream(
            &self,
            _: &mut PlaneSession,
            _: &TargetIn<'_>,
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<(), PortError> {
            Err(refused())
        }
        fn piece(
            &self,
            _: &mut PlaneSession,
            _: u32,
            _: u32,
            _: u32,
            _: &[u8],
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<(), PortError> {
            Err(refused())
        }
        fn rewrite(
            &self,
            _: &mut PlaneSession,
            _: &[u8],
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<(), PortError> {
            Err(refused())
        }
        fn end(&self, _: PlaneSession, _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
            Err(refused())
        }
        fn render(
            &self,
            req: &PlaneIn<'_>,
            what: u32,
            arg: &[u8],
            sink: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<(), PortError> {
            self.rendered
                .lock()
                .unwrap()
                .push((req.route, what, arg.to_vec()));
            sink(PlaneOut::Respond { status: 413 });
            sink(PlaneOut::Header("content-type", b"application/json"));
            sink(PlaneOut::Body(self.protocol));
            sink(PlaneOut::End);
            Ok(())
        }
        fn probe(
            &self,
            _: &TargetIn<'_>,
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<PlaneSession, PortError> {
            Err(refused())
        }
        fn demux(
            &self,
            _: &str,
            _: &[u8],
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<(), PortError> {
            Err(refused())
        }
        fn admin<'a>(
            &'a self,
            _: CallCx,
            _: u32,
            _: &'a [u8],
        ) -> BoxFut<'a, Result<Vec<u8>, PortError>> {
            Box::pin(async { Err(refused()) })
        }
    }

    struct NoIntents;

    impl IntentHost for NoIntents {
        fn lookup<'a>(
            &'a self,
            _: Scope,
            _: u32,
            _: u32,
            _: &'a [u8],
            _: &'a mut Looked,
        ) -> BoxFut<'a, Result<(), RecordsDenied>> {
            Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
        }
        fn store<'a>(
            &'a self,
            _: Scope,
            _: u32,
            _: u64,
            _: &'a [u8],
            _: &'a [u8],
        ) -> BoxFut<'a, Result<(), RecordsDenied>> {
            Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
        }
        fn delete<'a>(&'a self, _: Scope, _: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
            Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
        }
        fn commit<'a>(
            &'a self,
            _: Scope,
            _: &'a [CommitOp<'a>],
        ) -> BoxFut<'a, Result<CommitOutcome, RecordsDenied>> {
            Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
        }
        fn push<'a>(&'a self, _: u64, _: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
            Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
        }
        fn signal(&self, _: &[u8], _: Option<[u8; 32]>) {}
    }

    /// `plane` seated as `instance` over `core`, its routes planned by the driver as a boot plans them.
    fn seat(core: &Arc<KernelServices>, instance: &str, plane: &Arc<Plane>) -> PortSeat {
        let caller = Caller::issue(
            &busbar_kernel::seal::acquire(),
            Arc::from(instance),
            KindCode::Plane,
        );
        let driver = PortDriver::new(
            Arc::clone(plane) as Arc<dyn PlanePort>,
            Arc::clone(core),
            caller,
            Arc::new(busbar_kernel::refusal::CoreRefusals::new()),
            &|_: u32| None,
        )
        .expect("the plane's routes mount");
        PortSeat {
            public_url: None,
            image: Arc::new(
                busbar_kernel::plane_driver::image_identity::PlaneImageIdentity::new(
                    instance.into(),
                    None,
                )
                .unwrap(),
            ),
            instance: instance.into(),
            lane: PortSeat::instance_lane(instance),
            request_routes: Arc::new(
                busbar_kernel::plane_driver::request_admission::RequestRoutes::new(
                    instance, None, None, None,
                )
                .unwrap(),
            ),
            channel_budget: busbar_kernel::channels::budget::ChannelBudget::new().instance(),
            driver: Arc::new(driver),
            audience: None,
            intents: Arc::new(NoIntents),
            who: Namespace {
                plugin: instance.into(),
                name: instance.into(),
                instance: 1,
                slot: 1,
            },
            upstream: None,
            carrier: None,
        }
    }

    /// The data listener's mounts for a generation serving `seats` (no core line, the empty data chain).
    fn mounts(seats: Vec<PortSeat>) -> Result<DataMounts, String> {
        data_mounts(
            Served {
                ports: seats,
                ..Default::default()
            },
            &[],
            &[],
            &Default::default(),
            &[],
            &[],
        )
    }

    /// The plane instance whose line the listener's guest list gives `method path`, if any.
    fn owner(mounts: &DataMounts, method: &str, path: &str) -> Option<String> {
        match mounts.data.guests.matched(method, path, &[]) {
            Matched::Line(line) => match &line.claimant {
                Claimant::Plane(instance) => Some(instance.clone()),
                other => panic!("{path}: a line that is no plane's: {other:?}"),
            },
            Matched::MethodMiss(_) | Matched::NoRoute => None,
        }
    }

    /// The listener's refusal of `path` by path (a body over the cap), and its body.
    async fn refusal_at(mounts: &DataMounts, path: &str) -> (u16, Vec<u8>) {
        let refuse = mounts
            .refuse_by_path
            .as_ref()
            .expect("the data listener renders the kernel's refusals by path");
        let response = refuse(&KernelRefusal {
            reason: ReasonCode::BodyTooLarge,
            status: 413,
            text: OVERSIZED,
            path,
            target: path,
            selected_line: None,
        })
        .expect("a mounted plane renders the refusal");
        let status = response.status().as_u16();
        let body = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .unwrap();
        (status, body.to_vec())
    }

    const OVERSIZED: &str = "the request body exceeds the configured limit";

    /// The tools plane (its own segment `/plane-a`) and the residual plane that takes every other path.
    fn tools_and_residual() -> (Arc<Plane>, Arc<Plane>) {
        (
            Plane::data(
                &[
                    (1, METHOD_POST, "/plane-a"),
                    (2, METHOD_POST, "/plane-a/{*rest}"),
                ],
                JSON_RPC,
            ),
            Plane::data(&[(1, METHOD_POST, "/{*rest}")], ENVELOPE),
        )
    }

    /// A data route both planes state (one method, one path) refuses the whole candidate generation:
    /// neither plane's routes are mounted, not even the ones only it states. An admin route both planes
    /// state refuses the candidate before its seats are published, so neither plane's admin route is
    /// served; one plane alone is published with its route.
    #[tokio::test]
    async fn a_composition_route_collision_publishes_none_of_its_staged_instances() {
        let core = Arc::new(KernelServices::new());
        let alpha = Plane::data(
            &[(1, METHOD_POST, "/v1/chat"), (2, METHOD_GET, "/v1/alpha")],
            ENVELOPE,
        );
        let beta = Plane::data(
            &[(1, METHOD_POST, "/v1/chat"), (2, METHOD_GET, "/v1/beta")],
            ENVELOPE,
        );
        let both = vec![seat(&core, "alpha", &alpha), seat(&core, "beta", &beta)];
        assert!(
            mounts(both).is_err(),
            "one data route stated by two planes: no generation is mounted for either"
        );
        let alone = mounts(vec![seat(&core, "alpha", &alpha)]).unwrap();
        assert_eq!(owner(&alone, "GET", "/v1/alpha").as_deref(), Some("alpha"));
        assert_eq!(owner(&alone, "POST", "/v1/chat").as_deref(), Some("alpha"));

        let stats =
            |instance: &str| seat(&core, instance, &Plane::admin(&[(3, METHOD_GET, "/stats")]));
        let refused = busbar_kernel::export::plugin::assemble_routes(
            app(ConfigTables::default()),
            &busbar_kernel::config::ExportCfg::default(),
            vec![stats("alpha"), stats("beta")],
            busbar_kernel::export::plugin::Exports::default(),
        )
        .err()
        .expect("one admin route stated by two planes refuses the candidate");
        for named in ["alpha", "beta", "GET", "/stats"] {
            assert!(refused.contains(named), "{named} in: {refused}");
        }
        let published = busbar_kernel::export::plugin::assemble_routes(
            app(ConfigTables::default()),
            &busbar_kernel::config::ExportCfg::default(),
            vec![stats("alpha")],
            busbar_kernel::export::plugin::Exports::default(),
        )
        .expect("one plane's admin route is published");
        assert!(busbar_kernel::plane_driver::port_admin::serves(
            &published.port_seats,
            "GET",
            "/stats"
        ));
        // Two planes' distinct admin routes are both published.
        let distinct = busbar_kernel::export::plugin::assemble_routes(
            app(ConfigTables::default()),
            &busbar_kernel::config::ExportCfg::default(),
            vec![
                stats("alpha"),
                seat(
                    &core,
                    "beta",
                    &Plane::admin(&[(3, METHOD_GET, "/beta/stats")]),
                ),
            ],
            busbar_kernel::export::plugin::Exports::default(),
        )
        .expect("distinct admin routes are published");
        assert_eq!(distinct.port_seats.len(), 2);
        for path in ["/stats", "/beta/stats"] {
            assert!(busbar_kernel::plane_driver::port_admin::serves(
                &distinct.port_seats,
                "GET",
                path,
            ));
        }
    }

    /// A seated plane's ROUTE_ADMIN routes are in the served `GET /openapi.json` (its fragment's
    /// paths under the admin mount, each operation marked `x-busbar-plane`, its schemas in
    /// `components`) and in its `/kinds` row's `runtime.plane.routes`. With no plane admin
    /// fragment seated the served document is the core document byte for byte.
    #[tokio::test]
    async fn a_seated_planes_admin_routes_are_in_the_served_openapi_and_its_kinds_row() {
        use busbar_contract::json::JsonContainerTrait as _;
        crate::install_admin_openapi();
        let core = Arc::new(KernelServices::new());
        let mut stats = Plane::admin(&[(3, METHOD_GET, "/stats")]);
        Arc::get_mut(&mut stats).expect("unshared").openapi = Some(
            r##"{"/stats":{"get":{"summary":"plane stats","responses":{"200":{"description":"ok","content":{"application/json":{"schema":{"$ref":"#/components/schemas/PlaneStats"}}}}}}},"components":{"schemas":{"PlaneStats":{"type":"object"}}}}"##
                .to_owned(),
        );
        let published = busbar_kernel::export::plugin::assemble_routes(
            app(ConfigTables::default()),
            &busbar_kernel::config::ExportCfg::default(),
            vec![seat(&core, "alpha", &stats)],
            busbar_kernel::export::plugin::Exports::default(),
        )
        .expect("one plane's admin route is published");
        let served = busbar_contract::json::parse_value(
            busbar_core_admin::test_support::openapi_json_for(&published.port_seats).as_bytes(),
        )
        .expect("the served document is JSON");
        let path = busbar_kernel::api::ap("/stats");
        assert_eq!(
            served["paths"][path.as_str()]["get"]["x-busbar-plane"],
            "alpha",
            "the plane's admin path is served, marked with its plane: {}",
            served["paths"][path.as_str()]
        );
        assert_eq!(
            served["components"]["schemas"]["PlaneStats"]["type"], "object",
            "the plane's schemas are served"
        );
        let core_doc = busbar_contract::json::parse_value(
            busbar_core_admin::test_support::openapi_json().as_bytes(),
        )
        .unwrap();
        for (core_path, item) in core_doc["paths"].as_object().unwrap() {
            assert_eq!(
                &served["paths"][core_path], item,
                "{core_path} stays core's"
            );
        }

        let routes = busbar_contract::json::parse_value(
            busbar_core_admin::test_support::plane_routes_json(&published.port_seats, "alpha")
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            routes,
            busbar_contract::json::json!([{ "route": 3, "path": path, "methods": ["GET"] }]),
            "the plane's kinds row lists its admin routes"
        );
        let none = busbar_contract::json::parse_value(
            busbar_core_admin::test_support::plane_routes_json(&published.port_seats, "beta")
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            none,
            busbar_contract::json::json!([]),
            "another instance has none"
        );

        let data_only = busbar_kernel::export::plugin::assemble_routes(
            app(ConfigTables::default()),
            &busbar_kernel::config::ExportCfg::default(),
            vec![seat(
                &core,
                "alpha",
                &Plane::data(&[(1, METHOD_POST, "/v1/chat")], ENVELOPE),
            )],
            busbar_kernel::export::plugin::Exports::default(),
        )
        .expect("a data plane is published");
        for seats in [&data_only.port_seats[..], &[]] {
            assert_eq!(
                busbar_core_admin::test_support::openapi_json_for(seats),
                busbar_core_admin::test_support::openapi_json(),
                "with no plane admin fragment seated the served document is the core document"
            );
        }
    }

    /// Two planes mounting one method and path on one listener refuse it, the refusal naming the
    /// listener, the method, the path, both planes and how to resolve it. Each plane on a listener of
    /// its own (its own guest list) is admitted, and one path under two methods is no conflict.
    #[tokio::test]
    async fn duplicate_plane_routes_fail_with_the_listener_method_and_resolution() {
        let core = Arc::new(KernelServices::new());
        let chat = Plane::data(&[(1, METHOD_POST, "/v1/chat")], ENVELOPE);
        let refused = mounts(vec![
            seat(&core, "alpha", &chat),
            seat(&core, "beta", &chat),
        ])
        .unwrap_err();
        assert!(refused.starts_with("the data listener: "), "{refused}");
        for named in [
            "\"alpha\"",
            "\"beta\"",
            "POST /v1/chat",
            "equal precedence",
            "disable one conflicting plugin",
        ] {
            assert!(refused.contains(named), "{named} in: {refused}");
        }
        for instance in ["alpha", "beta"] {
            let own = mounts(vec![seat(&core, instance, &chat)]).unwrap();
            assert_eq!(owner(&own, "POST", "/v1/chat").as_deref(), Some(instance));
        }
        let read = Plane::data(&[(1, METHOD_GET, "/v1/chat")], ENVELOPE);
        let shared = mounts(vec![
            seat(&core, "alpha", &chat),
            seat(&core, "beta", &read),
        ])
        .unwrap();
        assert_eq!(owner(&shared, "POST", "/v1/chat").as_deref(), Some("alpha"));
        assert_eq!(owner(&shared, "GET", "/v1/chat").as_deref(), Some("beta"));
    }

    /// A native mount is matched on the request path's normal form only. A path that spells a dot
    /// segment (`.`, `..`, or either percent-encoded) or an empty segment (`//`) matches no mount:
    /// it never reaches the mount another spelling of it would name. A percent-encoded slash is
    /// never a separator: it stays inside its segment, so it cannot open a mount's segment either.
    #[tokio::test]
    async fn a_mount_is_normalised_before_it_is_matched() {
        let core = Arc::new(KernelServices::new());
        let (tools, residual) = tools_and_residual();
        let plan = mounts(vec![
            seat(&core, "tools", &tools),
            seat(&core, "llm", &residual),
        ])
        .unwrap();
        // The normal spellings reach their mounts.
        assert_eq!(owner(&plan, "POST", "/plane-a").as_deref(), Some("tools"));
        assert_eq!(
            owner(&plan, "POST", "/plane-a/tools/list").as_deref(),
            Some("tools")
        );
        assert_eq!(owner(&plan, "POST", "/v1/chat").as_deref(), Some("llm"));
        for unnormal in [
            "/v1/../plane-a",
            "/v1/./../plane-a/tools/list",
            "/plane-a/../v1/chat",
            "/plane-a/./tools/list",
            "/plane-a/%2e%2e/v1/chat",
            "/v1/%2E%2E/plane-a",
            "/v1/.%2e/plane-a",
            "/plane-a/..",
            "//plane-a",
            "/v1//plane-a",
            "/plane-a//tools/list",
        ] {
            assert_eq!(owner(&plan, "POST", unnormal), None, "{unnormal}");
        }
        for encoded in [
            "/plane-a%2Ftools/list",
            "/v1%2F..%2Fplane-a",
            "/x%2fplane-a",
        ] {
            assert_eq!(
                owner(&plan, "POST", encoded).as_deref(),
                Some("llm"),
                "{encoded}: an encoded slash opens no segment"
            );
        }
    }

    /// The tools mount claims its own segment (`/plane-a`, and what is under it) and nothing beside it:
    /// a path that only begins like it, a shorter one, or one naming it under another segment is the
    /// residual plane's, and a refusal there is rendered in the residual plane's envelope.
    #[tokio::test]
    async fn a_prefix_sibling_is_not_the_plane() {
        let core = Arc::new(KernelServices::new());
        let (tools, residual) = tools_and_residual();
        let plan = mounts(vec![
            seat(&core, "tools", &tools),
            seat(&core, "llm", &residual),
        ])
        .unwrap();
        for sibling in [
            "/plane-ax",
            "/plane-ax/tools",
            "/mc",
            "/xplane-a",
            "/v1/plane-a",
        ] {
            assert_eq!(
                owner(&plan, "POST", sibling).as_deref(),
                Some("llm"),
                "{sibling}"
            );
        }
        assert_eq!(refusal_at(&plan, "/plane-ax").await.1, ENVELOPE);
        assert!(tools.rendered.lock().unwrap().is_empty());
    }

    /// On the native listener's route plan the tools mount answers under its own segment, in its own
    /// dialect, and the sibling path falls through to the residual plane's envelope.
    #[tokio::test]
    async fn a_mount_claims_its_own_segment_and_not_its_sibling() {
        let core = Arc::new(KernelServices::new());
        let (tools, residual) = tools_and_residual();
        let plan = mounts(vec![
            seat(&core, "tools", &tools),
            seat(&core, "llm", &residual),
        ])
        .unwrap();
        assert_eq!(owner(&plan, "POST", "/plane-a").as_deref(), Some("tools"));
        assert_eq!(
            owner(&plan, "POST", "/plane-a/tasks/send").as_deref(),
            Some("tools")
        );
        assert_eq!(
            owner(&plan, "POST", "/plane-a-sibling").as_deref(),
            Some("llm")
        );
        assert_eq!(refusal_at(&plan, "/plane-a/tasks/send").await.1, JSON_RPC);
        assert_eq!(refusal_at(&plan, "/plane-a-sibling").await.1, ENVELOPE);
        assert_eq!(
            tools
                .rendered
                .lock()
                .unwrap()
                .iter()
                .map(|(route, _, _)| *route)
                .collect::<Vec<_>>(),
            [2],
            "the tools plane rendered only its own segment's refusal, on its own route"
        );
        assert_eq!(residual.rendered.lock().unwrap().len(), 1);
    }

    /// An oversized POST to the tools mount is refused in the tools plane's own dialect: the
    /// listener hands core's refusal (413, a body over the cap) to the mounted plane's renderer, and
    /// the client is answered the JSON-RPC 2.0 error it wrote, with a numeric `error.code`, never a
    /// plain 413 body.
    #[tokio::test]
    async fn oversized_post_to_a_mounted_door_plane_is_refused_in_the_planes_own_dialect() {
        let core = Arc::new(KernelServices::new());
        let (tools, residual) = tools_and_residual();
        let plan = mounts(vec![
            seat(&core, "tools", &tools),
            seat(&core, "llm", &residual),
        ])
        .unwrap();
        let (status, body) = refusal_at(&plan, "/plane-a").await;
        assert_eq!(status, 413);
        use busbar_contract::json::JsonValueTrait as _;
        let rpc = busbar_contract::json::parse_value(&body).expect("a JSON body");
        assert_eq!(rpc["jsonrpc"], "2.0");
        assert!(rpc["error"]["code"].is_i64(), "{rpc}");
        assert_ne!(body, OVERSIZED.as_bytes(), "not core's plain refusal text");
        let refusal =
            crate::root::native_refusals::client(ReasonCode::BodyTooLarge, 413, OVERSIZED);
        let mut expected = Reply::new();
        assert!(busbar_ports::codec::plane::encode_refusal(
            &mut expected,
            refusal.status,
            refusal.code,
            &refusal.text
        )
        .is_ok());
        assert_eq!(
            *tools.rendered.lock().unwrap(),
            [(1, RENDER_REFUSAL, expected.as_bytes().to_vec())],
            "the tools plane rendered core's oversized refusal on its own route"
        );
        assert!(residual.rendered.lock().unwrap().is_empty());
    }

    /// A money seam that posts nothing: the unit below is registered, never billed.
    struct NoMoney;

    impl busbar_kernel::plane_driver::MoneySeam for NoMoney {
        fn checkpoint(
            &self,
            _: &busbar_kernel::teller::UnitCtx,
            _: &[busbar_contract::measurement::UnitCount],
        ) -> busbar_kernel::plane_driver::Checkpoint {
            busbar_kernel::plane_driver::Checkpoint::Continue
        }
        fn cancelled(
            &self,
            _: &busbar_kernel::teller::UnitCtx,
            _: &busbar_kernel::plane_driver::CancelBill,
        ) {
        }
        fn abandoned(&self, _: &busbar_kernel::teller::UnitCtx, _: busbar_kernel::teller::Ended) {}
    }

    /// OWED-095 F:4 (cut-root/TESTS.tsv:273): a native unit's principal is recorded in core's
    /// unit records (`core.units()`) from its admission on the selected route
    /// (`DataRoutes::native_unit`, the call `answer` makes once the key is verified) until the
    /// unit ends, and is gone after. The record holds the very key the request was verified as,
    /// the invocation authorised under it reads that key, and nothing is recorded before the
    /// admission or after the unit's end.
    #[tokio::test]
    async fn a_units_principal_is_recorded_from_authenticate_until_its_steps_drop() {
        use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};
        let core = Arc::new(KernelServices::new());
        let plane = Plane::data(&[(1, METHOD_POST, "/v1/unit")], ENVELOPE);
        let seat = seat(&core, "unit-plane", &plane);
        let _admission = core
            .admit_native_invocation(seat.driver.caller())
            .expect("the opened plane is admitted for invocation");
        let routes = crate::root::serve::DataRoutes::new(crate::root::serve::DispatchSnapshot {
            served: Served {
                ports: vec![seat.clone()],
                ..Default::default()
            },
            post: Arc::new(crate::root::plane_node::NodeEndPost::new(
                crate::root::plane_node::node(),
            )),
            guests: Default::default(),
            listings: Default::default(),
            frames: Mutex::default(),
        })
        .expect("the selected generation's routes build");

        let key = Arc::new(VirtualKey {
            id: "vk_unit_principal".into(),
            enabled: true,
            ..Default::default()
        });
        let app = Arc::new(app(models_plane()));
        let budget = ProcessAdmission::with_limits(2, 32, 8);
        let ctx = busbar_kernel::plane_routes::PlaneReqCtx {
            request: budget.try_enter(AdmissionClass::Data).unwrap(),
            handle: Arc::new(busbar_kernel::state::AppHandle::new(Arc::clone(&app))),
            path: "/v1/unit".into(),
            uri: axum::http::Uri::from_static("/v1/unit"),
            method: busbar_contract::route::RouteMethod::Post,
            headers: axum::http::HeaderMap::new(),
            body: bytes::Bytes::new(),
            gov: Some(GovCtx {
                key: Some(Arc::clone(&key)),
            }),
            signed_authority: None,
            principal: None,
            ticket: None,
            host_ticket_admission: None,
            engine: Arc::clone(&app) as Arc<dyn std::any::Any + Send + Sync>,
            slot: Arc::new(()),
            scheme: 0,
        };
        let mut unit = busbar_kernel::plane_driver::port::Unit {
            money: busbar_kernel::plane_driver::port_money::PortMoney::new(
                Arc::new(NoMoney),
                Arc::from(Vec::<String>::new()),
                Arc::new(busbar_kernel::plane_driver::CoreAudit),
            ),
            ctx: busbar_kernel::teller::UnitCtx {
                call: busbar_contract::caps::CallId::UNBOUND,
                key: busbar_contract::UnitKey::new(4_242),
                origin: busbar_contract::caps::OriginKind::Client,
                session: None,
                generation: busbar_kernel::registry::Generation::FIRST,
                admin_listener: false,
                kernel_verb_only: false,
            },
            journal: None,
        };
        let id = unit.ctx.key.get();
        assert!(
            core.units().get(id).is_none(),
            "nothing is recorded before the unit is admitted"
        );

        let native = routes
            .native_unit(&seat, &mut unit, &ctx)
            .expect("the verified unit is admitted");
        let recorded = core
            .units()
            .get(id)
            .expect("the admitted unit's principal is recorded");
        assert!(
            recorded
                .principal
                .as_ref()
                .is_some_and(|principal| Arc::ptr_eq(principal, &key)),
            "the record holds the very key the request was verified as"
        );
        assert!(
            native
                .context
                .principal()
                .is_some_and(|principal| Arc::ptr_eq(principal, &key)),
            "the unit's invocation reads that recorded key"
        );
        assert!(
            core.units().get(id).is_some(),
            "the record stands while the unit runs"
        );

        drop(native);
        assert!(
            core.units().get(id).is_none(),
            "the unit's end removes its principal's record"
        );
    }

    /// An application whose fallback (models) plane reads `tables`.
    pub(super) fn app(tables: ConfigTables) -> busbar_kernel::state::App {
        let registry: Arc<dyn busbar_contract::plugin_rows::PluginRows> =
            Arc::new(crate::root::loader::PluginRegistry::empty());
        let resolver = Arc::new(busbar_kernel::config::secret::SecretResolver::builtins_only());
        let cfg = busbar_kernel::config::AuthCfg::default_none();
        busbar_kernel::state::App::from_test_parts(busbar_kernel::state::AppParts {
            fallback_runtime_key: "",
            port_seats: Default::default(),
            exports: Default::default(),
            root_rules: Arc::new(busbar_kernel::appbuild::AcceptAll),
            config_projection: Default::default(),
            config_tables: Arc::new(tables),
            store: Arc::new(busbar_kernel::store::HealthState::new(Vec::new())),
            limits: Default::default(),
            session_store: Arc::new(busbar_kernel::session::SessionStore::new(1024, None)),
            incremental_scan: false,
            auth: Arc::new(
                busbar_kernel::auth::AuthMiddleware::new(&cfg, &registry, &resolver).unwrap(),
            ),
            plugin_registry: registry.clone(),
            hook_registry: Default::default(),
            global_hooks: Default::default(),
            base_hook_names: Default::default(),
            groups_registry: Default::default(),
            base_group_names: Default::default(),
            identity_providers: Default::default(),
            export_defs: Default::default(),
            admin: Default::default(),
            admin_chain: Default::default(),
            admin_modules: Arc::new(
                busbar_kernel::auth::AdminAuthChain::build(&cfg, &registry, &resolver).unwrap(),
            ),
            public_url: None,
            issuer: None,
            demotion_record: Default::default(),
            amendments: Default::default(),
            planes: Default::default(),
            plane_slots: Default::default(),
            plane_sections: None,
            auth_scope_caps: Default::default(),
            role_bindings: Default::default(),
            config_path: None,
            providers_path: None,
            overlay_path: None,
            config_version: 0,
            max_keys_per_principal: 0,
            max_auto_provisioned_groups: 0,
            governance: None,
            secret_resolver: resolver,
            cost: Arc::new(busbar_kernel::cost::CostBasis::flat(1)),
            plugins_dir: Default::default(),
            plugins_cfg: Default::default(),
            plugin_admission: None,
            self_key_ttl_secs: busbar_kernel::governance::mint_policy::DEFAULT_KEY_TTL_SECS,
            mint_policy: Default::default(),
            request_id_counter: Arc::new(std::sync::atomic::AtomicU64::new(1)),
            plugin_routes: Arc::new(busbar_kernel::plugin_routes::PluginRouteTable::empty()),
            boot_route_paths: Default::default(),
            planes_awaiting_restart: Default::default(),
        })
    }

    /// The models plane's tables: models `alpha` and `beta`, pool `fast` routing `alpha` and pool
    /// `slow` routing `beta`.
    fn models_plane() -> ConfigTables {
        let lane = |member: &str| LaneInput {
            member: member.into(),
            provider: "p".into(),
            base_url: "https://127.0.0.1/api".into(),
            max_concurrent: 1,
        };
        let set = |name: &str, lane_idx| MemberSetInput {
            name: name.into(),
            members: vec![SetMemberInput {
                lane_idx,
                weight: 1,
            }],
            on_exhausted: OnExhaustedInput::default(),
        };
        let by_model =
            std::collections::BTreeMap::from([("alpha".to_owned(), 0), ("beta".to_owned(), 1)]);
        ConfigTables::of(
            &[lane("alpha"), lane("beta")],
            &[set("fast", 0), set("slow", 1)],
            by_model.iter(),
            busbar_contract::config::UpstreamCreds::Own,
        )
    }

    /// A ROUTE_CATALOG route lists, through `members_of` and the models plane's (fallback) qualifier,
    /// the governed key's view: the pools it is granted (a pool grant does not list the models behind it), every
    /// pool and model for the `*` grant, nothing for a key with no scope list or an explicitly empty one,
    /// and nothing for a request with no governance context.
    #[test]
    fn models_plane_qualifier_lists_the_fallback_catalog() {
        // Core's member set table is the plane's whose root term is `pools` (kind `pool`).
        busbar_kernel::test_hooks::member_sets::declare_grant("pools", &["pool"]);
        let engine: Arc<dyn std::any::Any + Send + Sync> = Arc::new(app(models_plane()));
        let key = |scopes: Option<Vec<ScopeRef>>| GovCtx {
            key: Some(Arc::new(VirtualKey {
                id: "vk_catalog".into(),
                enabled: true,
                allowed_scopes: scopes,
                ..Default::default()
            })),
        };
        assert_eq!(
            super::super::members_of(
                &engine,
                Some(&key(Some(vec![ScopeRef::of("pool", "fast")])))
            ),
            ["fast"],
            "a pool grant lists the pool, never the models it routes: those need their own grant"
        );
        assert_eq!(
            super::super::members_of(&engine, Some(&key(Some(vec![ScopeRef::of("pool", "*")])))),
            ["fast", "slow", "alpha", "beta"],
            "the `*` pool grant lists every pool and model"
        );
        assert!(
            super::super::members_of(&engine, Some(&key(None))).is_empty(),
            "a key stating no scope list is granted nothing (deny by default), so it lists nothing"
        );
        assert!(
            super::super::members_of(&engine, Some(&key(Some(Vec::new())))).is_empty(),
            "an explicit empty scope list sees no pool and so no model"
        );
        assert!(
            super::super::members_of(&engine, None).is_empty(),
            "no governance context lists nothing"
        );
    }

    /// A model-serving plane's section: each configured model is an entry its routes select, and an
    /// entry selects exactly that model; the `models` map itself, the provider, and a name nobody
    /// wrote are no entry and select nothing.
    #[test]
    fn a_model_serving_sections_entries_are_its_models() {
        use busbar_kernel::config::grammar::{Item, ItemKind, Standing};
        use busbar_kernel::config::{self, Grammar};
        use busbar_kernel::plane_driver::provider_catalog::ProviderPlane;
        // ROOT-TERM-CUT: the models are the plane's own, written in its block at `/models/*`.
        let grammar =
            Grammar::new(Default::default(), Default::default(), Vec::new()).with_items(vec![
                Item {
                    kind: ItemKind::Section,
                    name: "chat".to_owned(),
                    module: "stub-chat".to_owned(),
                    image: "linked".to_owned(),
                    standing: Standing::Counts,
                },
            ]);
        let deploy = config::deploy_from_yaml_str(
            "providers:\n  p: {api_key: none}\nchat:\n  models:\n    m: {provider: p, upstream_model: \
             wire-m}\n    n: {provider: p, upstream_model: wire-n}\n",
            &grammar,
        )
        .unwrap();
        let defs = config::providers::catalog_from_str(
            "p:\n  protocol: wire\n  base_url: https://127.0.0.1/api\n  path: /chat\n",
            &grammar,
        )
        .unwrap();
        let planes = [ProviderPlane {
            instance: "chat".into(),
            image: "actual-image".into(),
            protocols: ["wire".to_owned()].into(),
            schema: r#"{"type":"object","properties":{},"additionalProperties":false}"#.into(),
            member_paths: vec!["/models/*".to_owned()],
            group_paths: vec!["/pools/*".to_owned()],
            words: busbar_contract::member_set::MemberSetWords {
                set: "pool",
                sets: "pools",
                member: "model",
                members: "models",
            },
            want_keys: vec!["context_max".into()],
            settings_schema: Some(super::LLM_SETTINGS_SCHEMA.into()),
            caller_carriers: Vec::new(),
        }];
        let mut resolved = config::resolve_with_provider_planes(&deploy, &defs, &planes).unwrap();
        let plan = resolved.catalogs.remove("chat").unwrap();
        let members: std::collections::BTreeSet<&str> = plan
            .targets()
            .values()
            .map(|target| target.member.as_str())
            .collect();
        assert_eq!(members, std::collections::BTreeSet::from(["m", "n"]));
        for (entry, other) in [("m", "n"), ("n", "m")] {
            let walk = plan.select(entry).expect("a configured model is an entry");
            assert_eq!(
                plan.target(walk, &format!("chat\u{1f}{entry}"))
                    .map(|target| target.member.as_str()),
                Some(entry)
            );
            assert!(plan.target(walk, &format!("chat\u{1f}{other}")).is_none());
        }
        for none in ["models", "p", "", "chat"] {
            assert_eq!(plan.select(none), None, "{none:?} is no entry");
        }
    }
}

/// THE UNIT ID IS THE REQUEST ID (ADMIN-API-1.6 §3.4, C5): the data plane stamps every answer,
/// whole, streamed or refused, with the node-qualified id its sealed record carries as `unit`
/// (`Node::unit_id`: the node the bound book seals as, this process's boot nonce, the unit's key);
/// an upstream `x-request-id` a plane forwards is replaced, a request that opened no unit is
/// stamped with nothing, and two nodes or a restart never share one id. The answers are built by
/// the builders the mount and the native data listener answer with, and stamped by the one
/// function both call.
#[tokio::test]
async fn record_unit_is_request_id() {
    const NODE: u64 = 0x0123_4567_89ab_cdef;
    let key = busbar_contract::UnitKey::new(42);
    let store = crate::root::durability::tests::NativeFixture::new(NODE).await;
    let book = Arc::new(Mutex::new(store.book().await));
    let node = crate::root::plane_node::Node::new();
    assert_eq!(
        node.unit_id(key),
        None,
        "no book is bound: no node seals the unit"
    );
    node.bind_book(Arc::clone(&book));
    let id = node.unit_id(key).expect("a bound node names its units");
    let nonce = busbar_kernel::snapshot::boot_nonce();
    let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let canonical = format!("node_0123456789abcdef.{hex}.42");
    assert_eq!(id.to_string(), canonical);
    let sealed_as = book
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .record
        .node();
    assert_eq!(
        Some(id),
        busbar_kernel_audit::UnitId::of(sealed_as, nonce, key.get()),
        "the id the unit's sealed record carries"
    );

    let forwarded = || {
        vec![
            (b"content-type".to_vec(), b"application/json".to_vec()),
            (b"x-request-id".to_vec(), b"upstream-forwarded".to_vec()),
            (b"x-request-id".to_vec(), b"upstream-second".to_vec()),
        ]
    };
    let stamped = |response: &PlaneResponse| -> Vec<String> {
        response
            .headers()
            .get_all("x-request-id")
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect()
    };

    // Whole.
    let mut whole = response_of(vec![
        ToClient::Head {
            status: 200,
            fields: forwarded(),
        },
        ToClient::Body(bytes::Bytes::from_static(b"ok")),
        ToClient::End,
    ]);
    stamp_request_id(whole.headers_mut(), Some(id));
    assert_eq!(stamped(&whole), vec![canonical.clone()], "whole");
    assert_eq!(whole.headers()["content-type"], "application/json");

    // Streamed: the head the plane wrote first, the body after it.
    let (sink, head, body) = pipe();
    assert!(
        write(
            &sink,
            vec![
                ToClient::Head {
                    status: 200,
                    fields: forwarded(),
                },
                ToClient::Body(bytes::Bytes::from_static(b"data: ok\n\n")),
            ]
        )
        .await
    );
    drop(sink);
    let (status, fields) = head.await.unwrap();
    let mut streamed = with_head(status, fields, Body::new(body));
    stamp_request_id(streamed.headers_mut(), Some(id));
    assert_eq!(stamped(&streamed), vec![canonical.clone()], "streamed");

    // Refused.
    let mut refused = blocked_response(&busbar_kernel::governance::LimitBlocked::Limit {
        group: busbar_contract::kept::Text::fixed("g"),
        metric: "requests",
        window: None,
        scope: None,
        downgrade_to: None,
        retry_after: Some(30),
        of: None,
    });
    stamp_request_id(refused.headers_mut(), Some(id));
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(stamped(&refused), vec![canonical.clone()], "refused");

    // No unit was opened: nothing is stamped.
    let mut quiet = response_of(vec![ToClient::Head {
        status: 204,
        fields: Vec::new(),
    }]);
    stamp_request_id(quiet.headers_mut(), None);
    assert!(
        quiet.headers().get("x-request-id").is_none(),
        "no id is stamped for a unit that was never minted"
    );

    let other_node = busbar_kernel_audit::UnitId::of(NODE - 1, nonce, 42)
        .expect("a second node can name the same unit key");
    let mut restarted_nonce = nonce;
    restarted_nonce[0] ^= 0xff;
    let restarted = busbar_kernel_audit::UnitId::of(NODE, restarted_nonce, 42)
        .expect("a restarted node can name the same unit key");
    assert_ne!(other_node.to_string(), canonical);
    assert_ne!(restarted.to_string(), canonical);
    assert_ne!(other_node.to_string(), restarted.to_string());
}

/// The llm plane's settings schema, as much of it as says which member keys are the plane's own: a
/// model owns `upstream_model` (its far-end name), `default_max_tokens`, `reasoning` and
/// `prompt_caching`; a pool member owns `reasoning`.
const LLM_SETTINGS_SCHEMA: &str = r##"{"$defs":{"set":{"properties":{"members":{"items":{"properties":{"reasoning":{}}}}}}},"properties":{"models":{"additionalProperties":{"properties":{"upstream_model":{"x-busbar-role":"upstream-name"},"default_max_tokens":{},"reasoning":{},"prompt_caching":{}}}},"pools":{"additionalProperties":{"$ref":"#/$defs/set"}}},"additionalProperties":{"$ref":"#/$defs/set"}}"##;

/// docs/observability.md "Response headers": the route headers are an opt-in toggle, default off. With the toggle
/// off (no `RouteSeen` is kept) an answer is left exactly as it is, whatever its route; with it on, an answer whose
/// request reached Route carries `x-busbar-route-policy` (the route id) and, when a member answered,
/// `x-busbar-route-target`, and nothing else is added; a request that never reached Route, or that reached it
/// with no member answering, names no more than the doc says.
#[test]
fn the_route_headers_appear_only_when_kept_and_only_as_documented() {
    let names = |headers: &HeaderMap| -> Vec<String> {
        let mut names: Vec<String> = headers
            .keys()
            .map(|name| name.as_str().to_owned())
            .collect();
        names.sort();
        names
    };
    // Toggle off: no RouteSeen exists, and stamping leaves an answer (even one carrying a plane's own
    // look-alike header) untouched.
    let mut answer = HeaderMap::new();
    answer.insert("content-type", HeaderValue::from_static("application/json"));
    let before = answer.clone();
    stamp_route(&mut answer, 7, None);
    assert_eq!(answer, before, "off: the answer is untouched");

    // Toggle on, Route never reached: neither header.
    let seen = RouteSeen::default();
    let mut answer = before.clone();
    stamp_route(&mut answer, 7, Some(&seen));
    assert_eq!(names(&answer), ["content-type"], "no route step: no header");

    // Toggle on, a member answered: both headers, the id and the member's name as written.
    let seen = RouteSeen::default();
    seen.routed(Some("my-provider"));
    let mut answer = before.clone();
    stamp_route(&mut answer, 7, Some(&seen));
    assert_eq!(
        names(&answer),
        [
            "content-type",
            "x-busbar-route-policy",
            "x-busbar-route-target"
        ]
    );
    assert_eq!(answer["x-busbar-route-policy"], "7");
    assert_eq!(answer["x-busbar-route-target"], "my-provider");

    // Toggle on, routed but no member answering: the policy header only.
    let seen = RouteSeen::default();
    seen.routed(None);
    let mut answer = before.clone();
    answer.insert(
        "x-busbar-route-target",
        HeaderValue::from_static("upstream-wrote"),
    );
    stamp_route(&mut answer, 9, Some(&seen));
    assert_eq!(names(&answer), ["content-type", "x-busbar-route-policy"]);
    assert_eq!(answer["x-busbar-route-policy"], "9");
}
