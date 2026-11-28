// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use base64::Engine as _;
use busbar_contract::json;

fn jwt(cnf: json::Value) -> String {
    format!(
        "e30.{}.signature",
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(json::json!({"cnf": cnf}).to_string())
    )
}

#[test]
fn every_admin_bearer_occurrence_requires_its_sender_proof() {
    crate::issuer::issuer_seam_tests::owner();
    for confirmation in [
        json::json!({"jkt": "key-thumbprint"}),
        json::json!({"jkt": ""}),
        json::json!({"jkt": null}),
        json::json!({"jkt": 12}),
    ] {
        let token = jwt(confirmation);
        for carrier in ["authorization", "x-admin-token", "x-provider-token"] {
            let mut headers = HeaderMap::new();
            let name = HeaderName::from_bytes(carrier.as_bytes()).unwrap();
            headers.append(name.clone(), "opaque-first-occurrence".parse().unwrap());
            let value = if carrier == "authorization" {
                format!("bEaReR {token}")
            } else {
                token.clone()
            };
            headers.append(name, value.parse().unwrap());
            headers.insert(
                "dpop",
                "unverified-proof-does-not-authorize".parse().unwrap(),
            );
            assert!(downgraded_in(&headers, &[carrier.to_owned()]), "{carrier}");
        }
    }
}

#[test]
fn opaque_service_bearers_and_unbound_jwts_are_not_sender_downgrades() {
    for token in ["opaque-service-token".to_owned(), jwt(json::json!({}))] {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
        headers.insert("x-admin-token", token.parse().unwrap());
        assert!(!downgraded_in(&headers, ["authorization", "x-admin-token"]));
    }
}

/// The native admin gate itself (`run_admin_chain`, the native operator arm): a provider that
/// identifies every caller is still refused when the presented credential is a DPoP-bound token
/// downgraded to a bearer, under `Authorization` or under the provider's own credential header, or
/// when it is a credential core's own issuer issued.
mod native_gate {
    use super::jwt;
    use crate::auth::native_admin::{Invocation, NativeAdmin};
    use crate::auth::native_chain::{AuthInstance, AuthOwners, NativeChain, OpenedAuth};
    use crate::auth::native_policy::ChainPolicy;
    use crate::auth::verdicts::{VerdictPolicy, Verdicts};
    use crate::auth::{run_admin_chain, AdminCarried, ChainVerdict};
    use crate::inbound::request_snapshot::{ChargedRequestSnapshot, SnapshotInput};
    use crate::issued::IssuedCredentials;
    use crate::limits::process_admission::{AdmissionClass, ProcessAdmission};
    use crate::plane_driver::port_intents::Namespace;
    use crate::plane_grants::{KeyRefresh, ReplayGuard};
    use crate::plugin_records::RecordsDenied;
    use crate::state::{AppHandle, InvocationId};
    use axum::http::{header::AUTHORIZATION, HeaderMap};
    use busbar_contract::json;
    use busbar_contract::secure::SecureVec;
    use busbar_plugin_sdk::host_side::caller::{BoxFut, Caller, InstanceLimits};
    use busbar_plugin_sdk::records::{tag, Records, Reply, Writer};
    use busbar_ports::auth::{
        decode_verify_ok, AuthIn, AuthPort, LoginAnswer, LoginIn, OutboundAnswer, ServeIn,
        ServeOut, UpstreamIn, Verify, VerifyAnswer, VerifyOk,
    };
    use busbar_ports::{CallCx, PortError};
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    const OPERATOR: &str = "provider-42";
    const PROVIDER_HEADER: &str = "x-provider-token";

    struct Owners;
    impl IssuedCredentials for Owners {
        fn lookup<'a>(&'a self, _: u64, _: &'a str, _: &'a str) -> BoxFut<'a, SecureVec> {
            panic!("an identity answer must not perform issued lookup");
        }
    }
    impl ReplayGuard for Owners {
        fn claim_until<'a>(
            &'a self,
            _: &'a Caller<'_>,
            _: &'a [u8],
            _: u64,
        ) -> BoxFut<'a, Result<bool, RecordsDenied>> {
            panic!("preparation never spends replay")
        }
        fn claim<'a>(
            &'a self,
            _: &'a Caller<'_>,
            _: &'a [u8],
            _: u64,
        ) -> BoxFut<'a, Result<bool, RecordsDenied>> {
            panic!("preparation never spends replay")
        }
    }

    /// A native operator verifier that identifies every caller as `client`, counting its calls.
    struct Operator {
        calls: AtomicUsize,
        cred_headers: [Box<str>; 1],
    }
    fn unsupported<'a, T: Send + 'a>() -> BoxFut<'a, Result<T, PortError>> {
        Box::pin(async {
            Err(PortError::Call(
                busbar_plugin_sdk::fail::CallError::NotDeclared,
            ))
        })
    }
    impl AuthPort for Operator {
        fn facts(&self) -> u64 {
            0
        }
        fn cred_headers(&self) -> &[Box<str>] {
            &self.cred_headers
        }
        fn issued_kind(&self) -> Option<&str> {
            None
        }
        fn verify<'a>(&'a self, _: CallCx, _: &AuthIn<'_>, _: Option<&[u8]>) -> Verify<'a> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mut records = Reply::new();
            records.put_text(tag::ID_SUBJECT, "client").unwrap();
            let VerifyOk::Identity(identity) =
                decode_verify_ok(Records::new(records.as_bytes())).unwrap()
            else {
                panic!("identity");
            };
            Verify::Done(Ok(VerifyAnswer::Identity(identity)))
        }
        fn refresh<'a>(&'a self, _: CallCx) -> BoxFut<'a, Result<Option<u32>, PortError>> {
            unsupported()
        }
        fn login<'a>(
            &'a self,
            _: CallCx,
            _: LoginIn<'a>,
        ) -> BoxFut<'a, Result<LoginAnswer, PortError>> {
            unsupported()
        }
        fn outbound<'a>(
            &'a self,
            _: CallCx,
            _: &'a UpstreamIn<'a>,
        ) -> BoxFut<'a, Result<OutboundAnswer, PortError>> {
            unsupported()
        }
        fn serve<'a>(
            &'a self,
            _: CallCx,
            _: &'a ServeIn<'a>,
        ) -> BoxFut<'a, Result<ServeOut, PortError>> {
            unsupported()
        }
    }

    /// The native admin gate over the one native operator [`OPERATOR`], which identifies every
    /// caller (counting its calls), on a generation `edit` finishes; and the original invocation
    /// the gate judges.
    fn gate(edit: impl FnOnce(&mut crate::state::App)) -> (Arc<Operator>, Invocation) {
        let operator = Arc::new(Operator {
            calls: AtomicUsize::new(0),
            cred_headers: [PROVIDER_HEADER.into()],
        });
        let instance = Arc::new(AuthInstance {
            opened: OpenedAuth {
                who: Namespace {
                    plugin: "verified-image".into(),
                    name: OPERATOR.into(),
                    instance: 42,
                    slot: 4,
                },
                port: operator.clone(),
                methods: busbar_plugin_sdk::auth::M_VERIFY,
                out_of_process: false,
                limits: InstanceLimits::default(),
            },
            keys: Arc::new(KeyRefresh::new(Duration::from_secs(30))),
            holds: Box::default(),
        });
        let owners = Arc::new(Owners);
        let chain = Arc::new(NativeChain::operator(
            vec![instance],
            ChainPolicy::new(7, Vec::new()),
            Arc::new(AuthOwners {
                issued: owners.clone(),
                replay: owners,
                cache: Arc::new(Verdicts::new(VerdictPolicy::DEFAULT)),
            }),
        ));
        let mut app = crate::inbound::native::tests::app();
        {
            let app = Arc::get_mut(&mut app).expect("the fixture app is not shared yet");
            app.admin_chain = vec![OPERATOR.into()];
            app.native_admin = Some(Arc::new(NativeAdmin::new(
                BTreeMap::from([(OPERATOR.to_owned(), chain)]),
                BTreeSet::new(),
            )));
            edit(app);
        }
        let process = ProcessAdmission::new(2);
        let lease = process
            .try_enter(AdmissionClass::Operator)
            .expect("an operator request is admitted");
        let request = ChargedRequestSnapshot::capture(
            SnapshotInput {
                method: "GET",
                path: "/api/v1/admin/whoami",
                query: "",
                query_present: false,
                authority: "node",
                headers: std::iter::empty::<(&str, &[u8])>(),
                peer: "peer",
                tls_peer_cert: &[],
                body: b"",
                now_s: 1,
            },
            &lease,
        )
        .expect("the original request is charged");
        let invocation = Invocation {
            handle: Arc::new(AppHandle::new(app.clone())),
            selected: app,
            id: InvocationId::from_request_id(std::num::NonZeroU64::new(9).expect("non-zero")),
            cx: CallCx {
                deadline: std::time::Instant::now() + Duration::from_secs(30),
                request_id: 9,
                stack: Default::default(),
                mono_ns: 0,
                ledger: busbar_ports::ledger::LedgerKey::NONE,
            },
            request,
        };
        (operator, invocation)
    }

    /// The gate's verdict on `invocation` presented with `headers`, and what it carried.
    async fn judged(invocation: &Invocation, headers: &HeaderMap) -> (ChainVerdict, AdminCarried) {
        let mut carried = AdminCarried::default();
        let (verdict, _) = run_admin_chain(
            &invocation.selected,
            invocation.request.method(),
            invocation.request.target(),
            headers,
            false,
            &mut carried,
            Some(invocation),
        )
        .await;
        (verdict, carried)
    }

    #[test]
    fn the_native_admin_gate_refuses_a_sender_constraint_downgrade() {
        crate::issuer::issuer_seam_tests::owner();
        let (operator, invocation) = gate(|_| {});
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let judge = |headers: &HeaderMap| runtime.block_on(judged(&invocation, headers));

        // An opaque bearer: the same native operator identifies the caller, so the refusals below
        // are the sender constraint's, not a fixture that never identifies.
        let mut opaque = HeaderMap::new();
        opaque.insert(AUTHORIZATION, "Bearer opaque-admin".parse().unwrap());
        opaque.insert(PROVIDER_HEADER, "opaque-admin".parse().unwrap());
        let (verdict, carried) = judge(&opaque);
        let ChainVerdict::Identified { principal, .. } = &verdict else {
            panic!("an opaque bearer is identified by the native operator: {verdict:?}");
        };
        assert_eq!(principal.id, "client");
        assert!(carried.native.is_some(), "an identity is prepared");
        assert_eq!(operator.calls.load(Ordering::SeqCst), 1);

        let bound = jwt(json::json!({"jkt": "key-thumbprint"}));
        // Both admin carriers, each with and without an unverified proof beside it, and each
        // presented twice: a refusal never leaves a verdict a later presentation could use.
        for carrier in ["authorization", PROVIDER_HEADER] {
            for proof in [false, true] {
                let mut headers = HeaderMap::new();
                let value = if carrier == "authorization" {
                    format!("Bearer {bound}")
                } else {
                    bound.clone()
                };
                headers.insert(
                    axum::http::HeaderName::from_static(carrier),
                    value.parse().unwrap(),
                );
                if proof {
                    headers.insert(
                        "dpop",
                        "an-unverified-proof-is-not-authority".parse().unwrap(),
                    );
                }
                for presentation in 1..=2 {
                    let case = format!("{carrier}, proof={proof}, presentation {presentation}");
                    // The native arm judges the charged request, whose identity the provider
                    // already answered (cached): only the presented headers differ from the
                    // identified call.
                    let (verdict, carried) = judge(&headers);
                    assert_eq!(verdict, ChainVerdict::Denied, "{case}");
                    assert!(
                        !carried.no_verdict,
                        "{case}: a refusal, not a missing verdict"
                    );
                    assert!(carried.native.is_none(), "{case}: nothing is prepared");
                    assert!(carried.strips.lines().next().is_none(), "{case}");
                }
            }
        }
        // The same request with the opaque bearer is still identified: the refusals were the
        // headers', not a provider that stopped identifying.
        let (verdict, _) = judge(&opaque);
        assert!(
            matches!(verdict, ChainVerdict::Identified { .. }),
            "{verdict:?}"
        );
    }

    /// OAUTH-CORE S3 on the admin listener: a credential core's own issuer issued is core's alone to
    /// judge and is never handed to an operator instance. Live or dead it is the one 401; an issuer
    /// that cannot answer is no verdict (503). The operator, which identifies every caller it is
    /// handed, is never called for one.
    #[test]
    fn the_native_admin_gate_never_hands_an_issued_token_to_an_operator() {
        let (operator, invocation) = gate(|app| {
            app.issuer = Some(crate::issuer::issuer_seam_tests::owner());
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let judge = |headers: &HeaderMap| runtime.block_on(judged(&invocation, headers));
        let bearer = |token: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
            headers
        };
        for (held, no_verdict) in [
            ("issued-live", false),
            ("issued-dead", false),
            ("issued-unavailable", true),
        ] {
            // Shaped as the issuer issues it (a JWS); its last segment says what the test issuer
            // holds (`issuer::issuer_seam_tests`).
            let (verdict, carried) = judge(&bearer(&format!("e30.e30.{held}")));
            assert_eq!(verdict, ChainVerdict::Denied, "{held}");
            assert_eq!(carried.no_verdict, no_verdict, "{held}");
            assert!(carried.native.is_none(), "{held}: nothing is prepared");
            assert_eq!(
                operator.calls.load(Ordering::SeqCst),
                0,
                "{held}: no operator instance is handed it"
            );
        }
        // A credential the issuer did not issue is still the operator's to judge: the refusals
        // above were the issuer's answers, not a gate that stopped identifying.
        let (verdict, carried) = judge(&bearer("opaque-admin"));
        assert!(
            matches!(verdict, ChainVerdict::Identified { .. }),
            "{verdict:?}"
        );
        assert!(carried.native.is_some(), "an identity is prepared");
        assert_eq!(operator.calls.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn explicit_dpop_presentations_remain_the_verifying_providers_responsibility() {
    crate::issuer::issuer_seam_tests::owner();
    let token = jwt(json::json!({"jkt": "key-thumbprint"}));
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, format!("DPoP {token}").parse().unwrap());
    // This guard does not identify or authorize that presentation, with or without a proof.
    assert!(!downgraded_in(&headers, ["authorization"]));
    headers.insert("x-admin-token", token.parse().unwrap());
    assert!(downgraded_in(&headers, ["authorization", "x-admin-token"]));
}
