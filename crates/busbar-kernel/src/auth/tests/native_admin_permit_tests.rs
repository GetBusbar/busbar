// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The native operator arm of the admin chain takes the one admin admission permit before its
//! verifier runs (`run_admin_chain`, `admin_admission_permit` before `NativeAdmin::prepare`). With
//! that budget exhausted, a credential the native verifier would identify is refused fail-closed:
//! the verifier never runs, nothing is prepared for completion, BUSBAR-4008 is said, and the admin
//! door answers NO VERDICT (503 with `Retry-After`, SIGN-auth-kind 2026-10-30), never an identity.

use super::native_admin::{Invocation, NativeAdmin};
use super::native_chain::{AuthInstance, AuthOwners, NativeChain, OpenedAuth};
use super::native_policy::ChainPolicy;
use super::verdicts::{VerdictPolicy, Verdicts};
use super::*;
use crate::inbound::request_snapshot::{ChargedRequestSnapshot, SnapshotInput};
use crate::issued::IssuedCredentials;
use crate::limits::process_admission::{AdmissionClass, ProcessAdmission, RequestLease};
use crate::plane_driver::port_intents::Namespace;
use crate::plane_grants::{KeyRefresh, ReplayGuard};
use crate::plugin_records::RecordsDenied;
use crate::state::{AppHandle, InvocationId};
use busbar_contract::secure::SecureVec;
use busbar_plugin_sdk::host_side::caller::{BoxFut, Caller, InstanceLimits};
use busbar_plugin_sdk::records::{tag, Records, Reply, Writer};
use busbar_ports::auth::{
    decode_verify_ok, AuthIn, AuthPort, LoginAnswer, LoginIn, OutboundAnswer, ServeIn, ServeOut,
    UpstreamIn, Verify, VerifyAnswer, VerifyOk,
};
use busbar_ports::{CallCx, PortError};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The native operator position's configured name.
const OPERATOR: &str = "provider-42";

const ADMIN_SATURATED_TEXT: &str = "admin auth chain offload could not be started within 5s (16 \
     already in flight); an admin auth plugin is not returning. Denying (fail-closed) rather than \
     admitting unverified.";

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
        &[]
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

/// The app whose only admin position is the native operator, its verifier, the original charged
/// request and the lease that charges it.
fn native_operator_invocation() -> (Invocation, Arc<Operator>, RequestLease) {
    let operator = Arc::new(Operator {
        calls: AtomicUsize::new(0),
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
    (invocation, operator, lease)
}

/// One run of the admin chain for the invocation, as the admin door's authoritative entry runs it.
async fn judge(invocation: &Invocation) -> (ChainVerdict, AdminCarried) {
    let mut carried = AdminCarried::default();
    let (verdict, _) = run_admin_chain(
        &invocation.selected,
        invocation.request.method(),
        invocation.request.target(),
        &HeaderMap::new(),
        false,
        &mut carried,
        Some(invocation),
    )
    .await;
    (verdict, carried)
}

#[derive(Clone, Default)]
struct Said(Arc<Mutex<Vec<u8>>>);
impl Write for Said {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn the_native_operator_is_refused_under_a_saturated_admin_permit() {
    let (invocation, operator, _lease) = native_operator_invocation();

    // With the admin admission budget free, the same native operator identifies the caller: the
    // refusal below is the permit's, not a fixture that never identifies.
    let (verdict, carried) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(judge(&invocation));
    let ChainVerdict::Identified { principal, .. } = &verdict else {
        panic!("a free admin permit lets the native operator identify: {verdict:?}");
    };
    assert_eq!(principal.id, "client");
    assert!(!carried.no_verdict);
    assert!(carried.native.is_some(), "an identity is prepared");
    assert_eq!(operator.calls.load(Ordering::SeqCst), 1);

    // Every admin admission permit held: the native operator arm is refused before its verifier.
    let said = Said::default();
    let writer = said.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let (verdict, carried) = tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .expect("runtime")
            .block_on(async {
                let held = ADMIN_ADMISSION_PERMITS
                    .acquire_many(ADMIN_ADMISSION_MAX_INFLIGHT as u32)
                    .await
                    .expect("the admin admission budget");
                let judged = judge(&invocation).await;
                drop(held);
                judged
            })
    });
    assert_eq!(verdict, ChainVerdict::Denied);
    assert!(carried.no_verdict, "the credential was never judged");
    assert!(
        carried.native.is_none(),
        "nothing is prepared for completion"
    );
    assert!(carried.strips.lines().next().is_none());
    assert_eq!(
        operator.calls.load(Ordering::SeqCst),
        1,
        "the native verifier never runs without an admin admission permit"
    );
    assert_eq!(
        admin_chain_outcome(verdict, carried.no_verdict),
        Err(VerifierUnavailable::NoVerdict),
        "the admin door answers no verdict, never an identity"
    );
    let text = String::from_utf8(said.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("diag=BUSBAR-4008"), "{text:?}");
    assert!(text.contains(ADMIN_SATURATED_TEXT), "{text:?}");
}

/// An auth position whose instance's breaker is OPEN: its port refuses every call before any entry, `Quarantined`
/// (the call gate's answer for an open, probing or stopped instance, plugin-loader `call::gate`). Counts its calls.
struct OpenProvider {
    calls: AtomicUsize,
}
impl AuthPort for OpenProvider {
    fn facts(&self) -> u64 {
        0
    }
    fn cred_headers(&self) -> &[Box<str>] {
        &[]
    }
    fn issued_kind(&self) -> Option<&str> {
        None
    }
    fn verify<'a>(&'a self, _: CallCx, _: &AuthIn<'_>, _: Option<&[u8]>) -> Verify<'a> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Verify::Done(Err(PortError::Call(
            busbar_plugin_sdk::fail::CallError::Quarantined,
        )))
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

/// [`native_operator_invocation`] whose one admin position is an OPEN auth instance ([`OpenProvider`]).
fn open_provider_invocation() -> (Invocation, Arc<OpenProvider>, RequestLease) {
    let provider = Arc::new(OpenProvider {
        calls: AtomicUsize::new(0),
    });
    let instance = Arc::new(AuthInstance {
        opened: OpenedAuth {
            who: Namespace {
                plugin: "verified-image".into(),
                name: OPERATOR.into(),
                instance: 42,
                slot: 4,
            },
            port: provider.clone(),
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
    (invocation, provider, lease)
}

/// PLUGIN-FAULT-POLICY v3 N7, auth, driven through the chain (designer 2A point 6: not the door built by hand). The
/// admin chain's one position is an auth instance whose breaker is OPEN, so its port answers `Quarantined` before
/// any entry. The chain asks it, takes the refusal as NO VERDICT, admits no one and prepares nothing; the admin door
/// answers 503 with `Retry-After` (at least 1 s; the root installs the open provider's remaining cooldown as its
/// source), never 401 and with no challenge: the credential was never judged.
#[test]
fn an_open_admin_auth_instance_driven_through_the_chain_admits_no_one() {
    let (invocation, provider, _lease) = open_provider_invocation();
    let (verdict, carried) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(judge(&invocation));
    assert!(
        provider.calls.load(Ordering::SeqCst) >= 1,
        "the chain asked its open position"
    );
    assert_eq!(verdict, ChainVerdict::Denied, "no one is admitted");
    assert!(carried.no_verdict, "the open position gave no verdict");
    assert!(
        carried.native.is_none(),
        "nothing is prepared for completion"
    );
    let outcome = admin_chain_outcome(verdict, carried.no_verdict);
    assert_eq!(outcome, Err(VerifierUnavailable::NoVerdict));
    let refused =
        admin_principal_or_response(AdminDoor::Unavailable(VerifierUnavailable::NoVerdict))
            .expect_err("an open provider admits no one");
    assert_eq!(
        refused.status(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "fail closed with 503, never 401"
    );
    assert!(
        refused
            .headers()
            .get(axum::http::header::WWW_AUTHENTICATE)
            .is_none(),
        "no challenge: nothing was refused for the credential"
    );
    let after = refused
        .headers()
        .get(axum::http::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    assert!(
        after.is_some_and(|secs| secs >= 1),
        "Retry-After is stated: {after:?}"
    );
}

/// LIM-ADMIN_ADMISSION_WAIT: with every admin admission permit held, an admin auth call waits for
/// one for exactly 5 seconds: at 4 seconds it still waits, at 5 it is denied (fail closed).
#[test]
fn admin_admission_wait_fires_at_its_published_value() {
    assert_eq!(ADMIN_ADMISSION_WAIT, Duration::from_secs(5));
    let since = std::time::Instant::now();
    while ADMIN_ADMISSION_PERMITS.available_permits() < ADMIN_ADMISSION_MAX_INFLIGHT
        && since.elapsed() < Duration::from_secs(30)
    {
        std::thread::sleep(Duration::from_millis(1));
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("runtime")
        .block_on(async {
            let held = ADMIN_ADMISSION_PERMITS
                .acquire_many(ADMIN_ADMISSION_MAX_INFLIGHT as u32)
                .await
                .expect("the admin admission budget");
            let waiting = tokio::spawn(async { admin_admission_permit().await.is_ok() });
            tokio::task::yield_now().await;
            tokio::time::advance(Duration::from_secs(4)).await;
            tokio::task::yield_now().await;
            assert!(
                !waiting.is_finished(),
                "4 seconds on, the admin call still waits for a permit"
            );
            tokio::time::advance(Duration::from_secs(1)).await;
            assert!(
                !waiting.await.expect("the waiting call ends"),
                "at 5 seconds it is denied without a permit"
            );
            drop(held);
        });
}
