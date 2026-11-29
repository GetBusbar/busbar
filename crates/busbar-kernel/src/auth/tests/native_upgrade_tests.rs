// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! E9a: the auth step of a native ROUTE_UPGRADE request and the two custody transitions after it.
//! The route's own chain, key policy and replay claim run before core may answer the request
//! (`refuse_upgrade`, the 400 or 501 before any 101) or hand it over (`complete_upgrade`).

use super::*;
use crate::auth::native_chain::{AuthInstance, AuthOwners, OpenedAuth};
use crate::auth::verdicts::{VerdictPolicy, Verdicts};
use crate::guest::{Claimant, GuestList, Line, LineAuth, Route};
use crate::inbound::native::tests::{accepted, app, Transport};
use crate::inbound::native::{
    CompletingPhysicalRequest, PhysicalConnection, PhysicalListener, PhysicalPlan, StreamOwner,
};
use crate::issued::IssuedCredentials;
use crate::limits::process_admission::{AdmissionClass, ProcessAdmission};
use crate::plane_driver::port_intents::Namespace;
use crate::plane_driver::port_routes::Mounted;
use crate::plane_grants::{KeyRefresh, ReplayGuard};
use crate::plugin_records::RecordsDenied;
use crate::router::PreparedListener;
use crate::state::AppHandle;
use busbar_contract::kinds::codes::KindCode;
use busbar_contract::route::PATH_EXACT;
use busbar_contract::secure::SecureVec;
use busbar_plugin_sdk::host_side::caller::Caller as AbiCaller;
use busbar_plugin_sdk::host_side::caller::{BoxFut, InstanceLimits};
use busbar_plugin_sdk::records::{tag, Records, Reply, U64Rec, Writer};
use busbar_ports::auth::{
    decode_verify_ok, AuthIn, AuthPort, CarrierPlace, DeclaredCarrier, LoginAnswer, LoginIn,
    OutboundAnswer, ServeIn, ServeOut, UpstreamIn, Verify, VerifyAnswer, VerifyOk,
};
use busbar_ports::PortError;
use std::collections::BTreeMap;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

const PATH: &str = "/v1/realtime";

/// Counts replay claims; a key's first claim is its first sighting, every later one a replay.
struct Owners(AtomicUsize, std::sync::Mutex<Vec<Vec<u8>>>);
impl Owners {
    fn new() -> Self {
        Self(AtomicUsize::new(0), std::sync::Mutex::default())
    }
}
impl IssuedCredentials for Owners {
    fn lookup<'a>(&'a self, _: u64, _: &'a str, _: &'a str) -> BoxFut<'a, SecureVec> {
        panic!("an identity answer must not perform issued lookup");
    }
}
impl ReplayGuard for Owners {
    fn claim_until<'a>(
        &'a self,
        _: &'a AbiCaller<'_>,
        key: &'a [u8],
        _: u64,
    ) -> BoxFut<'a, Result<bool, RecordsDenied>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let mut seen = self.1.lock().unwrap();
        let first = !seen.iter().any(|old| old == key);
        if first {
            seen.push(key.to_vec());
        }
        Box::pin(async move { Ok(first) })
    }
    fn claim<'a>(
        &'a self,
        _: &'a AbiCaller<'_>,
        _: &'a [u8],
        _: u64,
    ) -> BoxFut<'a, Result<bool, RecordsDenied>> {
        panic!("the native chain claims with its own cutoff");
    }
}

/// An auth instance reading one credential header: it identifies `accept` there, refuses any other
/// value and does not know a request that carries none. The bearer instance reads `authorization`
/// (no header D_CARRIER of its own); the signature instance declares the header D_CARRIER
/// `x-example-key` (its `cred_headers` are that carrier's field, as the loader derives them)
/// and asks a replay claim keyed by the signature.
struct Port {
    calls: AtomicUsize,
    header: &'static str,
    accept: &'static [u8],
    carriers: Box<[DeclaredCarrier]>,
    cred_headers: Box<[Box<str>]>,
}
impl Port {
    fn bearer() -> Self {
        Self {
            calls: AtomicUsize::new(0),
            header: "authorization",
            accept: b"Bearer good",
            carriers: Box::default(),
            cred_headers: Box::default(),
        }
    }
    fn example() -> Self {
        Self {
            calls: AtomicUsize::new(0),
            header: EXAMPLE_HEADER,
            accept: b"good-signature",
            carriers: Box::new([DeclaredCarrier {
                place: CarrierPlace::Header,
                field: Box::from(EXAMPLE_HEADER),
                scheme: None,
                proof: false,
            }]),
            cred_headers: Box::new([Box::from(EXAMPLE_HEADER)]),
        }
    }
}
const EXAMPLE_HEADER: &str = "x-example-key";
fn unsupported<'a, T: Send + 'a>() -> BoxFut<'a, Result<T, PortError>> {
    Box::pin(async {
        Err(PortError::Call(
            busbar_plugin_sdk::fail::CallError::NotDeclared,
        ))
    })
}
impl AuthPort for Port {
    fn facts(&self) -> u64 {
        0
    }
    fn cred_headers(&self) -> &[Box<str>] {
        &self.cred_headers
    }
    fn carriers(&self) -> &[DeclaredCarrier] {
        &self.carriers
    }
    fn issued_kind(&self) -> Option<&str> {
        None
    }
    fn verify<'a>(&'a self, _: CallCx, req: &AuthIn<'_>, _: Option<&[u8]>) -> Verify<'a> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(req.path, PATH);
        let presented = req
            .headers
            .iter()
            .find(|pair| pair.name.get().eq_ignore_ascii_case(self.header))
            .map(|pair| pair.value.get().to_vec());
        match presented.as_deref() {
            None => Verify::Done(Ok(VerifyAnswer::NotMine)),
            Some(value) if value == self.accept => {
                let mut records = Reply::new();
                records.put_text(tag::ID_SUBJECT, "client").unwrap();
                records.put_text(tag::ID_GROUP, "reader").unwrap();
                // The bearer's nonce is fresh per test; the signature is the replay key.
                records
                    .put_pod_tail(
                        busbar_plugin_sdk::auth::tag::REPLAY,
                        &U64Rec { value: 60 },
                        if self.cred_headers.is_empty() {
                            b"nonce".as_slice()
                        } else {
                            value
                        },
                    )
                    .unwrap();
                let VerifyOk::Identity(identity) =
                    decode_verify_ok(Records::new(records.as_bytes())).unwrap()
                else {
                    panic!("identity")
                };
                Verify::Done(Ok(VerifyAnswer::Identity(identity)))
            }
            Some(_) => Verify::Done(Ok(VerifyAnswer::Refused {
                code: busbar_plugin_sdk::auth::BAD_CREDENTIAL,
                text: "bad".into(),
            })),
        }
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
    fn refresh<'a>(&'a self, _: CallCx) -> BoxFut<'a, Result<Option<u32>, PortError>> {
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

struct Fixture {
    route: Arc<NativeUpgradeRoute>,
    connection: PhysicalConnection,
    budget: Arc<ProcessAdmission>,
    replay: Arc<Owners>,
    port: Arc<Port>,
}

fn fixture(bound: bool) -> Fixture {
    fixture_on(bound, false)
}

/// `signature`: the route's `routes.<id>.auth_instances` is `[example]`, so its effective chain is that
/// one instance (§12.11), whose image declares the header D_CARRIER `x-example-key`; the route
/// itself states no credential header. `false` = the data chain: the bearer instance `provider-42`.
fn fixture_on(bound: bool, signature: bool) -> Fixture {
    fixture_with(bound, signature, |_| {})
}

/// [`fixture_on`] on a deployment `deploy` edits first (its public URL, its authorization server).
fn fixture_with(bound: bool, signature: bool, deploy: impl FnOnce(&mut App)) -> Fixture {
    let provider = if signature { "example" } else { "provider-42" };
    let caller = Caller::for_test(Arc::from("plane/test"), KindCode::Plane);
    let mut app = (*app()).clone();
    deploy(&mut app);
    app.config_generation.store(7, Ordering::Release);
    if bound {
        app.rebind(BTreeMap::from([(
            provider.into(),
            BTreeMap::from([(
                "reader".into(),
                crate::config::RoleBindingCfg {
                    group: Some("g".into()),
                    admin_scope: None,
                    verbs: None,
                    plane_grants: BTreeMap::new(),
                    caller_credential_sets: Vec::new(),
                },
            )]),
        )]));
    }
    let app = Arc::new(app);
    let mounted = Mounted {
        record: crate::auth::route_record::RouteRecord::stated(
            crate::auth::route_record::RouteClass::Upgrade,
            crate::auth::route_record::Who::PRINCIPAL,
            crate::auth::route_record::Scope::none(),
            crate::auth::route_record::Money::Unit,
        ),
        route: 6,
        methods: METHOD_GET,
        flags: ROUTE_UPGRADE,
        auth: route_who::PRINCIPAL,
        effective: route_who::PRINCIPAL,
        pattern: PATH.into(),
        catalog: false,
        resource_kinds: Arc::default(),
    };
    let line = Line {
        route: Route {
            methods: METHOD_GET,
            path_form: PATH_EXACT,
            path: PATH.into(),
            fields: vec![],
            rung: 6,
        },
        claimant: Claimant::Plane("plane/test".into()),
        auth: LineAuth::Chain(
            vec![provider.into()],
            busbar_contract::route::AuthPoints::EMPTY,
        ),
        upgrade: None,
        offered: busbar_contract::route::AuthPoints::EMPTY,
    };
    let transport: Arc<dyn busbar_ports::transport::TransportPort> = Arc::new(Transport);
    let plan = PhysicalPlan::new(
        "listen".into(),
        transport.clone(),
        GuestList::seal(vec![line.clone()]).unwrap(),
        vec![RouteBinding::plane(line, caller.clone(), mounted, vec![provider.into()]).unwrap()],
    )
    .unwrap()
    .with_unrouted();
    let binding = plan.routes()[0].clone();
    let prepared = Arc::new(
        PreparedListener::new(
            &app,
            &crate::plugin_routes::PluginRouteTable::empty(),
            vec![],
            vec![],
            None,
            false,
        )
        .unwrap()
        .with_physical(plan)
        .unwrap(),
    );
    let listener = PhysicalListener::new(
        Arc::new(AppHandle::new(app.clone())),
        "listen".into(),
        transport,
        AdmissionClass::Data,
        Arc::new(move |_, slot| (slot == "listen").then(|| prepared.clone())),
    )
    .unwrap();
    let replay = Arc::new(Owners::new());
    let port = Arc::new(if signature {
        Port::example()
    } else {
        Port::bearer()
    });
    let chain = Arc::new(
        NativeChain::data(
            7,
            vec![Arc::new(AuthInstance {
                opened: OpenedAuth {
                    who: Namespace {
                        plugin: "verified-image".into(),
                        name: provider.into(),
                        instance: 42,
                        slot: 4,
                    },
                    port: port.clone(),
                    methods: busbar_plugin_sdk::auth::M_VERIFY,
                    out_of_process: false,
                    limits: InstanceLimits::default(),
                },
                keys: Arc::new(KeyRefresh::new(Duration::from_secs(30))),
                holds: Box::default(),
            })],
            Arc::new(AuthOwners {
                issued: replay.clone(),
                replay: replay.clone(),
                cache: Arc::new(Verdicts::new(VerdictPolicy::DEFAULT)),
            }),
        )
        .unwrap(),
    );
    // Candidate assembly only; every request proof below runs the public physical factory,
    // the concrete verifier, the live generation and the replay claim.
    let route = Arc::new(NativeUpgradeRoute {
        withheld: withheld_carriers(&chain),
        audience: None,
        public_url: None,
        binding,
        caller,
        chain,
    });
    Fixture {
        route,
        connection: listener.connect(accepted()),
        budget: ProcessAdmission::with_limits(8, 1 << 20, 1 << 18),
        replay,
        port,
    }
}

/// One upgrade GET on the route, its (empty) body finished, completion begun.
fn arrival(
    f: &Fixture,
    stream: u64,
    bearer: Option<&str>,
) -> (CompletingPhysicalRequest, CallCx, StreamOwner) {
    let bearer = bearer.map(|bearer| ("authorization", bearer));
    arrival_at(f, stream, PATH, bearer.as_slice())
}

/// One upgrade GET at `target` carrying `fields` beside the upgrade headers.
fn arrival_at(
    f: &Fixture,
    stream: u64,
    target: &str,
    fields: &[(&str, &str)],
) -> (CompletingPhysicalRequest, CallCx, StreamOwner) {
    let arrival =
        crate::inbound::native::Arrival::at(crate::store::monotonic_ns(), Duration::from_secs(30))
            .unwrap();
    let deadline = arrival.deadline();
    let mut head = crate::inbound::Head::default();
    head.method = "GET".into();
    head.target = target.into();
    let mut lines: Vec<(String, Vec<u8>)> = vec![
        ("connection".into(), b"Upgrade".to_vec()),
        ("upgrade".into(), b"websocket".to_vec()),
    ];
    for (name, value) in fields {
        lines.push(((*name).into(), value.as_bytes().to_vec()));
    }
    head.fields = lines.into();
    let (request, owner) = f
        .connection
        .head(
            stream,
            head,
            f.budget.try_enter(AdmissionClass::Data).unwrap(),
            Some(arrival),
        )
        .unwrap();
    let credit = request.binding().request().try_reserve(0).unwrap();
    let request = request
        .finish_input(SecureVec::new(), credit)
        .unwrap()
        .begin_completion()
        .unwrap();
    let cx = CallCx {
        deadline,
        request_id: request.binding().invocation().request_id().get(),
        stack: Default::default(),
        mono_ns: 0,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    };
    (request, cx, owner)
}

#[tokio::test]
async fn an_authorized_upgrade_request_is_answered_by_core_only_after_auth_policy_and_replay() {
    let f = fixture(true);
    let (mut request, cx, _owner) = arrival(&f, 1, Some("Bearer good"));
    let binding = request.binding().clone();
    let preparation = request.begin_data_preparation().unwrap();
    let authorization = f.route.authorize(preparation, cx).await.unwrap();
    assert_eq!(f.port.calls.load(Ordering::SeqCst), 1, "the chain ran once");
    assert_eq!(
        f.replay.0.load(Ordering::SeqCst),
        1,
        "the replay key is spent"
    );
    assert_eq!(authorization.identity().subject(), "client");
    assert!(Arc::ptr_eq(authorization.binding(), &binding));
    let refusal = request.refuse_upgrade(authorization).unwrap();
    assert!(Arc::ptr_eq(refusal.binding(), &binding));
    assert!(
        refusal.unit().is_none(),
        "a refusal before any 101 opens no unit"
    );
    assert!(binding.check_executing().is_err(), "nothing executes");
}

#[tokio::test]
async fn an_unauthenticated_upgrade_request_is_denied_and_never_reaches_an_answer() {
    for bearer in [None, Some("Bearer stolen")] {
        let f = fixture(true);
        let (mut request, cx, _owner) = arrival(&f, 1, bearer);
        let binding = request.binding().clone();
        let preparation = request.begin_data_preparation().unwrap();
        let refused = f.route.authorize(preparation, cx).await.unwrap_err();
        assert!(
            matches!(
                refused,
                UpgradeRefused::Denied {
                    reason: DataRefused::Credential,
                    ..
                }
            ),
            "{bearer:?}: {refused:?}"
        );
        assert_eq!(f.replay.0.load(Ordering::SeqCst), 0, "no replay key spent");
        // The preparation was spent as denied: no second attempt can authorize this request.
        assert!(request.begin_data_preparation().is_err());
        assert!(binding.check_executing().is_err());
    }
}

/// Owner rule 42: a verified credential whose roles earn no key holds no grant, so it is refused
/// as row 10 (403 `insufficient_scope`), never the unverified 401; still nothing is admitted and no
/// replay key is spent.
#[tokio::test]
async fn a_credential_with_no_governed_key_is_a_scope_denial_and_spends_no_replay_key() {
    let f = fixture(false);
    let (mut request, cx, _owner) = arrival(&f, 1, Some("Bearer good"));
    let preparation = request.begin_data_preparation().unwrap();
    let refused = f.route.authorize(preparation, cx).await.unwrap_err();
    assert_eq!(refused.reason(), DataRefused::Scope);
    assert_eq!(
        refused.reason().refusal(true),
        Some(crate::auth::admission_table::Refusal::ScopeDenied)
    );
    assert_eq!(f.replay.0.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_authorization_answers_only_its_own_request() {
    let f = fixture(true);
    let (mut first, cx, _first_owner) = arrival(&f, 1, Some("Bearer good"));
    let (second, _, _second_owner) = arrival(&f, 3, Some("Bearer good"));
    let authorization = f
        .route
        .authorize(first.begin_data_preparation().unwrap(), cx)
        .await
        .unwrap();
    assert!(matches!(
        second.refuse_upgrade(authorization),
        Err(crate::inbound::native::ArrivalRefusal::ForeignInput)
    ));
}

#[tokio::test]
async fn the_hand_over_consumes_the_authorized_request_once_and_carries_its_head_and_identity() {
    let f = fixture(true);
    let (mut request, cx, owner) = arrival(&f, 1, Some("Bearer good"));
    let binding = request.binding().clone();
    let authorization = f
        .route
        .authorize(request.begin_data_preparation().unwrap(), cx)
        .await
        .unwrap();
    let upgrade = request.complete_upgrade(authorization).unwrap();
    assert!(upgrade.check_executing().is_ok());
    assert!(binding.owns_stream(&owner));
    let head = upgrade.authorization().snapshot();
    assert_eq!((head.method(), head.path()), ("GET", PATH));
    assert!(head
        .headers()
        .any(|(name, value)| name == "upgrade" && value == b"websocket"));
    assert_eq!(upgrade.authorization().identity().subject(), "client");
    drop(upgrade);
    assert!(
        binding.check_live().is_err(),
        "dropping the hand-over cancels the request"
    );
}

/// Route-bound auth instances (§12.11, `routes.<id>.auth_instances`): the route's own effective chain, the
/// instance whose header D_CARRIER is `x-example-key`, judges the request in the kernel before anything
/// else. The route states no credential header (D_ROUTE_CRED_HEADER is retired).
mod route_bound_instances {
    use super::*;

    /// Authorize one request on `f`'s route; the denial, if any, is answered under its own custody.
    async fn judged(
        f: &Fixture,
        stream: u64,
        fields: &[(&str, &str)],
    ) -> Result<UpgradeAuthorization, DataRefused> {
        let (mut request, cx, _owner) = arrival_at(f, stream, PATH, fields);
        let binding = request.binding().clone();
        match f
            .route
            .authorize(request.begin_data_preparation().unwrap(), cx)
            .await
        {
            Ok(authorization) => Ok(authorization),
            Err(refused) => {
                let reason = refused.reason();
                // A denial is answered (a status, not a closed connection) and nothing executes.
                let refusal = request.refuse_upgrade_denied(refused).unwrap();
                assert!(Arc::ptr_eq(refusal.binding(), &binding));
                assert!(binding.check_executing().is_err());
                Err(reason)
            }
        }
    }

    #[tokio::test]
    async fn a_valid_signature_in_the_bound_instances_carrier_is_admitted_by_its_own_chain() {
        let f = fixture_on(true, true);
        let authorization = judged(&f, 1, &[(EXAMPLE_HEADER, "good-signature")])
            .await
            .unwrap();
        assert_eq!(authorization.identity().subject(), "client");
        assert_eq!(f.port.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_request_without_the_header_is_denied_and_answered() {
        let f = fixture_on(true, true);
        assert_eq!(
            judged(&f, 1, &[]).await.unwrap_err(),
            DataRefused::Credential
        );
        // A bearer key is not this route's credential: the data chain does not run here.
        assert_eq!(
            judged(&f, 3, &[("authorization", "Bearer good")])
                .await
                .unwrap_err(),
            DataRefused::Credential
        );
        assert_eq!(f.replay.0.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_wrong_signature_is_denied() {
        let f = fixture_on(true, true);
        assert_eq!(
            judged(&f, 1, &[(EXAMPLE_HEADER, "forged-signature")])
                .await
                .unwrap_err(),
            DataRefused::Credential
        );
        assert_eq!(f.replay.0.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_replayed_signature_is_denied() {
        let f = fixture_on(true, true);
        assert!(judged(&f, 1, &[(EXAMPLE_HEADER, "good-signature")])
            .await
            .is_ok());
        assert_eq!(
            judged(&f, 3, &[(EXAMPLE_HEADER, "good-signature")])
                .await
                .unwrap_err(),
            DataRefused::Replay
        );
    }

    #[tokio::test]
    async fn the_header_on_a_route_not_bound_to_its_instance_is_not_honoured() {
        // The data-chain route: a valid signature is no credential there.
        let f = fixture_on(true, false);
        assert_eq!(
            judged(&f, 1, &[(EXAMPLE_HEADER, "good-signature")])
                .await
                .unwrap_err(),
            DataRefused::Credential
        );
        assert!(!f
            .route
            .withheld()
            .iter()
            .any(|name| &**name == EXAMPLE_HEADER));
    }

    #[tokio::test]
    async fn the_header_never_reaches_the_plane() {
        let f = fixture_on(true, true);
        assert!(f
            .route
            .withheld()
            .iter()
            .any(|name| &**name == EXAMPLE_HEADER));
        // BYOK B5 as ruled (16:12): the route's gate consumes what its readers read; this chain reads only the example
        // header, so `authorization` is no credential it judged. It still never reaches the plane: core withholds it from
        // every plane whatever the chain reads.
        assert!(!f
            .route
            .withheld()
            .iter()
            .any(|name| &**name == "authorization"));
        assert!(crate::plane_driver::port::is_withheld_by_core(
            "authorization"
        ));
        let authorization = judged(
            &f,
            1,
            &[(EXAMPLE_HEADER, "good-signature"), ("x-other", "kept")],
        )
        .await
        .unwrap();
        // The head the plane is lent (its request, a refusal render) withholds the carriers.
        let mut http = crate::plane_driver::port::HttpIn::new(
            crate::plane_driver::port::HttpHead::Snapshot(Arc::clone(authorization.snapshot())),
            bytes::Bytes::new(),
            1,
        );
        http.withhold(Arc::clone(authorization.withheld()));
        let mut lent = Vec::new();
        http.each_header(|name, _| lent.push(name.to_owned()));
        assert!(lent
            .iter()
            .all(|name| !name.eq_ignore_ascii_case(EXAMPLE_HEADER)));
        assert!(lent.iter().any(|name| name == "x-other"));
        assert!(lent.iter().any(|name| name == "upgrade"));
    }

    #[tokio::test]
    async fn a_head_no_route_matches_is_answered_as_an_unauthenticated_request() {
        let f = fixture_on(true, true);
        let (request, _, _owner) = arrival_at(&f, 1, "/no/such/route", &[]);
        let binding = request.binding().clone();
        assert!(matches!(
            binding.route().target(),
            crate::inbound::native::RouteTarget::Unrouted
        ));
        let refusal = request.refuse_unrouted().unwrap();
        assert!(refusal.unit().is_none());
        assert!(binding.check_executing().is_err());
        assert_eq!(f.port.calls.load(Ordering::SeqCst), 0, "no chain ran");
    }
}

/// Sender-constrained presentations (RFC 9449) on the sites beside a plane's data route.
mod audience_bound_dpop {
    use super::*;

    #[derive(Clone, Default)]
    struct Buf(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Buf {
        /// How many proof judgements refused a presentation for want of an authorization server.
        fn unverifiable(&self) -> usize {
            let text = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
            text.lines()
                .filter(|line| {
                    line.contains("diag=BUSBAR-4032")
                        // `&str` fields are written quoted.
                        && line.contains("surface=\"native\"")
                        && line.contains("reason=\"unverifiable\"")
                })
                .count()
        }
    }

    const PRESENTED: [(&str, &str); 2] = [
        ("authorization", "DPoP sender-bound-token"),
        ("dpop", "a.proof.jwt"),
    ];

    /// The upgrade route of an audience-bound plane, the unrouted judgement and a keyed core route
    /// judge a DPoP presentation's proof as a data route's preparation does
    /// (`native_sender::judge`): no site refuses it unjudged, and none admits it unproven. This
    /// deployment has no authorization server, so each proof is unverifiable: refused, with its
    /// reason recorded, and no chain runs and no replay key is spent.
    #[tokio::test]
    async fn audience_bound_dpop_presentation_is_judged_on_upgrade_unrouted_and_keyed_core_routes()
    {
        // The proof scheme and its field are the issuer owner's: link the test owner (it serves nothing here).
        crate::issuer::issuer_seam_tests::owner();
        let buf = Buf::default();
        let writer = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_target(false)
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        let _logs = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();

        let mut f = fixture(true);
        Arc::get_mut(&mut f.route).unwrap().audience =
            Some(Arc::from("https://api.example.com/api"));

        // The upgrade route.
        let (mut request, cx, _owner) = arrival_at(&f, 1, PATH, &PRESENTED);
        let refused = f
            .route
            .authorize(request.begin_data_preparation().unwrap(), cx)
            .await
            .unwrap_err();
        assert_eq!(refused.reason(), DataRefused::Credential);
        assert_eq!(buf.unverifiable(), 1, "the upgrade route judged the proof");

        // A head no route matches.
        let (request, cx, _owner) = arrival_at(&f, 3, "/no/such/route", &PRESENTED);
        let binding = request.binding().clone();
        let (verified, policy) =
            crate::auth::native_data::judge_unrouted(binding.app(), &f.route.chain, &binding, cx)
                .await;
        assert_eq!(
            verified,
            Some(crate::auth::admission_table::Verified::Denied)
        );
        assert!(policy.is_none());
        assert_eq!(
            buf.unverifiable(),
            2,
            "the unrouted judgement judged the proof"
        );

        // A core route that requires a key.
        let (request, cx, _owner) = arrival_at(&f, 5, "/stats", &PRESENTED);
        let binding = request.binding().clone();
        assert!(matches!(
            crate::auth::native_data::verify_core_key(&f.route.chain, &binding, cx).await,
            Err(DataRefused::Credential)
        ));
        assert_eq!(
            buf.unverifiable(),
            3,
            "the keyed core route judged the proof"
        );

        assert_eq!(f.port.calls.load(Ordering::SeqCst), 0, "no chain ran");
        assert_eq!(f.replay.0.load(Ordering::SeqCst), 0, "no replay key spent");
    }
}

/// OPEN-3 row 12: the upgrade route, the unrouted judgement and a keyed core route each run the
/// one sender-constraint judge a data route's preparation runs (`native_data::judge_sender`). At
/// every site a DPoP presentation whose proof is not proven for the URL the request was received
/// at (core's public URL and the path as received, RFC 9449 s4.3 (9)) is the one 401. One that is
/// proven is a grant of core's issuer, which core alone judges (OAC-3): none of these sites is
/// bound to the audience the grant names (and the upgrade path admits no core credential), so it
/// is refused as well. Either way no chain instance is handed it and no replay key is spent.
///
/// The issuer here is the kernel's test owner behind the same seam the real one fills
/// (`issuer::seam::judge`, judged for real in `busbar-core-oauth2`): it holds `DPoP good` live
/// exactly when the proof names the URL and method it is asked about.
mod dpop_at_every_site {
    use super::*;

    const PUBLIC_URL: &str = "https://gw.example.com";
    const TOKEN: &str = "good";

    /// The proof the test owner proves for `htu`.
    fn proof_for(htu: &str) -> String {
        format!("proof-for:{htu}")
    }

    /// The data chain's bearer instance on any path: it identifies `Bearer good` exactly when the
    /// head carries no `DPoP` proof (a proven presentation reaches it restated as a bearer, its
    /// proof spent), with a replay key of its own per verification.
    struct AnyPath {
        calls: AtomicUsize,
    }

    impl AuthPort for AnyPath {
        fn facts(&self) -> u64 {
            0
        }
        fn cred_headers(&self) -> &[Box<str>] {
            &[]
        }
        fn issued_kind(&self) -> Option<&str> {
            None
        }
        fn verify<'a>(&'a self, _: CallCx, req: &AuthIn<'_>, _: Option<&[u8]>) -> Verify<'a> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            if req
                .headers
                .iter()
                .any(|pair| pair.name.get().eq_ignore_ascii_case("dpop"))
            {
                return Verify::Done(Ok(VerifyAnswer::Refused {
                    code: busbar_plugin_sdk::auth::BAD_CREDENTIAL,
                    text: "a proof reached the chain".into(),
                }));
            }
            let presented = req
                .headers
                .iter()
                .find(|pair| pair.name.get().eq_ignore_ascii_case("authorization"))
                .map(|pair| pair.value.get().to_vec());
            match presented.as_deref() {
                None => Verify::Done(Ok(VerifyAnswer::NotMine)),
                Some(b"Bearer good") => {
                    let mut records = Reply::new();
                    records.put_text(tag::ID_SUBJECT, "client").unwrap();
                    records.put_text(tag::ID_GROUP, "reader").unwrap();
                    records
                        .put_pod_tail(
                            busbar_plugin_sdk::auth::tag::REPLAY,
                            &U64Rec { value: 60 },
                            format!("nonce-{call}").as_bytes(),
                        )
                        .unwrap();
                    let VerifyOk::Identity(identity) =
                        decode_verify_ok(Records::new(records.as_bytes())).unwrap()
                    else {
                        panic!("identity")
                    };
                    Verify::Done(Ok(VerifyAnswer::Identity(identity)))
                }
                Some(_) => Verify::Done(Ok(VerifyAnswer::Refused {
                    code: busbar_plugin_sdk::auth::BAD_CREDENTIAL,
                    text: "bad".into(),
                })),
            }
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
        fn refresh<'a>(&'a self, _: CallCx) -> BoxFut<'a, Result<Option<u32>, PortError>> {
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

    /// The upgrade fixture on a deployment that is its own authorization server and states its
    /// public URL, its route judging with the [`AnyPath`] chain.
    fn deployment() -> (Fixture, Arc<AnyPath>) {
        let issuer = crate::issuer::issuer_seam_tests::owner();
        let mut f = fixture_with(true, false, |app| {
            app.public_url = Some(PUBLIC_URL.into());
            app.issuer = Some(issuer);
        });
        let port = Arc::new(AnyPath {
            calls: AtomicUsize::new(0),
        });
        let chain = Arc::new(
            NativeChain::data(
                7,
                vec![Arc::new(AuthInstance {
                    opened: OpenedAuth {
                        who: Namespace {
                            plugin: "verified-image".into(),
                            name: "provider-42".into(),
                            instance: 42,
                            slot: 4,
                        },
                        port: port.clone(),
                        methods: busbar_plugin_sdk::auth::M_VERIFY,
                        out_of_process: false,
                        limits: InstanceLimits::default(),
                    },
                    keys: Arc::new(KeyRefresh::new(Duration::from_secs(30))),
                    holds: Box::default(),
                })],
                Arc::new(AuthOwners {
                    issued: f.replay.clone(),
                    replay: f.replay.clone(),
                    cache: Arc::new(Verdicts::new(VerdictPolicy::DEFAULT)),
                }),
            )
            .unwrap(),
        );
        let route = Arc::get_mut(&mut f.route).unwrap();
        route.chain = chain;
        route.public_url = Some(Arc::from(PUBLIC_URL));
        (f, port)
    }

    fn presented(proof: &str) -> [(&'static str, String); 2] {
        [
            ("authorization", format!("DPoP {TOKEN}")),
            ("dpop", proof.to_string()),
        ]
    }

    fn fields<'h>(head: &'h [(&'static str, String); 2]) -> [(&'static str, &'h str); 2] {
        [
            (head[0].0, head[0].1.as_str()),
            (head[1].0, head[1].1.as_str()),
        ]
    }

    #[tokio::test]
    async fn dpop_at_every_site_upgrade_route() {
        let (f, port) = deployment();
        let received = format!("{PUBLIC_URL}{PATH}");

        // Unproven: a proof for another URL (the path with no origin is no URL it was received at).
        let head = presented(&proof_for(PATH));
        let (mut request, cx, _owner) = arrival_at(&f, 1, PATH, &fields(&head));
        let refused = f
            .route
            .authorize(request.begin_data_preparation().unwrap(), cx)
            .await
            .unwrap_err();
        assert_eq!(refused.reason(), DataRefused::Credential);
        assert_eq!(port.calls.load(Ordering::SeqCst), 0, "no chain ran");
        assert_eq!(f.replay.0.load(Ordering::SeqCst), 0, "no replay key spent");

        // Proven at core's public URL and the path as received: a grant of core's issuer, which
        // the upgrade path never hands to its chain.
        let head = presented(&proof_for(&received));
        let (mut request, cx, _owner) = arrival_at(&f, 3, PATH, &fields(&head));
        let refused = f
            .route
            .authorize(request.begin_data_preparation().unwrap(), cx)
            .await
            .unwrap_err();
        assert_eq!(refused.reason(), DataRefused::Credential);
        assert_eq!(port.calls.load(Ordering::SeqCst), 0, "no chain ran");
        assert_eq!(f.replay.0.load(Ordering::SeqCst), 0, "no replay key spent");
    }

    #[tokio::test]
    async fn dpop_at_every_site_unrouted() {
        let (f, port) = deployment();
        let target = "/no/such/route";

        // Unproven: a proof for the plane's route, not the path this request was received at.
        let head = presented(&proof_for(&format!("{PUBLIC_URL}{PATH}")));
        let (request, cx, _owner) = arrival_at(&f, 1, target, &fields(&head));
        let binding = request.binding().clone();
        let (verified, policy) =
            crate::auth::native_data::judge_unrouted(binding.app(), &f.route.chain, &binding, cx)
                .await;
        assert_eq!(
            verified,
            Some(crate::auth::admission_table::Verified::Denied)
        );
        assert!(policy.is_none());
        assert_eq!(port.calls.load(Ordering::SeqCst), 0, "no chain ran");

        // Proven at core's public URL and the path as received: a grant of core's issuer names a
        // resource, and no route is bound to it here.
        let head = presented(&proof_for(&format!("{PUBLIC_URL}{target}")));
        let (request, cx, _owner) = arrival_at(&f, 3, target, &fields(&head));
        let binding = request.binding().clone();
        let (verified, policy) =
            crate::auth::native_data::judge_unrouted(binding.app(), &f.route.chain, &binding, cx)
                .await;
        assert_eq!(
            verified,
            Some(crate::auth::admission_table::Verified::Denied)
        );
        assert!(policy.is_none());
        assert_eq!(port.calls.load(Ordering::SeqCst), 0, "no chain ran");
        assert_eq!(
            f.replay.0.load(Ordering::SeqCst),
            0,
            "an unknown path claims no replay key"
        );
    }

    #[tokio::test]
    async fn dpop_at_every_site_keyed_core_route() {
        let (f, port) = deployment();
        let target = "/stats";

        // Unproven: a proof that names no URL.
        let head = presented("a.proof.jwt");
        let (request, cx, _owner) = arrival_at(&f, 1, target, &fields(&head));
        let binding = request.binding().clone();
        assert!(matches!(
            crate::auth::native_data::verify_core_key(&f.route.chain, &binding, cx).await,
            Err(DataRefused::Credential)
        ));
        assert_eq!(port.calls.load(Ordering::SeqCst), 0, "no chain ran");
        assert_eq!(f.replay.0.load(Ordering::SeqCst), 0, "no replay key spent");

        // Proven at core's public URL and the path as received: a grant of core's issuer names a
        // resource, and a core route is bound to none.
        let head = presented(&proof_for(&format!("{PUBLIC_URL}{target}")));
        let (request, cx, _owner) = arrival_at(&f, 3, target, &fields(&head));
        let binding = request.binding().clone();
        assert!(matches!(
            crate::auth::native_data::verify_core_key(&f.route.chain, &binding, cx).await,
            Err(DataRefused::Credential)
        ));
        assert_eq!(port.calls.load(Ordering::SeqCst), 0, "no chain ran");
        assert_eq!(f.replay.0.load(Ordering::SeqCst), 0, "no replay key spent");
    }
}

/// ADMIT-SNAPSHOT binding 1, on the upgrade route and a keyed core route: a refusal reason never
/// comes from a discarded admission pass. A credential that earns no key is refused Scope; when a
/// publication overlaps that pass (forced: `state::OVERLAP_NEXT_ADMISSION`) the pass is discarded
/// and the request, holding the replaced generation, answers the stale reason (Policy), never the
/// discarded Scope. No replay key is spent either way.
#[tokio::test]
async fn an_overlapped_upgrade_or_core_key_admission_answers_the_stale_reason() {
    let overlapped = || crate::state::OVERLAP_NEXT_ADMISSION.with(|armed| armed.set(true));
    let f = fixture(false);

    let (mut request, cx, _owner) = arrival(&f, 1, Some("Bearer good"));
    let preparation = request.begin_data_preparation().unwrap();
    overlapped();
    let refused = f.route.authorize(preparation, cx).await.unwrap_err();
    assert_eq!(refused.reason(), DataRefused::Policy, "the upgrade route");

    let (request, cx, _owner) = arrival(&f, 3, Some("Bearer good"));
    let binding = request.binding().clone();
    let unoverlapped =
        crate::auth::native_data::verify_core_key(&f.route.chain, &binding, cx).await;
    assert!(
        matches!(unoverlapped, Err(DataRefused::Scope)),
        "the keyed core route refuses a credential that earns no key as Scope: {:?}",
        unoverlapped.as_ref().err()
    );
    let (request, cx, _owner) = arrival(&f, 5, Some("Bearer good"));
    let binding = request.binding().clone();
    overlapped();
    let answered = crate::auth::native_data::verify_core_key(&f.route.chain, &binding, cx).await;
    assert!(
        matches!(answered, Err(DataRefused::Policy)),
        "the keyed core route answered {:?}",
        answered.as_ref().err()
    );
    assert!(!crate::state::OVERLAP_NEXT_ADMISSION.with(std::cell::Cell::get));
    assert_eq!(f.replay.0.load(Ordering::SeqCst), 0, "no replay key spent");
}
