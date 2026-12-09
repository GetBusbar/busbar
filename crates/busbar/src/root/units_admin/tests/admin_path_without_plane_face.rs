// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ADMIN REQUEST CHAIN, END TO END, WITH NO PLANE ENTRY FACE ANYWHERE ON IT.
//!
//! The administrative surface serves operators on its own listener. It is a compiled-in core-admin surface, not a plugin or traffic `Plane`, and there is no `control` kind.
//!
//!
//!
//!
//!
//! Nothing ever dispatched through that face. The chain an administrative request actually takes,
//! which is what this file drives:
//!
//! 1. the connection arrives on `admin_listen`, a listener of its own, bound in `main.rs` and
//!    ABSENT from the data router;
//! 2. [`super::mount`] wraps the admin router. It asks two questions of the closed table before it
//!    will take a request into the loop at all — is the path under `ADMIN_PREFIX`, and does
//!    `busbar_core_admin::admin_codec::verbs::resolve` name a row for this method and path — and
//!    hands anything else straight to the surface that already answers it;
//! 3. the body is read to the operator's own cap, an `AdminRequest` is built, and
//!    `AdminNode::answer` runs its steps directly ([`super::decide`]);
//! 4. the steps are the ADMIN UNITS', not a `Plane`'s: decode resolves the verb off the same closed
//!    table, authenticate/verify resolve and keep the principal, approve compares the 1.5.5 matrix
//!    against the grant, admit takes no concurrency lease, ROUTE hands the operation to the mounted
//!    surface, and AUDIT seals the operation class and finish — the mutation's row on the ONE
//!    administrative ring is the kernel's, written by the core-admin handler at Route;
//! 5. the answer the surface produced comes back, byte for byte.
//!
//! So these cells assert two things the removal must not have cost: that a real verb still travels
//! that whole chain and comes back with the surface's own bytes, and that the metering and audit the
//! chain performs are still performed — by the admin units, explicitly, where they always were,
//! rather than inherited by pretending an operator's request is somebody's traffic.

use super::*;
use busbar_contract::json::JsonValueTrait as _;

/// The operator token whose SHA-256 the fixture states as the operator's settings
/// (`the_operators_identity_providers`): the kernel router below the mount judges the same credential
/// the mount's door admits.
const THE_OPERATORS_CREDENTIAL: &str = crate::root::test_plugins::OPERATOR_TOKEN;

/// The `identity-providers` block whose operator `sha256` is the digest of
/// [`THE_OPERATORS_CREDENTIAL`] (`with_operator` states the fixture operator's own digest).
fn the_operators_identity_providers() -> serde_json::Value {
    crate::root::test_plugins::with_operator(serde_json::json!({}))["identity-providers"].clone()
}

struct ADirectoryThatMintedIt;

impl busbar_kernel_identity::RevocationView for ADirectoryThatMintedIt {
    fn is_revoked(&self, _credential: &str) -> bool {
        false
    }
}

fn a_door_that_identifies_the_operator() -> crate::root::units_admin::AdminDoorFn {
    crate::root::units_admin::door_identifying(
        THE_OPERATORS_CREDENTIAL,
        busbar_kernel::config::operator_principal_id(),
    )
}

/// What the mounted surface below the wrap saw, and what it answered.
///
/// A RECORDING surface, not a silent one: a walk that never reached the operation and a walk that
/// reached it and came back look identical from the response alone if the wrap is willing to
/// manufacture an answer of its own. Reading what the surface received is what tells them apart.
#[derive(Default)]
struct SurfaceLog {
    seen: std::sync::Mutex<Vec<(String, String, Vec<u8>)>>,
}

impl SurfaceLog {
    fn seen(&self) -> Vec<(String, String, Vec<u8>)> {
        self.seen.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

const THE_SURFACES_OWN_BYTES: &[u8] =
    br#"{"answered_by":"the surface below the wrap","entries":[]}"#;

fn a_recording_surface(log: Arc<SurfaceLog>) -> axum::Router {
    axum::Router::new().fallback(axum::routing::any(
        move |req: axum::http::Request<axum::body::Body>| {
            let log = Arc::clone(&log);
            async move {
                let (parts, body) = req.into_parts();
                let bytes = axum::body::to_bytes(body, usize::MAX)
                    .await
                    .expect("a test body is always readable");
                log.seen.lock().unwrap_or_else(|p| p.into_inner()).push((
                    parts.method.as_str().to_string(),
                    parts
                        .uri
                        .path_and_query()
                        .map_or_else(|| parts.uri.path().to_string(), ToString::to_string),
                    bytes.to_vec(),
                ));
                axum::http::Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(THE_SURFACES_OWN_BYTES.to_vec()))
                    .expect("the response builds")
            }
        },
    ))
}

#[derive(Clone)]
struct AdminSurface {
    router: axum::Router,
    native: Option<Arc<busbar_kernel::state::AppHandle>>,
    _auth: Option<Arc<crate::root::min3_boot::fixture::auth::AuthFixture>>,
    bare: bool,
    _book: Option<Arc<crate::root::durability::NodeBook>>,
    /// The mount's door is a test double (a Q71 node's): it holds no native authority, so a
    /// request the mount serves itself is judged by it alone, while a request the mount hands
    /// straight to the kernel's router (the audit page, an undeclared path) arrives native, as
    /// the listener delivers every request, and the kernel's installed admin chain judges it.
    door_double: bool,
    /// Where a door double reads the audit page: the kernel's own router over the same App, reached
    /// native with the live admin door (`the_real_surface_bare_and_mounted`'s reference read). The
    /// page the kernel serves is the same bytes through the root (proven there); a door double
    /// holds no native execution the kernel could join a mounted read to.
    reader: Option<Box<AdminSurface>>,
}

impl AdminSurface {
    fn recording(router: axum::Router) -> Self {
        Self {
            router,
            native: None,
            _auth: None,
            bare: false,
            _book: None,
            door_double: false,
            reader: None,
        }
    }

    /// Whether a request for `method path` reaches the listener native: always for a surface
    /// whose door is the live one, and for a door double only when the mount does not serve the
    /// path itself (the same two questions [`mount`] asks before taking a request into the loop).
    fn native_for(
        &self,
        method: &str,
        path: &str,
    ) -> Option<&Arc<busbar_kernel::state::AppHandle>> {
        let path = path.split('?').next().unwrap_or("");
        let mount_serves = path.starts_with(busbar_contract::surface::ADMIN_PREFIX)
            && busbar_core_admin::admin_codec::verbs::resolve(method, path).is_some();
        self.native
            .as_ref()
            .filter(|_| self.bare || !self.door_double || !mount_serves)
    }

    fn served(
        mut self,
        handle: Arc<busbar_kernel::state::AppHandle>,
        auth: Arc<crate::root::min3_boot::fixture::auth::AuthFixture>,
    ) -> Self {
        self.native = Some(handle);
        self._auth = Some(auth);
        self
    }
}

struct ANodeWhoseChainThisCellReads {
    router: AdminSurface,
    surface: Arc<SurfaceLog>,
}

async fn mounted_over(
    inner: axum::Router,
    request_body_max_bytes: usize,
    door: crate::root::units_admin::AdminDoorFn,
    tweak: impl FnOnce(&mut crate::root::kernel::ProductionUnits),
) -> AdminSurface {
    let fixture = crate::root::durability::tests::NativeFixture::new(7).await;
    let durability = fixture.book().await;
    let held = Arc::new(std::sync::Mutex::new(durability));
    AdminSurface::recording(mount(
        inner,
        crate::root::kernel::new_kernel(),
        request_body_max_bytes,
        std::sync::Arc::new(busbar_core_admin::keys::KeyReplayCache::new()),
        move |dispatch| {
            let mut units = crate::root::kernel::ProductionUnits::admin_only_sharing(
                dispatch, door, held, None,
            )
            .with_auth_bindings(crate::root::auth_bindings::AuthBindings::new(Arc::new(
                ADirectoryThatMintedIt,
            )));
            tweak(&mut units);
            units
        },
    ))
}

fn mounted_native_over(
    inner: axum::Router,
    handle: Arc<busbar_kernel::state::AppHandle>,
    book: Arc<crate::root::durability::NodeBook>,
    tweak: impl FnOnce(&mut crate::root::kernel::ProductionUnits),
) -> AdminSurface {
    let mut surface = AdminSurface::recording(mount(
        inner,
        crate::root::kernel::new_kernel(),
        1 << 20,
        Arc::new(busbar_core_admin::keys::KeyReplayCache::new()),
        |dispatch| {
            let mut units = crate::root::kernel::ProductionUnits::admin_over_book(
                dispatch,
                live_admin_door(handle),
                &book,
            )
            .with_auth_bindings(crate::root::auth_bindings::AuthBindings::new(Arc::new(
                ADirectoryThatMintedIt,
            )));
            tweak(&mut units);
            units
        },
    ));
    surface._book = Some(book);
    surface
}

async fn a_node() -> ANodeWhoseChainThisCellReads {
    crate::root::test_plugins::bind_operator();
    let surface = Arc::new(SurfaceLog::default());

    let router = mounted_over(
        a_recording_surface(Arc::clone(&surface)),
        64 * 1024,
        a_door_that_identifies_the_operator(),
        |_| {},
    )
    .await;
    ANodeWhoseChainThisCellReads { router, surface }
}

async fn the_real_surface_bare_and_mounted() -> (AdminSurface, AdminSurface) {
    crate::dist_root_install::install();
    busbar_core_admin::install();

    let signer = busbar_kernel::governance::signing::TokenSigner::from_secret_bytes(
        &[0x5a; 32],
        busbar_kernel::governance::signing::DEFAULT_KID,
    );
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual Store library reads");
    let directory = crate::root::test_plugins::scratch(&format!(
        "admin-unit-{}",
        busbar_kernel::door::op_id().counter(),
    ));
    let archive = crate::root::test_plugins::signed(
        &crate::dist_root_install::release_key(),
        manifest,
        &library,
    );
    std::fs::write(directory.join("store.tar.gz"), archive).expect("stage the actual Store");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    // 1.6.0 always needs an admin credential: bind the linked operator before the read.
    crate::root::test_plugins::bind_operator();
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        serde_json::json!({
            "providers": {},
            "auth": crate::root::test_plugins::operator_auth(), "identity-providers": the_operators_identity_providers(),
            "store": {"module": module, "settings": settings},
            "advanced": {},
        }),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the real admin deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the real admin deployment resolves");
    let rules = std::sync::Arc::new(crate::root::door_steps::Rules::default())
        as std::sync::Arc<dyn busbar_kernel::appbuild::RootRules>;
    let config = crate::root::test_plugins::plaintext_listeners(config);
    let plugins = crate::root::test_plugins::trusted_config(&directory);
    let (opened, serving) = crate::root::min3_boot::fixture::open(&config, &plugins, rules)
        .await
        .expect("the admin fixture opens its native images")
        .admit_serving()
        .await;
    let (mut built, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(
            busbar_kernel::config::resolve(&deploy, &Default::default())
                .expect("the real admin deployment resolves"),
        ),
        plugins,
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &opened.rules,
        Some(opened.core),
        false,
    )
    .await
    .expect("the product builds the actual admin application");
    if !crate::root::kernel::ROOT_RATE_CARD.keeps_store() {
        limits.stage_boot();
        crate::root::kernel::ROOT_RATE_CARD
            .keep_in_store(
                built
                    .governance
                    .as_ref()
                    .expect("the application has its configured governance Store")
                    .core_store_handle()
                    .expect("the configured Store exposes its actual rate-history calls"),
                busbar_kernel::door::op_id().counter(),
            )
            .expect("bind native price history");
        crate::root::kernel::ROOT_RATE_CARD
            .boot_in_store(None)
            .await
            .expect("the actual configured Store boots its initial rate history");
    }
    limits
        .keep()
        .await
        .expect("the real application limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let core = built
        .governance
        .as_ref()
        .unwrap()
        .core_store_handle()
        .unwrap();
    built.governance = Some(Arc::new(
        busbar_kernel::governance::GovState::new_with_core(core, None, Some(signer))
            .await
            .unwrap(),
    ));
    let book = Arc::new(
        crate::root::boot::book_over_kept_prices(&built, "test-store")
            .await
            .expect("the native application book opens"),
    );
    let auth = Arc::new(
        serving
            .install_admin(&config, &mut built, &[])
            .await
            .expect("the configured native admin chain installs"),
    );
    let app = std::sync::Arc::new(built);
    busbar_kernel::audit::auditlog::register_test_audit_stream(&app).await;
    let (_data, bare, _handle) =
        busbar_kernel::build_split_routers_with_limits(app, 1 << 20, 0, false);
    let mounted = mounted_native_over(bare.clone(), _handle.clone(), book, |_| {});
    let mut reference = AdminSurface::recording(bare).served(_handle.clone(), auth.clone());
    reference.bare = true;
    (reference, mounted.served(_handle, auth))
}

async fn over_the_listener(
    node: &ANodeWhoseChainThisCellReads,
    method: &str,
    path: &str,
    body: &'static [u8],
) -> (u16, Vec<u8>, Vec<(String, String)>) {
    over(&node.router, method, path, body.to_vec()).await
}

async fn over(
    router: &AdminSurface,
    method: &str,
    path: &str,
    body: Vec<u8>,
) -> (u16, Vec<u8>, Vec<(String, String)>) {
    send(
        router,
        method,
        path,
        body,
        Some(THE_OPERATORS_CREDENTIAL),
        None,
    )
    .await
}

async fn send(
    router: &AdminSurface,
    method: &str,
    path: &str,
    body: Vec<u8>,
    credential: Option<&str>,
    idempotency_key: Option<&str>,
) -> (u16, Vec<u8>, Vec<(String, String)>) {
    use tower::ServiceExt;

    let mut request = axum::http::Request::builder().method(method).uri(path);
    if let Some(credential) = credential {
        request = request.header(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {credential}"),
        );
    }
    if let Some(key) = idempotency_key {
        request = request.header("idempotency-key", key);
    }
    let request = request
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(body))
        .expect("the request builds");
    let (request, _physical_owners) = match router.native_for(method, path) {
        Some(handle) => {
            let (request, owners) = native_request(handle, request, router.bare).await;
            (request, Some(owners))
        }
        None => (charged_http_for_test(request).await, None),
    };
    let response = router
        .router
        .clone()
        .oneshot(request)
        .await
        .expect("the mounted router answers");
    let status = response.status().as_u16();
    let headers = header_pairs(response.headers());
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("the answer's body is readable");
    (status, bytes.to_vec(), headers)
}

type PhysicalOwners = (
    busbar_kernel::inbound::native::StreamOwner,
    busbar_kernel::inbound::native::PhysicalConnection,
    Arc<busbar_kernel::limits::process_admission::ProcessAdmission>,
);

/// The listener's single admission, original snapshot and completion right remain alive until
/// the response has been read. The mount receives the same funded projection as serving does.
async fn native_request(
    handle: &Arc<busbar_kernel::state::AppHandle>,
    http: axum::http::Request<axum::body::Body>,
    bare: bool,
) -> (axum::http::Request<axum::body::Body>, PhysicalOwners) {
    use busbar_contract::route::{method_bit, RouteAuth, PATH_EXACT};
    use busbar_kernel::guest::{Claimant, GuestList, Line, LineAuth, Route};
    use busbar_kernel::inbound::native::{
        AcceptedConnection, PhysicalListener, PhysicalPlan, RouteBinding,
    };
    use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};

    let (parts, body) = http.into_parts();
    let app = handle.load();
    let transport = crate::root::min3_boot::transports::tests::framer(&["http"]);
    let line = Line {
        route: Route {
            methods: method_bit(parts.method.as_str()),
            path_form: PATH_EXACT,
            path: parts.uri.path().into(),
            fields: Vec::new(),
            rung: 0,
        },
        claimant: Claimant::Clean("core".into()),
        auth: LineAuth::None,
        upgrade: None,
        offered: busbar_contract::route::AuthPoints::EMPTY,
    };
    let plan = PhysicalPlan::new(
        "operator".into(),
        transport.clone(),
        GuestList::seal(vec![line.clone()]).expect("the operator route seals"),
        vec![RouteBinding::core(line, RouteAuth::Admin).expect("the operator route binds")],
    )
    .expect("the operator listener plan");
    let prepared = Arc::new(
        busbar_kernel::router::PreparedListener::new(
            &app,
            &busbar_kernel::plugin_routes::PluginRouteTable::empty(),
            Vec::new(),
            Vec::new(),
            None,
            false,
        )
        .expect("the operator listener prepares")
        .with_physical(plan)
        .expect("the physical plan installs"),
    );
    let listener = PhysicalListener::new(
        handle.clone(),
        "operator".into(),
        transport,
        AdmissionClass::Operator,
        Arc::new(move |_, slot| (slot == "operator").then(|| prepared.clone())),
    )
    .expect("the operator listener");
    let budget = ProcessAdmission::new(1);
    let connection = listener.connect(
        AcceptedConnection::capture(
            &budget.connection_storage(AdmissionClass::Operator),
            "192.0.2.1",
            "192.0.2.2",
            "http/1.1",
            &[],
        )
        .expect("the accepted operator connection"),
    );
    let (request, stream) = connection
        .head(
            1,
            busbar_kernel::inbound::Head {
                method: parts.method.as_str().into(),
                target: parts.uri.path().into(),
                query: parts.uri.query().map(Into::into),
                fields: parts
                    .headers
                    .iter()
                    .map(|(name, value)| (name.as_str().to_string(), value.as_bytes().to_vec()))
                    .collect(),
                authority: String::new(),
            },
            budget
                .try_enter(AdmissionClass::Operator)
                .expect("the operator admission"),
            None,
        )
        .expect("the operator request head");
    let body = axum::body::to_bytes(body, 1 << 24)
        .await
        .expect("the operator body");
    let credit = request
        .binding()
        .request()
        .try_reserve(body.len())
        .expect("the original request funds its input");
    let body = busbar_contract::secure::SecureVec::from(body.to_vec());
    let pending = request
        .finish_input(body, credit)
        .expect("the operator input completes")
        .begin_completion()
        .expect("the operator's physical owner");
    let snapshot = pending.binding().snapshot().expect("the original snapshot");
    // The reference read's door verdict, taken before the surface's own projection is funded. The
    // live door judges a bound request only off the funded HTTP projection of its snapshot
    // (e2e7c8ce27): a bound request carries no header map of its own, so the reference read
    // hands the door that projection, as the mount does for a served native request.
    let verdict = if bare {
        let projection = busbar_kernel::inbound::http_projection::HttpProjection::from_snapshot(
            snapshot.clone(),
        )
        .expect("the reference read's funded projection");
        let request = AdminRequest::from_binding(pending.binding().clone(), Some(projection))
            .expect("the bound reference request");
        let verdict = (live_admin_door(handle.clone()))(&request).await;
        drop(request);
        Some(verdict)
    } else {
        None
    };
    let mut http =
        busbar_kernel::inbound::http_projection::HttpProjection::from_snapshot(snapshot.clone())
            .expect("the original funded projection")
            .into_request(axum::body::Body::from(snapshot.body_bytes()));
    if let Some(verdict) = verdict {
        // The reference read enters the surface with the listener's native authority, without
        // the root unit wrapper. It holds the same physical execution the mounted read earns.
        let Some(claim) = verdict.claim else {
            // Test-only diagnostic: why the reference read earned no native claim.
            let selected = handle.load();
            let presented: Vec<String> = parts
                .headers
                .get_all(axum::http::header::AUTHORIZATION)
                .iter()
                .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
                .collect();
            panic!(
                "the native operator claim: {} {} presented authorization {presented:?}; \
                 admin_verdict_for answered door {:?} with no claim; the node's admin chain \
                 {:?}, native admin authority installed: {}",
                parts.method,
                parts.uri,
                verdict.door,
                selected.admin_chain,
                selected.native_admin.is_some(),
            );
        };
        let execution = Arc::new(
            claim
                .complete_admin()
                .await
                .expect("the operator execution"),
        );
        let physical = Arc::new(
            pending
                .complete_admin(execution.clone())
                .expect("the reference read joins its physical owner"),
        );
        if let Some((lease, _)) = execution.native() {
            http.extensions_mut().insert(Arc::clone(lease.generation()));
        }
        http.extensions_mut().insert(execution);
        http.extensions_mut().insert(physical);
    } else {
        http.extensions_mut()
            .insert(pending.into_admin().expect("the operator carrier"));
    }
    (http, (stream, connection, budget))
}

#[tokio::test]
async fn the_mounted_live_admin_door_keeps_no_verdict_apart_from_bad_credentials() {
    use busbar_contract::auth_calls::{
        AuthCalls, Verified, VerifyAnswer, VerifyRequest, Verifying,
    };

    /// The probe's verdict, answered at once. The live admin door awaits the position's `verify`
    /// (5845d420a4: native admin preparation is an awaited one-shot admission), so the double
    /// answers there what it states: its verdict, or, stating none, a call that answered no verdict.
    struct Answered(Option<VerifyAnswer>, bool);
    impl std::future::Future for Answered {
        type Output = VerifyAnswer;
        fn poll(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<VerifyAnswer> {
            std::task::Poll::Ready(self.0.take().unwrap_or_else(|| Verified::Failed.into()))
        }
    }
    impl Verifying for Answered {
        fn settled(&mut self) -> Option<VerifyAnswer> {
            self.0.take()
        }
        fn faulted(&self) -> bool {
            self.1
        }
    }

    struct ProbeDoor(Option<Verified>);
    impl AuthCalls for ProbeDoor {
        fn name(&self) -> &str {
            "root-admin-probe"
        }
        fn facts(&self) -> u32 {
            0
        }
        fn verify_now(&self, _: &VerifyRequest) -> Option<VerifyAnswer> {
            self.0.clone().map(Into::into)
        }
        fn verify(&self, _: VerifyRequest) -> Box<dyn Verifying> {
            Box::new(match self.0.clone() {
                Some(verified) => Answered(Some(verified.into()), false),
                None => Answered(Some(Verified::Failed.into()), true),
            })
        }
        fn refresh(&self) -> Result<u64, String> {
            Ok(0)
        }
    }

    crate::dist_root_install::install();
    busbar_core_admin::install();
    for (verified, expected_status, expected_code, expected_retry) in [
        (Some(Verified::Failed), 503, "unavailable", Some("1")),
        (None, 503, "unavailable", Some("1")),
        (Some(Verified::Reject), 401, "unauthorized", None),
        (Some(Verified::Overloaded), 401, "unauthorized", None),
    ] {
        crate::dist_root_install::install();
        let library_path = crate::root::test_plugins::application_store_library();
        let module = crate::root::test_plugins::native_image(&library_path).name;
        let manifest = crate::root::test_plugins::native_manifest(
            "store",
            &library_path,
            crate::root::test_plugins::FIXTURE_PUBLISHER,
        );
        let library = std::fs::read(library_path).expect("the actual Store library reads");
        let directory = crate::root::test_plugins::scratch(&format!(
            "admin-unit-{}",
            busbar_kernel::door::op_id().counter(),
        ));
        let archive = crate::root::test_plugins::signed(
            &crate::dist_root_install::release_key(),
            manifest,
            &library,
        );
        std::fs::write(directory.join("store.tar.gz"), archive).expect("stage the actual Store");
        let settings = crate::root::test_plugins::application_store_settings(&directory);
        assert!(
            settings.is_object(),
            "the actual Store settings are an object"
        );
        // 1.6.0 always needs an admin credential: bind the linked operator before the read.
        crate::root::test_plugins::bind_operator();
        let deploy = busbar_kernel::config::deploy_from_deserializer(
            serde_json::json!({
                "providers": {},
                "auth": crate::root::test_plugins::operator_auth(), "identity-providers": the_operators_identity_providers(),
                "store": {"module": module, "settings": settings},
                "advanced": {},
            }),
            &crate::root::boot::axis_test_grammar(),
        )
        .expect("the real admin deployment parses");
        let config = busbar_kernel::config::resolve(&deploy, &Default::default())
            .expect("the real admin deployment resolves");
        let rules = std::sync::Arc::new(crate::root::door_steps::Rules::default())
            as std::sync::Arc<dyn busbar_kernel::appbuild::RootRules>;
        let (mut built, rotate, limits) = crate::root::real_store::build_app(
            crate::root::test_plugins::plaintext_listeners(config),
            crate::root::test_plugins::trusted_config(&directory),
            None,
            Default::default(),
            Default::default(),
            (None, None),
            None,
            &rules,
        )
        .await
        .expect("the product builds the actual admin application");
        if !crate::root::kernel::ROOT_RATE_CARD.keeps_store() {
            limits.stage_boot();
            crate::root::kernel::ROOT_RATE_CARD
                .keep_in_store(
                    built
                        .governance
                        .as_ref()
                        .expect("the application has its configured governance Store")
                        .core_store_handle()
                        .expect("the configured Store exposes its actual rate-history calls"),
                    busbar_kernel::door::op_id().counter(),
                )
                .expect("bind native price history");
            crate::root::kernel::ROOT_RATE_CARD
                .boot_in_store(None)
                .await
                .expect("the actual configured Store boots its initial rate history");
        }
        limits
            .keep()
            .await
            .expect("the real application limits commit");
        if let Some(rotate) = rotate {
            rotate.await;
        }
        // Serving settles the generation's issuer of core credentials before any admin request is
        // judged (474aa45375); unsettled, it fails closed and every credential would answer 503.
        crate::root::min3_boot::fixture::auth::settle_issuer(&built)
            .await
            .expect("the deployment's issuer settles as serving settles it");
        built.admin_chain = vec!["external".to_string()];
        std::sync::Arc::get_mut(&mut built.admin_modules)
            .expect("the newly built admin chain has one owner")
            .modules
            .insert(
                "external".to_string(),
                busbar_kernel::auth::AdminModule {
                    calls: std::sync::Arc::new(ProbeDoor(verified)),
                },
            );
        let snapshot = std::sync::Arc::new(built);
        let app = Arc::new(busbar_kernel::state::AppHandle::new(snapshot));
        let surface = Arc::new(SurfaceLog::default());
        let fixture = crate::root::durability::tests::NativeFixture::new(7).await;
        let book = crate::root::durability::node_book(
            fixture.journal.clone(),
            crate::root::durability::tests::BUDGET,
        )
        .await
        .unwrap();
        let router = mount_node(
            a_recording_surface(surface.clone()),
            64 * 1024,
            &app,
            fixture.core.clone(),
            &book,
            None,
            None,
            crate::root::adapters::BreakerPolicy::new(),
            Arc::new(busbar_core_admin::keys::KeyReplayCache::new()),
        )
        .expect("native admin bindings");
        let router = AdminSurface::recording(router);
        let (status, body, headers) = send(
            &router,
            "POST",
            "/api/v1/admin/keys",
            br#"{"name":"must-not-run"}"#.to_vec(),
            Some("presented"),
            None,
        )
        .await;
        assert_eq!(status, expected_status);
        let answer: serde_json::Value = serde_json::from_slice(&body).expect("admin envelope");
        assert_eq!(answer["error"]["code"], expected_code);
        let retry = headers
            .iter()
            .find(|(name, _)| name == "retry-after")
            .map(|(_, value)| value.as_str());
        assert_eq!(retry, expected_retry);
        assert!(
            surface.seen().is_empty(),
            "a refused request executes no mutation"
        );
    }
}

#[tokio::test]
async fn a_real_verb_still_answers_end_to_end_over_the_admin_listener() {
    let node = a_node().await;
    let (status, body, headers) =
        over_the_listener(&node, "GET", "/api/v1/admin/audit?limit=4", b"").await;

    assert_eq!(status, 200, "the walk reached the operation and came back");
    assert_eq!(
        body, THE_SURFACES_OWN_BYTES,
        "the answer is the surface's own bytes, not something the wrap composed"
    );
    assert!(
        headers
            .iter()
            .any(|(name, value)| name == "content-type" && value == "application/json"),
        "the surface's own headers travel back too: {headers:?}"
    );
    assert_eq!(
        node.surface.seen(),
        vec![(
            "GET".to_string(),
            "/api/v1/admin/audit?limit=4".to_string(),
            Vec::new()
        )],
        "the operation was reached exactly once, with the request the caller sent"
    );
}

async fn audit_rows_for(router: &AdminSurface, resource: &str) -> (u16, Vec<u8>) {
    let router = router.reader.as_deref().unwrap_or(router);
    let (status, body, _headers) = over(
        router,
        "GET",
        &format!("/api/v1/admin/audit?resource={resource}&limit=50"),
        Vec::new(),
    )
    .await;
    (status, body)
}

fn actions_and_outcomes(body: &[u8]) -> Vec<(String, String)> {
    let page: serde_json::Value = serde_json::from_slice(body).expect("the audit page is JSON");
    page["items"]
        .as_array()
        .expect("the page carries items")
        .iter()
        .map(|row| {
            (
                row["action"].as_str().unwrap_or_default().to_string(),
                row["outcome"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

async fn a_key_minted_over(router: &AdminSurface, name: &str) -> String {
    let (status, body, _headers) = over(
        router,
        "POST",
        "/api/v1/admin/keys",
        format!(r#"{{"name":"{name}"}}"#).into_bytes(),
    )
    .await;
    assert_eq!(status, 201, "the mint reached the operation");
    let minted: serde_json::Value = serde_json::from_slice(&body).expect("the mint answers JSON");
    let id = minted["id"].as_str().expect("the minted key has an id");
    format!("key:{id}")
}

#[tokio::test]
async fn a_mutating_verb_still_seals_exactly_one_entry_onto_the_audit_chain() {
    let (_bare, mounted) = the_real_surface_bare_and_mounted().await;
    let resource = a_key_minted_over(&mounted, "p2-rootcleanup-one-entry").await;

    let (status, body) = audit_rows_for(&mounted, &resource).await;
    assert_eq!(status, 200);
    assert_eq!(
        actions_and_outcomes(&body),
        vec![("key.create".to_string(), "applied".to_string())],
        "one mutation, one row, on the ring the operator reads"
    );
}

#[tokio::test]
async fn a_read_verb_still_seals_nothing_onto_the_audit_chain() {
    let (_bare, mounted) = the_real_surface_bare_and_mounted().await;
    let resource = a_key_minted_over(&mounted, "p2-rootcleanup-read-seals-nothing").await;
    let (_status, after_the_mutation) = audit_rows_for(&mounted, &resource).await;

    let (status, _body, _headers) = over(
        &mounted,
        "GET",
        &format!("/api/v1/admin/{}", resource.replacen("key:", "keys/", 1)),
        Vec::new(),
    )
    .await;
    assert_eq!(status, 200, "the read reached the operation");
    let (_status, after_the_read) = audit_rows_for(&mounted, &resource).await;

    assert_eq!(
        after_the_read, after_the_mutation,
        "a read is not a mutation and the ring does not record it"
    );
}

#[tokio::test]
async fn the_served_audit_body_is_byte_identical_with_and_without_the_root() {
    let (bare, mounted) = the_real_surface_bare_and_mounted().await;
    let resource = a_key_minted_over(&mounted, "p2-rootcleanup-byte-identity").await;
    let path = format!("/api/v1/admin/{}", resource.replacen("key:", "keys/", 1));

    let (status, _, _) = over(&mounted, "PATCH", &path, br#"{"enabled":false}"#.to_vec()).await;
    assert_eq!(status, 200, "the disable applied");
    let (status, _, _) = over(&mounted, "POST", &format!("{path}/revoke"), b"{}".to_vec()).await;
    assert!((200..300).contains(&status), "the revoke applied: {status}");
    let (status, _, _) = over(&mounted, "DELETE", &path, Vec::new()).await;
    assert!((200..300).contains(&status), "the delete applied: {status}");

    let (status, through_the_root) = audit_rows_for(&mounted, &resource).await;
    assert_eq!(status, 200);
    let (status, without_the_root) = audit_rows_for(&bare, &resource).await;
    assert_eq!(status, 200);

    assert_eq!(
        through_the_root, without_the_root,
        "the served audit body differs through the root"
    );
    assert_eq!(
        actions_and_outcomes(&through_the_root),
        vec![
            ("key.delete".to_string(), "applied".to_string()),
            ("key.revoke".to_string(), "applied".to_string()),
            ("key.patch".to_string(), "applied".to_string()),
            ("key.create".to_string(), "applied".to_string()),
        ],
        "one row per mutation, newest first, and no second copy"
    );
}

struct AnApplyingStore;

impl busbar_kernel::persistence::recovery_api::Store for AnApplyingStore {
    fn chain_break<'a>(
        &'a self,
        _admin: &'a busbar_contract::caps::Grant<busbar_contract::caps::AdminVerb>,
    ) -> busbar_kernel::persistence::recovery_api::StoreCall<'a> {
        Box::pin(async move { Ok(()) })
    }
}

async fn the_operators_rows_for(router: &AdminSurface, resource: &str) -> Vec<(String, String)> {
    let (status, body) = audit_rows_for(router, resource).await;
    assert_eq!(
        status,
        200,
        "the audit page answers: {}",
        String::from_utf8_lossy(&body)
    );
    let page: serde_json::Value = serde_json::from_slice(&body).expect("the audit page is JSON");
    page["items"]
        .as_array()
        .expect("the page carries items")
        .iter()
        .filter(|row| row["principal"] == busbar_kernel::config::operator_principal_id())
        .map(|row| {
            (
                row["action"].as_str().unwrap_or_default().to_string(),
                row["outcome"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

#[tokio::test]
async fn every_root_only_mutating_verb_seals_one_durable_row_and_a_read_seals_none() {
    crate::dist_root_install::install();
    busbar_core_admin::install();
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual Store library reads");
    let directory = crate::root::test_plugins::scratch(&format!(
        "admin-unit-{}",
        busbar_kernel::door::op_id().counter(),
    ));
    let archive = crate::root::test_plugins::signed(
        &crate::dist_root_install::release_key(),
        manifest,
        &library,
    );
    std::fs::write(directory.join("store.tar.gz"), archive).expect("stage the actual Store");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    // 1.6.0 always needs an admin credential: bind the linked operator before the read.
    crate::root::test_plugins::bind_operator();
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        serde_json::json!({
            "providers": {},
            "auth": crate::root::test_plugins::operator_auth(), "identity-providers": the_operators_identity_providers(),
            "store": {"module": module, "settings": settings},
            "advanced": {},
        }),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the real admin deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the real admin deployment resolves");
    let rules = std::sync::Arc::new(crate::root::door_steps::Rules::default())
        as std::sync::Arc<dyn busbar_kernel::appbuild::RootRules>;
    let config = crate::root::test_plugins::plaintext_listeners(config);
    let plugins = crate::root::test_plugins::trusted_config(&directory);
    let (opened, serving) = crate::root::min3_boot::fixture::open(&config, &plugins, rules)
        .await
        .expect("the admin fixture opens its native images")
        .admit_serving()
        .await;
    let (mut built, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(
            busbar_kernel::config::resolve(&deploy, &Default::default())
                .expect("the real admin deployment resolves"),
        ),
        plugins,
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &opened.rules,
        Some(opened.core),
        false,
    )
    .await
    .expect("the product builds the actual admin application");
    if !crate::root::kernel::ROOT_RATE_CARD.keeps_store() {
        limits.stage_boot();
        crate::root::kernel::ROOT_RATE_CARD
            .keep_in_store(
                built
                    .governance
                    .as_ref()
                    .expect("the application has its configured governance Store")
                    .core_store_handle()
                    .expect("the configured Store exposes its actual rate-history calls"),
                busbar_kernel::door::op_id().counter(),
            )
            .expect("bind native price history");
        crate::root::kernel::ROOT_RATE_CARD
            .boot_in_store(None)
            .await
            .expect("the actual configured Store boots its initial rate history");
    }
    limits
        .keep()
        .await
        .expect("the real application limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let book = Arc::new(
        crate::root::boot::book_over_kept_prices(&built, "test-store")
            .await
            .expect("the native application book opens"),
    );
    let auth = Arc::new(
        serving
            .install_admin(&config, &mut built, &[])
            .await
            .expect("the configured native admin chain installs"),
    );
    let app = std::sync::Arc::new(built);
    busbar_kernel::audit::auditlog::register_test_audit_stream(&app).await;
    let (_data, bare, _handle) =
        busbar_kernel::build_split_routers_with_limits(app, 1 << 20, 0, false);
    let mounted = mounted_native_over(bare, _handle.clone(), book, |units| {
        units.store = Some(Arc::new(AnApplyingStore))
    });

    let mounted = mounted.served(_handle, auth);

    let applied = [("/api/v1/admin/chain-break", "{}", "chain_break")];
    for (path, body, verb) in applied {
        let (status, _, _) = over(&mounted, "POST", path, body.as_bytes().to_vec()).await;
        assert_eq!(status, 204, "{verb} applied");
        assert_eq!(
            the_operators_rows_for(&mounted, path).await,
            vec![(verb.to_string(), "applied".to_string())],
            "{verb}: one applied row on the durable ring"
        );
    }

    let rejected = [(
        "/api/v1/admin/ledger/amend-rate-history",
        "amend_rate_history",
    )];
    for (path, verb) in rejected {
        let (status, _, _) = over(&mounted, "POST", path, b"{}".to_vec()).await;
        assert!(
            !(200..300).contains(&status),
            "{verb} did not apply: {status}"
        );
        assert_eq!(
            the_operators_rows_for(&mounted, path).await,
            vec![(verb.to_string(), "rejected".to_string())],
            "{verb}: one rejected row on the durable ring"
        );
    }

    for path in ["/api/v1/admin/ledger/totals"] {
        let (status, _, _) = over(&mounted, "GET", path, Vec::new()).await;
        assert_eq!(status, 200, "{path}: the read reached the operation");
        assert_eq!(
            the_operators_rows_for(&mounted, path).await,
            Vec::<(String, String)>::new(),
            "{path}: a read seals nothing"
        );
    }
}

#[tokio::test]
async fn a_booted_nodes_recovery_verbs_reach_its_configured_store_through_the_book() {
    // Test-only diagnostic: the store and the admin unit state why a recovery verb was refused on
    // their own log (`durability::recovery::refused`, the unit's 503 paths); show it on stderr.
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
    crate::dist_root_install::install();
    busbar_core_admin::install();

    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual Store library reads");
    let directory = crate::root::test_plugins::scratch(&format!(
        "admin-unit-{}",
        busbar_kernel::door::op_id().counter(),
    ));
    let archive = crate::root::test_plugins::signed(
        &crate::dist_root_install::release_key(),
        manifest,
        &library,
    );
    std::fs::write(directory.join("store.tar.gz"), archive).expect("stage the actual Store");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    // 1.6.0 always needs an admin credential: bind the linked operator before the read.
    crate::root::test_plugins::bind_operator();
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        serde_json::json!({
            "providers": {},
            "auth": crate::root::test_plugins::operator_auth(), "identity-providers": the_operators_identity_providers(),
            "store": {"module": module, "settings": settings},
            "advanced": {},
        }),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the real admin deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the real admin deployment resolves");
    let rules = std::sync::Arc::new(crate::root::door_steps::Rules::default())
        as std::sync::Arc<dyn busbar_kernel::appbuild::RootRules>;
    let config = crate::root::test_plugins::plaintext_listeners(config);
    let plugins = crate::root::test_plugins::trusted_config(&directory);
    let (opened, serving) = crate::root::min3_boot::fixture::open(&config, &plugins, rules)
        .await
        .expect("the admin fixture opens its native images")
        .admit_serving()
        .await;
    let (mut built, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(
            busbar_kernel::config::resolve(&deploy, &Default::default())
                .expect("the real admin deployment resolves"),
        ),
        plugins,
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &opened.rules,
        Some(opened.core),
        false,
    )
    .await
    .expect("the product builds the actual admin application");
    limits.stage_boot();

    // The boot book publishes the boot generation (`boot_identity::advance_generation`), so the
    // admin chain is installed after it, at the generation it serves, as `main` orders them.
    let book = crate::root::boot::book(&built, "test-store")
        .await
        .expect("the boot book opens");
    assert!(
        book.verb_store.is_some(),
        "a node with a configured store carries it on its book"
    );
    let auth = Arc::new(
        serving
            .install_admin(&config, &mut built, &[])
            .await
            .expect("the configured native admin chain installs"),
    );
    let booted = std::sync::Arc::new(built);

    limits
        .keep()
        .await
        .expect("the real application limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let app = booted;
    busbar_kernel::audit::auditlog::register_test_audit_stream(&app).await;
    let (_data, bare, _handle) =
        busbar_kernel::build_split_routers_with_limits(app, 1 << 20, 0, false);
    let live_handle = _handle.clone();
    let retained_book = Arc::new(book);
    let book = retained_book.clone();
    let mounted = mount(
        bare,
        crate::root::kernel::new_kernel(),
        1 << 20,
        std::sync::Arc::new(busbar_core_admin::keys::KeyReplayCache::new()),
        move |dispatch| {
            crate::root::kernel::ProductionUnits::admin_over_book(
                dispatch,
                live_admin_door(live_handle),
                &book,
            )
            .with_auth_bindings(crate::root::auth_bindings::AuthBindings::new(
                Arc::new(ADirectoryThatMintedIt),
            ))
        },
    );

    let mut mounted = AdminSurface::recording(mounted).served(_handle, auth);
    mounted._book = Some(retained_book);

    for (path, body, verb, answered) in [("/api/v1/admin/chain-break", "{}", "chain_break", 204)] {
        let (status, answer, _) = over(&mounted, "POST", path, body.as_bytes().to_vec()).await;
        assert_eq!(
            status,
            answered,
            "{verb} reached the configured store: applied, or refused where the store has no such \
             operation; the answer: {}",
            String::from_utf8_lossy(&answer)
        );
    }
}

const THE_REMOVED_VERBS: [(&str, &str); 11] = [
    ("POST", "/api/v1/admin/operator-key"),
    ("POST", "/api/v1/admin/escrow"),
    ("POST", "/api/v1/admin/dual-control"),
    ("POST", "/api/v1/admin/export-keyset"),
    ("POST", "/api/v1/admin/approve"),
    ("POST", "/api/v1/admin/overdraft-ceiling"),
    ("POST", "/api/v1/admin/dispute-max-age"),
    ("POST", "/api/v1/admin/disputes/resolve"),
    ("POST", "/api/v1/admin/slices/resolve"),
    // NO-STORE-BACKUP-RESTORE (owner, 24 Nov): the engine restores no store; the operator restores
    // it with the database's own tools and the engine only detects it (#331).
    ("POST", "/api/v1/admin/store-restore"),
    // A-33c (owner-locked row: adjust verbs removed from 1.6.0; 1.5.5 never had one): the admin
    // surface corrects no counts.
    ("POST", "/api/v1/admin/adjust"),
];

#[tokio::test]
async fn an_unbound_verb_is_not_served_it_answers_the_unmounted_404_and_seals_nothing() {
    crate::dist_root_install::install();
    busbar_core_admin::install();
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual Store library reads");
    let directory = crate::root::test_plugins::scratch(&format!(
        "admin-unit-{}",
        busbar_kernel::door::op_id().counter(),
    ));
    let archive = crate::root::test_plugins::signed(
        &crate::dist_root_install::release_key(),
        manifest,
        &library,
    );
    std::fs::write(directory.join("store.tar.gz"), archive).expect("stage the actual Store");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    // 1.6.0 always needs an admin credential: bind the linked operator before the read.
    crate::root::test_plugins::bind_operator();
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        serde_json::json!({
            "providers": {},
            "auth": crate::root::test_plugins::operator_auth(), "identity-providers": the_operators_identity_providers(),
            "store": {"module": module, "settings": settings},
            "advanced": {},
        }),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the real admin deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the real admin deployment resolves");
    let rules = std::sync::Arc::new(crate::root::door_steps::Rules::default())
        as std::sync::Arc<dyn busbar_kernel::appbuild::RootRules>;
    let config = crate::root::test_plugins::plaintext_listeners(config);
    let plugins = crate::root::test_plugins::trusted_config(&directory);
    let (opened, serving) = crate::root::min3_boot::fixture::open(&config, &plugins, rules)
        .await
        .expect("the admin fixture opens its native images")
        .admit_serving()
        .await;
    let (mut built, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(
            busbar_kernel::config::resolve(&deploy, &Default::default())
                .expect("the real admin deployment resolves"),
        ),
        plugins,
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &opened.rules,
        Some(opened.core),
        false,
    )
    .await
    .expect("the product builds the actual admin application");
    if !crate::root::kernel::ROOT_RATE_CARD.keeps_store() {
        limits.stage_boot();
        crate::root::kernel::ROOT_RATE_CARD
            .keep_in_store(
                built
                    .governance
                    .as_ref()
                    .expect("the application has its configured governance Store")
                    .core_store_handle()
                    .expect("the configured Store exposes its actual rate-history calls"),
                busbar_kernel::door::op_id().counter(),
            )
            .expect("bind native price history");
        crate::root::kernel::ROOT_RATE_CARD
            .boot_in_store(None)
            .await
            .expect("the actual configured Store boots its initial rate history");
    }
    limits
        .keep()
        .await
        .expect("the real application limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let book = Arc::new(
        crate::root::boot::book_over_kept_prices(&built, "test-store")
            .await
            .expect("the native application book opens"),
    );
    let auth = Arc::new(
        serving
            .install_admin(&config, &mut built, &[])
            .await
            .expect("the configured native admin chain installs"),
    );
    let app = std::sync::Arc::new(built);
    busbar_kernel::audit::auditlog::register_test_audit_stream(&app).await;
    let (_data, bare, _handle) =
        busbar_kernel::build_split_routers_with_limits(app, 1 << 20, 0, false);
    let mounted = mounted_native_over(bare, _handle.clone(), book, |_| {});
    let mounted = mounted.served(_handle, auth);
    let (unmounted_status, unmounted, _) = over(
        &mounted,
        "POST",
        "/api/v1/admin/no-such-operation",
        b"{}".to_vec(),
    )
    .await;
    assert_eq!(unmounted_status, 404, "the control is the unmounted path");
    // The answer carries its own `request_id` (docs/admin-api.md, "The error contract"), so the
    // control and every removed verb are compared as envelopes with it left out.
    let unmounted = the_envelope(&unmounted);
    assert_eq!(
        unmounted,
        enveloped(
            "BUSBAR-8101",
            "not_found",
            "unknown_resource",
            "resource not found",
            false
        ),
        "the control is the router's generic miss"
    );
    for (method, path) in THE_REMOVED_VERBS {
        let body = if method == "GET" {
            Vec::new()
        } else {
            b"{}".to_vec()
        };
        let (status, answer, _) = over(&mounted, method, path, body).await;
        assert_eq!(
            (status, the_envelope(&answer)),
            (unmounted_status, unmounted.clone()),
            "{method} {path}: a removed verb answers exactly what an unmounted path answers"
        );
        assert_eq!(
            the_operators_rows_for(&mounted, path).await,
            Vec::<(String, String)>::new(),
            "{method} {path}: an unserved verb seals no audit row"
        );
    }

    let table = busbar_core_admin::admin_codec::verbs::table();
    for (method, path) in THE_REMOVED_VERBS {
        assert!(
            !table
                .iter()
                .any(|row| row.method == method && row.template == path),
            "{method} {path}: a verb the owner removed from 1.6.0 still has a row in the table"
        );
    }
}

#[tokio::test]
async fn an_admin_verb_still_meters_to_nothing_and_posts_nothing() {
    let node = a_node().await;

    let (status, body, _headers) =
        over_the_listener(&node, "GET", "/api/v1/admin/audit", b"").await;
    assert_eq!(status, 200, "the unit completed, so it passed Meter");
    assert_eq!(
        body, THE_SURFACES_OWN_BYTES,
        "and the body is the operation's, not a refusal the meter step raised"
    );

    let (status, _body, _headers) = over_the_listener(
        &node,
        "POST",
        "/api/v1/admin/keys",
        br#"{"name":"a-key-this-cell-asked-for"}"#,
    )
    .await;
    assert_eq!(status, 200, "and so did the mutation");
}

#[tokio::test]
async fn a_path_the_table_does_not_declare_reaches_the_surface_without_the_loop() {
    let node = a_node().await;

    let (status, body, _headers) = over_the_listener(&node, "GET", "/healthz", b"").await;
    assert_eq!(status, 200);
    assert_eq!(body, THE_SURFACES_OWN_BYTES);
    assert_eq!(
        node.surface.seen().len(),
        1,
        "the surface answered it, once"
    );
}

const A_SERVED_PLANE: busbar_contract::plane::PlaneDeclaration =
    busbar_contract::plane::PlaneDeclaration {
        key: "example",
        fallback: false,
        config_section: "examples",
        scope_kinds: &["example"],
        subject_noun: "example",
        admin_noun: "example",
        audit_kind: "example",
        signing_domain: None,
        signing_kid_prefix: None,
        owned_config_sections: &["examples"],
        price_optional: &[],
        billable_classes: &[busbar_contract::plane::BillableClass {
            class: "calls",
            family: "count",
        }],
        class_parents: &[],
        fee_units: &[busbar_contract::plane::PER_REQUEST],
        metric_families: &[],
        record_kinds: &["note"],
        required_config_sections: &[],
        trust_keys: &[],
        served_op_classes: &[],
        record_attributes: &[],
        caller_credential_refusal: None,
        metric_labels: &[],
        member_paths: &[],
        member_set_paths: &[],
        words: busbar_contract::member_set::MemberSetWords::CORE,
        want_keys: &[],
    };

/// BUSBAR-7107: a plane that declares every record kind the kernel keeps its own records under (a
/// plane may declare one, for example `demotion`), so its writes pass the declared-kind check and
/// reach the kernel-kind refusal.
const A_PLANE_DECLARING_KERNEL_KINDS: busbar_contract::plane::PlaneDeclaration =
    busbar_contract::plane::PlaneDeclaration {
        key: "squatter",
        config_section: "squatters",
        scope_kinds: &["squatter"],
        subject_noun: "squatter",
        admin_noun: "squatter",
        audit_kind: "squatter",
        owned_config_sections: &["squatters"],
        record_kinds: busbar_kernel::store::plane_view::KERNEL_RECORD_KINDS,
        ..A_SERVED_PLANE
    };

async fn a_q71_node(
    door: crate::root::units_admin::AdminDoorFn,
) -> (
    AdminSurface,
    Arc<std::sync::Mutex<Vec<busbar_contract::records::PlaneRecord>>>,
) {
    a_q71_node_trusting(door, None).await
}

async fn a_q71_node_trusting(
    door: crate::root::units_admin::AdminDoorFn,
    trust: Option<Arc<busbar_kernel::host_services::KernelServices>>,
) -> (
    AdminSurface,
    Arc<std::sync::Mutex<Vec<busbar_contract::records::PlaneRecord>>>,
) {
    a_q71_node_replaying(door, trust, None).await
}

/// [`a_q71_node_trusting`] whose replay wrapper keeps its Idempotency-Key records in `replay`, a
/// store that outlives the node, so a second node over it is the first one restarted.
async fn a_q71_node_replaying(
    door: crate::root::units_admin::AdminDoorFn,
    trust: Option<Arc<busbar_kernel::host_services::KernelServices>>,
    replay: Option<crate::root::units_admin::bound::ReplayStore>,
) -> (
    AdminSurface,
    Arc<std::sync::Mutex<Vec<busbar_contract::records::PlaneRecord>>>,
) {
    crate::dist_root_install::install();
    busbar_core_admin::install();
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual Store library reads");
    let directory = crate::root::test_plugins::scratch(&format!(
        "admin-unit-{}",
        busbar_kernel::door::op_id().counter(),
    ));
    let archive = crate::root::test_plugins::signed(
        &crate::dist_root_install::release_key(),
        manifest,
        &library,
    );
    std::fs::write(directory.join("store.tar.gz"), archive).expect("stage the actual Store");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    // 1.6.0 always needs an admin credential: bind the linked operator before the read.
    crate::root::test_plugins::bind_operator();
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        serde_json::json!({
            "providers": {},
            "auth": crate::root::test_plugins::operator_auth(), "identity-providers": the_operators_identity_providers(),
            "store": {"module": module, "settings": settings},
            "advanced": {},
        }),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the real admin deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the real admin deployment resolves");
    let rules = std::sync::Arc::new(crate::root::door_steps::Rules::default())
        as std::sync::Arc<dyn busbar_kernel::appbuild::RootRules>;
    // The kernel's router below the mount judges what the mount hands it straight (the audit
    // page, an undeclared path) with its installed native admin chain, as the served node does
    // (`the_real_surface_bare_and_mounted`): 1.6 has no other admin verdict.
    let config = crate::root::test_plugins::plaintext_listeners(config);
    let plugins = crate::root::test_plugins::trusted_config(&directory);
    let (opened, serving) = crate::root::min3_boot::fixture::open(&config, &plugins, rules)
        .await
        .expect("the admin fixture opens its native images")
        .admit_serving()
        .await;
    let (mut built, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(
            busbar_kernel::config::resolve(&deploy, &Default::default())
                .expect("the real admin deployment resolves"),
        ),
        plugins,
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &opened.rules,
        Some(opened.core),
        false,
    )
    .await
    .expect("the product builds the actual admin application");
    if !crate::root::kernel::ROOT_RATE_CARD.keeps_store() {
        limits.stage_boot();
        crate::root::kernel::ROOT_RATE_CARD
            .keep_in_store(
                built
                    .governance
                    .as_ref()
                    .expect("the application has its configured governance Store")
                    .core_store_handle()
                    .expect("the configured Store exposes its actual rate-history calls"),
                busbar_kernel::door::op_id().counter(),
            )
            .expect("bind native price history");
        crate::root::kernel::ROOT_RATE_CARD
            .boot_in_store(None)
            .await
            .expect("the actual configured Store boots its initial rate history");
    }
    limits
        .keep()
        .await
        .expect("the real application limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let auth = Arc::new(
        serving
            .install_admin(&config, &mut built, &[])
            .await
            .expect("the configured native admin chain installs"),
    );
    let app = std::sync::Arc::new(built);
    busbar_kernel::audit::auditlog::register_test_audit_stream(&app).await;
    let (_data, bare, handle) =
        busbar_kernel::build_split_routers_with_limits(app, 1 << 20, 0, false);
    let kept = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = Arc::clone(&kept);
    let mut reader =
        AdminSurface::recording(bare.clone()).served(Arc::clone(&handle), Arc::clone(&auth));
    reader.bare = true;
    let mut mounted = mounted_over(bare, 1 << 20, door, move |units| {
        units.admin.planes = Arc::new(|key: &str| {
            [A_SERVED_PLANE, A_PLANE_DECLARING_KERNEL_KINDS]
                .into_iter()
                .find(|plane| plane.key == key)
        });
        units.admin.records = Some(Arc::new(
            move |_: &busbar_contract::plane::PlaneDeclaration,
                  record: &busbar_contract::records::PlaneRecord| {
                sink.lock().expect("the sink").push(record.clone());
                Box::pin(async { Ok(()) })
            },
        ));
        units.admin.trust = trust;
        units.admin.replay_store = replay;
    })
    .await
    .served(handle, auth);
    mounted.door_double = true;
    mounted.reader = Some(Box::new(reader));
    (mounted, kept)
}

/// Sight `hash` at `inst`'s counterparty `peer`, waiting for any durable trust effect it starts
/// (a drift quarantine settles later under bound custody, r3 §6).
async fn sight_settled(
    kernel: &busbar_kernel::host_services::KernelServices,
    caller: &busbar_contract::services::Caller,
    hash: &str,
) {
    use busbar_contract::services::Ran;
    let (sent, settled) = tokio::sync::oneshot::channel();
    if let Ran::Later = kernel.trust_sight(
        caller,
        "peer",
        hash,
        Box::new(move |stored| {
            let _ = sent.send(stored);
        }),
    ) {
        settled.await.expect("the sighting settles");
    }
}

/// The r5 §1.2 envelope of a refusal, without its per-request `request_id`, which must be present.
fn envelope_of(body: &serde_json::Value) -> serde_json::Value {
    let mut error = body["error"].clone();
    assert!(
        error["request_id"]
            .as_str()
            .is_some_and(|id| !id.is_empty()),
        "the envelope names its request: {body}"
    );
    error
        .as_object_mut()
        .expect("the error is an object")
        .remove("request_id");
    error
}

/// The whole documented 1.6 admin error envelope (docs/admin-api.md, "The error contract") of a
/// refusal body: its top-level diagnostic `code` and its `error`, the per-request `request_id`
/// (which must be present) left out.
fn the_envelope(body: &[u8]) -> serde_json::Value {
    let body: serde_json::Value = serde_json::from_slice(body).expect("the refusal is JSON");
    serde_json::json!({ "code": body["code"].clone(), "error": envelope_of(&body) })
}

/// The documented envelope of a refusal under diagnostic `banner`, as [`the_envelope`] reads it.
fn enveloped(
    banner: &str,
    code: &str,
    reason: &str,
    message: &str,
    retryable: bool,
) -> serde_json::Value {
    serde_json::json!({ "code": banner, "error": refusal(code, reason, message, retryable) })
}

fn refusal(code: &str, reason: &str, message: &str, retryable: bool) -> serde_json::Value {
    serde_json::json!({
        "code": code,
        "reason": reason,
        "message": message,
        "retryable": retryable,
        "details": {},
    })
}

#[tokio::test]
async fn the_trust_verbs_decide_over_the_kernels_trust_book() {
    crate::root::test_plugins::bind_operator();
    let _one = crate::root::PUBLISHING.lock().await;
    use busbar_contract::services::Caller;
    use busbar_kernel::host_services::InstanceFacts;
    use busbar_kernel::trust::book::{Distrust, TrustFacts};
    use busbar_kernel::trust::reverify::Policy;
    use busbar_kernel::trust::section::TrustEntry;

    let kernel = Arc::new(crate::root::units_admin::bound::bound_tests::bound_kernel().await);
    kernel
        .admit(
            &"inst".into(),
            InstanceFacts {
                trust: vec![(
                    "peer".to_string(),
                    TrustEntry {
                        pin: None,
                        policy: Policy {
                            ttl_ms: 0,
                            recovery_backoff_ms: 0,
                        },
                        approved: Default::default(),
                    },
                )],
                ..InstanceFacts::default()
            },
        )
        .await
        .expect("admitted");
    let (node, _) = a_q71_node_trusting(
        a_door_that_identifies_the_operator(),
        Some(Arc::clone(&kernel)),
    )
    .await;
    let op = Some(THE_OPERATORS_CREDENTIAL);

    let approvals_before = the_operators_rows_for(&node, "/api/v1/admin/trust/approve")
        .await
        .len();
    let reads_before = the_operators_rows_for(&node, "/api/v1/admin/trust").await;
    let caller = Caller::for_test(
        Arc::from("inst"),
        busbar_contract::kinds::codes::KindCode::Plane,
    );
    let served = || {
        kernel.trust_judge(
            "inst",
            &TrustFacts {
                counterparty: "peer",
                item: None,
                digest: None,
            },
        )
    };
    // r3 §4.1: every decision names the digest the operator reviewed (`null`: never sighted).
    let decide = |path: &'static str, key: &'static str, reviewed: &'static str| {
        let node = node.clone();
        async move {
            over_as_json(
                &node,
                "POST",
                path,
                &format!(r#"{{"key":"{key}","expected_digest":{reviewed}}}"#),
                op,
            )
            .await
        }
    };
    let approve = |key, reviewed| decide("/api/v1/admin/trust/approve", key, reviewed);
    let row = |state: &str, approved: &str, seen: &str| {
        serde_json::from_str::<serde_json::Value>(&format!(
            r#"{{"approved":{approved},"counterparty":"peer","instance":"inst","item":null,"key":"inst/peer","seen":{seen},"state":"{state}"}}"#
        ))
        .expect("the complete expected trust row is JSON")
    };

    assert_eq!(
        over_as_json(&node, "GET", "/api/v1/admin/trust", "", op).await,
        (
            200,
            serde_json::json!({"items": [row("new", "null", "null")], "next_cursor": null})
        )
    );
    let (status, body) = approve("inst/peer", "null").await;
    assert_eq!(status, 409);
    assert_eq!(
        envelope_of(&body),
        refusal(
            "conflict",
            "state_conflict",
            "trust key `inst/peer` was never sighted",
            false
        )
    );

    sight_settled(&kernel, &caller, "h1").await;
    assert_eq!(served(), Err(Distrust::NotApproved));

    let first = approve("inst/peer", r#""h1""#).await;
    assert_eq!(first, (200, row("approved", r#""h1""#, r#""h1""#)));
    assert_eq!(approve("inst/peer", r#""h1""#).await, first, "idempotent");
    assert_eq!(served(), Ok(()));

    sight_settled(&kernel, &caller, "h2").await;
    assert_eq!(served(), Err(Distrust::Quarantined));
    assert_eq!(
        over_as_json(&node, "GET", "/api/v1/admin/trust", "", op).await,
        (
            200,
            serde_json::json!({"items": [row("drifted", r#""h1""#, r#""h2""#)], "next_cursor": null})
        )
    );
    assert_eq!(
        approve("inst/peer", r#""h2""#).await,
        (200, row("approved", r#""h2""#, r#""h2""#))
    );
    assert_eq!(served(), Ok(()));

    assert_eq!(
        decide("/api/v1/admin/trust/revoke", "inst/peer", r#""h2""#).await,
        (200, row("new", r#""h2""#, r#""h2""#))
    );
    assert_eq!(served(), Err(Distrust::NotApproved));

    let (status, body) = approve("inst/stranger", r#""h2""#).await;
    assert_eq!(status, 404);
    assert_eq!(
        envelope_of(&body),
        refusal(
            "not_found",
            "unknown_resource",
            "trust key `inst/stranger` not found",
            false
        )
    );
    let (status, body) = over_as_json(&node, "POST", "/api/v1/admin/trust/revoke", "{}", op).await;
    assert_eq!(status, 400);
    assert_eq!(
        envelope_of(&body),
        refusal(
            "invalid_request",
            "malformed_body",
            "key is required",
            false
        )
    );

    let approvals = the_operators_rows_for(&node, "/api/v1/admin/trust/approve").await;
    assert_eq!(
        approvals.len() - approvals_before,
        5,
        "every approval call sealed one row: {approvals:?}"
    );

    assert!(approvals[..5]
        .iter()
        .all(|(verb, _)| verb == "trust_approve"));
    assert_eq!(
        the_operators_rows_for(&node, "/api/v1/admin/trust").await,
        reads_before,
        "the read seals nothing"
    );
}

#[tokio::test]
async fn a_rejected_approval_is_audited() {
    crate::root::test_plugins::bind_operator();
    let _one = crate::root::PUBLISHING.lock().await;
    use busbar_contract::services::Caller;
    use busbar_kernel::host_services::InstanceFacts;
    use busbar_kernel::trust::reverify::Policy;
    use busbar_kernel::trust::section::TrustEntry;

    let kernel = Arc::new(crate::root::units_admin::bound::bound_tests::bound_kernel().await);
    kernel
        .admit(
            &"inst".into(),
            InstanceFacts {
                trust: vec![(
                    "peer".to_string(),
                    TrustEntry {
                        pin: None,
                        policy: Policy {
                            ttl_ms: 0,
                            recovery_backoff_ms: 0,
                        },
                        approved: Default::default(),
                    },
                )],
                ..InstanceFacts::default()
            },
        )
        .await
        .expect("admitted");
    let (node, _) = a_q71_node_trusting(
        a_door_that_identifies_the_operator(),
        Some(Arc::clone(&kernel)),
    )
    .await;
    let op = Some(THE_OPERATORS_CREDENTIAL);
    let before = the_operators_rows_for(&node, "/api/v1/admin/trust/approve")
        .await
        .len();
    let approve = |body: &'static str| {
        let node = node.clone();
        async move { over_as(&node, "POST", "/api/v1/admin/trust/approve", body, op).await }
    };
    let caller = Caller::for_test(
        Arc::from("inst"),
        busbar_contract::kinds::codes::KindCode::Plane,
    );
    sight_settled(&kernel, &caller, "unverified").await;

    assert_eq!(approve("not json").await.0, 400, "malformed");
    assert_eq!(
        approve(r#"{"key":"inst/stranger","expected_digest":"unverified"}"#)
            .await
            .0,
        404,
        "unknown"
    );

    let (status, body) = approve(r#"{"key":"inst/peer","expected_digest":"unverified"}"#).await;
    assert_eq!(status, 409, "an unverified sighting is never approved");
    assert_eq!(
        envelope_of(&serde_json::from_str(&body).expect("the refusal is JSON")),
        refusal(
            "conflict",
            "state_conflict",
            "trust key `inst/peer` was last sighted unverified: its document failed \
             verification, so there is nothing to approve",
            false
        )
    );
    assert!(
        kernel.trust_rows().iter().all(|r| r.approved.is_none()),
        "nothing was pinned"
    );

    let rows = the_operators_rows_for(&node, "/api/v1/admin/trust/approve").await;
    assert_eq!(rows.len() - before, 3, "one row per refusal: {rows:?}");

    assert!(
        rows[..3]
            .iter()
            .all(|(verb, outcome)| verb == "trust_approve" && outcome == "rejected"),
        "every refused approval is audited as rejected: {rows:?}"
    );
}

#[tokio::test]
async fn a_new_verb_past_the_nodes_mutation_budget_is_refused() {
    crate::root::test_plugins::bind_operator();
    let (node, _) = a_q71_node(a_door_that_identifies_the_operator()).await;
    let op = Some(THE_OPERATORS_CREDENTIAL);
    let revoke = || {
        over_as(
            &node,
            "POST",
            "/api/v1/admin/trust/revoke",
            r#"{"key":"inst/stranger"}"#,
            op,
        )
    };
    let budget = busbar_kernel::ratelimit::MutationClass::Crud.limit();
    for i in 0..budget {
        let (status, body) = revoke().await;
        assert_ne!(status, 429, "call {i} is inside the budget: {body}");
    }
    let mut refused = None;
    for _ in 0..=budget {
        let answer = revoke().await;
        if answer.0 == 429 {
            refused = Some(answer);
            break;
        }
    }
    let (status, body) =
        refused.expect("a call past the node's budget was admitted: the limiter forgot the window");
    assert_eq!(status, 429);
    assert_eq!(
        the_envelope(body.as_bytes()),
        enveloped(
            "BUSBAR-8108",
            "rate_limited",
            "mutation_budget",
            "admin mutation rate limit exceeded; retry next minute",
            true,
        ),
        "the spent budget is refused in the documented envelope"
    );
}

async fn over_as(
    router: &AdminSurface,
    method: &str,
    path: &str,
    body: &str,
    credential: Option<&str>,
) -> (u16, String) {
    let (status, bytes, _) = send(router, method, path, body.into(), credential, None).await;
    (
        status,
        String::from_utf8(bytes).expect("the answer is text"),
    )
}

// These operation tests compare complete JSON values; the recording-surface tests above
// separately prove that the admin wrapper returns the surface's exact bytes.
async fn over_as_json(
    router: &AdminSurface,
    method: &str,
    path: &str,
    body: &str,
    credential: Option<&str>,
) -> (u16, serde_json::Value) {
    let (status, body) = over_as(router, method, path, body, credential).await;
    (
        status,
        serde_json::from_str(&body).expect("the administrative answer is JSON"),
    )
}

/// The Q71 verbs still served. `/plane-facts` was the fourth: ADMIN-API-1.6 MR5 deletes it (§0.2), its
/// body now being `runtime.plane.facts` on the plane instance's describe.
fn the_q71_verbs() -> [(&'static str, &'static str, String); 3] {
    [
        ("GET", "/api/v1/admin/verify", String::new()),
        (
            "POST",
            "/api/v1/admin/plane-record-write",
            r#"{"plane":"example","kind":"note","id":"n-1","body":{"text":"hello"}}"#.to_string(),
        ),
        (
            "POST",
            "/api/v1/admin/commit-upgrade",
            format!(r#"{{"version":"{}"}}"#, super::bound::RUNNING_RELEASE),
        ),
    ]
}

#[tokio::test]
async fn the_four_q71_verbs_are_served_and_refuse_by_name() {
    crate::root::test_plugins::bind_operator();
    let (node, kept) = a_q71_node(a_door_that_identifies_the_operator()).await;
    let op = Some(THE_OPERATORS_CREDENTIAL);

    let (status, body) = over_as(&node, "GET", "/api/v1/admin/verify", "", op).await;
    assert_eq!(status, 200, "verify is served: {body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).expect("verify answers JSON"),
        serde_json::json!({"book_verified": false, "checkpoints": 0, "discrepancies": 0,
            "findings": [], "identity_holds": true, "ok": true, "since": null})
    );

    // ADMIN-API-1.6 §0.2: `/plane-facts` is deleted in MR5; the facts are the plane instance's
    // `runtime.plane.facts`.
    let (status, body) = over_as(
        &node,
        "GET",
        "/api/v1/admin/plane-facts?plane=example",
        "",
        op,
    )
    .await;
    assert_eq!(status, 404, "plane_facts is gone: {body}");

    let (_, _, write) = the_q71_verbs()[1].clone();
    let (status, body) = over_as(
        &node,
        "POST",
        "/api/v1/admin/plane-record-write",
        &write,
        op,
    )
    .await;
    assert_eq!(status, 200, "plane_record_write is served: {body}");
    let written =
        serde_json::from_str::<serde_json::Value>(&body).expect("record write answers JSON");
    let at = written["written_at"].as_u64().expect("written_at");
    assert_eq!(
        written,
        serde_json::json!({
            "id": "n-1", "kind": "note", "parent": null, "plane": "example",
            "terminal": false, "written_at": at
        })
    );
    {
        let kept = kept.lock().expect("the sink");
        assert_eq!(kept.len(), 1, "exactly one record written");

        assert_eq!(
            (kept[0].kind.as_str(), kept[0].id.as_str(), kept[0].ts),
            ("\u{1}plane\u{1}example\u{1}note", "n-1", at)
        );
        assert_eq!(kept[0].body, br#"{"text":"hello"}"#.to_vec());
        assert_eq!(
            kept[0].disposition,
            busbar_contract::records::PlaneDisposition::Active
        );
    }
    assert_eq!(
        refused_as(
            over_as(
                &node,
                "POST",
                "/api/v1/admin/plane-record-write",
                r#"{"plane":"example","id":"n-1","body":{}}"#,
                op
            )
            .await
        ),
        refusal_of(400, "invalid_request", "kind is required")
    );
    assert_eq!(
        refused_as(
            over_as(
                &node,
                "POST",
                "/api/v1/admin/plane-record-write",
                r#"{"plane":"nope","kind":"note","id":"n-1","body":{}}"#,
                op
            )
            .await
        ),
        refusal_of(404, "not_found", "plane `nope` not found")
    );

    assert_eq!(
        refused_as(
            over_as(
                &node,
                "POST",
                "/api/v1/admin/plane-record-write",
                r#"{"plane":"example","kind":"task","id":"t-1","body":{}}"#,
                op
            )
            .await
        ),
        refusal_of(
            403,
            "forbidden",
            "plane `example` may not write record kind `task`"
        )
    );
    assert_eq!(
        kept.lock().expect("the sink").len(),
        1,
        "a refusal writes nothing"
    );

    let (_, _, commit) = the_q71_verbs()[2].clone();
    let (status, body) = over_as(&node, "POST", "/api/v1/admin/commit-upgrade", &commit, op).await;
    assert_eq!(status, 200, "commit_upgrade is served: {body}");
    let committed: serde_json::Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(committed["committed"], super::bound::RUNNING_RELEASE);
    assert_eq!(committed["hash"].as_str().map(str::len), Some(64));
    assert_eq!(
        refused_as(
            over_as(
                &node,
                "POST",
                "/api/v1/admin/commit-upgrade",
                r#"{"version":"0.0.1"}"#,
                op
            )
            .await
        ),
        refusal_of(
            409,
            "conflict",
            &format!(
                "this node runs `{}`; it cannot commit `0.0.1`",
                super::bound::RUNNING_RELEASE
            )
        )
    );
}

/// What a refusal answers, read off the admin error envelope: `(status, error.code,
/// error.message)`, the pair the 1.5.5 body `{"error":{code, message}}` carried. The 1.6 envelope
/// (ADMIN-API r5 §1.2; owner decision 2026-11-12) adds the `BUSBAR-81xx` catalog code beside
/// `error` and the request's id, reason, retryable and details inside it: the catalog code and the
/// request id are checked here, the rest is the envelope builder's.
fn refused_as((status, body): (u16, String)) -> (u16, String, String) {
    let envelope: serde_json::Value = serde_json::from_str(&body)
        .unwrap_or_else(|_| panic!("the refusal is the admin JSON envelope: {body}"));
    assert!(
        envelope["code"]
            .as_str()
            .is_some_and(|code| code.starts_with("BUSBAR-81")),
        "the refusal names its BUSBAR-81xx catalog code: {body}"
    );
    assert!(
        envelope["error"]["request_id"]
            .as_str()
            .is_some_and(|id| !id.is_empty()),
        "the refusal names its request: {body}"
    );
    let text = |field: &str| {
        envelope["error"][field]
            .as_str()
            .unwrap_or_else(|| panic!("the refusal carries error.{field}: {body}"))
            .to_string()
    };
    (status, text("code"), text("message"))
}

fn refusal_of(status: u16, code: &str, message: &str) -> (u16, String, String) {
    (status, code.to_string(), message.to_string())
}

#[tokio::test]
async fn the_four_q71_verbs_refuse_an_unauthorized_caller_by_text() {
    crate::root::test_plugins::bind_operator();
    let door = || {
        refusal_of(
            401,
            "unauthorized",
            "missing or invalid admin credential (Bearer)",
        )
    };
    let scope = |needed: &str| {
        refusal_of(
            403,
            "forbidden",
            &format!("insufficient scope: this endpoint requires `{needed}`"),
        )
    };

    let (node, kept) = a_q71_node(a_door_that_identifies_the_operator()).await;
    for (method, path, body) in the_q71_verbs() {
        assert_eq!(
            refused_as(over_as(&node, method, path, &body, None).await),
            door(),
            "{method} {path}: no credential is the door"
        );
    }

    let tenant = crate::root::units_admin::door_identifying(THE_OPERATORS_CREDENTIAL, "a-tenant");
    let (tenants_node, tenants_kept) = a_q71_node(tenant).await;
    for (method, path, body) in the_q71_verbs() {
        let needed = if method == "GET" { "read-only" } else { "full" };
        assert_eq!(
            refused_as(
                over_as(
                    &tenants_node,
                    method,
                    path,
                    &body,
                    Some(THE_OPERATORS_CREDENTIAL)
                )
                .await
            ),
            scope(needed),
            "{method} {path}: an identified caller with no grant is told the scope"
        );
    }

    let (plain, _) = a_q71_node(a_door_that_identifies_the_operator()).await;
    let (_, _, commit) = the_q71_verbs()[2].clone();
    let (status, body) = over_as(
        &plain,
        "POST",
        "/api/v1/admin/commit-upgrade",
        &commit,
        Some(THE_OPERATORS_CREDENTIAL),
    )
    .await;
    assert!(
        status != 403 || refused_as((status, body.clone())) != scope("full"),
        "commit_upgrade under a full grant was refused with no operator key configured: {body}"
    );

    for sink in [kept, tenants_kept] {
        assert!(
            sink.lock().expect("the sink").is_empty(),
            "no refusal wrote a record"
        );
    }
}

async fn over_with_key(router: &AdminSurface, path: &str, body: &str, key: &str) -> (u16, String) {
    let (status, bytes, _) = send(
        router,
        "POST",
        path,
        body.into(),
        Some(THE_OPERATORS_CREDENTIAL),
        Some(key),
    )
    .await;
    (
        status,
        String::from_utf8(bytes).expect("the answer is text"),
    )
}

#[tokio::test]
async fn the_q71_writes_replay_under_an_idempotency_key() {
    crate::root::test_plugins::bind_operator();
    let mismatch = || {
        enveloped(
            "BUSBAR-8107",
            "conflict",
            "idempotency_mismatch",
            "this Idempotency-Key was already used with a different request body",
            false,
        )
    };
    let (node, kept) = a_q71_node(a_door_that_identifies_the_operator()).await;

    let (_, _, write) = the_q71_verbs()[1].clone();
    let path = "/api/v1/admin/plane-record-write";
    let first = over_with_key(&node, path, &write, "k-write").await;
    assert_eq!(first.0, 200, "the first call writes: {}", first.1);
    assert_eq!(
        over_with_key(&node, path, &write, "k-write").await,
        first,
        "the retry answers the first answer, byte for byte"
    );
    assert_eq!(
        kept.lock().expect("the sink").len(),
        1,
        "and writes nothing again"
    );
    let other = r#"{"plane":"example","kind":"note","id":"n-2","body":{}}"#;
    let (status, body) = over_with_key(&node, path, other, "k-write").await;
    assert_eq!(
        (status, the_envelope(body.as_bytes())),
        (409, mismatch()),
        "the same key with a different body is refused by name"
    );
    assert_eq!(
        kept.lock().expect("the sink").len(),
        1,
        "and writes nothing"
    );
    assert_eq!(over_with_key(&node, path, other, "k-other").await.0, 200);
    assert_eq!(
        kept.lock().expect("the sink").len(),
        2,
        "a different key runs"
    );

    let (_, _, commit) = the_q71_verbs()[2].clone();
    let path = "/api/v1/admin/commit-upgrade";
    let first = over_with_key(&node, path, &commit, "k-commit").await;
    assert_eq!(first.0, 200, "the first commit seals: {}", first.1);
    assert_eq!(
        over_with_key(&node, path, &commit, "k-commit").await,
        first,
        "the retry answers the first commit's seq and hash, sealing nothing again"
    );
    let (status, body) = over_with_key(&node, path, r#"{"version":"0.0.1"}"#, "k-commit").await;
    assert_eq!((status, the_envelope(body.as_bytes())), (409, mismatch()));
}

/// BUSBAR-7107, end to end through the admin chain (docs/errors/1.6/BUSBAR-7107.md): a
/// `POST /api/v1/admin/plane-record-write` naming a record kind the kernel keeps its own records
/// under, by a plane that declares it, is answered `403 forbidden` naming the kind, writes nothing,
/// and is sealed on the administrative audit ring as ONE `rejected` `plane_record_write` row under
/// the operator, carrying the request's Idempotency-Key. The same node writes the plane's own kind.
#[tokio::test]
async fn a_kernel_kind_record_write_writes_nothing_and_seals_one_rejected_audit_row() {
    crate::root::test_plugins::bind_operator();
    let (node, kept) = a_q71_node(a_door_that_identifies_the_operator()).await;
    let path = "/api/v1/admin/plane-record-write";
    let run = busbar_kernel::door::op_id().counter();
    let sealed = |key: &str| -> Vec<busbar_kernel::audit_ring::AuditEntry> {
        busbar_kernel::audit::auditlog::AUDIT_LOG
            .list_filtered(0, busbar_kernel::audit_ring::MAX_AUDIT_ENTRIES, None, None)
            .into_iter()
            .filter(|row| row.idempotency_key.as_deref() == Some(key))
            .collect()
    };

    for kind in busbar_kernel::store::plane_view::KERNEL_RECORD_KINDS {
        let key = format!("k7107-{run}-{kind}");
        let body = format!(r#"{{"plane":"squatter","kind":"{kind}","id":"x-1","body":{{}}}}"#);
        assert_eq!(
            refused_as(over_with_key(&node, path, &body, &key).await),
            refusal_of(
                403,
                "forbidden",
                &format!(
                    "record kind `{kind}` is kept by the kernel: plane `squatter` may not write it"
                )
            ),
            "{kind}: refused 403 forbidden, naming the kind"
        );
        assert!(
            kept.lock().expect("the sink").is_empty(),
            "{kind}: the refusal writes nothing"
        );
        let rows = sealed(&key);
        assert_eq!(rows.len(), 1, "{kind}: one sealed row: {rows:?}");
        let row = &rows[0];
        assert_eq!(row.action, "plane_record_write", "{row:?}");
        assert_eq!(
            row.outcome,
            busbar_kernel::audit_ring::OUTCOME_REJECTED,
            "{row:?}"
        );
        assert_eq!(
            row.principal,
            busbar_kernel::config::operator_principal_id(),
            "{row:?}"
        );
    }

    // The control: the plane's own kind on the same node is written and sealed `applied`.
    let key = format!("k7107-{run}-own");
    let (_, _, write) = the_q71_verbs()[1].clone();
    let (status, body) = over_with_key(&node, path, &write, &key).await;
    assert_eq!(status, 200, "an own-kind write is accepted: {body}");
    assert_eq!(kept.lock().expect("the sink").len(), 1, "and written once");
    let rows = sealed(&key);
    assert_eq!(rows.len(), 1, "one sealed row: {rows:?}");
    assert_eq!(
        rows[0].outcome,
        busbar_kernel::audit_ring::OUTCOME_APPLIED,
        "{rows:?}"
    );
}

/// The credentials the trust end-to-end tests present: the operator (full), a read-only reader, and
/// a console whose non-empty verb list names only `trust_revoke`.
const A_READERS_CREDENTIAL: &str = "reader-token";
const A_REVOKERS_CREDENTIAL: &str = "revoker-token";

fn a_door_with_trust_grants() -> crate::root::units_admin::AdminDoorFn {
    use busbar_contract::auth::Principal;
    use busbar_contract::authz::{Grants, Scope};
    use busbar_kernel::auth::{AdminDoor, VerbAllowList};
    crate::root::units_admin::door_of(|credential| match credential {
        Some(THE_OPERATORS_CREDENTIAL) => AdminDoor::Identified(
            Principal::from_id(busbar_kernel::config::operator_principal_id()),
            Grants::of(Scope::Full),
        ),
        Some(A_READERS_CREDENTIAL) => {
            AdminDoor::Identified(Principal::from_id("reader"), Grants::of(Scope::ReadOnly))
        }
        Some(A_REVOKERS_CREDENTIAL) => AdminDoor::Listed(
            Principal::from_id("revoker"),
            Grants::of(Scope::Full),
            VerbAllowList {
                rungs: Grants::default(),
                named: std::collections::BTreeSet::from(["trust_revoke".to_string()]),
            },
        ),
        _ => AdminDoor::Denied,
    })
}

/// A bound-custody kernel admitting `inst/peer`, sighted at `h1`.
async fn a_sighted_trust_kernel() -> Arc<busbar_kernel::host_services::KernelServices> {
    use busbar_kernel::host_services::InstanceFacts;
    use busbar_kernel::trust::reverify::Policy;
    use busbar_kernel::trust::section::TrustEntry;
    let kernel = Arc::new(crate::root::units_admin::bound::bound_tests::bound_kernel().await);
    kernel
        .admit(
            &"inst".into(),
            InstanceFacts {
                trust: vec![(
                    "peer".to_string(),
                    TrustEntry {
                        pin: None,
                        policy: Policy {
                            ttl_ms: 0,
                            recovery_backoff_ms: 0,
                        },
                        approved: Default::default(),
                    },
                )],
                ..InstanceFacts::default()
            },
        )
        .await
        .expect("admitted");
    let caller = busbar_contract::services::Caller::for_test(
        Arc::from("inst"),
        busbar_contract::kinds::codes::KindCode::Plane,
    );
    sight_settled(&kernel, &caller, "h1").await;
    kernel
}

fn json_of(bytes: &[u8]) -> busbar_contract::json::Value {
    busbar_contract::json::parse_value(bytes).expect("the administrative answer is JSON")
}

/// The audit rows of `resource` written for `principal`, read by the operator.
async fn rows_of(router: &AdminSurface, resource: &str, principal: &str) -> Vec<(String, String)> {
    use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _};
    let (status, body) = audit_rows_for(router, resource).await;
    assert_eq!(
        status,
        200,
        "the audit page answers: {}",
        String::from_utf8_lossy(&body)
    );
    json_of(&body)["items"]
        .as_array()
        .expect("the page carries items")
        .iter()
        .filter(|row| row["principal"].as_str() == Some(principal))
        .map(|row| {
            (
                row["action"].as_str().unwrap_or_default().to_string(),
                row["outcome"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

/// G4 (TRUST-ADMIN-PRODUCER-DESIGN r3 §5.1): a read-only grant, and a full grant whose non-empty
/// verb list lacks `trust_approve`, are refused 403 before any trust code runs; nothing changes;
/// each refusal is one generic `rejected` row naming its principal. The verb-listed console still
/// reaches revoke.
#[tokio::test]
async fn unauthorized_trust_mutation_changes_nothing_and_is_audited() {
    let _one = crate::root::PUBLISHING.lock().await;
    let kernel = a_sighted_trust_kernel().await;
    let (node, _) =
        a_q71_node_trusting(a_door_with_trust_grants(), Some(Arc::clone(&kernel))).await;
    let before = kernel.trust_rows();
    let body = br#"{"key":"inst/peer","expected_digest":"h1"}"#.to_vec();
    for (credential, principal) in [
        (A_READERS_CREDENTIAL, "reader"),
        (A_REVOKERS_CREDENTIAL, "revoker"),
    ] {
        let (status, _, _) = send(
            &node,
            "POST",
            "/api/v1/admin/trust/approve",
            body.clone(),
            Some(credential),
            None,
        )
        .await;
        assert_eq!(status, 403, "{principal} may not approve");
        assert_eq!(kernel.trust_rows(), before, "{principal}: nothing changes");
        assert_eq!(
            rows_of(&node, "/api/v1/admin/trust/approve", principal).await,
            vec![("trust_approve".to_string(), "rejected".to_string())],
            "{principal}: one generic rejected row"
        );
    }
    let (status, _, _) = send(
        &node,
        "POST",
        "/api/v1/admin/trust/revoke",
        body,
        Some(A_REVOKERS_CREDENTIAL),
        None,
    )
    .await;
    assert_ne!(
        status, 403,
        "the console that names trust_revoke reaches revoke"
    );
}

/// G5 (r3 §4.6): a decision under an Idempotency-Key, replayed through a restarted node (a cold
/// replay cache over the same durable replay records), answers the original body marked as
/// replayed and decides nothing again; the same key with other bytes is a mismatch.
#[tokio::test]
async fn trust_replay_across_restart() {
    use busbar_contract::json::JsonValueTrait as _;
    let _one = crate::root::PUBLISHING.lock().await;
    let kernel = a_sighted_trust_kernel().await;
    let replay =
        crate::root::units_admin::bound::live_replay_store(crate::root::real_store::core().await)
            .expect("the durable replay records open");
    let body = br#"{"key":"inst/peer","expected_digest":"h1"}"#.to_vec();
    let first = {
        let (node, _) = a_q71_node_replaying(
            a_door_with_trust_grants(),
            Some(Arc::clone(&kernel)),
            Some(Arc::clone(&replay)),
        )
        .await;
        send(
            &node,
            "POST",
            "/api/v1/admin/trust/approve",
            body.clone(),
            Some(THE_OPERATORS_CREDENTIAL),
            Some("review-g5"),
        )
        .await
    };
    assert_eq!(first.0, 200, "{}", String::from_utf8_lossy(&first.1));
    let kept = || async {
        busbar_kernel::trust::TrustReadout::over(Arc::clone(&kernel))
            .kept_rulings()
            .await
            .expect("custody is bound")
            .rulings
    };
    let decided = kept().await;
    assert_eq!(decided.len(), 1);

    let (restarted, _) = a_q71_node_replaying(
        a_door_with_trust_grants(),
        Some(Arc::clone(&kernel)),
        Some(Arc::clone(&replay)),
    )
    .await;
    let (status, replayed, headers) = send(
        &restarted,
        "POST",
        "/api/v1/admin/trust/approve",
        body,
        Some(THE_OPERATORS_CREDENTIAL),
        Some("review-g5"),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(replayed, first.1, "the original body");
    assert!(
        headers
            .iter()
            .any(|(name, value)| name == "idempotent-replayed" && value == "true"),
        "marked as replayed: {headers:?}"
    );
    assert_eq!(kept().await, decided, "nothing was decided again");

    let (status, mismatch, _) = send(
        &restarted,
        "POST",
        "/api/v1/admin/trust/approve",
        br#"{"key":"inst/peer","expected_digest":null}"#.to_vec(),
        Some(THE_OPERATORS_CREDENTIAL),
        Some("review-g5"),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(
        json_of(&mismatch)["error"]["reason"].as_str(),
        Some("idempotency_mismatch")
    );
}

/// The kernel's admin middleware answers a principal whose mutation budget is spent `429
/// rate_limited` (admin-api.md, "Mutation rate limits"; failed attempts count). On a native request
/// that answer is the request's own refusal, recorded as its admin unit like the middleware's 401,
/// 403, 400 and 413, so the operator is told; an answer with no recorded refusal has no output
/// authority and the listener cuts the connection with nothing written.
#[test]
fn a_spent_mutation_budget_is_a_refusal_the_admin_unit_records() {
    assert_eq!(
        denial_outcome(axum::http::StatusCode::TOO_MANY_REQUESTS, false),
        Some(Outcome::Refused(
            busbar_contract::caps::StepName::Admit,
            ReasonCode::RateLimited
        ))
    );
}

/// PLUGIN-FAULT-POLICY v3 N10 through the HTTP verb, as designer 2A B3 amends it: `POST
/// /api/v1/admin/plugins/{kind}/{name}/reopen` on a booted node reopens an OPEN instance (204, the next call is
/// served), and refuses a STOPPED one (409: an integrity stop is never cleared in place), an instance that is
/// not open (409), and a kind word or name nothing answers to (404). Every attempt is audited once as
/// `plugin.reopen`, applied or rejected, under the operator's principal.
#[tokio::test]
async fn an_open_instance_reopens_by_verb_and_a_stopped_one_is_refused() {
    use busbar_plugin_sdk::types::KindCode;
    let (_bare, mounted) = the_real_surface_bare_and_mounted().await;
    let open = busbar_plugin_loader::instance::faulted_instance_for_test(
        KindCode::Hook,
        "n10-http-open",
        false,
    )
    .expect("the booted node has its plugin slot table");
    let stopped = busbar_plugin_loader::instance::faulted_instance_for_test(
        KindCode::Hook,
        "n10-http-stopped",
        true,
    )
    .expect("the booted node has its plugin slot table");
    assert!(!open.is_live() && !stopped.is_live());

    let reopen = |kind: &str, name: &str| format!("/api/v1/admin/plugins/{kind}/{name}/reopen");
    let (status, body, _) = over(
        &mounted,
        "POST",
        &reopen("hook", "n10-http-open"),
        Vec::new(),
    )
    .await;
    assert_eq!(
        status,
        204,
        "an open instance reopens: {}",
        String::from_utf8_lossy(&body)
    );
    assert!(open.is_live(), "the reopened instance serves the next call");

    for (path, answered, why) in [
        (
            reopen("hook", "n10-http-open"),
            409,
            "an instance that is not open",
        ),
        (
            reopen("hook", "n10-http-stopped"),
            409,
            "a stopped instance is never reopened in place",
        ),
        (
            reopen("hook", "n10-http-nobody"),
            404,
            "no instance of that name",
        ),
        (
            reopen("nonsense", "n10-http-open"),
            404,
            "no kind answers to that word",
        ),
    ] {
        let (status, body, _) = over(&mounted, "POST", &path, Vec::new()).await;
        assert_eq!(
            status,
            answered,
            "{why}: {}",
            String::from_utf8_lossy(&body)
        );
        let text = String::from_utf8_lossy(&body);
        assert!(
            !text.contains("n10-http") && !text.contains("nonsense"),
            "{why}: the refusal echoes nothing the caller sent: {text}"
        );
    }
    assert!(!stopped.is_live(), "the refused reopen changed nothing");

    let rows = the_operators_rows_for(
        &mounted,
        "/api/v1/admin/plugins/%7Bkind%7D/%7Bname%7D/reopen",
    )
    .await;
    assert!(
        rows.iter().all(|(action, _)| action == "plugin.reopen"),
        "every attempt is a plugin.reopen row: {rows:?}"
    );
    let count = |outcome: &str| rows.iter().filter(|(_, o)| o == outcome).count();
    assert_eq!(
        (count("applied"), count("rejected")),
        (1, 4),
        "one applied reopen and four refused ones, each audited once: {rows:?}"
    );
}

/// PT2 CHAIN-REOPEN-IDEMPOTENCY (2A-sec ruling 25 Nov 02:30): the reopen is replayed by the root's
/// one replay wrapper, as the trust decisions are. A retry under the same `Idempotency-Key` and the
/// same request is answered the first 204, marked replayed, and never runs the reopen again (run
/// again it would answer 409: the instance is no longer open). The key binds the instance the path
/// names and the body: another instance or other bytes under that key are refused
/// `idempotency_mismatch`, and the other instance is not reopened.
#[tokio::test]
async fn a_replayed_reopen_key_reopens_once_and_answers_the_first_answer() {
    use busbar_plugin_sdk::types::KindCode;
    let (_bare, mounted) = the_real_surface_bare_and_mounted().await;
    let open = busbar_plugin_loader::instance::faulted_instance_for_test(
        KindCode::Hook,
        "pt2-replay-open",
        false,
    )
    .expect("the booted node has its plugin slot table");
    let other = busbar_plugin_loader::instance::faulted_instance_for_test(
        KindCode::Hook,
        "pt2-replay-other",
        false,
    )
    .expect("the booted node has its plugin slot table");
    assert!(!open.is_live() && !other.is_live());

    let reopen = |name: &str| format!("/api/v1/admin/plugins/hook/{name}/reopen");
    let ask = async |path: &str, body: &[u8]| {
        send(
            &mounted,
            "POST",
            path,
            body.to_vec(),
            Some(THE_OPERATORS_CREDENTIAL),
            Some("reopen-once"),
        )
        .await
    };

    let (status, first, _) = ask(&reopen("pt2-replay-open"), b"").await;
    assert_eq!(
        status,
        204,
        "an open instance reopens: {}",
        String::from_utf8_lossy(&first)
    );
    assert!(open.is_live(), "the reopened instance serves the next call");

    let (status, again, headers) = ask(&reopen("pt2-replay-open"), b"").await;
    assert_eq!(
        status,
        204,
        "a retry is answered the first answer, not run again: {}",
        String::from_utf8_lossy(&again)
    );
    assert_eq!(again, first, "a retry: the first body's bytes");
    assert!(
        headers
            .iter()
            .any(|(name, value)| name == "idempotent-replayed" && value == "true"),
        "marked as replayed: {headers:?}"
    );

    for (path, body, why) in [
        (
            reopen("pt2-replay-other"),
            &b""[..],
            "another instance under a used key",
        ),
        (
            reopen("pt2-replay-open"),
            &br#"{"another":"body"}"#[..],
            "other bytes under a used key",
        ),
    ] {
        let (status, refused, _) = ask(&path, body).await;
        assert_eq!(status, 409, "{why}: {}", String::from_utf8_lossy(&refused));
        assert_eq!(
            json_of(&refused)["error"]["reason"].as_str(),
            Some("idempotency_mismatch"),
            "{why}: {}",
            String::from_utf8_lossy(&refused)
        );
    }
    assert!(
        !other.is_live(),
        "a refused replay reopened no other instance"
    );
}
