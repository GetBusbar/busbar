// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ONE GUARD AT A NATIVE EGRESS (PROOF-070, cut-root SECURITY-OWED `dest_judge_asks_the_deployments_one_guard`).
//!
//! Two properties, each against the real parts the root assembles at boot:
//!
//! 1. Metadata and internal destinations are refused by the deployment's one guard at a native egress, operator
//!    additions included. The connector is the one the root builds (`Connector::serving` over
//!    `process::judge(GuardJudge)`), handed the default distribution's own linked http image as its HTTP carrier;
//!    a loopback canary counts every connection that reaches it. Cloud metadata (by address, by its well-known
//!    names, and an operator's `security.blocked_metadata_hosts` additions) is refused in every egress class; an
//!    internal address (literal, loopback name, or a name that resolves to one) is refused in every class the
//!    private-address refusal holds; an operator addition published at a config commit refuses the very next
//!    native dial. A refusal of a metadata name is decided before any resolution.
//!
//! 2. Every outbound need of a linked auth image is refused without route authority. The default distribution's
//!    linked `busbar-auth-oauth` image is admitted and opened through the real registry and the real Need handlers
//!    (`HostNeeds` over the production network owner, `ServingConnector`); every token endpoint its check declares
//!    is a FETCH in the provider class (never operator infrastructure, the only class a registration's private reach
//!    rides), and every mint whose endpoint is a metadata or internal destination is refused by the guard: no
//!    connection reaches the canary, and the generation's observations record the guard's verdict in the provider
//!    class.

#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_contract::conn::codes::{
    DIRECTION_OUTBOUND, EGRESS_DEFAULT, EGRESS_LOOPBACK_ALLOWED, EGRESS_OPEN_WEB,
    EGRESS_OPERATOR_INFRASTRUCTURE, EGRESS_PROVIDER, KEEP_NAMED,
};
use busbar_contract::conn::{
    ConnError, Conns, DeclaredConns, InstanceId, NeedId, OpenDesc, PieceKind, PollConns,
};
use busbar_contract::plugin_settings::sugar_words::REWRITE_SUGAR;
use busbar_contract::rendering::{ReadBlob, ReadNeed};
use busbar_contract::secret_ref::{SecretRef, Sugars};
use busbar_contract::secure::SecureVec;
use busbar_contract::services::codes::{DEST_INTERNAL, DEST_METADATA};
use busbar_contract::storage::{StorageAccount, StorageDenied, StorageSource};
use busbar_core_connector::guard::{Guard, Resolve, Resolved};
use busbar_core_connector::native_dial::NativeCarrier;
use busbar_core_connector::need::network::{NetworkInputs, ServingConnector};
use busbar_core_connector::need::observations::{Observations, Outcome};
use busbar_core_connector::need::{HostNeeds, NeedLimits};
use busbar_core_connector::process::GuardJudge;
use busbar_core_connector::tls::store::TrustStore;
use busbar_core_connector::Connector;
use busbar_kernel::config::tls::{OutboundTlsCfg, ProxyResolution};
use busbar_kernel::config::Destinations;
use busbar_kernel::custody::{CustodyDenied, HeldView, Leased, RoundValues, SecretCustody};
use busbar_kernel::host_services::DestJudge;
use busbar_kernel::plugin_config::{Binder, ConfigBinder};
use busbar_kernel::plugin_records::{
    ChainRead, CommitOp, CommitOutcome, PluginRecords, RecordsDenied, Scope,
};
use busbar_plugin_loader::instance::{
    Ceilings, ImagesBuilder, InstanceSpec, OpenPurpose, Registry,
};
use busbar_plugin_sdk::host_side::caller::{BoxFut, CallStack, Caller, InstanceLimits};
use busbar_plugin_sdk::host_side::needs::{DirNeed, NeedErr, NeedOut};
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::Harness;
use busbar_ports::auth::{AuthPort, UpstreamIn};
use busbar_ports::binder::RefSource;
use busbar_ports::plane::core_carrier::HTTP as CARRIER_HTTP;
use busbar_ports::CallCx;

// ---------------------------------------------------------------------------------------------------------------
// Shared parts
// ---------------------------------------------------------------------------------------------------------------

/// A loopback far end that counts every connection that reaches it and answers each request 200.
struct Canary {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
}

impl Canary {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the canary");
        let addr = listener.local_addr().expect("its address");
        let accepted = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&accepted);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                counted.fetch_add(1, Ordering::SeqCst);
                std::thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
                    if read_request(&mut stream) {
                        let body = br#"{"ok":1}"#;
                        let _ = write!(
                            stream,
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\ncontent-length: {}\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(body);
                        let _ = stream.flush();
                    }
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                });
            }
        });
        Self { addr, accepted }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn reached(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

/// One request off `stream`: its head and its content-length body. False when the peer went away first.
fn read_request(stream: &mut TcpStream) -> bool {
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 4096];
    let head_end = loop {
        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return false,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
    let len = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while buf.len() < head_end + len {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return false,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    true
}

/// The names this deployment's resolver knows, answered off the caller's thread, every name it is asked kept.
/// `rebound.test` stands for a public-looking name whose answer is loopback; `inside.test` one whose answer is a
/// private address; `imds-proxy.test` an operator's metadata proxy, which answers loopback so that only the
/// operator's addition can refuse it. Anything else does not resolve.
#[derive(Clone, Default)]
struct Names {
    asked: Arc<Mutex<Vec<String>>>,
}

impl Names {
    fn asked(&self) -> Vec<String> {
        self.asked.lock().expect("asked names").clone()
    }
}

impl Resolve for Names {
    fn resolve(&self, host: &str, done: Resolved) {
        self.asked
            .lock()
            .expect("asked names")
            .push(host.to_owned());
        let answer: Option<std::net::IpAddr> = match host {
            "rebound.test" | "imds-proxy.test" => Some([127, 0, 0, 1].into()),
            "inside.test" => Some([10, 0, 0, 5].into()),
            _ => None,
        };
        std::thread::spawn(move || {
            done(
                answer
                    .map(|ip| vec![ip])
                    .ok_or_else(|| "NXDOMAIN".to_owned()),
            );
        });
    }
}

/// The operator's additions (`security.blocked_metadata_hosts`): a metadata proxy by name and one by address.
fn operator_additions() -> Vec<String> {
    vec!["imds-proxy.test".to_owned(), "10.9.9.9".to_owned()]
}

/// The deployment the owner's default states: private addresses refused, the operator's additions in force.
fn owner_default() -> Destinations {
    Destinations {
        block_private_addresses: true,
        blocked: operator_additions(),
        ..Destinations::default()
    }
}

/// A runtime of two workers, its reactor the process's, as the root installs it.
fn runtime() -> tokio::runtime::Runtime {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime");
    busbar_core_connector::io::install_process_reactor(runtime.handle().clone());
    runtime
}

// ---------------------------------------------------------------------------------------------------------------
// 1. The native egress: the connector the root builds, carrying http through the linked image
// ---------------------------------------------------------------------------------------------------------------

const OWNER: InstanceId = InstanceId(70);

/// The classes a native need may declare without a configured target, one need each.
const DECLARED: [(NeedId, u32); 4] = [
    (NeedId(1), EGRESS_DEFAULT),
    (NeedId(2), EGRESS_PROVIDER),
    (NeedId(3), EGRESS_OPEN_WEB),
    (NeedId(4), EGRESS_LOOPBACK_ALLOWED),
];

/// The classes the private-address refusal holds in under the owner default.
const PRIVATE_REFUSED: [u32; 3] = [EGRESS_DEFAULT, EGRESS_PROVIDER, EGRESS_OPEN_WEB];

fn need_of(class: u32) -> NeedId {
    DECLARED
        .iter()
        .find(|(_, c)| *c == class)
        .map(|(need, _)| *need)
        .expect("a declared class")
}

/// A storage account that admits everything (the accounting is another test's subject).
struct Open;

impl StorageAccount for Open {
    fn try_reserve(&self, _bytes: usize) -> Result<(), StorageDenied> {
        Ok(())
    }
    fn release(&self, _bytes: usize) {}
}

fn read_need(class: u32) -> ReadNeed {
    ReadNeed {
        direction: DIRECTION_OUTBOUND,
        egress_class: class,
        transport: "http".into(),
        auth: String::new(),
        target_from: String::new(),
        trust_from: String::new(),
        details: ReadBlob {
            fmt: 0,
            flags: 0,
            bytes: Vec::new(),
        },
        timeout_ms: 0,
        keep_mode: KEEP_NAMED,
        keep_response_headers: Vec::new(),
        deny_response_headers: Vec::new(),
    }
}

/// The process connector over the deployment's one guard, the linked http image its HTTP carrier.
struct NativeEgress {
    runtime: tokio::runtime::Runtime,
    connector: Connector,
    judge: Arc<GuardJudge>,
    names: Names,
    _harness: Harness,
}

impl NativeEgress {
    fn new(destinations: &Destinations) -> Self {
        let harness = Harness::admit_linked(&busbar_transport_http::PLUGIN, FakeNeeds::new())
            .expect("the linked http image admits");
        let port = harness
            .open_transport("busbar-transport-http", b"{}")
            .expect("the linked http image opens");
        let runtime = runtime();
        let names = Names::default();
        let judge = Arc::new(GuardJudge::new(
            Guard::from_config(destinations).expect("the deployment's guard"),
            Arc::new(names.clone()),
        ));
        let connector = Connector::serving(
            busbar_core_connector::process::judge(Arc::clone(&judge) as Arc<dyn DestJudge>, &[]),
            None,
            Arc::new(|_, _| {}),
        );
        connector
            .carry_natively(
                vec![NativeCarrier {
                    instance: Arc::from("busbar-transport-http"),
                    messages: port.messages(),
                    owned_head: Arc::from(port.owned_head()),
                    port,
                    carrier: CARRIER_HTTP,
                    stall_ms: None,
                }],
                StorageSource::new(Arc::new(Open) as Arc<dyn StorageAccount>),
            )
            .expect("the boot hand-over");
        for (need, class) in DECLARED {
            DeclaredConns::declare(&connector, OWNER, need, &read_need(class), None, None)
                .unwrap_or_else(|e| panic!("class {class} is declared natively: {e:?}"));
        }
        Self {
            runtime,
            connector,
            judge,
            names,
            _harness: harness,
        }
    }

    /// One exchange to `target` under `class`: the status it was answered with, or the error that ended it (at
    /// the open, or at a read when the refusal came after the name's one resolution).
    fn exchange(&self, class: u32, target: &str) -> Result<Option<u32>, ConnError> {
        let need = need_of(class);
        self.runtime.block_on(async {
            let conn = self.connector.open(
                OWNER,
                need,
                &OpenDesc {
                    target,
                    fields: &[("content-type", b"application/json".as_slice())],
                    body: bytes::Bytes::from_static(br#"{"a":1}"#),
                    timeout_ms: 20_000,
                    method: b"POST",
                    head_target: b"/v1/chat",
                    plaintext_accepted: true,
                    ..OpenDesc::default()
                },
            )?;
            let mut buf = vec![0_u8; 16 * 1024];
            let mut status = None;
            let ended = loop {
                let piece = tokio::time::timeout(
                    Duration::from_secs(20),
                    std::future::poll_fn(|cx| self.connector.poll_read(OWNER, conn, cx, &mut buf)),
                )
                .await
                .expect("an answer or an error within 20 s");
                match piece {
                    Err(error) => {
                        // What ended it, for the failure message of a control that was meant to be served.
                        if let Some(cause) = self.connector.failure_cause(OWNER, conn) {
                            eprintln!(
                                "class {class}: `{target}` ended {error:?} at stage {:?}: {:?}",
                                cause.stage, cause.text
                            );
                        }
                        break Err(error);
                    }
                    Ok(piece) => match piece.kind {
                        PieceKind::Fields if status.is_none() => status = piece.status_code,
                        PieceKind::Completion => break Ok(status),
                        PieceKind::Fields | PieceKind::Body | PieceKind::HookReply => {}
                    },
                }
            };
            let _ = self.connector.close(OWNER, conn);
            ended
        })
    }

    /// `target` under `class` is refused at the open, before any socket.
    fn refused_at_once(&self, class: u32, target: &str, canary: &Canary) {
        let before = canary.reached();
        assert_eq!(
            self.exchange(class, target),
            Err(ConnError::Refused),
            "class {class}: `{target}` is refused by the one guard at the native open"
        );
        assert_eq!(
            canary.reached(),
            before,
            "class {class}: `{target}` reached no far end"
        );
    }
}

mod native_egress_guard {
    use super::*;

    /// Row 1: metadata (by address, by name, and the operator's additions) is refused in every class; an internal
    /// destination (literal, loopback name, or a name that answers one) in every class the private refusal holds;
    /// and a metadata name is refused before it is ever resolved. The positive control proves the rig dials: the
    /// loopback-allowed class reaches the canary.
    #[test]
    fn metadata_and_internal_destinations_are_refused_at_a_native_egress_operator_additions_included(
    ) {
        let egress = NativeEgress::new(&owner_default());
        let canary = Canary::start();
        let port = canary.port();

        assert_eq!(
            egress.exchange(
                EGRESS_LOOPBACK_ALLOWED,
                &format!("http://127.0.0.1:{port}/v1/chat")
            ),
            Ok(Some(200)),
            "the positive control: loopback-allowed reaches the canary through the linked image"
        );
        assert_eq!(canary.reached(), 1);

        let metadata = [
            "https://169.254.169.254/latest/meta-data/".to_owned(),
            "http://169.254.169.254/latest/meta-data/".to_owned(),
            "https://[::ffff:169.254.169.254]/".to_owned(),
            "https://[fd00:ec2::254]/".to_owned(),
            "https://metadata.google.internal/computeMetadata/v1/".to_owned(),
            "https://instance-data.ec2.internal/".to_owned(),
            // The operator's additions: by name (its resolver would answer loopback) and by address.
            format!("https://imds-proxy.test:{port}/"),
            format!("http://imds-proxy.test:{port}/"),
            "https://10.9.9.9/".to_owned(),
        ];
        for (_, class) in DECLARED {
            for target in &metadata {
                if class == EGRESS_OPEN_WEB && target.starts_with("http://") {
                    // Open-web takes no plaintext at all: the scheme rule, not the guard, answers first.
                    continue;
                }
                egress.refused_at_once(class, target, &canary);
            }
        }

        for class in PRIVATE_REFUSED {
            for target in [
                format!("https://127.0.0.1:{port}/v1/chat"),
                format!("https://[::1]:{port}/v1/chat"),
                format!("https://[::ffff:127.0.0.1]:{port}/v1/chat"),
                format!("https://localhost:{port}/v1/chat"),
                "https://10.0.0.5/v1/chat".to_owned(),
                "https://192.168.1.10/v1/chat".to_owned(),
            ] {
                egress.refused_at_once(class, &target, &canary);
            }
            // A name whose one resolution answers an internal address is refused after it, before any socket.
            for target in [
                format!("https://rebound.test:{port}/v1/chat"),
                "https://inside.test/v1/chat".to_owned(),
            ] {
                let before = canary.reached();
                assert!(
                    egress.exchange(class, &target).is_err(),
                    "class {class}: `{target}` answers an internal address and is refused"
                );
                assert_eq!(canary.reached(), before, "class {class}: `{target}`");
            }
        }
        // Loopback-allowed admits loopback, never another private address.
        egress.refused_at_once(EGRESS_LOOPBACK_ALLOWED, "https://10.0.0.5/v1/chat", &canary);

        let asked = egress.names.asked();
        for never in [
            "imds-proxy.test",
            "metadata.google.internal",
            "instance-data.ec2.internal",
        ] {
            assert!(
                !asked.iter().any(|name| name == never),
                "`{never}` is refused by name, before any resolution: asked {asked:?}"
            );
        }
        assert_eq!(
            canary.reached(),
            1,
            "nothing but the positive control reached the canary"
        );
    }

    /// Row 1, the operator's addition at a config commit: publishing `security.blocked_metadata_hosts` on the
    /// deployment's guard refuses the very next native dial to it, in the class that admitted it a moment
    /// before; withdrawing it admits it again. The guard the connector asks is the one the commit publishes to.
    #[test]
    fn an_operator_addition_published_at_a_commit_refuses_the_next_native_dial() {
        let boot = Destinations {
            block_private_addresses: true,
            ..Destinations::default()
        };
        let egress = NativeEgress::new(&boot);
        let canary = Canary::start();
        let target = format!("http://127.0.0.1:{}/v1/chat", canary.port());

        assert_eq!(
            egress.exchange(EGRESS_LOOPBACK_ALLOWED, &target),
            Ok(Some(200))
        );
        assert_eq!(canary.reached(), 1);

        egress.judge.guard().publish(&Destinations {
            blocked: vec!["127.0.0.1".to_owned()],
            ..boot.clone()
        });
        egress.refused_at_once(EGRESS_LOOPBACK_ALLOWED, &target, &canary);
        assert_eq!(
            canary.reached(),
            1,
            "the addition refused the dial before any socket"
        );

        egress.judge.guard().publish(&boot);
        assert_eq!(
            egress.exchange(EGRESS_LOOPBACK_ALLOWED, &target),
            Ok(Some(200)),
            "the withdrawn addition no longer refuses"
        );
        assert_eq!(canary.reached(), 2);
    }

    /// Row 1, no posture opens metadata: with the private-address refusal turned off, metadata and the operator's
    /// additions are still refused in every class at the native egress.
    #[test]
    fn metadata_stays_refused_at_a_native_egress_with_private_addresses_allowed() {
        let egress = NativeEgress::new(&Destinations {
            block_private_addresses: false,
            blocked: operator_additions(),
            ..Destinations::default()
        });
        let canary = Canary::start();
        let port = canary.port();
        for (_, class) in DECLARED {
            for target in [
                "https://169.254.169.254/latest/meta-data/".to_owned(),
                "https://metadata.google.internal/".to_owned(),
                format!("https://imds-proxy.test:{port}/"),
                "https://10.9.9.9/".to_owned(),
            ] {
                egress.refused_at_once(class, &target, &canary);
            }
        }
        assert_eq!(canary.reached(), 0);
    }

    /// Row 2, statically: every outbound need the linked oauth image's check declares, for every style it serves,
    /// is a FETCH in the provider class. None is operator infrastructure, the one class a registration's private
    /// reach rides, so no auth need carries route authority.
    #[test]
    fn every_outbound_need_of_the_linked_auth_image_is_declared_without_route_authority() {
        let rig = AuthRig::new(&owner_default());
        for (style, config) in styles("https://idp.example/oauth2/token") {
            let bytes = busbar_contract::json::to_vec(&config).expect("json");
            let spec = rig.spec(style, &bytes);
            let declared = rig
                .runtime
                .block_on(rig.registry.check_endpoints(&spec))
                .unwrap_or_else(|e| panic!("{style}: the check answers: {e:?}"));
            assert!(
                !declared.is_empty(),
                "{style}: the check declares its token endpoint"
            );
            for endpoint in declared {
                assert_eq!(
                    endpoint.op,
                    busbar_plugin_sdk::need::op::FETCH,
                    "{style}: {}",
                    endpoint.dest
                );
                let class = (endpoint.flags >> 16) & 0xF;
                assert_eq!(class, EGRESS_PROVIDER, "{style}: {}", endpoint.dest);
                assert_ne!(
                    class, EGRESS_OPERATOR_INFRASTRUCTURE,
                    "{style}: an auth need never carries a private reach"
                );
            }
        }
    }

    /// Row 2, at the wire: every mint of the linked oauth image whose token endpoint is a metadata or internal
    /// destination is refused by the guard in the provider class, through the real registry, the real Need
    /// handlers and the production network owner. No connection reaches the canary, and the observations record
    /// the guard's own verdict.
    #[test]
    fn every_outbound_need_of_a_linked_auth_image_is_refused_without_route_authority() {
        let canary = Canary::start();
        let port = canary.port();
        let refused = [
            (format!("https://127.0.0.1:{port}/token"), DEST_INTERNAL),
            (format!("https://rebound.test:{port}/token"), DEST_INTERNAL),
            ("https://10.0.0.5/token".to_owned(), DEST_INTERNAL),
            ("https://inside.test/token".to_owned(), DEST_INTERNAL),
            ("https://169.254.169.254/token".to_owned(), DEST_METADATA),
            (
                "https://metadata.google.internal/token".to_owned(),
                DEST_METADATA,
            ),
            (
                format!("https://imds-proxy.test:{port}/token"),
                DEST_METADATA,
            ),
            ("https://10.9.9.9/token".to_owned(), DEST_METADATA),
        ];
        let rig = AuthRig::new(&owner_default());
        rig.refuses_every_mint(&refused, &canary);
        assert!(
            !rig.names.asked().iter().any(|n| n == "imds-proxy.test"),
            "an operator's metadata name is refused before any resolution"
        );

        // No posture opens metadata to an auth need either.
        let metadata: Vec<(String, u64)> = refused
            .iter()
            .filter(|(_, verdict)| *verdict == DEST_METADATA)
            .cloned()
            .collect();
        let open = AuthRig::new(&Destinations {
            block_private_addresses: false,
            blocked: operator_additions(),
            ..Destinations::default()
        });
        open.refuses_every_mint(&metadata, &canary);
        assert_eq!(canary.reached(), 0, "no mint reached the canary");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 2. The linked auth image: the real registry and Need handlers over the production network owner
// ---------------------------------------------------------------------------------------------------------------

const OAUTH: &str = "busbar-auth-oauth";

/// One config per style the oauth image serves, each naming `endpoint` as its token endpoint. The credential is
/// the operator's reference (`{env: ...}`), bound to a handle by core.
fn styles(endpoint: &str) -> Vec<(&'static str, busbar_contract::json::Value)> {
    use busbar_contract::json::json;
    vec![
        (
            "oauth-client-credentials",
            json!({
                "style": "oauth-client-credentials",
                "credential": {"env": "BUSBAR_TEST_OAUTH_CREDENTIAL"},
                "settings": {"token_url": endpoint, "scope": "api"}
            }),
        ),
        (
            "token-exchange",
            json!({
                "style": "token-exchange",
                "credential": {"env": "BUSBAR_TEST_OAUTH_CREDENTIAL"},
                "settings": {"token_url": endpoint, "resource": "https://upstream.example"}
            }),
        ),
        (
            "caller-connection",
            json!({
                "style": "caller-connection",
                "settings": {
                    "issuer": "https://idp.example",
                    "resource": "https://upstream.example",
                    "client_id": "busbar",
                    "redirect_uri": "https://busbar.example/oauth/callback",
                    "authorization_endpoint": "https://idp.example/authorize",
                    "token_endpoint": endpoint
                }
            }),
        ),
        (
            "jwt-bearer",
            json!({
                "style": "jwt-bearer",
                "credential": {"env": "BUSBAR_TEST_OAUTH_CREDENTIAL"},
                "settings": {"token_uri": endpoint, "scope": "api"}
            }),
        ),
    ]
}

/// The styles whose `outbound` mints with one FETCH of the token endpoint and no signature of the host's. The
/// jwt-bearer mint signs an assertion first (`Host::sign`) and then makes the same FETCH; its declaration is
/// proved above.
const MINTING: [&str; 3] = [
    "oauth-client-credentials",
    "token-exchange",
    "caller-connection",
];

/// A caller's held connection, expired, with a refresh token: its `outbound` refreshes at the token endpoint.
const EXPIRED_GRANT: &[u8] = br#"{"access":"held-access","refresh":"held-refresh","expires_at":1}"#;

/// Custody that answers every bound handle with one credential (`client_id:client_secret`, also a usable
/// subject token): the mint always reaches its FETCH, so only the guard can stop it.
struct Custody;

impl SecretCustody for Custody {
    async fn resolve(&self, _: &Caller<'_>, _: u32) -> Result<Arc<SecureVec>, CustodyDenied> {
        Ok(Arc::new(SecureVec::from(
            b"busbar-client:busbar-client-secret".to_vec(),
        )))
    }
    fn generation(&self, _: &Caller<'_>, _: u32) -> u64 {
        1
    }
    fn resolve_ref<'a>(
        &'a self,
        _: CallCx,
        _: &'a SecretRef,
    ) -> BoxFut<'a, Result<Leased, CustodyDenied>> {
        Box::pin(std::future::ready(Err(CustodyDenied::Denied)))
    }
    fn seed(&self, _: u64, _: RoundValues) {}
    fn unseed(&self, _: u64) {}
    fn held(&self, _: u64, _: u32) -> Option<HeldView> {
        None
    }
}

/// The config holds no reference paths.
struct NoRefs;

impl RefSource for NoRefs {
    fn resolve<'a>(
        &'a self,
        _: u64,
        _: u32,
        _: u32,
        _: &'a SecretRef,
    ) -> BoxFut<'a, Option<SecureVec>> {
        Box::pin(std::future::ready(None))
    }
}

#[derive(Clone, Copy)]
struct NoRecords;

impl PluginRecords for NoRecords {
    fn claim_until(
        &self,
        _who: &Caller<'_>,
        _scope: Scope,
        _key: &[u8],
        _value: &[u8],
        _expires_at_s: u64,
    ) -> impl core::future::Future<Output = Result<bool, RecordsDenied>> + Send {
        std::future::ready(Err(RecordsDenied::Unavailable))
    }
    fn get(
        &self,
        _who: &Caller<'_>,
        _scope: Scope,
        _key: &[u8],
        _sink: &mut (dyn FnMut(&[u8]) + Send),
    ) -> impl core::future::Future<Output = Result<bool, RecordsDenied>> + Send {
        std::future::ready(Err(RecordsDenied::Unavailable))
    }
    fn put(
        &self,
        _who: &Caller<'_>,
        _scope: Scope,
        _key: &[u8],
        _value: &[u8],
        _ttl_s: u64,
    ) -> impl core::future::Future<Output = Result<(), RecordsDenied>> + Send {
        std::future::ready(Err(RecordsDenied::Unavailable))
    }
    fn put_retained(
        &self,
        _who: &Caller<'_>,
        _scope: Scope,
        _key: &[u8],
        _value: &[u8],
        _ttl_s: u64,
        _max: u64,
    ) -> impl core::future::Future<Output = Result<(), RecordsDenied>> + Send {
        std::future::ready(Err(RecordsDenied::Unavailable))
    }
    fn claim(
        &self,
        _who: &Caller<'_>,
        _scope: Scope,
        _key: &[u8],
        _value: &[u8],
        _ttl_s: u64,
    ) -> impl core::future::Future<Output = Result<bool, RecordsDenied>> + Send {
        std::future::ready(Err(RecordsDenied::Unavailable))
    }
    fn del(
        &self,
        _who: &Caller<'_>,
        _scope: Scope,
        _key: &[u8],
    ) -> impl core::future::Future<Output = Result<(), RecordsDenied>> + Send {
        std::future::ready(Err(RecordsDenied::Unavailable))
    }
    fn list(
        &self,
        _who: &Caller<'_>,
        _scope: Scope,
        _prefix: &[u8],
        _limit: u32,
        _sink: &mut (dyn FnMut(&[u8], &[u8]) + Send),
    ) -> impl core::future::Future<Output = Result<u32, RecordsDenied>> + Send {
        std::future::ready(Err(RecordsDenied::Unavailable))
    }
    fn commit(
        &self,
        _who: &Caller<'_>,
        _scope: Scope,
        _ops: &[CommitOp<'_>],
    ) -> impl core::future::Future<Output = Result<CommitOutcome, RecordsDenied>> + Send {
        std::future::ready(Err(RecordsDenied::Unavailable))
    }
    fn append(
        &self,
        _who: &Caller<'_>,
        _scope: Scope,
        _chain: &[u8],
        _entry: &[u8],
    ) -> impl core::future::Future<Output = Result<u64, RecordsDenied>> + Send {
        std::future::ready(Err(RecordsDenied::Unavailable))
    }
    fn chain(
        &self,
        _who: &Caller<'_>,
        _scope: Scope,
        _chain: &[u8],
        _after: u64,
        _limit: u32,
        _sink: &mut (dyn FnMut(u64, &[u8]) + Send),
    ) -> impl core::future::Future<Output = Result<ChainRead, RecordsDenied>> + Send {
        std::future::ready(Err(RecordsDenied::Unavailable))
    }
}

#[derive(Clone, Copy)]
struct NoDirectory;

impl busbar_kernel::directory::PluginDirectory for NoDirectory {
    fn apply(
        &self,
        _who: &Caller<'_>,
        _need: DirNeed<'_>,
        _out: &mut NeedOut<'_>,
    ) -> impl core::future::Future<Output = Result<(), NeedErr>> + Send {
        std::future::ready(Err(NeedErr::Unavailable))
    }
}

type AuthNeeds = HostNeeds<Custody, NoRecords, NoDirectory>;

/// The linked oauth image admitted into a registry whose Needs are the real handlers over the production
/// network owner, built from `destinations` as the root builds a serving generation.
struct AuthRig {
    runtime: tokio::runtime::Runtime,
    registry: Registry,
    needs: Arc<AuthNeeds>,
    refs: Arc<dyn RefSource>,
    observations: Arc<Observations>,
    names: Names,
    opened: AtomicUsize,
    _network: ServingConnector,
}

impl AuthRig {
    fn new(destinations: &Destinations) -> Self {
        let runtime = runtime();
        // The process's one set of plugin resources (its sinks are installed once per process), the one every
        // harness in this binary shares.
        let process = busbar_plugin_loader::test_host::shared_process()
            .unwrap_or_else(|e| panic!("the process resources: {e}"));
        let mut sugars = Sugars::default();
        sugars
            .declare(
                "busbar-secret-env",
                &[(REWRITE_SUGAR, "env".into(), "name".into())],
            )
            .expect("the env shorthand");
        let binder: Arc<dyn ConfigBinder> = Arc::new(Binder::new(Arc::new(sugars), Vec::new()));
        let mut images = ImagesBuilder::new(
            &busbar_plugin_loader::host_fns::HOST,
            Arc::clone(process.slots()),
            Ceilings::DEFAULT,
        );
        images
            .admit(
                busbar_plugin_loader::admit::admit_linked(&busbar_auth_oauth::PLUGIN)
                    .expect("the linked oauth image admits"),
            )
            .expect("the linked oauth image is described");
        let registry = Registry::new(
            images.finish(),
            Arc::clone(&binder),
            Arc::clone(process.ids()),
        );
        let names = Names::default();
        let observations = Arc::new(Observations::default());
        let trust = TrustStore::build(
            &OutboundTlsCfg::default(),
            std::time::SystemTime::now(),
            &busbar_core_connector::tls::store::process_env,
        )
        .expect("the default outbound trust");
        let network = ServingConnector::new(NetworkInputs {
            runtime: runtime.handle().clone(),
            guard: Guard::from_config(destinations)
                .expect("the deployment's guard")
                .freeze(),
            resolver: Arc::new(names.clone()),
            trust: Arc::new(trust),
            proxy: None,
            resolution: ProxyResolution::Local,
            observations: Arc::clone(&observations),
        });
        let needs = Arc::new(HostNeeds::new(
            network.io(),
            network.judge(),
            Custody,
            NoRecords,
            NoDirectory,
            binder,
            NeedLimits::default(),
        ));
        Self {
            runtime,
            registry,
            needs,
            refs: Arc::new(NoRefs),
            observations,
            names,
            opened: AtomicUsize::new(0),
            _network: network,
        }
    }

    fn spec<'a>(&self, name: &'a str, config: &'a [u8]) -> InstanceSpec<'a> {
        InstanceSpec {
            purpose: OpenPurpose::Canonical,
            identity: OAUTH,
            name,
            config_json: config,
            limits: InstanceLimits::default(),
            public_url: None,
            caller_upstreams: &[],
            token_exchange_upstreams: &[],
            route_auth: None,
            store_migration: None,
            expected_units: None,
            private_reach: &[],
        }
    }

    /// Open `config` as a new instance and mint once: whether the mint answered a credential.
    fn mint(&self, style: &str, config: &busbar_contract::json::Value) -> bool {
        self.try_mint(style, config)
            .unwrap_or_else(|refusal| panic!("the instance opens: {refusal}"))
    }

    /// Open `config` as a new instance and mint once: whether the mint answered a credential, or the open's
    /// refusal when the instance does not open.
    fn try_mint(&self, style: &str, config: &busbar_contract::json::Value) -> Result<bool, String> {
        let bytes = busbar_contract::json::to_vec(config).expect("json");
        let name = format!("{style}-{}", self.opened.fetch_add(1, Ordering::SeqCst));
        let spec = self.spec(&name, &bytes);
        self.runtime.block_on(async {
            let port: Arc<dyn AuthPort> = match self
                .registry
                .open_auth(&spec, &self.needs, &self.refs)
                .await
            {
                Ok(port) => port,
                Err(e) => return Err(format!("{name}: {e:?}")),
            };
            let ask = UpstreamIn {
                method: "POST",
                url: "https://upstream.example/v1/chat",
                headers: busbar_ports::auth::Head::default(),
                body_sha256: None,
                caller_cred: &[],
                scope: None,
                caller_grant: (style == "caller-connection").then_some(EXPIRED_GRANT),
                min_valid_s: 0,
                framed: false,
            };
            let cx = CallCx {
                deadline: Instant::now() + Duration::from_secs(30),
                request_id: 70,
                stack: CallStack::default(),
                mono_ns: 0,
                ledger: busbar_ports::ledger::LedgerKey::NONE,
            };
            tokio::time::timeout(Duration::from_secs(30), port.outbound(cx, &ask))
                .await
                .expect("the mint answers within 30 s")
                .map(|_| true)
                .or(Ok(false))
        })
    }

    /// Every minting style, at every `(endpoint, verdict)`: the mint is refused, nothing reaches the canary, and
    /// the guard's verdict is observed in the provider class.
    fn refuses_every_mint(&self, endpoints: &[(String, u64)], canary: &Canary) {
        let _ = self.observations.drain();
        for (endpoint, verdict) in endpoints {
            for (style, config) in styles(endpoint) {
                if !MINTING.contains(&style) {
                    continue;
                }
                let before = canary.reached();
                // KA-F34: the loader refuses a declared cloud-metadata endpoint at open, for every plugin, before
                // any lookup, dial or custody. The guard's own verdict covers the rest, which the loader cannot
                // know: an operator's metadata name and an operator-blocked address.
                let at_open = busbar_contract::net::target_host(endpoint).is_some_and(|host| {
                    busbar_contract::net::host_is_cloud_metadata(&host)
                        || busbar_contract::net::host_is_link_local_v6(&host)
                });
                if at_open {
                    let refusal = self
                        .try_mint(style, &config)
                        .expect_err(&format!("{style}: `{endpoint}` is refused at open"));
                    assert!(
                        refusal.contains("BUSBAR-3132"),
                        "{style}: `{endpoint}` is refused at open as a metadata endpoint: {refusal}"
                    );
                    assert_eq!(
                        canary.reached(),
                        before,
                        "{style}: the open at `{endpoint}` reached no far end"
                    );
                    assert!(
                        self.observations.drain().facts.is_empty(),
                        "{style}: the open at `{endpoint}` made no lookup, dial or custody"
                    );
                    continue;
                }
                assert!(
                    !self.mint(style, &config),
                    "{style}: a mint at `{endpoint}` is refused"
                );
                assert_eq!(
                    canary.reached(),
                    before,
                    "{style}: a mint at `{endpoint}` reached no far end"
                );
                let facts = self.observations.drain().facts;
                assert!(
                    facts.iter().any(|fact| fact.outcome == Outcome::Denied(*verdict)
                        && fact.class == Some(EGRESS_PROVIDER)),
                    "{style}: the guard refused `{endpoint}` with verdict {verdict} in the provider class: {facts:?}"
                );
            }
        }
    }
}
