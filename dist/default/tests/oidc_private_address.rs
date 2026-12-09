// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! AN OIDC PROVIDER ON A PRIVATE ADDRESS IS REACHED ONLY WHERE THE OPERATOR ALLOWLISTED IT (owner ruling, 1.6.0: the
//! destination guard and its allowlist apply to every outbound path; it REPLACES G4-PRIVATE-IDP's "an operator-written
//! URL is consent", PROOF-078 / LEDGER S-R23 and F-5).
//!
//! The OIDC product's MIN-3 image (`busbar-auth-oidc`, a separate plugin the default distribution does not link) is
//! dropped in exactly as production admits it (the signed image through the loader's `admit`, from the library
//! `busbar-ci-checks test-libs` builds at the product pin and names in `BUSBAR_TEST_AUTH_OIDC_CDYLIB`) and opened through
//! the real registry and the real Need handlers (`HostNeeds` over the production network owner, `ServingConnector`).
//! The image declares `/issuer`, `/jwks_url` and `/token_endpoint` as `fetch` endpoint positions, and every URL the
//! operator wrote there that it dials (the discovery document at the issuer, the key set, the token endpoint) is a
//! FETCH Need in the operator-infrastructure class. A URL only the discovery document names keeps the ordinary
//! class (open-web for discovery and the key set), where the deployment's private-address refusal applies.
//!
//! 1. Under the owner default (`outbound.block_private_addresses: true`) a private issuer the operator wrote is
//!    refused with `DEST_INTERNAL` and its far end gets no connection, unless the instance's `private_reach` names
//!    its origin: then the far end is dialled and the guard records no refusal.
//! 2. A discovered endpoint on a private host (RFC 1918, loopback, CGNAT, IPv6 unique-local; written as an address
//!    or a name that answers one) is refused with `DEST_INTERNAL` in the open-web class unless its host AND port
//!    equal an origin the instance's `private_reach` names, and a private host nobody allowlisted never gets a dial.
//! 3. `outbound.block_private_addresses: false` still lets the deployment dial a private issuer.
//! 4. Cloud metadata is refused under either posture, so no allowance turns an identity provider into a metadata
//!    reader.

#![cfg(unix)]

use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use busbar_contract::conn::codes::{EGRESS_OPEN_WEB, EGRESS_OPERATOR_INFRASTRUCTURE};
use busbar_contract::secret_ref::{SecretRef, Sugars};
use busbar_contract::secure::SecureVec;
use busbar_contract::services::codes::DEST_INTERNAL;
use busbar_core_connector::guard::{Guard, Resolve, Resolved};
use busbar_core_connector::need::network::{NetworkInputs, ServingConnector};
use busbar_core_connector::need::observations::{Fact, Observations, Outcome};
use busbar_core_connector::need::{HostNeeds, NeedLimits};
use busbar_core_connector::tls::store::TrustStore;
use busbar_kernel::config::tls::{OutboundTlsCfg, ProxyResolution};
use busbar_kernel::config::Destinations;
use busbar_kernel::custody::{CustodyDenied, HeldView, Leased, RoundValues, SecretCustody};
use busbar_kernel::plugin_config::{Binder, ConfigBinder};
use busbar_kernel::plugin_records::{
    ChainRead, CommitOp, CommitOutcome, PluginRecords, RecordsDenied, Scope,
};
use busbar_plugin_loader::instance::{
    Ceilings, ImagesBuilder, InstanceSpec, OpenPurpose, Registry,
};
use busbar_plugin_sdk::host_side::caller::{Accept, BoxFut, Caller, InstanceLimits};
use busbar_plugin_sdk::host_side::needs::{DirNeed, NeedErr, NeedOut};
use busbar_ports::binder::{ReachOrigin, RefSource};
use busbar_ports::CallCx;

/// The variable `busbar-ci-checks test-libs` exports for the OIDC product's dropped-in image (its `oidc` row).
const OIDC_IMAGE: &str = "BUSBAR_TEST_AUTH_OIDC_CDYLIB";

/// The identity the OIDC image's stamp states: the plugin scope the test trust admits it under.
const OIDC: &str = "busbar-auth-oidc";

/// The former names the OIDC image's header states (`oidc`, the 1.5.5 alias, and its old cdylib package), which its
/// signed manifest states as they are: the loader refuses a manifest that disagrees with the stamp.
const OIDC_FORMER_NAMES: &[&str] = &["oidc", "busbar-auth-oidc-plugin"];

/// The audience every instance validates tokens for (the settings require one; no token is presented here).
const AUDIENCE: &str = "api://busbar";

// ---------------------------------------------------------------------------------------------------------------
// The far end and the deployment's names
// ---------------------------------------------------------------------------------------------------------------

/// A loopback far end that counts every connection that reaches it and closes it at once: a dial the guard let
/// through is counted, and its TLS handshake ends without waiting for a timeout.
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
                let Ok(stream) = stream else { continue };
                counted.fetch_add(1, Ordering::SeqCst);
                let _ = stream.shutdown(std::net::Shutdown::Both);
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

/// A loopback issuer the operator writes as `http://127.0.0.1:<port>`: it serves its discovery document, naming the
/// key set `jwks_uri` holds, and an empty key set at `/keys`, and records the path of every request it answers.
struct Issuer {
    addr: SocketAddr,
    jwks_uri: Arc<std::sync::Mutex<String>>,
    paths: Arc<std::sync::Mutex<Vec<String>>>,
}

impl Issuer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the issuer");
        let addr = listener.local_addr().expect("its address");
        let jwks_uri = Arc::new(std::sync::Mutex::new(String::new()));
        let paths = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (served, named) = (Arc::clone(&paths), Arc::clone(&jwks_uri));
        let issuer = format!("http://{addr}");
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut head = Vec::new();
                let mut chunk = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < 16 * 1024 {
                    match std::io::Read::read(&mut stream, &mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => head.extend_from_slice(&chunk[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&head);
                let path = text.split(' ').nth(1).unwrap_or_default().to_owned();
                served
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(path.clone());
                let body = if path.ends_with("/.well-known/openid-configuration") {
                    let jwks = named
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone();
                    busbar_contract::json::to_vec(&busbar_contract::json::json!({
                        "issuer": issuer.as_str(),
                        "jwks_uri": jwks.as_str()
                    }))
                    .expect("json")
                } else {
                    b"{\"keys\":[]}".to_vec()
                };
                let mut answer = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                )
                .into_bytes();
                answer.extend_from_slice(&body);
                let _ = std::io::Write::write_all(&mut stream, &answer);
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
        });
        Self {
            addr,
            jwks_uri,
            paths,
        }
    }

    /// The issuer as the operator writes it.
    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// The key set the next discovery document names.
    fn name_jwks(&self, uri: &str) {
        *self
            .jwks_uri
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = uri.to_owned();
    }

    /// How many requests for `path` it answered.
    fn served(&self, path: &str) -> usize {
        self.paths
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|p| p.as_str() == path)
            .count()
    }
}

/// The instance limits of an operator who wrote `insecure_transport.accept: plaintext` for its loopback issuer.
fn plaintext_accepted() -> InstanceLimits {
    InstanceLimits {
        accept: Accept(Accept::PLAINTEXT),
        ..InstanceLimits::default()
    }
}

/// The names this deployment's resolver knows, answered off the caller's thread. `rebound.test` stands for a
/// public-looking name whose answer is loopback, `inside.test` for one whose answer is an RFC 1918 address.
/// Anything else does not resolve.
struct Names;

impl Resolve for Names {
    fn resolve(&self, host: &str, done: Resolved) {
        let answer: Option<std::net::IpAddr> = match host {
            "rebound.test" => Some([127, 0, 0, 1].into()),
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

/// The owner default: private addresses refused.
fn owner_default() -> Destinations {
    Destinations {
        block_private_addresses: true,
        ..Destinations::default()
    }
}

/// The deployment-wide allowance for a private identity provider: the private-address refusal off (the per-instance
/// one is the instance's `private_reach`).
fn private_allowed() -> Destinations {
    Destinations {
        block_private_addresses: false,
        ..Destinations::default()
    }
}

/// The settings of an instance whose `open` must discover its issuer (no key set configured): a refused discovery
/// fails the open.
fn discovering(issuer: &str) -> busbar_contract::json::Value {
    busbar_contract::json::json!({ "issuer": issuer, "audience": AUDIENCE })
}

/// The settings of an instance whose key set is configured: its `open` fetches discovery and the key set and
/// survives their failure with no keys held.
fn configured_keys(issuer: &str, jwks_url: &str) -> busbar_contract::json::Value {
    busbar_contract::json::json!({ "issuer": issuer, "audience": AUDIENCE, "jwks_url": jwks_url })
}

// ---------------------------------------------------------------------------------------------------------------
// The dropped-in OIDC image: the real registry and Need handlers over the production network owner
// ---------------------------------------------------------------------------------------------------------------

/// Custody with nothing to lend: no setting here names a secret.
struct NoCustody;

impl SecretCustody for NoCustody {
    async fn resolve(&self, _: &Caller<'_>, _: u32) -> Result<Arc<SecureVec>, CustodyDenied> {
        Err(CustodyDenied::Denied)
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

/// The settings hold no reference paths.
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

type OidcNeeds = HostNeeds<NoCustody, NoRecords, NoDirectory>;

/// The OIDC image's bytes, as `busbar-ci-checks test-libs` built them at the product pin. A missing library is the job's
/// set-up failure, never a skipped test.
fn oidc_image() -> Vec<u8> {
    crate::common::needs_dropped_in_plugins(OIDC_IMAGE);
    let path = std::env::var_os(OIDC_IMAGE).unwrap_or_else(|| {
        panic!("{OIDC_IMAGE} names no library: provision it with busbar-ci-checks test-libs (row `oidc`)")
    });
    std::fs::read(&path)
        .unwrap_or_else(|e| panic!("read the OIDC image {}: {e}", path.to_string_lossy()))
}

/// The dropped-in OIDC image admitted into a registry whose Needs are the real handlers over the production network
/// owner, built from `destinations` as the root builds a serving generation.
struct OidcRig {
    runtime: tokio::runtime::Runtime,
    registry: Registry,
    needs: Arc<OidcNeeds>,
    refs: Arc<dyn RefSource>,
    observations: Arc<Observations>,
    opened: AtomicUsize,
    _network: ServingConnector,
}

impl OidcRig {
    fn new(destinations: &Destinations) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime");
        busbar_core_connector::io::install_process_reactor(runtime.handle().clone());
        let process = busbar_plugin_loader::test_host::shared_process()
            .unwrap_or_else(|e| panic!("the process resources: {e}"));
        let binder: Arc<dyn ConfigBinder> =
            Arc::new(Binder::new(Arc::new(Sugars::default()), Vec::new()));
        let bytes = oidc_image();
        let manifest = busbar_plugin_loader::test_host::test_manifest(&bytes, OIDC_FORMER_NAMES)
            .expect("the OIDC image carries one stamp");
        let admitted = busbar_plugin_loader::test_host::admit_bytes(&bytes, &manifest, OIDC)
            .expect("the dropped-in OIDC image admits");
        assert_eq!(admitted.identity(), OIDC, "the image is the OIDC product");
        let mut images = ImagesBuilder::new(
            &busbar_plugin_loader::host_fns::HOST,
            Arc::clone(process.slots()),
            Ceilings::DEFAULT,
        );
        images.admit(admitted).expect("the OIDC image is described");
        let registry = Registry::new(
            images.finish(),
            Arc::clone(&binder),
            Arc::clone(process.ids()),
        );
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
            resolver: Arc::new(Names),
            trust: Arc::new(trust),
            proxy: None,
            resolution: ProxyResolution::Local,
            observations: Arc::clone(&observations),
        });
        let needs = Arc::new(HostNeeds::new(
            network.io(),
            network.judge(),
            NoCustody,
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
            opened: AtomicUsize::new(0),
            _network: network,
        }
    }

    /// Open `settings` as a new instance: whether the open answered an instance, and the network facts it left.
    fn open(&self, settings: &busbar_contract::json::Value) -> (bool, Vec<Fact>) {
        let (opened, facts) = self.open_result(settings);
        (opened.is_ok(), facts)
    }

    /// As `open`, with the open's error (its `Debug` text, which carries the refusal's own words) when it fails.
    fn open_result(
        &self,
        settings: &busbar_contract::json::Value,
    ) -> (Result<(), String>, Vec<Fact>) {
        self.open_with(settings, InstanceLimits::default())
    }

    /// As `open_result`, under the instance limits `limits` (the operator's transport acceptance).
    fn open_with(
        &self,
        settings: &busbar_contract::json::Value,
        limits: InstanceLimits,
    ) -> (Result<(), String>, Vec<Fact>) {
        self.open_reaching(settings, limits, &[])
    }

    /// As `open_with`, the instance's `private_reach` holding `reach` (each an origin as the operator writes it).
    fn open_reaching(
        &self,
        settings: &busbar_contract::json::Value,
        limits: InstanceLimits,
        reach: &[String],
    ) -> (Result<(), String>, Vec<Fact>) {
        let reach: Vec<ReachOrigin> = reach
            .iter()
            .map(|origin| ReachOrigin::parse(origin).expect("a private_reach origin"))
            .collect();
        let _ = self.observations.drain();
        let bytes = busbar_contract::json::to_vec(settings).expect("json");
        let name = format!("oidc-{}", self.opened.fetch_add(1, Ordering::SeqCst));
        let spec = InstanceSpec {
            purpose: OpenPurpose::Canonical,
            identity: OIDC,
            name: &name,
            config_json: &bytes,
            limits,
            public_url: None,
            caller_upstreams: &[],
            token_exchange_upstreams: &[],
            route_auth: None,
            store_migration: None,
            expected_units: None,
            private_reach: &reach,
        };
        let opened = self.runtime.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(30),
                self.registry.open_auth(&spec, &self.needs, &self.refs),
            )
            .await
            .unwrap_or_else(|_| panic!("{name}: the open answers within 30 s"))
            .map(|_| ())
            .map_err(|e| format!("{e:?}"))
        });
        (opened, self.observations.drain().facts)
    }

    /// The endpoints the image's `check` declares for `settings`, as (need op, egress class, destination).
    fn declared(&self, settings: &busbar_contract::json::Value) -> Vec<(u32, u32, String)> {
        let bytes = busbar_contract::json::to_vec(settings).expect("json");
        let spec = InstanceSpec {
            purpose: OpenPurpose::Canonical,
            identity: OIDC,
            name: "oidc-check",
            config_json: &bytes,
            limits: InstanceLimits::default(),
            public_url: None,
            caller_upstreams: &[],
            token_exchange_upstreams: &[],
            route_auth: None,
            store_migration: None,
            expected_units: None,
            private_reach: &[],
        };
        self.runtime
            .block_on(self.registry.check_endpoints(&spec))
            .unwrap_or_else(|e| panic!("the check answers: {e:?}"))
            .into_iter()
            .map(|endpoint| {
                (
                    endpoint.op,
                    (endpoint.flags >> 16) & 0xF,
                    endpoint.dest.to_string(),
                )
            })
            .collect()
    }
}

/// Whether `facts` hold a guard refusal with `verdict`, in any class.
fn denied(facts: &[Fact], verdict: u64) -> bool {
    facts
        .iter()
        .any(|fact| fact.outcome == Outcome::Denied(verdict))
}

/// Whether `facts` hold the guard's `verdict` in the open-web class.
fn denied_open_web(facts: &[Fact], verdict: u64) -> bool {
    facts
        .iter()
        .any(|fact| fact.outcome == Outcome::Denied(verdict) && fact.class == Some(EGRESS_OPEN_WEB))
}

/// The private issuers: written as an address (loopback, RFC 1918, CGNAT, IPv6 unique-local) or as a name that
/// answers one.
fn private_issuers(port: u16) -> Vec<String> {
    vec![
        format!("https://127.0.0.1:{port}"),
        format!("https://rebound.test:{port}"),
        "https://10.0.0.5".to_owned(),
        "https://inside.test/realms/busbar".to_owned(),
        "https://192.168.10.20".to_owned(),
        "https://172.16.4.2".to_owned(),
        "https://100.64.0.9".to_owned(),
        "https://[fd00::5]".to_owned(),
    ]
}

mod oidc_private_address {
    use super::*;

    /// G4-PRIVATE-IDP (designer 2A-move 24 Nov 15:38; replaces PROOF-078 / S-R23, designer 2A-sec 02:09): the
    /// image's own declaration. Every URL the operator wrote that the instance dials (the discovery document at the
    /// issuer while an endpoint is left to it, the key set at `jwks_url`, the token endpoint at `token_endpoint`) is
    /// a FETCH Need in the operator-infrastructure class, the one class core admits only at an authority written at
    /// a declared `fetch` position.
    #[test]
    fn the_oidc_images_operator_written_issuer_jwks_url_and_token_endpoint_are_operator_infrastructure_fetches(
    ) {
        let rig = OidcRig::new(&owner_default());
        let declared = rig.declared(&busbar_contract::json::json!({
            "issuer": "https://idp.example",
            "audience": AUDIENCE,
            "jwks_url": "https://keys.example/keys",
            "token_endpoint": "https://login.example/token"
        }));
        let dests: Vec<&str> = declared.iter().map(|(_, _, dest)| dest.as_str()).collect();
        assert_eq!(
            dests,
            [
                "https://idp.example/.well-known/openid-configuration",
                "https://keys.example/keys",
                "https://login.example/token",
            ],
            "the issuer's discovery document, the key set and the token endpoint: {declared:?}"
        );
        for (op, class, dest) in &declared {
            assert_eq!(*op, busbar_plugin_sdk::need::op::FETCH, "{dest}");
            assert_eq!(
                *class, EGRESS_OPERATOR_INFRASTRUCTURE,
                "{dest}: an operator-written URL is an operator-infrastructure fetch"
            );
        }
        // The issuer alone: its discovery document is the one operator-written fetch.
        let declared = rig.declared(&discovering("https://idp.example"));
        assert_eq!(
            declared,
            [(
                busbar_plugin_sdk::need::op::FETCH,
                EGRESS_OPERATOR_INFRASTRUCTURE,
                "https://idp.example/.well-known/openid-configuration".to_owned()
            )],
            "the issuer's discovery document is an operator-infrastructure fetch"
        );
    }

    /// OWNER RULING (1.6.0: the destination guard and its allowlist apply to every outbound path), under the owner
    /// default (`outbound.block_private_addresses: true`):
    /// 1. a private issuer the operator wrote with no `private_reach` is refused (`DEST_INTERNAL`) and its far end
    ///    gets no connection; the same issuer with its origin in the instance's `private_reach` is reached (its
    ///    discovery fetch is dialled, no refusal), and so is a private key set at `jwks_url` the list names;
    /// 2. a discovered key set on a private host is refused with `DEST_INTERNAL` in the open-web class unless its
    ///    host AND port equal an origin `private_reach` names (the issuer's own host at another port is not one);
    /// 3. a private host nobody allowlisted never gets a dial (its far end counts 0 connections).
    #[test]
    fn a_private_issuer_is_reached_only_through_private_reach_and_an_unlisted_private_host_gets_no_dial(
    ) {
        let canary = Canary::start();
        let port = canary.port();
        let rig = OidcRig::new(&owner_default());

        // 1. The operator-written private issuer, as an address and as a name that answers loopback.
        for issuer in [
            format!("https://127.0.0.1:{port}"),
            format!("https://rebound.test:{port}"),
        ] {
            let before = canary.reached();
            let (opened, facts) = rig.open(&discovering(&issuer));
            assert!(
                denied(&facts, DEST_INTERNAL),
                "`{issuer}`: writing a private issuer is not consent; the guard refuses it: {facts:?}"
            );
            assert_eq!(
                canary.reached(),
                before,
                "`{issuer}`: no connection reached the private issuer without private_reach"
            );
            assert!(!opened, "`{issuer}`: the refused discovery fails the open");

            let before = canary.reached();
            let (opened, facts) = rig.open_reaching(
                &discovering(&issuer),
                InstanceLimits::default(),
                std::slice::from_ref(&issuer),
            );
            assert!(
                !facts
                    .iter()
                    .any(|fact| matches!(fact.outcome, Outcome::Denied(_))),
                "`{issuer}`: the private issuer private_reach names is not refused by the guard: {facts:?}"
            );
            assert!(
                canary.reached() > before,
                "`{issuer}`: the discovery fetch reached the private issuer private_reach names"
            );
            // The far end speaks no TLS and serves no document: the open fails at the far end, not the guard.
            assert!(
                opened.is_err(),
                "`{issuer}`: no discovery document was served"
            );
        }
        // A private key set at `jwks_url` is reached beside the issuer when private_reach names both origins.
        let before = canary.reached();
        let (_, facts) = rig.open_reaching(
            &configured_keys(
                &format!("https://rebound.test:{port}"),
                &format!("https://127.0.0.1:{port}/keys"),
            ),
            InstanceLimits::default(),
            &[
                format!("https://rebound.test:{port}"),
                format!("https://127.0.0.1:{port}"),
            ],
        );
        assert!(
            !facts
                .iter()
                .any(|fact| matches!(fact.outcome, Outcome::Denied(_))),
            "the allowlisted issuer and key set are not refused by the guard: {facts:?}"
        );
        assert!(
            canary.reached() >= before + 2,
            "the discovery and the key-set fetch both reached the far end private_reach names"
        );

        // 2 and 3. A discovered key set: the operator wrote only the issuer, a loopback far end that serves its
        // discovery document (in plaintext, which the operator accepts for it), and allowlisted its origin.
        let unwritten = Canary::start();
        let issuer = Issuer::start();
        let listed = [issuer.url()];
        // Its host AND port equal the issuer's, the origin private_reach names: fetched, no refusal.
        issuer.name_jwks(&format!("{}/keys", issuer.url()));
        let (_, facts) =
            rig.open_reaching(&discovering(&issuer.url()), plaintext_accepted(), &listed);
        assert!(
            issuer.served("/.well-known/openid-configuration") > 0,
            "the private issuer private_reach names served its discovery document: {facts:?}"
        );
        assert!(
            issuer.served("/keys") > 0,
            "a discovered key set at the allowlisted origin is fetched: {facts:?}"
        );
        assert!(
            !facts
                .iter()
                .any(|fact| matches!(fact.outcome, Outcome::Denied(_))),
            "a discovered key set at the allowlisted origin is not refused: {facts:?}"
        );
        // A private host and port nobody allowlisted, in every private form: the first is the issuer's own host at
        // another port.
        let keys_fetched = issuer.served("/keys");
        for issuer_form in private_issuers(unwritten.port()) {
            let jwks = format!("{issuer_form}/keys");
            issuer.name_jwks(&jwks);
            let documents = issuer.served("/.well-known/openid-configuration");
            let (_, facts) =
                rig.open_reaching(&discovering(&issuer.url()), plaintext_accepted(), &listed);
            assert!(
                issuer.served("/.well-known/openid-configuration") > documents,
                "`{jwks}`: the allowlisted issuer served the document naming it: {facts:?}"
            );
            assert!(
                denied_open_web(&facts, DEST_INTERNAL),
                "`{jwks}`: the guard refused the discovered key set on a private host nobody allowlisted as \
                 internal in the open-web class: {facts:?}"
            );
            assert_eq!(
                unwritten.reached(),
                0,
                "`{jwks}`: no dial reached the private host nobody allowlisted"
            );
        }
        assert_eq!(
            issuer.served("/keys"),
            keys_fetched,
            "no refused key set was fetched from the issuer instead"
        );
    }

    /// Row 3: the deployment's allowance (`outbound.block_private_addresses: false`) admits a private issuer too:
    /// the discovery fetch is dialed and reaches the far end, and the guard records no refusal.
    #[test]
    fn a_private_idp_is_dialed_when_the_deployment_allows_private_addresses() {
        let canary = Canary::start();
        let port = canary.port();
        let rig = OidcRig::new(&private_allowed());
        for issuer in [
            format!("https://127.0.0.1:{port}"),
            format!("https://rebound.test:{port}"),
        ] {
            let before = canary.reached();
            let (opened, facts) = rig.open(&discovering(&issuer));
            assert!(
                !facts
                    .iter()
                    .any(|fact| matches!(fact.outcome, Outcome::Denied(_))),
                "`{issuer}`: the allowed private issuer is not refused by the guard: {facts:?}"
            );
            assert!(
                canary.reached() > before,
                "`{issuer}`: the discovery fetch reached the allowed private issuer"
            );
            // The far end speaks no TLS and serves no document: the open still fails, at the far end, not the guard.
            assert!(!opened, "`{issuer}`: no discovery document was served");
        }
    }

    /// Row 4: cloud metadata is refused as an issuer under both postures, so no allowance makes an identity provider
    /// a metadata reader.
    #[test]
    fn a_metadata_idp_is_refused_whatever_the_posture() {
        for destinations in [owner_default(), private_allowed()] {
            let rig = OidcRig::new(&destinations);
            for issuer in [
                "https://169.254.169.254",
                "https://metadata.google.internal",
            ] {
                let (opened, facts) = rig.open_result(&discovering(issuer));
                let host = issuer.trim_start_matches("https://");
                let error = opened.expect_err(&format!(
                    "`{issuer}` ({destinations:?}): a metadata issuer fails the open"
                ));
                assert!(
                    error.contains("BUSBAR-3132")
                        && error.contains(&format!("cloud-metadata host '{host}'")),
                    "`{issuer}` ({destinations:?}): the open refuses the metadata endpoint with BUSBAR-3132: {error}"
                );
                assert!(
                    facts.is_empty(),
                    "`{issuer}` ({destinations:?}): refused at open, before any fetch: {facts:?}"
                );
            }
        }
    }
}
