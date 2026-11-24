// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! AN OIDC PROVIDER ON A PRIVATE ADDRESS IS REFUSED AT THE NATIVE OPEN UNLESS THE DEPLOYMENT ALLOWS IT (PROOF-078,
//! LEDGER S-R23 and F-5: the port of the deleted `the_linked_oidc_plugins_needs_refuse_a_private_idp_unless_allowlisted`).
//!
//! The OIDC product's MIN-3 image (`busbar-auth-oidc`, a separate plugin the default distribution does not link) is
//! dropped in exactly as production admits it (the signed image through the loader's `admit`, from the library
//! `scripts/test-libs.sh` builds at the product pin and names in `BUSBAR_TEST_AUTH_OIDC_CDYLIB`) and opened through
//! the real registry and the real Need handlers (`HostNeeds` over the production network owner, `ServingConnector`).
//! Its `open` fetches the issuer's discovery document and its key set as FETCH Needs in the open-web class; the
//! plugin holds no address rule of its own, so only the deployment's one destination guard decides.
//!
//! 1. Under the owner default (`outbound.block_private_addresses: true`) an issuer or key set on a private address
//!    (RFC 1918, loopback, CGNAT, IPv6 unique-local; written as an address or a name that answers one) is refused
//!    with `DEST_INTERNAL` in the open-web class: an issuer the open must discover fails the open, a configured key
//!    set's refusal leaves the instance with no keys, and no connection reaches the far end.
//! 2. The allowance: 1.6.0 has no global allow-list (`advanced.allow_destinations` is removed, and a registration's
//!    `allow_private` never applies to the open-web class), so the one operator statement that admits a private
//!    identity provider is `outbound.block_private_addresses: false`. Under it the same private issuer is dialed:
//!    the far end is reached and the guard records no refusal.
//! 3. Cloud metadata is refused under either posture, so no allowance turns an identity provider into a metadata
//!    reader.

#![cfg(unix)]

use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use busbar_contract::abi::host::conn::connector::{
    EGRESS_OPEN_WEB, EGRESS_OPERATOR_INFRASTRUCTURE,
};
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
use busbar_plugin_abi::host_side::caller::{BoxFut, Caller, InstanceLimits};
use busbar_plugin_abi::host_side::needs::{DirNeed, NeedErr, NeedOut};
use busbar_plugin_loader::instance::{
    Ceilings, ImagesBuilder, InstanceSpec, OpenPurpose, Registry,
};
use busbar_ports::binder::RefSource;
use busbar_ports::CallCx;

/// The variable `scripts/test-libs.sh` exports for the OIDC product's dropped-in image (its `oidc` row).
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

/// The one operator allowance 1.6.0 has for a private identity provider: the private-address refusal off.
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

/// The OIDC image's bytes, as `scripts/test-libs.sh` built them at the product pin. A missing library is the job's
/// set-up failure, never a skipped test.
fn oidc_image() -> Vec<u8> {
    busbar_plugin_loader::test_host::needs_dropped_in_plugins(OIDC_IMAGE);
    let path = std::env::var_os(OIDC_IMAGE).unwrap_or_else(|| {
        panic!("{OIDC_IMAGE} names no library: provision it with scripts/test-libs.sh (row `oidc`)")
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
            &busbar_plugin_abi::host_side::HOST,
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
        let _ = self.observations.drain();
        let bytes = busbar_contract::json::to_vec(settings).expect("json");
        let name = format!("oidc-{}", self.opened.fetch_add(1, Ordering::SeqCst));
        let spec = InstanceSpec {
            purpose: OpenPurpose::Canonical,
            identity: OIDC,
            name: &name,
            config_json: &bytes,
            limits: InstanceLimits::default(),
            public_url: None,
            caller_upstreams: &[],
            token_exchange_upstreams: &[],
            route_auth: None,
            store_migration: None,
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

    /// The image's own declaration: discovery and the key set are FETCH Needs in the open-web class, never operator
    /// infrastructure (the only class a registration's private reach rides), so no OIDC setting carries a private
    /// reach of its own.
    #[test]
    fn the_oidc_images_discovery_and_key_set_are_open_web_fetches() {
        let rig = OidcRig::new(&owner_default());
        let declared = rig.declared(&configured_keys(
            "https://idp.example",
            "https://idp.example/keys",
        ));
        assert_eq!(declared.len(), 2, "discovery and the key set: {declared:?}");
        for (op, class, dest) in declared {
            assert_eq!(op, busbar_plugin_abi::need::op::FETCH, "{dest}");
            assert_eq!(class, EGRESS_OPEN_WEB, "{dest}");
            assert_ne!(
                class, EGRESS_OPERATOR_INFRASTRUCTURE,
                "{dest}: an identity provider's document never carries a private reach"
            );
        }
    }

    /// Row 1: under the owner default, every private issuer fails the open of an instance that must discover it,
    /// with the guard's `DEST_INTERNAL` in the open-web class, and no connection reaches the far end. A configured
    /// key set on a private address is refused the same way at the key-set fetch.
    #[test]
    fn a_private_idp_is_refused_at_the_native_open_under_the_owner_default() {
        let canary = Canary::start();
        let rig = OidcRig::new(&owner_default());
        for issuer in private_issuers(canary.port()) {
            let (opened, facts) = rig.open(&discovering(&issuer));
            assert!(
                !opened,
                "`{issuer}`: an issuer the open cannot discover fails the open"
            );
            assert!(
                denied_open_web(&facts, DEST_INTERNAL),
                "`{issuer}`: the guard refused the discovery fetch as internal in the open-web class: {facts:?}"
            );
            assert_eq!(
                canary.reached(),
                0,
                "`{issuer}`: no dial reached the far end"
            );
        }

        let port = canary.port();
        let (_, facts) = rig.open(&configured_keys(
            &format!("https://rebound.test:{port}"),
            &format!("https://127.0.0.1:{port}/keys"),
        ));
        assert!(
            facts
                .iter()
                .filter(|fact| fact.outcome == Outcome::Denied(DEST_INTERNAL)
                    && fact.class == Some(EGRESS_OPEN_WEB))
                .count()
                >= 2,
            "both the discovery and the key-set fetch are refused as internal: {facts:?}"
        );
        assert_eq!(canary.reached(), 0, "no key-set fetch reached the far end");
    }

    /// Row 2: the deployment's allowance (`outbound.block_private_addresses: false`) admits the same private
    /// issuer: the discovery fetch is dialed and reaches the far end, and the guard records no refusal. This is the
    /// positive control of row 1: there, only the guard stopped the dial.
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

    /// Row 3: cloud metadata is refused as an issuer under both postures, so no allowance makes an identity provider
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
