// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Real SDK -> Registry CHECK/live OPEN -> Driver -> HostNeeds admission ordering.

use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use busbar_contract::secret_ref::SecretRef;
use busbar_contract::secure::SecureVec;
use busbar_kernel::custody::{CustodyDenied, HeldView, Leased, RoundValues, SecretCustody};
use busbar_kernel::plugin_config::{Binder, ConfigBinder};
use busbar_kernel::plugin_records::{
    ChainRead, CommitOp, CommitOutcome, PluginRecords, RecordsDenied, Scope,
};
use busbar_plugin_loader::instance::{
    Ceilings, ImagesBuilder, InstanceSpec, OpenError, OpenPurpose, Registry,
};
use busbar_plugin_sdk::host_side::caller::{BoxFut, Caller, InstanceLimits};
use busbar_plugin_sdk::host_side::needs::{DirNeed, NeedErr, NeedOut};
use busbar_ports::binder::RefSource;
use busbar_ports::CallCx;

use crate::guard::{Guard, Resolve, Resolved};
use crate::need::judge::Judge;
use crate::need::{Admission, Dial, Dialled, FetchReq, HostNeeds, NeedIo, NeedLimits, TlsPlan};

mod fixture {
    use busbar_contract::json::{JsonValueTrait as _, Value};
    use busbar_plugin_sdk::fail::refused::R_INVALID;
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::{need, ChainBytes, SecretHandle, TrustHandle};
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::Reply;
    use busbar_plugin_sdk::Secret;

    pub struct Probe;

    fn config(bytes: &[u8]) -> Result<Value, Fail> {
        busbar_contract::json::parse(bytes)
            .map_err(|_| Fail::refused_because(R_INVALID, "fixture config"))
    }

    fn class(config: &Value, key: &str) -> u32 {
        config[key].as_u64().unwrap_or(0) as u32
    }

    impl Open for Probe {
        async fn open(_: &'static Host, bytes: ChainBytes) -> Result<Self, Fail> {
            let config = bytes.with(config)?;
            let Some(op) = config["op"].as_str() else {
                return Ok(Self);
            };
            let dest = config["dest"].as_str().unwrap();
            let egress = class(&config, "class");
            let mutual = class(&config, "tls") == 2;
            let sni = config["sni"].as_str().unwrap_or("");
            let expected = if egress > 4 {
                need::NeedErr::Invalid
            } else {
                need::NeedErr::Denied
            };
            let denied = match op {
                "open" => {
                    let tls = if mutual {
                        need::Tls::Mutual {
                            sni,
                            alpn: &[],
                            trust: TrustHandle(0),
                            cert: SecretHandle(1),
                        }
                    } else {
                        need::Tls::Required {
                            sni,
                            alpn: &[],
                            trust: TrustHandle(0),
                        }
                    };
                    if config["allow"].as_bool() == Some(true) {
                        let first = need::open(dest, tls, egress).await.map_err(Fail::from)?;
                        need::close(first.conn, true).await.map_err(Fail::from)?;
                        let second = need::open(dest, tls, egress).await.map_err(Fail::from)?;
                        if !second.reused {
                            return Err(Fail::refused_because(
                                R_INVALID,
                                "expected real reuse set reuse",
                            ));
                        }
                        need::close(second.conn, true).await.map_err(Fail::from)?;
                        return Ok(Self);
                    }
                    need::open(dest, tls, egress).await.err() == Some(expected)
                }
                "fetch" => {
                    let request = need::Fetch {
                        method: "GET",
                        url: dest,
                        headers: &[],
                        body: &[],
                        max_body: 32,
                        trust: TrustHandle(0),
                        cert: mutual.then_some(SecretHandle(1)),
                        egress,
                    };
                    need::fetch(&request).await.err() == Some(expected)
                }
                // The same request as a status-only FETCH (core 2.0): it is judged at the same gates.
                "fetch_status" => {
                    let request = need::Fetch {
                        method: "GET",
                        url: dest,
                        headers: &[],
                        body: &[],
                        max_body: 0,
                        trust: TrustHandle(0),
                        cert: mutual.then_some(SecretHandle(1)),
                        egress,
                    };
                    need::fetch_status(&request).await.err() == Some(expected)
                }
                _ => return Err(Fail::refused_because(R_INVALID, "fixture operation")),
            };
            if !denied {
                return Err(Fail::refused_because(R_INVALID, "expected denied Need"));
            }
            Ok(Self)
        }

        fn check(_: &Host, bytes: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            let config = config(bytes)?;
            if let Some(op) = config["check_op"].as_str() {
                let dest = config["check_dest"].as_str().unwrap();
                let egress = class(&config, "check_class");
                match op {
                    "open" => {
                        ends.open(dest, class(&config, "check_tls"), egress);
                    }
                    "fetch" => {
                        ends.fetch(dest, egress);
                    }
                    _ => return Err(Fail::refused_because(R_INVALID, "fixture check operation")),
                }
            }
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.schema(r#"{"type":"object"}"#);
            // INTERFACE-MOVE row 17: the operator's `check_dest` names the private-reach endpoint `check` states.
            d.endpoint_path(
                busbar_plugin_sdk::records::endpoint_purpose::FETCH,
                "/check_dest",
            );
            d.item_text(
                busbar_plugin_sdk::secret::tag::D_REF_SCHEMA,
                r#"{"type":"object"}"#,
            );
        }
    }

    impl Secret for Probe {
        async fn resolve(&self, _: &'static Host, _: ChainBytes) -> Result<Reply, Fail> {
            Err(Fail::refused_because(R_INVALID, "unused fixture resolve"))
        }
    }

    busbar_plugin_sdk::plugin!(Secret, Probe, name: "fixture-network-authority");
}

#[derive(Default)]
struct Effects {
    dns: AtomicUsize,
    dial: AtomicUsize,
    fetch: AtomicUsize,
    reuse_set: AtomicUsize,
    custody: AtomicUsize,
    /// FETCHes that reached the transport flagged status-only (not part of `snapshot`).
    status_only: AtomicUsize,
}

impl Effects {
    fn snapshot(&self) -> [usize; 5] {
        [
            &self.dns,
            &self.dial,
            &self.fetch,
            &self.reuse_set,
            &self.custody,
        ]
        .map(|value| value.load(Ordering::SeqCst))
    }
}

struct Resolver(Arc<Effects>);
impl Resolve for Resolver {
    fn resolve(&self, _: &str, done: Resolved) {
        self.0.dns.fetch_add(1, Ordering::SeqCst);
        done(Ok(vec!["10.20.30.40".parse().unwrap()]));
    }
}

struct Io(Arc<Effects>);
impl NeedIo for Io {
    type Conn = ();
    async fn timeout<F: Future + Send>(
        &self,
        _: Duration,
        future: F,
    ) -> Result<F::Output, NeedErr> {
        Ok(future.await)
    }
    async fn dial(&self, _: Dial<'_>) -> Result<Dialled<()>, NeedErr> {
        self.0.dial.fetch_add(1, Ordering::SeqCst);
        Ok(Dialled {
            conn: (),
            alpn: "".into(),
            resumed: false,
            channel_binding: crate::tls::client::EndPointBinding::default(),
        })
    }
    async fn upgrade(&self, _: (), _: TlsPlan<'_>, _: Duration) -> Result<Dialled<()>, NeedErr> {
        panic!("denied OPEN cannot upgrade")
    }
    async fn write(&self, _: &mut (), _: &[u8], _: Duration) -> Result<usize, NeedErr> {
        panic!("denied OPEN cannot write")
    }
    async fn read(&self, _: &mut (), _: &mut [u8], _: Duration) -> Result<usize, NeedErr> {
        panic!("denied OPEN cannot read")
    }
    fn healthy(&self, _: &()) -> bool {
        self.0.reuse_set.fetch_add(1, Ordering::SeqCst);
        true
    }
    async fn fetch(
        &self,
        req: FetchReq<'_>,
        admission: &dyn Admission,
        _: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        self.0.fetch.fetch_add(1, Ordering::SeqCst);
        if req.need.status_only {
            self.0.status_only.fetch_add(1, Ordering::SeqCst);
        }
        let (host, port) = crate::need::judge::split_url(req.need.url)?;
        admission.dial(&host, port, true).await?;
        Err(NeedErr::Denied)
    }
}

struct Custody(Arc<Effects>);
impl SecretCustody for Custody {
    async fn resolve(&self, _: &Caller<'_>, _: u32) -> Result<Arc<SecureVec>, CustodyDenied> {
        self.0.custody.fetch_add(1, Ordering::SeqCst);
        Err(CustodyDenied::Denied)
    }
    fn generation(&self, _: &Caller<'_>, _: u32) -> u64 {
        self.0.custody.fetch_add(1, Ordering::SeqCst);
        0
    }
    fn resolve_ref<'a>(
        &'a self,
        _: CallCx,
        _: &'a SecretRef,
    ) -> BoxFut<'a, Result<Leased, CustodyDenied>> {
        panic!("network test cannot resolve a core secret")
    }
    fn seed(&self, _: u64, _: RoundValues) {}
    fn unseed(&self, _: u64) {}
    fn held(&self, _: u64, _: u32) -> Option<HeldView> {
        None
    }
}

struct DeniedRefs;
impl RefSource for DeniedRefs {
    fn resolve<'a>(
        &'a self,
        _: u64,
        _: u32,
        _: u32,
        _: &'a SecretRef,
    ) -> BoxFut<'a, Option<SecureVec>> {
        panic!("fixture config has no reference paths")
    }
}

#[derive(Clone, Copy)]
pub(crate) struct DeniedRecords;

impl PluginRecords for DeniedRecords {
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
pub(crate) struct DeniedDirectory;

impl busbar_kernel::directory::PluginDirectory for DeniedDirectory {
    fn apply(
        &self,
        _who: &Caller<'_>,
        _need: DirNeed<'_>,
        _out: &mut NeedOut<'_>,
    ) -> impl core::future::Future<Output = Result<(), NeedErr>> + Send {
        std::future::ready(Err(NeedErr::Unavailable))
    }
}

type NativeNeeds = HostNeeds<Custody, DeniedRecords, DeniedDirectory, Io, Resolver>;

struct Harness {
    registry: Registry,
    needs: Arc<NativeNeeds>,
    effects: Arc<Effects>,
    refs: Arc<dyn RefSource>,
    _process: busbar_plugin_loader::process::ProcessResources,
}

impl Harness {
    fn new() -> Self {
        let process = busbar_plugin_loader::process::ProcessResources::new().unwrap();
        let binder: Arc<dyn ConfigBinder> = Arc::new(Binder::new(Arc::default(), Vec::new()));
        let mut images = ImagesBuilder::new(
            &busbar_plugin_loader::host_fns::HOST,
            Arc::clone(process.slots()),
            Ceilings::DEFAULT,
        );
        images
            .admit(busbar_plugin_loader::admit::admit_linked(&fixture::PLUGIN).unwrap())
            .unwrap();
        let registry = Registry::new(
            images.finish(),
            Arc::clone(&binder),
            Arc::clone(process.ids()),
        );
        let effects = Arc::new(Effects::default());
        let guard = Guard::default();
        guard.publish_own(&[9443], &["10.20.30.40".parse().unwrap()]);
        let needs = Arc::new(HostNeeds::new(
            Io(Arc::clone(&effects)),
            Judge::new(guard, Resolver(Arc::clone(&effects))),
            Custody(Arc::clone(&effects)),
            DeniedRecords,
            DeniedDirectory,
            binder,
            NeedLimits::default(),
        ));
        Self {
            registry,
            needs,
            effects,
            refs: Arc::new(DeniedRefs),
            _process: process,
        }
    }

    async fn open(
        &self,
        name: &str,
        config: busbar_contract::json::Value,
    ) -> Arc<dyn busbar_ports::secret::SecretPort> {
        self.try_open(name, config)
            .await
            .unwrap_or_else(|error| panic!("{name}: {error:?}"))
    }

    /// [`Harness::open`] for an instance whose operator names `reach` in its `private_reach`.
    async fn open_reaching(
        &self,
        name: &str,
        config: busbar_contract::json::Value,
        reach: &[&str],
    ) -> Arc<dyn busbar_ports::secret::SecretPort> {
        let reach: Vec<busbar_ports::binder::ReachOrigin> = reach
            .iter()
            .map(|entry| busbar_ports::binder::ReachOrigin::parse(entry).expect("an origin"))
            .collect();
        self.try_open_reaching(name, config, &reach)
            .await
            .unwrap_or_else(|error| panic!("{name}: {error:?}"))
    }

    async fn try_open(
        &self,
        name: &str,
        config: busbar_contract::json::Value,
    ) -> Result<Arc<dyn busbar_ports::secret::SecretPort>, OpenError> {
        self.try_open_reaching(name, config, &[]).await
    }

    async fn try_open_reaching(
        &self,
        name: &str,
        config: busbar_contract::json::Value,
        private_reach: &[busbar_ports::binder::ReachOrigin],
    ) -> Result<Arc<dyn busbar_ports::secret::SecretPort>, OpenError> {
        let bytes = busbar_contract::json::to_vec(&config).unwrap();
        let spec = InstanceSpec {
            purpose: OpenPurpose::Canonical,
            identity: "fixture-network-authority",
            name,
            config_json: &bytes,
            limits: InstanceLimits::default(),
            public_url: None,
            caller_upstreams: &[],
            token_exchange_upstreams: &[],
            route_auth: None,
            expected_units: None,
            private_reach,
            store_migration: None,
        };
        self.registry
            .open_secret(&spec, &self.needs, &self.refs)
            .await
    }
}

#[tokio::test]
async fn real_native_driver_admits_exact_check_authority_before_network_and_custody() {
    use busbar_contract::json::json;
    let harness = Harness::new();
    let host = "private.example:8443";
    let url = "https://private.example:8443/secret";

    // Retain real opened instances with each privileged endpoint. Another runtime identity
    // claiming exactly the same hostname/class must not inherit either frozen registration.
    let foreign_open = harness
        .open(
            "registered-open",
            json!({
                "check_op":"open", "check_dest":host, "check_class":2, "check_tls":1
            }),
        )
        .await;
    let foreign_fetch = harness
        .open(
            "registered-fetch",
            json!({
                "check_op":"fetch", "check_dest":url, "check_class":4
            }),
        )
        .await;
    assert_eq!(harness.effects.snapshot(), [0; 5]);

    // Positive controls prove the same real Driver reaches the counting transport only when
    // CHECK and the live Need agree. Keep its actual reusable pool entry alive for foreign attempts.
    // The private far end is reached under its operator's reach (`private_reach`), never the class alone.
    let open = harness
        .open_reaching(
            "allowed-open",
            json!({
                "check_op":"open","check_dest":host,"check_class":2,"check_tls":1,
                "op":"open","dest":host,"class":2,"tls":1,"allow":true
            }),
            &["tcp://private.example:8443"],
        )
        .await;
    assert_eq!(harness.effects.snapshot(), [1, 1, 0, 3, 0]);

    for op in ["open", "fetch", "fetch_status"] {
        for class in [2, 4, 15] {
            for tls in [1, 2] {
                let before = harness.effects.snapshot();
                let port = harness.open(&format!("forged-{op}-{class}-{tls}"), json!({
                    "op":op, "dest":if op=="open" {host} else {url}, "class":class, "tls":tls
                })).await;
                assert_eq!(
                    harness.effects.snapshot(),
                    before,
                    "{op} class {class} TLS {tls}"
                );
                drop(port);
            }
        }
    }

    for (index, config) in [
        json!({"check_op":"open","check_dest":host,"check_class":2,"check_tls":1,
               "op":"open","dest":"private.example:8444","class":2,"tls":1}),
        json!({"check_op":"open","check_dest":host,"check_class":2,"check_tls":1,
               "op":"open","dest":host,"class":4,"tls":1}),
        json!({"check_op":"open","check_dest":host,"check_class":2,"check_tls":1,
               "op":"open","dest":host,"class":2,"tls":2}),
        json!({"check_op":"open","check_dest":host,"check_class":2,"check_tls":1,
               "op":"fetch","dest":url,"class":2,"tls":1}),
        json!({"check_op":"fetch","check_dest":url,"check_class":2,
               "op":"open","dest":host,"class":2,"tls":1}),
        json!({"check_op":"fetch","check_dest":url,"check_class":2,
               "op":"fetch","dest":url,"class":2,"tls":2}),
        json!({"check_op":"fetch","check_dest":url,"check_class":4,
               "op":"fetch","dest":url,"class":2,"tls":1}),
        // A status-only FETCH inherits nothing a full FETCH would not: another host, another class,
        // another TLS mode and an OPEN registration are each denied before the network.
        json!({"check_op":"fetch","check_dest":url,"check_class":2,
               "op":"fetch_status","dest":"https://private.example:8444/secret","class":2,"tls":1}),
        json!({"check_op":"fetch","check_dest":url,"check_class":4,
               "op":"fetch_status","dest":url,"class":2,"tls":1}),
        json!({"check_op":"fetch","check_dest":url,"check_class":2,
               "op":"fetch_status","dest":url,"class":2,"tls":2}),
        json!({"check_op":"open","check_dest":host,"check_class":2,"check_tls":1,
               "op":"fetch_status","dest":url,"class":2,"tls":1}),
        // BUSBAR-6014: a TLS name offered other than the dialled host is denied before the pool,
        // DNS and the dial (the dial names a host, not an IP literal).
        json!({"check_op":"open","check_dest":host,"check_class":2,"check_tls":1,
               "op":"open","dest":host,"class":2,"tls":1,"sni":"other.example"}),
        json!({"check_op":"open","check_dest":host,"check_class":2,"check_tls":1,
               "op":"open","dest":host,"class":2,"tls":1,"sni":"private.example.evil.test"}),
    ]
    .into_iter()
    .enumerate()
    {
        let before = harness.effects.snapshot();
        let port = harness
            .open(&format!("changed-intent-{index}"), config)
            .await;
        assert_eq!(harness.effects.snapshot(), before);
        drop(port);
    }

    let fetch = harness
        .open(
            "allowed-fetch",
            json!({
                "check_op":"fetch","check_dest":url,"check_class":2,
                "op":"fetch","dest":url,"class":2,"tls":1
            }),
        )
        .await;
    assert_eq!(harness.effects.snapshot(), [2, 1, 1, 3, 0]);
    assert_eq!(harness.effects.status_only.load(Ordering::SeqCst), 0);
    // The positive control of the status-only FETCH: with the same CHECK authority it reaches the same
    // transport seam, flagged, and its one connection is judged by the same dial (one more lookup, one
    // more fetch, nothing else).
    let fetch_status = harness
        .open(
            "allowed-fetch-status",
            json!({
                "check_op":"fetch","check_dest":url,"check_class":2,
                "op":"fetch_status","dest":url,"class":2,"tls":1
            }),
        )
        .await;
    assert_eq!(harness.effects.snapshot(), [3, 1, 2, 3, 0]);
    assert_eq!(harness.effects.status_only.load(Ordering::SeqCst), 1);
    // Checked privileges still pass immutable metadata, own-listener and class4 address policy.
    // A CHECK declaring a cloud-metadata endpoint is refused at open (KA-F34, BUSBAR-3132), before
    // any lookup, dial or custody: no instance exists to try it.
    let before = harness.effects.snapshot();
    let metadata = "169.254.169.254:443";
    match harness
        .try_open(
            "protected-metadata",
            json!({
                "check_op":"open","check_dest":metadata,"check_class":2,"check_tls":1,
                "op":"open","dest":metadata,"class":2,"tls":1
            }),
        )
        .await
    {
        Err(OpenError::Config { text, .. }) => assert!(
            text.starts_with("BUSBAR-3132: protected-metadata ")
                && text.contains("cloud-metadata host '169.254.169.254'"),
            "{text}"
        ),
        Err(other) => panic!("a metadata endpoint must be refused as BUSBAR-3132: {other:?}"),
        Ok(_) => panic!("an instance declaring a cloud-metadata endpoint opened"),
    }
    assert_eq!(harness.effects.snapshot(), before);
    for (index, (dest, class, additional_dns)) in [("private.example:9443", 2, 1), (host, 4, 1)]
        .into_iter()
        .enumerate()
    {
        let mut expected = harness.effects.snapshot();
        expected[0] += additional_dns;
        let port = harness
            .open(
                &format!("protected-{index}"),
                json!({
                    "check_op":"open","check_dest":dest,"check_class":class,"check_tls":1,
                    "op":"open","dest":dest,"class":class,"tls":1
                }),
            )
            .await;
        assert_eq!(harness.effects.snapshot(), expected);
        drop(port);
    }
    drop((foreign_open, foreign_fetch, open, fetch, fetch_status));
}
