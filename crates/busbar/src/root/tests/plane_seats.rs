// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! K9: what the boot composes into a MIN-3 plane seat from the configured upstreams. The plane is an ffi handle, so
//! the seat's request path runs in the image suite (W2-SW-PLANE e2e); these are the seams the boot builds: the
//! seat's walk and carrier over the shared upstream table, its needs on the connection table, the transport
//! acceptance it is held to, and the process-tree containment of a stdio child.

use busbar_contract::json::JsonContainerTrait as _;
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::task::{Context, Poll};

use crate::root::adapters::RetainedBreaker;
use busbar_contract::conn::{ConnError, ConnId, Conns, Piece, PollConns, Ticket};
use busbar_contract::json::json;
use busbar_contract::rendering::ReadNeed;
use busbar_contract::services::Caller;
use busbar_contract::transport::trust::Anchors;
use busbar_contract::transport::ConnFacts;
use busbar_kernel::channels::budget::{ChannelBudget, Claim, UnitBudget};
use busbar_kernel::channels::carrier::Wires;
use busbar_kernel::channels::ChannelReq;
use busbar_kernel::upstreams::{ProgramPin, StdioCommand, UpstreamTls};
use busbar_plugin_sdk::fail::FaultReason;
use busbar_plugin_sdk::plane::CARRIER_STDIO;
use busbar_plugin_sdk::records::Records;
use busbar_ports::plane::{PlaneIn, PlaneOut, PlaneSession, RouteInfo, TargetIn, UsageClass};
use busbar_ports::{CallCx, PortError};
// Used only by the process-tree test, which reads `/proc` and so runs on Linux alone.
#[cfg(target_os = "linux")]
use std::time::Instant;
#[cfg(target_os = "linux")]
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

fn refused() -> PortError {
    PortError::Refused {
        code: 1,
        text: "no".into(),
        error: None,
    }
}

fn caller() -> Caller {
    Caller::for_test("mcp".into(), busbar_contract::kinds::codes::KindCode::Plane)
}

/// A plane that states nothing and answers nothing (no FB_PROBES).
struct Quiet;

impl PlanePort for Quiet {
    fn routes(&self) -> &[RouteInfo] {
        &[]
    }
    fn protocols(&self) -> &[Box<str>] {
        &[]
    }
    fn usage_classes(&self) -> &[UsageClass] {
        &[]
    }
    fn usage_shared(&self) -> std::sync::Arc<[UsageClass]> {
        Default::default()
    }
    fn facts(&self) -> u64 {
        0
    }
    fn tick_s(&self) -> Option<u64> {
        None
    }
    fn admin_openapi(&self) -> Option<&str> {
        None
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
        _: &PlaneIn<'_>,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
    fn probe(
        &self,
        _: &TargetIn<'_>,
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<PlaneSession, PortError> {
        Err(refused())
    }
    fn demux(&self, _: &str, _: &[u8], _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        Err(refused())
    }
    fn admin<'a>(
        &'a self,
        _: CallCx,
        _: u32,
        _: &'a [u8],
    ) -> BoxFut<'a, Result<Vec<u8>, PortError>> {
        Box::pin(async move { Err(refused()) })
    }
}

/// A connection table that records the needs declared on it and the anchors sealed, and opens nothing.
#[derive(Default)]
struct Table {
    declared: Mutex<Vec<(InstanceId, NeedId, String)>>,
    anchored: Mutex<Vec<(NeedId, String, Option<String>)>>,
    /// The private reach each anchoring sealed, by need.
    reached: Mutex<Vec<(NeedId, bool)>>,
}

impl Conns for Table {
    fn open(&self, _: InstanceId, _: NeedId, _: &OpenDesc<'_>) -> Result<ConnId, ConnError> {
        Err(ConnError::Refused)
    }
    fn write(
        &self,
        _: InstanceId,
        _: ConnId,
        _: &[u8],
        _: bool,
        _: bool,
    ) -> Result<usize, ConnError> {
        Err(ConnError::Refused)
    }
    fn read(&self, _: InstanceId, _: ConnId, _: Ticket, _: &mut [u8]) -> Result<Piece, ConnError> {
        Err(ConnError::Refused)
    }
    fn wait(&self, _: InstanceId, _: &[ConnId], _: Ticket) -> Result<usize, ConnError> {
        Err(ConnError::Refused)
    }
    fn facts(&self, _: InstanceId, _: ConnId) -> Result<ConnFacts, ConnError> {
        Ok(ConnFacts::default())
    }
    fn close(&self, _: InstanceId, _: ConnId) -> Result<(), ConnError> {
        Ok(())
    }
}

impl PollConns for Table {
    fn poll_read(
        &self,
        _: InstanceId,
        _: ConnId,
        _: &mut Context<'_>,
        _: &mut [u8],
    ) -> Poll<Result<Piece, ConnError>> {
        Poll::Ready(Err(ConnError::Refused))
    }
}

impl Table {
    /// The seat's `declare`, recorded.
    fn declare(
        &self,
        owner: InstanceId,
        need: NeedId,
        spec: &ReadNeed,
        target: Option<&str>,
        _: Option<&str>,
    ) -> Result<(), ConnError> {
        assert!(
            target.is_none(),
            "no target is pinned: the guard judges every dial"
        );
        self.declared
            .lock()
            .unwrap()
            .push((owner, need, spec.transport.clone()));
        Ok(())
    }

    /// The seat's `anchor`, recorded.
    fn anchor(
        &self,
        _: InstanceId,
        need: NeedId,
        _: &str,
        target: &str,
        anchors: &Anchors,
    ) -> Result<(), ConnError> {
        self.anchored
            .lock()
            .unwrap()
            .push((need, target.to_owned(), anchors.key_pin.clone()));
        self.reached
            .lock()
            .unwrap()
            .push((need, anchors.private_reach));
        Ok(())
    }
}

/// The seat's connection table whose declaring calls record into `table` and whose connections ride
/// `conns`, built into the walk's connection calls once, as `ConnTable::installed` builds the
/// connector's.
fn table_over(table: &Arc<Table>, conns: Arc<dyn PollConns>) -> ConnTable {
    let (declaring, anchoring) = (Arc::clone(table), Arc::clone(table));
    ConnTable {
        declare: Arc::new(
            move |owner: InstanceId,
                  need: NeedId,
                  spec: &ReadNeed,
                  target: Option<&str>,
                  trust: Option<&str>| {
                declaring.declare(owner, need, spec, target, trust)
            },
        ),
        anchor: Arc::new(
            move |owner: InstanceId,
                  need: NeedId,
                  member: &str,
                  target: &str,
                  anchors: &Anchors| {
                anchoring.anchor(owner, need, member, target, anchors)
            },
        ),
        conns: crate::root::connector::egress_conns(&conns),
    }
}

/// The seat's connection table that is `table` alone: it records what is declared and anchored and
/// opens nothing.
fn over(table: &Arc<Table>) -> ConnTable {
    table_over(table, Arc::clone(table) as Arc<dyn PollConns>)
}

/// Every reference resolves to the same value.
struct Fixed;

impl SpawnSecrets for Fixed {
    fn resolve<'a>(&'a self, _: &'a SecretRef) -> BoxFut<'a, Option<String>> {
        Box::pin(core::future::ready(Some("value".to_owned())))
    }
}

const PIN_HEX: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

fn upstreams() -> Arc<ConfiguredUpstreams> {
    let section = json!({
        "alpha": {"url": "https://alpha.example/v1", "tls": {"pin_spki": [PIN_HEX]}},
        "beta": {"url": "http://beta.internal:8080"},
        "files": {"command": {"argv": ["/opt/plane-a/files"]}},
    });
    Arc::new(
        ConfiguredUpstreams::from_config(
            section.as_object().expect("a map"),
            &BTreeMap::new(),
            &busbar_kernel::plugin_config::upstream_anchor,
        )
        .expect("the upstreams type"),
    )
}

fn shared(table: Option<ConnTable>) -> SeatShared {
    SeatShared {
        upstreams: BTreeMap::from([("mcp".to_owned(), upstreams())]),
        catalogs: BTreeMap::new(),
        channel_budgets: BTreeMap::from([("mcp".to_owned(), ChannelBudget::new().instance())]),
        breakers: BTreeMap::from([("mcp".to_owned(), Arc::new(RetainedBreaker::new()))]),
        signals: SignalRegistry::new(),
        secrets: Arc::new(Fixed),
        kernel: Arc::new(Kernel::new()),
        table,
        section_groups: BTreeMap::new(),
        trust: None,
        plane_trust: None,
        registration_auth: BTreeMap::new(),
        caller_grants: None,
        journal: Arc::default(),
        samples_head_times: false,
    }
}

/// Keyless catalog fixtures must never exercise an inbound owner or mint a credential.
struct UnusedAuth;

impl busbar_kernel::issued::IssuedCredentials for UnusedAuth {
    fn lookup<'a>(
        &'a self,
        _: u64,
        _: &'a str,
        _: &'a str,
    ) -> BoxFut<'a, busbar_contract::secure::SecureVec> {
        panic!("keyless catalog attempted issued lookup")
    }
}

impl busbar_kernel::plane_grants::ReplayGuard for UnusedAuth {
    fn claim<'a>(
        &'a self,
        _: &'a busbar_plugin_sdk::host_side::caller::Caller<'_>,
        _: &'a [u8],
        _: u64,
    ) -> BoxFut<'a, Result<bool, RecordsDenied>> {
        panic!("keyless catalog attempted replay admission")
    }
    fn claim_until<'a>(
        &'a self,
        _: &'a busbar_plugin_sdk::host_side::caller::Caller<'_>,
        _: &'a [u8],
        _: u64,
    ) -> BoxFut<'a, Result<bool, RecordsDenied>> {
        panic!("keyless catalog attempted replay admission")
    }
}

async fn catalog() -> (CatalogSeat, String, String) {
    catalog_with_registration_collision(false).await
}

async fn catalog_with_registration_collision(collision: bool) -> (CatalogSeat, String, String) {
    catalog_allocated(collision, false).await
}

/// The catalog seat of [`catalog_with_registration_collision`]. `rotated`: each model route's
/// destination is allocated one place later (the last wraps to the first), as an apply whose
/// candidate orders the routes differently allocates them (destinations are positional).
async fn catalog_allocated(collision: bool, rotated: bool) -> (CatalogSeat, String, String) {
    catalog_with_cap(collision, rotated, -1).await
}

async fn catalog_with_cap(
    collision: bool,
    rotated: bool,
    cap: i64,
) -> (CatalogSeat, String, String) {
    use super::super::{min3_auth, min3_outbound_auth, min3_provider_catalog};
    use busbar_kernel::config::grammar::{Item, ItemKind, Standing};
    use busbar_kernel::config::{self, Grammar};
    use busbar_kernel::plane_driver::provider_catalog::ProviderPlane;
    // ROOT-TERM-CUT: the plane `mcp` keeps its own member `m` and its own groups in its block
    // (members at `/models/*`, groups under the block's reserved `pools:`).
    let grammar =
        Grammar::new(Default::default(), Default::default(), Vec::new()).with_items(vec![Item {
            kind: ItemKind::Section,
            name: "mcp".to_owned(),
            module: "stub-example".to_owned(),
            image: "linked".to_owned(),
            standing: Standing::Counts,
        }]);
    const FAST: &str = "      members: [{model: m, weight: 7}]\n      breaker: {base_cooldown_secs: 37}\n      failover: {timeout_secs: 17, max_hops: 2, exclusions: [m]}\n      on_exhausted: {fallback_set: slow}\n";
    // The collision: a group of the plane's own named after the plane, the very `fast` group again.
    let collided = if collision {
        format!("    mcp:\n{FAST}")
    } else {
        String::new()
    };
    let deploy = config::deploy_from_yaml_str(
        &format!("providers:\n  p: {{api_key: none}}\nmcp:\n  models:\n    m: {{provider: p, upstream_model: wire-model, max_concurrent: 1, max_requests: {cap}, attempt_timeout_ms: 321}}\n  pools:\n    fast:\n{FAST}{collided}    slow:\n      members: [m]\n      on_exhausted: {{queue: {{max_ms: 100}}}}\n"),
        &grammar,
    ).unwrap();
    let defs = config::providers::catalog_from_str(
        "p: {protocol: wire, base_url: 'https://provider.example/api', path: /invoke}",
        &grammar,
    )
    .unwrap();
    let mut resolved = config::resolve_with_provider_planes(
        &deploy,
        &defs,
        &[ProviderPlane {
            instance: "mcp".into(),
            image: "admitted-kind-fixture".into(),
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
            settings_schema: Some(LLM_SETTINGS_SCHEMA.into()),
            caller_carriers: Vec::new(),
        }],
    )
    .unwrap();
    let plan = resolved.catalogs.remove("mcp").unwrap();
    let fast = plan.select("fast").unwrap().to_owned();
    let slow = plan.select("slow").unwrap().to_owned();
    let routes = plan.targets().len();
    let allocations = plan
        .targets()
        .keys()
        .enumerate()
        .map(|(i, pair)| {
            let i = if rotated { (i + 1) % routes } else { i };
            (
                pair.clone(),
                min3_provider_catalog::Allocation {
                    destination: busbar_contract::dest::DestinationId::new(100 + i as u64),
                    need: NeedId(100 + i as u32),
                    upgrade_need: NeedId(200 + i as u32),
                    upstream: format!("catalog-{i}").into(),
                },
            )
        })
        .collect();
    let definitions = upstreams();
    let registration = SeatMemberSet::of("mcp", &definitions).unwrap();
    let bindings = busbar_kernel::auth_bindings::ProviderBindings::default();
    let mut staged = min3_provider_catalog::prepare(
        &resolved.config,
        &plan,
        &allocations,
        &registration,
        &definitions,
        &bindings,
        &BTreeMap::new(),
    )
    .unwrap();
    let faults = crate::root::store_double::NativeFaults::open().await;
    let store = crate::root::real_store::core_over(faults).await;
    let (_directory, holds, _refresh) = busbar_kernel::directory::KernelDirectory::prepare(
        store,
        Arc::new(busbar_kernel::directory::LogEvents),
        Vec::new(),
    )
    .await
    .unwrap();
    let auth = min3_auth::AuthSet::new(
        Vec::new(),
        &holds,
        min3_auth::AuthOwners {
            issued: Arc::new(UnusedAuth),
            replay: Arc::new(UnusedAuth),
            cache: Arc::new(busbar_kernel::auth::verdicts::Verdicts::new(
                busbar_kernel::auth::verdicts::VerdictPolicy::DEFAULT,
            )),
        },
        Duration::from_secs(30),
    )
    .unwrap();
    let cache = Arc::new(busbar_kernel::custody::CredCache::new(
        busbar_kernel::custody::CredPolicy::DEFAULT,
        |_, _| panic!("keyless catalog attempted credential retry"),
        |_, _| panic!("keyless catalog attempted credential mint"),
    ));
    let prepared = min3_outbound_auth::prepare(
        &bindings,
        staged.take_auth_rows(),
        &auth,
        &BTreeMap::new(),
        cache,
    )
    .unwrap();
    let sealed = staged.seal(&prepared).unwrap();
    let (_, budgets) = lifetime_budgets(&plan, &sealed, None).unwrap();
    (
        CatalogSeat {
            budgets,
            sealed,
            groups: plan.member_sets().clone(),
            plan: Arc::new(plan),
        },
        fast,
        slow,
    )
}

/// BYOK-MODEL rule 6 and rule 9 at the root: a member with no credential of its own (a Caller source: the caller
/// brings the key) is not ASSEMBLED into the probe set, and the seat captures exactly the carriers its
/// Caller-source members read; a seat with none captures nothing. The control: every other member is probed.
#[tokio::test]
async fn a_caller_source_member_is_not_assembled_into_the_probe_set() {
    let (mut catalog, _, _) = catalog().await;
    let mut set = SeatMemberSet::of("mcp", &upstreams()).unwrap();
    extend_catalog("mcp", &mut set, &catalog).unwrap();
    assert!(
        caller_fields_of(Some(&catalog)).is_none(),
        "control: no Caller-source member, nothing captured"
    );
    let all = probe_targets(&set, Some(&catalog));
    let (pair, caller) = catalog
        .sealed
        .associations
        .iter_mut()
        .next()
        .expect("the catalog has a member");
    let pair = pair.clone();
    caller.source = busbar_kernel::auth_bindings::caller_source::UpstreamCredentialSource::Caller(
        busbar_kernel::auth_bindings::caller_source::choose_carrier(
            &[busbar_ports::auth::DeclaredCarrier {
                place: busbar_ports::auth::CarrierPlace::Header,
                field: "x-api-key".into(),
                scheme: None,
                proof: false,
            }],
            &[],
        )
        .unwrap(),
    );
    let destination = caller.destination;
    let probes = probe_targets(&set, Some(&catalog));
    assert!(
        !probes.iter().any(|probe| probe.destination == destination),
        "{pair:?}: the Caller-source member is never assembled into the probe set"
    );
    assert_eq!(
        probes.len(),
        all.iter()
            .filter(|probe| probe.destination != destination)
            .count(),
        "every other member is still probed"
    );
    assert_eq!(
        caller_fields_of(Some(&catalog))
            .as_deref()
            .and_then(|routes| routes.fields(&pair.0).map(<[Box<str>]>::to_vec)),
        Some(vec![Box::<str>::from("x-api-key")]),
        "a walk of the Caller-source member's set captures the one carrier it reads"
    );
}

/// BYOK, the walks with no pending admission (designer 2A-sec-B 16:32 RC8): such a walk captures by the seat's OWN
/// member set (the instance's registration set: `PortEgress::far_end_bound` with no receipt), and the seat's Caller
/// routes are keyed by its catalog's walk keys alone, never by that set. So even when EVERY catalog member is a
/// Caller source, the walk with no admission (a nested child's unit, a port-mount request with no governed key)
/// captures nothing; every catalog set captures its carrier (the control).
#[tokio::test]
async fn the_seat_s_own_member_set_is_never_a_caller_route() {
    let (mut catalog, _, _) = catalog().await;
    let mut set = SeatMemberSet::of("mcp", &upstreams()).unwrap();
    extend_catalog("mcp", &mut set, &catalog).unwrap();
    let carrier = busbar_kernel::auth_bindings::caller_source::choose_carrier(
        &[busbar_ports::auth::DeclaredCarrier {
            place: busbar_ports::auth::CarrierPlace::Header,
            field: "x-api-key".into(),
            scheme: None,
            proof: false,
        }],
        &[],
    )
    .unwrap();
    for association in catalog.sealed.associations.values_mut() {
        association.source =
            busbar_kernel::auth_bindings::caller_source::UpstreamCredentialSource::Caller(
                carrier.clone(),
            );
    }
    let routes = caller_fields_of(Some(&catalog)).expect("every catalog member is a Caller source");
    for (walk, _) in catalog.sealed.associations.keys() {
        assert!(
            routes.fields(walk).is_some(),
            "control: the catalog set {walk:?} captures its carrier"
        );
    }
    assert_eq!(
        set.member_set, "mcp",
        "the seat's own set is its registration set"
    );
    assert!(
        routes.fields(&set.member_set).is_none(),
        "the seat's own set is no Caller route: a walk with no pending admission captures nothing"
    );
}

/// BYOK-MODEL rule 6 (designer 2A-sec P8): the probe set leaves out the Caller-source MEMBER, not every member at
/// its destination. An Operator member whose destination a Caller-source association also names keeps its probe;
/// the Caller-source member is never probed, whichever destination it names.
#[tokio::test]
async fn probes_leave_out_the_caller_source_member_not_its_destination() {
    let (mut catalog, _, _) = catalog().await;
    let mut set = SeatMemberSet::of("mcp", &upstreams()).unwrap();
    extend_catalog("mcp", &mut set, &catalog).unwrap();
    let pairs: Vec<(String, String)> = catalog.sealed.associations.keys().cloned().collect();
    assert!(pairs.len() >= 2, "the catalog has two members: {pairs:?}");
    let (caller, operator) = (pairs[0].clone(), pairs[1].clone());
    let shared = catalog.sealed.associations[&operator].destination;
    let probed = |probes: &[ProbeTarget], pair: &(String, String)| {
        probes
            .iter()
            .any(|probe| probe.member_set == pair.0 && probe.qualified_member == pair.1)
    };
    assert!(
        probed(probe_targets(&set, Some(&catalog)).as_slice(), &operator),
        "control: the Operator member is probed"
    );
    let association = catalog.sealed.associations.get_mut(&caller).unwrap();
    association.source =
        busbar_kernel::auth_bindings::caller_source::UpstreamCredentialSource::Caller(
            busbar_kernel::auth_bindings::caller_source::choose_carrier(
                &[busbar_ports::auth::DeclaredCarrier {
                    place: busbar_ports::auth::CarrierPlace::Header,
                    field: "x-api-key".into(),
                    scheme: None,
                    proof: false,
                }],
                &[],
            )
            .unwrap(),
        );
    // The Caller-source association names the Operator member's destination.
    association.destination = shared;
    let probes = probe_targets(&set, Some(&catalog));
    assert!(
        probed(probes.as_slice(), &operator),
        "{operator:?}: an Operator member sharing a destination with a Caller association is still probed"
    );
    assert!(
        !probed(probes.as_slice(), &caller),
        "{caller:?}: the Caller-source member is never assembled into the probe set"
    );
}

#[tokio::test]
async fn catalog_seat_uses_sealed_routes_policies_targets_and_shared_capacity() {
    let (catalog, fast, slow) = catalog().await;
    let mut set = SeatMemberSet::of("mcp", &upstreams()).unwrap();
    extend_catalog("mcp", &mut set, &catalog).unwrap();
    let fast_pool = &set.member_sets[fast.as_str()];
    assert!(!fast_pool.once);
    assert!(set.member_sets["mcp"].once);
    assert_eq!(fast_pool.members()[0].weight, 7);
    assert_eq!(fast_pool.members()[0].attempt_timeout_ms, Some(321));
    assert_eq!(fast_pool.failover().timeout_secs, 17);
    assert_eq!(fast_pool.failover().max_hops, 2);
    assert_eq!(fast_pool.failover().exclusions, ["mcp\u{1f}m"]);
    assert_eq!(
        fast_pool.on_exhausted,
        busbar_kernel_egress::OnExhausted::FallbackMemberSet(slow.clone())
    );
    assert_eq!(
        set.member_sets[slow.as_str()].on_exhausted,
        busbar_kernel_egress::OnExhausted::Queue { max_ms: 100 }
    );
    let table = Arc::new(Table::default());
    let egress = egress_of(
        "mcp",
        seat_owner(7),
        &over(&table),
        &set,
        Some(&catalog),
        &BTreeMap::new(),
        &RetainedBreaker::new(),
        0,
        &Arc::default(),
        0,
        false,
    )
    .unwrap();
    let held = egress
        .capacity
        .try_acquire(fast_pool.members()[0].destination)
        .unwrap();
    assert!(egress
        .capacity
        .try_acquire(set.member_sets[slow.as_str()].members()[0].destination)
        .is_none());
    assert!(catalog
        .sealed
        .capacity
        .values()
        .all(|slots| slots.available_permits() == 0));
    drop(held);
    assert!(egress
        .capacity
        .try_acquire(set.member_sets[slow.as_str()].members()[0].destination)
        .is_some());
    let probes = probe_targets(&set, Some(&catalog));
    for (pair, association) in &catalog.sealed.associations {
        assert!(probes.iter().any(|probe| probe.member_set == pair.0
            && probe.qualified_member == pair.1
            && probe.destination == association.destination));
        let target = (catalog.sealed.targets)(&pair.0, &pair.1).unwrap();
        assert!(
            matches!(target.identity, busbar_kernel::plane_driver::port_upstream::TargetIdentity::Catalog { wire_format, wire_name } if &*wire_format == "wire" && &*wire_name == "wire-model")
        );
    }
    // Every network member here is http(s): its own need and its WebSocket spelling's.
    assert_eq!(table.declared.lock().unwrap().len(), 2 * set.members.len());
    assert_eq!(table.anchored.lock().unwrap().len(), 2 * set.members.len());
}

#[tokio::test]
async fn catalog_composition_keeps_model_definitions_out_of_channel_registrations() {
    let (catalog, _, _) = catalog().await;
    let model_names: Vec<_> = catalog
        .sealed
        .members
        .iter()
        .map(|member| member.upstream.clone())
        .collect();
    let table = Arc::new(Table::default());
    let mut shared = shared(Some(over(&table)));
    shared.catalogs.insert("mcp".into(), Arc::new(catalog));
    let wiring = compose(
        &shared,
        "mcp",
        Accept::default(),
        &who(7),
        caller(),
        Arc::new(Quiet),
        &PortRoutes::default(),
    )
    .unwrap();
    let registrations: Arc<dyn Upstreams> = shared.upstreams["mcp"].clone();
    assert!(Arc::ptr_eq(&wiring.inventory_upstreams, &registrations));
    for pair in shared.catalogs["mcp"].sealed.associations.keys() {
        assert_eq!(
            (wiring.inventory_targets)(&pair.0, &pair.1),
            (shared.catalogs["mcp"].sealed.targets)(&pair.0, &pair.1),
        );
        assert!((wiring.inventory_targets)("unowned-pool", &pair.1).is_none());
    }
    assert!((wiring.inventory_targets)("mcp", "mcp\u{1f}alpha").is_some());
    let session = wiring.carrier.session();
    session.map.point("alpha");
    assert!(session.map.of(0).is_some());
    for name in model_names {
        session.map.point(&name);
        assert!(
            session.map.of(0).is_none(),
            "model destination became a CHANNEL registration"
        );
    }
    // The seat's five network members, each http(s): its own need and its WebSocket spelling's.
    assert_eq!(table.declared.lock().unwrap().len(), 2 * 5);
}

#[tokio::test]
async fn seat_request_inventory_retains_the_actual_candidate_catalog() {
    let (catalog, _, _) = catalog().await;
    let plan = Arc::clone(&catalog.plan);
    let mut shared = shared(None);
    shared.catalogs.insert("mcp".into(), Arc::new(catalog));
    let wiring = compose(
        &shared,
        "mcp",
        Accept::default(),
        &who(7),
        caller(),
        Arc::new(Quiet),
        &PortRoutes::default(),
    )
    .unwrap();
    drop(shared);
    let routes = Arc::clone(&wiring.request_routes);
    drop(wiring);
    assert_eq!(
        Arc::strong_count(&plan),
        2,
        "request inventory retains the exact candidate plan"
    );
    drop(routes);
    assert_eq!(Arc::strong_count(&plan), 1);
}

#[tokio::test]
async fn catalog_selector_cannot_alias_the_registration_request_domain() {
    let (catalog, _, _) = catalog_with_registration_collision(true).await;
    let table = Arc::new(Table::default());
    let mut shared = shared(Some(over(&table)));
    shared.catalogs.insert("mcp".into(), Arc::new(catalog));
    assert!(compose(
        &shared,
        "mcp",
        Accept::default(),
        &who(7),
        caller(),
        Arc::new(Quiet),
        &PortRoutes::default()
    )
    .is_err());
    assert!(
        table.declared.lock().unwrap().is_empty(),
        "ambiguous request scope refuses before connection declarations"
    );
}

fn who(instance: u64) -> Namespace {
    Namespace {
        plugin: "plane-mcp".into(),
        name: "mcp".into(),
        instance,
        slot: 0,
    }
}

#[test]
fn a_seat_owner_is_its_own_never_a_dispatch_handle_or_the_root() {
    let owner = seat_owner(7);
    assert_ne!(owner, InstanceId(0));
    assert!(owner.0 >= 1 << 40, "above every 24-bit dispatch handle id");
    assert_ne!(seat_owner(7), seat_owner(8));
    assert!(
        seat_owner(u64::MAX).0 < u64::MAX - 3,
        "below the connector's own test owners"
    );
}

#[test]
fn an_upstream_need_rides_its_url_scheme_with_no_target_pinned() {
    let need = upstream_need("HTTPS://alpha.example/v1");
    assert_eq!(need.transport, "https");
    assert!(need.target_from.is_empty() && need.trust_from.is_empty());
    assert_eq!(need.direction, DIRECTION_OUTBOUND);
    assert_eq!(upstream_need("http://beta.internal").transport, "http");
}

#[test]
fn verified_tls_is_the_default_and_each_acceptance_admits_only_what_it_names() {
    let none = Accept::default();
    assert!(admitted(none, "https://alpha.example/v1"));
    assert!(!admitted(none, "http://beta.internal:8080/x"));
    assert!(admitted(
        Accept(Accept::PLAINTEXT),
        "http://beta.internal:8080/x"
    ));
    assert!(admitted(
        Accept(Accept::UNVERIFIED_TLS),
        "https://alpha.example/v1"
    ));
    assert!(!admitted(
        Accept(Accept::UNVERIFIED_TLS),
        "http://beta.internal:8080/x"
    ));
    assert_eq!(accept_words(none), Vec::<&str>::new());
    assert_eq!(
        accept_words(Accept(Accept::PLAINTEXT | Accept::UNVERIFIED_TLS)),
        ["plaintext", "unverified_tls"]
    );
}

#[test]
fn an_acceptance_is_audited_and_none_is_silent() {
    let set = SeatMemberSet::of("mcp", &upstreams()).expect("the seat's pool");
    assert!(!audit_acceptance("mcp", Accept::default(), &set));
    assert!(audit_acceptance("mcp", Accept(Accept::PLAINTEXT), &set));
}

#[tokio::test]
async fn a_seat_with_configured_upstreams_is_composed_with_its_walk_and_its_carrier() {
    let table = Arc::new(Table::default());
    let conns = over(&table);
    let wiring = compose(
        &shared(Some(conns)),
        "mcp",
        Accept::default(),
        &who(7),
        caller(),
        Arc::new(Quiet),
        &PortRoutes::default(),
    )
    .expect("the seat composes");
    assert!(wiring.upstream.is_some(), "a FORWARD has a walk to run");
    assert!(
        wiring.probes.is_none(),
        "a plane that states no FB_PROBES is never probed"
    );
    assert_eq!(
        *table.declared.lock().unwrap(),
        [
            (seat_owner(7), NeedId(0), "https".to_owned()),
            (seat_owner(7), NeedId(2), "wss".to_owned()),
            (seat_owner(7), NeedId(1), "http".to_owned()),
            (seat_owner(7), NeedId(3), "ws".to_owned()),
        ],
        "each network upstream's own need and its WebSocket spelling's, on the seat's own owner"
    );
    let anchored = table.anchored.lock().unwrap().clone();
    assert_eq!(
        anchored.len(),
        4,
        "each member seals its own trust and private-reach policy on every need it opens"
    );
    assert_eq!(anchored[0].0, NeedId(0));
    assert!(anchored[0]
        .2
        .as_deref()
        .is_some_and(|pin| pin.starts_with("sha256/")));
    assert_eq!(
        (anchored[1].0, anchored[1].1.as_str(), &anchored[1].2),
        (NeedId(2), "wss://alpha.example/v1", &anchored[0].2),
        "the pin holds on the WebSocket spelling too"
    );

    // The carrier reads the same table: a CHANNEL to a configured upstream finds it, any other name does not.
    let session = wiring.carrier.session();
    session.map.point("files");
    assert!(session.map.of(0).is_some_and(|def| def.command.is_some()));
    session.map.point("ghost");
    assert!(session.map.of(0).is_none());
}

#[test]
fn each_registration_carries_only_its_own_private_reach_into_the_seat() {
    let split = busbar_kernel::upstreams::declared(
        "p",
        &busbar_contract::secure::SecureJson::from_value(&json!({"members": {
            "allowed": {"url":"https://shared.internal", "allow_private":true},
            "denied": {"url":"https://shared.internal"}
        }}))
        .unwrap(),
        &["/members/*"],
        &busbar_kernel::plugin_config::upstream_anchor,
    )
    .unwrap();
    let set = SeatMemberSet::of("p", &split.definitions).unwrap();
    for member in &set.members {
        let route = &set.routes[&member.destination];
        assert_eq!(
            route.anchors.private_reach,
            member.upstream.as_ref() == "allowed"
        );
    }
}

#[test]
fn a_registration_members_anchors_reach_and_binding_hold_on_every_need_it_rides() {
    let split = busbar_kernel::upstreams::declared(
        "p",
        &busbar_contract::secure::SecureJson::from_value(&json!({"members": {
            "pinned": {"url":"https://pinned.internal/v1", "allow_private":true, "tls": {"pin_spki": [PIN_HEX]}},
            "open": {"url":"http://open.internal:8080"}
        }})).unwrap(),
        &["/members/*"],
        &busbar_kernel::plugin_config::upstream_anchor,
    )
    .unwrap();
    let set = SeatMemberSet::of("p", &split.definitions).unwrap();
    let table = Arc::new(Table::default());
    egress_of(
        "p",
        seat_owner(7),
        &over(&table),
        &set,
        None,
        &BTreeMap::new(),
        &RetainedBreaker::new(),
        0,
        &Arc::default(),
        0,
        false,
    )
    .expect("the egress composes");
    let declared = table.declared.lock().unwrap().clone();
    let anchored = table.anchored.lock().unwrap().clone();
    let reached = table.reached.lock().unwrap().clone();
    for member in &set.members {
        let route = &set.routes[&member.destination];
        assert_eq!(
            route.rides.len(),
            1,
            "{}: the member rides its WebSocket spelling",
            member.upstream
        );
        let ride = *route.rides.keys().next().expect("the one ride");
        let spelled = route.ride(ride.0 + 1).expect("the ride").base_url;
        let scheme = if member.url.starts_with("https://") {
            ("https", "wss")
        } else {
            ("http", "ws")
        };
        for (need, transport, target) in [
            (route.need, scheme.0, &*member.url),
            (ride, scheme.1, spelled),
        ] {
            assert!(
                declared.contains(&(seat_owner(7), need, transport.to_owned())),
                "{}: need {need:?} is declared over {transport}: {declared:?}",
                member.upstream
            );
            assert!(
                anchored.contains(&(need, target.to_owned(), route.anchors.key_pin.clone())),
                "{}: the member's pin is sealed on need {need:?} at {target}: {anchored:?}",
                member.upstream
            );
            assert!(
                reached.contains(&(need, route.anchors.private_reach)),
                "{}: the member's private reach is sealed on need {need:?}: {reached:?}",
                member.upstream
            );
        }
    }
    assert_eq!(
        declared.len(),
        2 * set.members.len(),
        "each member's own need and its ride, nothing else"
    );
    assert_eq!(
        anchored.len(),
        declared.len(),
        "every declared need is anchored"
    );
    assert!(
        reached.iter().filter(|(_, reach)| *reach).count() == 2,
        "only the registration that allows private reach carries it, on both its needs: {reached:?}"
    );
}

/// OWED-095 F:47 (cut-root/TESTS.tsv:316): the configured `limits.upstream_error_body_max_bytes`
/// reaches the seat's far-end egress (`Egress::error_body_max`) when its generation is composed,
/// and a reload's new value reaches the next generation's egress. Each generation is composed
/// under its own candidate's limits (`BuildScope`, thread-local), as `build_app_native` composes
/// it; nothing process-wide is installed.
#[test]
fn the_configured_error_body_cap_reaches_both_egress_constructors() {
    use busbar_kernel::config::limits::{BuildScope, LimitsResolved};
    let set = SeatMemberSet::of("mcp", &upstreams()).unwrap();
    let compose = |cap: usize| {
        let _scope = BuildScope::enter(&LimitsResolved {
            upstream_error_body_max_bytes: cap,
            ..LimitsResolved::default()
        });
        let table = Arc::new(Table::default());
        egress_of(
            "mcp",
            seat_owner(7),
            &over(&table),
            &set,
            None,
            &BTreeMap::new(),
            &RetainedBreaker::new(),
            0,
            &Arc::default(),
            0,
            false,
        )
        .expect("the egress composes")
        .error_body_max
    };
    assert_ne!(
        busbar_kernel::plane_driver::DEFAULT_ERROR_BODY_MAX,
        4_321,
        "guards the assertions below: the configured cap is not the default"
    );
    assert_eq!(
        compose(4_321),
        4_321,
        "the configured cap reaches the generation's egress"
    );
    assert_eq!(
        compose(1_234),
        1_234,
        "a reload's new cap reaches the next generation's egress"
    );
}

/// OWED-095 G:35 (cut-root/TESTS.tsv:490): a fault on a route naming a model directly is recorded
/// on the lane's default breaker cell. Natively a direct model route walks its own walk key (the
/// catalog's `DirectMember` domain), whose cell is configured with the default ladder, never a named
/// pool's: the seat's real walk dials the direct route's member, the dial fails, and the fault
/// lands on that cell (it trips), while the named pool's cell, with its own configured ladder, is
/// untouched.
#[tokio::test]
async fn a_direct_routes_fault_is_recorded_on_the_lanes_default_cell() {
    use busbar_contract::caps::Route;
    use busbar_kernel::plane_driver::{FarEnd, OutboundRequest, Pick, UnitRoute};
    let (catalog, fast, _) = catalog().await;
    let direct = catalog
        .plan
        .select("m")
        .expect("the configured model is a direct route")
        .to_owned();
    assert_ne!(direct, fast, "the direct route is no named pool");
    let mut set = SeatMemberSet::of("mcp", &upstreams()).unwrap();
    extend_catalog("mcp", &mut set, &catalog).unwrap();
    let policy = breaker_policy(&set, Some(&catalog), &BTreeMap::new(), 0);
    assert_eq!(
        policy.for_group(&direct),
        Some(&busbar_kernel::store::set_breaker_cfg(None)),
        "the direct route's cell takes the default ladder"
    );
    assert_ne!(
        policy.for_group(&fast),
        policy.for_group(&direct),
        "the named pool keeps its own configured ladder"
    );
    let table = Arc::new(Table::default());
    let egress = egress_of(
        "mcp",
        seat_owner(7),
        &over(&table),
        &set,
        Some(&catalog),
        &BTreeMap::new(),
        &RetainedBreaker::new(),
        0,
        &Arc::default(),
        0,
        false,
    )
    .unwrap();
    let lane = set.member_sets[direct.as_str()].members()[0].destination;
    let pooled = set.member_sets[fast.as_str()].members()[0].destination;
    let token = busbar_kernel::test_hooks::tokens::pass::<Route>();
    let breaker = (egress.breaker)();
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    assert!(
        breaker.ready(&direct, lane, now(), &token),
        "the lane's default cell starts ready"
    );
    let far = egress.unit(UnitRoute {
        member_set: busbar_contract::kept::Text::from(Arc::<str>::from(direct.as_str())),
        ..UnitRoute::default()
    });
    let Pick::Member { name, .. } = far.member(&token, 1).await else {
        panic!("the direct route picks its member");
    };
    assert_eq!(
        name.as_str(),
        set.member_sets[direct.as_str()].members()[0].name.as_str()
    );
    let request = OutboundRequest {
        text: false,
        member: busbar_contract::kept::Text::EMPTY,
        member_set: busbar_contract::kept::Text::EMPTY,
        attempt_no: 1,
        verb: b"POST".to_vec(),
        target: b"/invoke".to_vec(),
        fields: vec![(b"content-type".to_vec(), b"application/json".to_vec())],
        body: b"{}".to_vec(),
        need: 0,
        scope: None,
        no_member_auth: false,
        open_body: false,
        origin_path: false,
    };
    assert!(!far.send(&token, request).await, "the dial fails");
    drop(far);
    let at = now();
    assert!(
        breaker.cooldown_remaining(&direct, lane, at, &token) > 0,
        "the direct route's fault is recorded on the lane's default cell (it holds the lane off)"
    );
    assert!(
        breaker.ready(&fast, pooled, at, &token),
        "the named pool's cell took nothing"
    );
}

/// One failed dial on the catalog's direct route of a seat whose plane states `facts`: whether the
/// lane's cell then holds the lane off (its cooldown remaining) and whether it is still ready.
async fn after_one_failed_dial(facts: u64) -> (u64, bool) {
    use busbar_contract::caps::Route;
    use busbar_kernel::plane_driver::{FarEnd, OutboundRequest, Pick, UnitRoute};
    let (catalog, _, _) = catalog().await;
    let direct = catalog
        .plan
        .select("m")
        .expect("the configured model is a direct route")
        .to_owned();
    let mut set = SeatMemberSet::of("mcp", &upstreams()).unwrap();
    extend_catalog("mcp", &mut set, &catalog).unwrap();
    let table = Arc::new(Table::default());
    let egress = egress_of(
        "mcp",
        seat_owner(7),
        &over(&table),
        &set,
        Some(&catalog),
        &BTreeMap::new(),
        &RetainedBreaker::new(),
        0,
        &Arc::default(),
        facts,
        false,
    )
    .unwrap();
    let lane = set.member_sets[direct.as_str()].members()[0].destination;
    let token = busbar_kernel::test_hooks::tokens::pass::<Route>();
    let breaker = (egress.breaker)();
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let far = egress.unit(UnitRoute {
        member_set: busbar_contract::kept::Text::from(Arc::<str>::from(direct.as_str())),
        ..UnitRoute::default()
    });
    let Pick::Member { .. } = far.member(&token, 1).await else {
        panic!("the direct route picks its member");
    };
    let request = OutboundRequest {
        text: false,
        member: busbar_contract::kept::Text::EMPTY,
        member_set: busbar_contract::kept::Text::EMPTY,
        attempt_no: 1,
        verb: b"POST".to_vec(),
        target: b"/invoke".to_vec(),
        fields: vec![(b"content-type".to_vec(), b"application/json".to_vec())],
        body: b"{}".to_vec(),
        need: 0,
        scope: None,
        no_member_auth: false,
        open_body: false,
        origin_path: false,
    };
    assert!(!far.send(&token, request).await, "the dial fails");
    drop(far);
    let at = now();
    (
        breaker.cooldown_remaining(&direct, lane, at, &token),
        breaker.ready(&direct, lane, at, &token),
    )
}

/// docs/circuit-breaker.md, "The breaker on the MCP and A2A planes": a seat whose plane states
/// FB_TRIP_ONLY keeps its member in service through one failure below the trip threshold (one
/// outcome is under the published `min_requests`), where a plane that states nothing benches it.
#[tokio::test]
async fn a_plane_stating_trip_only_keeps_its_member_through_one_sub_threshold_failure() {
    let (benched, ready) = after_one_failed_dial(0).await;
    assert!(
        benched > 0 && !ready,
        "unstated: one sub-threshold failure benches the cell (cooldown {benched}s, ready {ready})"
    );
    let (benched, ready) = after_one_failed_dial(busbar_plugin_sdk::plane::FB_TRIP_ONLY).await;
    assert_eq!(
        benched, 0,
        "stated FB_TRIP_ONLY: a failure that did not trip the cell does not bench it"
    );
    assert!(ready, "stated FB_TRIP_ONLY: the member stays in service");
}

/// The plane's FB_TRIP_ONLY reaches every cell of its seat, the default cell and each pool's, a
/// pool's own `breaker:` block kept as stated otherwise; a plane that states nothing keeps the
/// default posture on all of them.
#[test]
fn a_planes_trip_only_fact_reaches_every_cell_of_its_seat() {
    let section =
        "pools:\n  tuned:\n    members: [alpha, beta]\n    breaker: { base_cooldown_secs: 30, \
                   max_cooldown_secs: 300 }\n  plain:\n    members: [alpha, beta]\n";
    let read = read_pools("mcp", section).expect("the pools read");
    let mut seat = SeatMemberSet::of("mcp", &upstreams()).expect("the seat's pool");
    extend_sections("mcp", &mut seat, &read["mcp"]).expect("the pools walk");
    let stated = breaker_policy(
        &seat,
        None,
        &read["mcp"],
        busbar_plugin_sdk::plane::FB_TRIP_ONLY,
    );
    let unstated = breaker_policy(&seat, None, &read["mcp"], 0);
    for set in ["", "tuned", "plain"] {
        let cell = stated.for_group(set).expect("the cell is configured");
        let default = unstated.for_group(set).expect("the cell is configured");
        assert!(
            !cell.bench_below_trip_threshold,
            "cell `{set}`: the plane's fact holds"
        );
        assert!(
            default.bench_below_trip_threshold,
            "cell `{set}`: unstated, the default posture"
        );
        let mut rest = cell.clone();
        rest.bench_below_trip_threshold = true;
        assert_eq!(&rest, default, "cell `{set}`: nothing else moves");
    }
}

/// Runs the named test of this module again in its own child process (`--exact`, [`CHILD`] naming it) and
/// judges the child here: true in the child (run the case), false in the parent once the child passed. A case
/// that reads the process scheme table (`schemes::INSTALLED`, a process `OnceLock`) needs a process no other
/// test's boot has installed a table in.
async fn in_own_process(name: &str) -> bool {
    const CHILD: &str = "BUSBAR_PLANE_SEAT_SCHEME_CHILD";
    let module = module_path!().split_once("::").unwrap().1;
    let test = format!("{module}::{name}");
    let witness = format!("plane seat case entered its own process: {test}");
    if std::env::var(CHILD).ok().as_deref() == Some(test.as_str()) {
        println!("{witness}");
        return true;
    }
    let output = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &test, "--nocapture"])
        .env(CHILD, &test)
        .kill_on_drop(true)
        .output()
        .await
        .expect("the isolated plane seat case starts");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains(&witness),
        "{stdout}\n{stderr}"
    );
    false
}

#[tokio::test]
async fn a_member_binds_every_need_its_style_names_one_per_transport() {
    if !in_own_process("a_member_binds_every_need_its_style_names_one_per_transport").await {
        return;
    }
    let (catalog, _, _) = catalog().await;
    let registration = SeatMemberSet::of("mcp", &upstreams()).unwrap();
    let mut needs: std::collections::BTreeSet<NeedId> = registration
        .routes
        .values()
        .flat_map(|route| std::iter::once(route.need).chain(route.rides.keys().copied()))
        .collect();
    assert!(!catalog.sealed.routes.is_empty());
    for route in catalog.sealed.routes.values() {
        assert!(
            route.auth.is_some(),
            "the model's binding is sealed on its route"
        );
        assert!(needs.insert(route.need), "its own need is no other route's");
        assert_eq!(
            route.rides.len(),
            1,
            "one need per transport: its own (https) and its WebSocket spelling"
        );
        let (ride, keep) = route.rides.first_key_value().expect("the one ride");
        assert!(needs.insert(*ride), "its ride is no other route's need");
        assert_eq!(keep, &route.keep);
        assert_eq!(
            route.ride(0).map(|r| (r.need, r.base_url)),
            Some((route.need, "https://provider.example/api"))
        );
        assert_eq!(
            route.ride(ride.0 + 1).map(|r| (r.need, r.base_url)),
            Some((*ride, "wss://provider.example/api"))
        );
        assert_eq!(
            route.message_ride(),
            Some(ride.0 + 1),
            "a WebSocket request rides it"
        );
        let unbound = needs.iter().map(|n| n.0).max().unwrap() + 2;
        assert!(
            route.ride(unbound).is_none(),
            "a need it does not bind is no ride"
        );
    }
}

#[tokio::test]
async fn a_seat_with_no_connection_table_still_gets_its_carrier_and_walks_nothing() {
    let wiring = compose(
        &shared(None),
        "mcp",
        Accept::default(),
        &who(3),
        caller(),
        Arc::new(Quiet),
        &PortRoutes::default(),
    )
    .expect("the seat composes");
    assert!(wiring.upstream.is_none());
    assert!(wiring.probes.is_none());
    let session = wiring.carrier.session();
    session.map.point("alpha");
    assert!(session.map.of(0).is_some());
}

fn stdio(argv: &[&str]) -> UpstreamDef {
    UpstreamDef {
        resource: None,
        allow_private: false,
        insecure_transport: None,
        name: "files".into(),
        url: None,
        command: Some(StdioCommand {
            argv: argv.iter().map(|arg| Box::<str>::from(*arg)).collect(),
            env: Vec::new(),
            cwd: None,
            pin: ProgramPin::Unpinned,
            idle_s: 300,
        }),
        tls: UpstreamTls {
            pin_spki: Vec::new(),
            client_identity: None,
            trust: None,
        },
        auth: None,
    }
}

struct CommandAdmission {
    caller: Caller,
    unit: UnitBudget,
    authority: busbar_kernel::channels::authority::ChannelAuthority,
    definition: Arc<UpstreamDef>,
    request: busbar_kernel::plane_driver::request_admission::AdmittedRequest,
    money: busbar_kernel::plane_driver::PlaneMoney,
    _owner: busbar_kernel::host_services::NativeInvocationAdmission,
}

struct NoChildren;
impl busbar_kernel::host_services::NestRoute for NoChildren {
    fn nest(
        &self,
        _: busbar_kernel::host_services::InvocationContext,
        _: busbar_kernel::host_services::Nest,
        _: busbar_kernel::host_services::NestDone,
    ) {
        panic!("command fixture does not nest");
    }
}

struct Posted;
impl busbar_kernel::plane_driver::EndPost for Posted {
    fn post(&self, _: &busbar_kernel::teller::UnitCtx, _: busbar_kernel::teller::Ended) {}
}

impl CommandAdmission {
    async fn new(definition: Arc<UpstreamDef>, budget: &InstanceBudget) -> Self {
        use busbar_kernel::host_services::{InvocationContext, KernelServices, ServingGeneration};
        use busbar_kernel::plane_driver::request_admission::RequestAllocation;
        let core = Arc::new(KernelServices::new());
        let caller = caller();
        let owner = core.admit_native_invocation(&caller).unwrap();
        assert!(core.units().pre_admitted_for(
            1,
            &caller,
            busbar_kernel::host_units::UnitRecord {
                // A command is judged by the key's own grant of it in the seat's declared kind
                // (K2, #462): the fixture key holds this command, by name, in the routes' kind.
                principal: Some(Arc::new(busbar_contract::records::VirtualKey {
                    id: "command-fixture".into(),
                    enabled: true,
                    allowed_scopes: Some(vec![busbar_contract::records::ScopeRef::of(
                        "pool",
                        definition.name.as_ref(),
                    )]),
                    ..Default::default()
                })),
                depth: 0,
                delegate: None,
            }
        ));
        let context = InvocationContext::new(
            Arc::new(ServingGeneration::new(core, Arc::new(NoChildren))),
            caller.clone(),
            1,
        )
        .unwrap();
        let unit = budget.unit();
        let table = Arc::new(ConfiguredUpstreams::from_definitions(
            [(definition.name.clone(), definition.clone())].into(),
        ));
        // The seat states its walk kind as the plane's routes do; a seat stating none admits no command.
        let routes = RequestRoutes::new("mcp", Some(Arc::from("pool")), None, None)
            .unwrap()
            .with_registrations(table)
            .unwrap();
        let receipt = RequestAllocation::new(
            context,
            Arc::new(busbar_kernel::cost::CostBasis::resolve_parts(
                None,
                0,
                &Default::default(),
            )),
            100,
        )
        .unwrap()
        .registration(&routes, None, &definition.name)
        .unwrap();
        let faults = crate::root::store_double::NativeFaults::open().await;
        let store = crate::root::real_store::core_over(faults).await;
        let governance = Arc::new(
            busbar_kernel::governance::GovState::new_with_core(store, None, None)
                .await
                .unwrap(),
        );
        let money = busbar_kernel::plane_driver::PlaneMoney::new(governance, Arc::new(Posted));
        let request = money
            .admit_existing(
                receipt.begin().unwrap(),
                Arc::from([]),
                busbar_kernel::plane_driver::FeeRefund::CallerStatus,
            )
            .unwrap();
        let authority =
            busbar_kernel::channels::authority::ChannelAuthority::new(request.clone()).unwrap();
        Self {
            caller,
            unit,
            authority,
            definition,
            request,
            money,
            _owner: owner,
        }
    }
}

impl Drop for CommandAdmission {
    fn drop(&mut self) {
        self.money.settle_end_as(
            self.request.unit(),
            busbar_kernel::plane_driver::UnitEnd {
                caller_status: 502,
                cut: true,
                refused_unspent: false,
            },
        );
        self.request.context().retire();
    }
}

fn channel(admission: &CommandAdmission) -> ChannelReq<'_> {
    ChannelReq {
        principal: None,
        budget: &admission.unit,
        command: Some(&admission.authority),
        exchange: 1,
        carrier: CARRIER_STDIO,
        flags: 0,
        framing: 0,
        key: "k",
        subject: None,
        head: Records::new(&[]),
    }
}

#[tokio::test]
async fn a_seat_without_its_retained_channel_account_refuses_before_declaring_routes() {
    let table = Arc::new(Table::default());
    let mut shared = shared(Some(over(&table)));
    shared.channel_budgets.clear();
    assert!(compose(
        &shared,
        "mcp",
        Accept::default(),
        &who(7),
        caller(),
        Arc::new(Quiet),
        &PortRoutes::default()
    )
    .is_err());
    assert!(table.declared.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_seat_exposes_the_same_instance_account_to_original_unit_admission() {
    let shared = shared(None);
    let wiring = compose(
        &shared,
        "mcp",
        Accept::default(),
        &who(7),
        caller(),
        Arc::new(Quiet),
        &PortRoutes::default(),
    )
    .unwrap();
    let budget = &shared.channel_budgets["mcp"];
    let held: Vec<_> = (0..32)
        .map(|_| {
            budget
                .unit()
                .reserve(
                    Claim {
                        leases: 8,
                        ..Claim::default()
                    },
                    None,
                )
                .unwrap()
        })
        .collect();
    let original_unit = wiring.channel_budget.unit();
    assert!(original_unit
        .reserve(
            Claim {
                leases: 1,
                ..Claim::default()
            },
            None
        )
        .is_err());
    drop(held);
    assert!(original_unit
        .reserve(
            Claim {
                leases: 1,
                ..Claim::default()
            },
            None
        )
        .is_ok());
}

#[cfg(unix)]
#[tokio::test]
async fn channel_drivers_across_generations_share_the_retained_instance_account() {
    use busbar_kernel::channels::UpstreamChannels;
    let shared = shared(None);
    let budget = &shared.channel_budgets["mcp"];
    let namespace = who(7);
    let upstream = Arc::new(stdio(&["/bin/cat"]));
    let first_admission = CommandAdmission::new(Arc::clone(&upstream), budget).await;
    let second_admission = CommandAdmission::new(Arc::clone(&upstream), budget).await;
    let first = channels_of(
        &shared,
        budget.clone(),
        &namespace,
        first_admission.caller.clone(),
        Arc::new(Quiet),
        None,
        Arc::new(SightAsks::default()),
    );
    let second = channels_of(
        &shared,
        budget.clone(),
        &namespace,
        second_admission.caller.clone(),
        Arc::new(Quiet),
        None,
        Arc::new(SightAsks::default()),
    );
    // This is capacity from the same actual instance, held across both generation drivers.
    let held: Vec<_> = (0..32)
        .map(|_| {
            budget
                .unit()
                .reserve(
                    Claim {
                        leases: 8,
                        ..Claim::default()
                    },
                    None,
                )
                .unwrap()
        })
        .collect();
    assert!(first
        .attach(&namespace.caller(), &upstream, channel(&first_admission))
        .await
        .is_err());
    assert!(second
        .attach(&namespace.caller(), &upstream, channel(&second_admission))
        .await
        .is_err());
    drop(held);
    let one = first
        .attach(&namespace.caller(), &upstream, channel(&first_admission))
        .await
        .unwrap();
    let held: Vec<_> = (0..31)
        .map(|_| {
            budget
                .unit()
                .reserve(
                    Claim {
                        leases: 8,
                        ..Claim::default()
                    },
                    None,
                )
                .unwrap()
        })
        .collect();
    let remaining = budget
        .unit()
        .reserve(
            Claim {
                leases: 7,
                ..Claim::default()
            },
            None,
        )
        .unwrap();
    assert!(second
        .attach(&namespace.caller(), &upstream, channel(&second_admission))
        .await
        .is_err());
    drop(one);
    let two = second
        .attach(&namespace.caller(), &upstream, channel(&second_admission))
        .await
        .unwrap();
    drop((two, remaining, held));
    let foreign = ChannelBudget::new().instance().unit();
    assert!(second
        .attach(
            &namespace.caller(),
            &upstream,
            ChannelReq {
                budget: &foreign,
                ..channel(&second_admission)
            }
        )
        .await
        .is_err());
    assert!(
        second
            .attach(&namespace.caller(), &upstream, channel(&first_admission))
            .await
            .is_err(),
        "equal namespace and unit number never replace the actual caller incarnation"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_contained_stdio_channel_opens_and_carries_bytes_both_ways() {
    let wires = ProcessWires::new(Arc::new(Fixed), None).spawning(Arc::new(ContainedSpawn));
    let process = ChannelBudget::new();
    let instance = process.instance();
    let admission = CommandAdmission::new(Arc::new(stdio(&["/bin/cat"])), &instance).await;
    let req = channel(&admission);
    let wire = wires
        .open(&admission.definition, &req)
        .await
        .expect("the child starts");
    let mut write = wire.write.expect("a stdio wire takes writes");
    let mut read = wire.read;
    write.write_all(b"ping\n").await.expect("written");
    write.flush().await.expect("flushed");
    let mut got = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(5), read.read_exact(&mut got))
        .await
        .expect("the child answers in time")
        .expect("read");
    assert_eq!(&got, b"ping\n");
    drop(wire.hold);
}

/// Whether `pid` is a live process (a zombie is not: it has ended and waits to be reaped).
#[cfg(target_os = "linux")]
fn alive(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        stat.rsplit_once(')')
            .and_then(|(_, rest)| rest.trim_start().chars().next())
            .is_some_and(|state| state != 'Z' && state != 'X')
    })
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_stdio_child_s_whole_process_tree_stops_with_its_generation() {
    let wires = ProcessWires::new(Arc::new(Fixed), None).spawning(Arc::new(ContainedSpawn));
    // The child forks a grandchild and reports its pid; `exec` keeps the child itself alive on its stdin.
    let up = Arc::new(stdio(&[
        "/bin/sh",
        "-c",
        "/bin/sleep 300 & echo $!; exec /bin/cat",
    ]));
    let process = ChannelBudget::new();
    let instance = process.instance();
    let admission = CommandAdmission::new(up, &instance).await;
    let req = channel(&admission);
    let wire = wires
        .open(&admission.definition, &req)
        .await
        .expect("the child starts");
    let mut line = String::new();
    let mut reader = BufReader::new(wire.read);
    tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line))
        .await
        .expect("the child reports in time")
        .expect("read");
    let pid: u32 = line.trim().parse().expect("a pid");
    assert!(alive(pid), "the grandchild runs while the generation lives");
    drop(wire.write);
    drop(wire.hold);
    let deadline = Instant::now() + Duration::from_secs(5);
    while alive(pid) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        !alive(pid),
        "a process the child started outlived its generation"
    );
}

// ---- Plane section pools: the boot refusals (P095-40; cut-root/TESTS.tsv rows 155-162, 171). ----

/// The boot's read of one plane section's `pools:` (`section_groups`, which `min3_boot` runs before any
/// plane opens), the section written as YAML.
/// What each of `instances` declares when it keeps its member sets under a `pools:` key of its block
/// (`D_GROUP_PATH` `/pools/*`): that key is core's in its block because the plane declared it there.
fn pools_declared(instances: &[&str]) -> BTreeMap<String, DeclaredPaths> {
    instances
        .iter()
        .map(|instance| {
            let declared = DeclaredPaths {
                groups: vec!["/pools/*".into()],
                ..DeclaredPaths::default()
            };
            ((*instance).to_owned(), declared)
        })
        .collect()
}

fn read_pools(instance: &'static str, section: &str) -> Result<SectionGroupsByInstance, String> {
    let value: busbar_contract::yaml::Value =
        busbar_contract::yaml::from_str(section).expect("the section parses");
    section_groups(
        &BTreeMap::from([(instance, value)]),
        &pools_declared(&[instance]),
    )
}

/// A second plane's registration table (`a2a`), so a pool can try to straddle two planes.
fn other_plane() -> Arc<ConfiguredUpstreams> {
    let section = json!({"planner": {"url": "https://planner.example/card"}});
    Arc::new(
        ConfiguredUpstreams::from_config(
            section.as_object().expect("a map"),
            &BTreeMap::new(),
            &busbar_kernel::plugin_config::upstream_anchor,
        )
        .expect("the upstreams type"),
    )
}

/// Composes the `mcp` seat (registrations `alpha`, `beta` and the command `files`) beside the `a2a`
/// plane, with `pools` as the `mcp:` section's pools; the connection table it declared on comes back.
fn compose_with_pools(sets: &str) -> (Result<SeatWiring, String>, Arc<Table>) {
    let table = Arc::new(Table::default());
    let mut shared = shared(Some(over(&table)));
    shared.upstreams.insert("a2a".into(), other_plane());
    shared.section_groups = read_pools("mcp", sets).expect("the pools block reads");
    let composed = compose(
        &shared,
        "mcp",
        Accept::default(),
        &who(7),
        caller(),
        Arc::new(Quiet),
        &PortRoutes::default(),
    );
    (composed, table)
}

/// D5: a member set of one member is a member set on every plane (it walks, it is breakered, it
/// may fall back); an empty one is refused under the member-set number a catalog set gets, in
/// the plane's words.
#[test]
fn a_one_member_set_reads_and_an_empty_one_is_refused_under_the_member_set_number() {
    let one = read_pools("mcp", "pools:\n  search:\n    members: [alpha]\n")
        .expect("a one-member set reads");
    assert_eq!(one["mcp"]["search"].group.members, ["alpha"]);
    let mut seat = SeatMemberSet::of("mcp", &upstreams()).expect("the seat's pool");
    extend_sections("mcp", &mut seat, &one["mcp"]).expect("the one-member set walks");
    assert!(seat.member_sets["search"].once);
    assert_eq!(seat.member_sets["search"].members().len(), 1);

    let none = read_pools("mcp", "pools:\n  search:\n    members: []\n")
        .expect_err("an empty set refuses the boot");
    let set = busbar_kernel::plane_driver::registry::words_of("mcp").set;
    assert!(
        none.starts_with("BUSBAR-3105: ")
            && none.contains(&format!("{set} 'search' has no members")),
        "{none}"
    );
    let read = read_pools("mcp", "pools:\n  search:\n    members: [alpha, beta]\n")
        .expect("a two-member set reads");
    assert_eq!(read["mcp"]["search"].group.members, ["alpha", "beta"]);
}

#[test]
fn a_malformed_pools_block_under_any_plane_section_is_refused() {
    for instance in ["mcp", "a2a"] {
        for (sets, said) in [
            (
                "[a, b]",
                format!("{instance}: /pools: must be a map of named member groups"),
            ),
            (
                "{ p: { members: not-a-list } }",
                format!("{instance}: /pools/p: `members:` is no list"),
            ),
            (
                "{ p: { member_granted: true } }",
                format!("{instance}: /pools/p: `members:` is no list"),
            ),
            (
                "{ p: { members: [a, b], unknown_knob: 1 } }",
                format!("{instance}: /pools/p: unknown field `unknown_knob`"),
            ),
            (
                "{ p: [a, b] }",
                format!("{instance}: /pools/p: a member group must be a map"),
            ),
            (
                "{ p: { members: [a, b], member_granted: maybe } }",
                format!("{instance}: /pools/p: `member_granted` must be true or false"),
            ),
        ] {
            let refused = read_pools(instance, &format!("pools: {sets}\n"))
                .expect_err("a malformed pools block refuses the boot");
            assert!(
                refused.starts_with("BUSBAR-3127: ") && refused.contains(&said),
                "`{instance}.pools: {sets}` is refused naming where it was written ({said}): {refused}"
            );
        }
        // A member that names no entry is refused under the member-set members code, naming the
        // keys a member names its entry by: `name` and the plane's own member word.
        let member = busbar_kernel::plane_driver::registry::words_of(instance).member;
        let refused = read_pools(instance, "pools: { p: { members: [{ tier: 1 }, b] } }\n")
            .expect_err("a member naming no entry refuses the boot");
        assert!(
            refused.starts_with("BUSBAR-3105: ")
                && refused.contains(&format!(
                    "{instance}: /pools/p: `members` 0: a {member} names no entry: write `name` or \
                     `{member}`"
                )),
            "{refused}"
        );
    }
}

#[test]
fn a_planes_pool_breaker_block_is_held_to_the_same_rule_and_carried() {
    let sets = |base: u64| {
        read_pools(
            "mcp",
            &format!(
                "pools:\n  search:\n    members: [alpha, beta]\n    breaker: {{ base_cooldown_secs: \
                 {base}, max_cooldown_secs: 300 }}\n"
            ),
        )
    };
    let refused = sets(0).expect_err("a zero cooldown refuses the boot");
    let set = busbar_kernel::plane_driver::registry::words_of("mcp").set;
    assert!(
        refused.starts_with("BUSBAR-3110: ")
            && refused.contains(&format!(
                "{set} 'search' breaker base_cooldown_secs must be >= 1 (got 0); a zero \
                 cooldown re-admits a tripped backend immediately, defeating the breaker's \
                 back-off"
            )),
        "the member-set breaker rule, in the plane's words: {refused}"
    );
    let unknown = read_pools(
        "mcp",
        "pools:\n  search:\n    members: [alpha, beta]\n    breaker: { cooldown: 5 }\n",
    )
    .expect_err("a breaker field the rule does not know refuses the boot");
    assert!(
        unknown.starts_with("BUSBAR-3127: ")
            && unknown.contains("mcp: /pools/search/breaker")
            && unknown.contains("cooldown"),
        "{unknown}"
    );

    let carried = sets(30).expect("a sound block reads");
    let block = carried["mcp"]["search"]
        .breaker
        .clone()
        .expect("the block goes with the pool");
    assert_eq!(
        (block.base_cooldown_secs, block.max_cooldown_secs),
        (30, 300)
    );
    // ... and reaches the pool's walk: its cell is the configured one, not the default.
    let mut seat = SeatMemberSet::of("mcp", &upstreams()).expect("the seat's pool");
    extend_sections("mcp", &mut seat, &carried["mcp"]).expect("the pool walks");
    let policy = breaker_policy(&seat, None, &carried["mcp"], 0);
    let configured = busbar_kernel::store::set_breaker_cfg(Some(&block));
    assert_eq!(policy.for_group("search"), Some(&configured));
    assert_ne!(configured, busbar_kernel::store::set_breaker_cfg(None));
}

#[tokio::test]
async fn a_pool_may_not_straddle_two_planes() {
    let (composed, table) = compose_with_pools("pools:\n  mixed:\n    members: [alpha, planner]\n");
    let Err(refused) = composed else {
        panic!("a pool naming another plane's registration must refuse the boot");
    };
    assert!(
        refused.starts_with("BUSBAR-3127: ")
            && refused.contains(
                "mcp: member group `mixed`: member `planner` is a registration of the `a2a:` section; a \
                 member group may not straddle two planes"
            ),
        "{refused}"
    );
    assert!(
        table.declared.lock().unwrap().is_empty(),
        "refused before any connection is declared"
    );
}

#[tokio::test]
async fn a_pool_named_like_a_registration_of_its_plane_is_refused() {
    for (name, members) in [("alpha", "[beta, files]"), ("files", "[alpha, beta]")] {
        let (composed, table) =
            compose_with_pools(&format!("pools:\n  {name}:\n    members: {members}\n"));
        let Err(refused) = composed else {
            panic!("a pool named like its plane's registration `{name}` must refuse the boot");
        };
        assert!(
            refused.starts_with("BUSBAR-3127: ")
                && refused.contains(&format!(
                    "mcp: member group `{name}`: `{name}` is also the name of a `mcp:` registration"
                )),
            "{refused}"
        );
        assert!(table.declared.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn a_tool_pool_member_that_names_no_server_is_refused() {
    let (composed, table) = compose_with_pools("pools:\n  search:\n    members: [alpha, ghost]\n");
    let Err(refused) = composed else {
        panic!("a member naming no registration must refuse the boot");
    };
    assert!(
        refused.starts_with("BUSBAR-3127: ")
            && refused.contains(
                "mcp: member group `search`: member `ghost` names no registration of the `mcp:` section"
            ),
        "{refused}"
    );
    assert!(table.declared.lock().unwrap().is_empty());

    // A member that is a registration of the section composes, a command registration included (it is
    // reached by registration selection, never walked).
    let (composed, _) = compose_with_pools("pools:\n  search:\n    members: [alpha, files]\n");
    assert!(composed.is_ok(), "{:?}", composed.err());
}

/// D5: a section member set honours every policy word a catalog member set does, read by the one
/// member-set reader; only its `hooks:` list (read by a catalog plane's hook plan alone) is refused,
/// and a word no member set knows is refused in serde's sentence.
#[test]
fn a_plane_pool_honours_every_member_set_policy_word() {
    for instance in ["mcp", "a2a"] {
        let set = |extra: &str| {
            read_pools(
                instance,
                &format!(
                    "pools:\n  p:\n    members: [m1, m2]\n{extra}  q:\n    members: [m2, m1]\n"
                ),
            )
        };
        let honoured = set(
            "    on_exhausted: { fallback_set: q }\n    member_granted: true\n    breaker: {}\n",
        )
        .unwrap_or_else(|e| panic!("the fallback, grant and breaker read for `{instance}`: {e}"));
        let p = &honoured[instance]["p"];
        assert_eq!(p.group.fallback.as_deref(), Some("q"));
        assert!(p.group.member_granted);
        assert!(p.breaker.is_some());
        for extra in [
            "    failover: { max_hops: 2 }\n",
            "    affinity: { mode: session }\n",
            "    upstream_credentials: passthrough\n",
            "    weights: { m1: 3 }\n",
            "    tier: large\n",
            "    attempt_timeout_ms: 500\n",
            "    repeatable: [read]\n",
            "    on_exhausted: reject\n",
            "    on_exhausted: least_bad\n",
            "    on_exhausted: { queue: { max_ms: 5 } }\n",
        ] {
            set(extra).unwrap_or_else(|e| {
                panic!("a `{instance}` member set honours `{}`: {e}", extra.trim())
            });
        }
        let refused = set("    hooks: [audit]\n").expect_err("a section set's hooks refuse");
        assert!(
            refused.starts_with("BUSBAR-3127: ")
                && refused.contains(&format!(
                    "{instance}: member group `p`: `hooks` is not honoured"
                )),
            "{refused}"
        );
        let refused = set("    unknown_knob: 1\n").expect_err("an unknown word refuses");
        assert!(
            refused.starts_with("BUSBAR-3127: ")
                && refused.contains(&format!(
                    "{instance}: /pools/p: unknown field `unknown_knob`"
                )),
            "{refused}"
        );
    }
}

/// D5: a section member set's policy reaches its walk through the set half a catalog set's walk is
/// built by: its weights, failover budget and exclusions, `on_exhausted` and its members' capacity
/// tags and per-attempt caps.
#[test]
fn a_plane_pools_policy_reaches_its_walk() {
    let read = read_pools(
        "mcp",
        "pools:\n  search:\n    members:\n      - { name: alpha, weight: 3, tags: [capacity.slots=4], \
         attempt_timeout_ms: 250 }\n      - beta\n    failover: { timeout_secs: 9, max_hops: 1, \
         exclusions: [beta] }\n    on_exhausted: { queue: { max_ms: 50 } }\n  spare:\n    \
         members: [beta]\n    weights: { beta: 2 }\n    on_exhausted: least_bad\n",
    )
    .expect("the sets read");
    let mut seat = SeatMemberSet::of("mcp", &upstreams()).expect("the seat's pool");
    extend_sections("mcp", &mut seat, &read["mcp"]).expect("the sets walk");
    let search = &seat.member_sets["search"];
    let walked: Vec<(String, u32, u32)> = search
        .members()
        .iter()
        .map(|member| (member.name.as_str().to_owned(), member.weight, member.tier))
        .collect();
    assert_eq!(
        walked,
        [(lane("alpha"), 3, 0), (lane("beta"), 1, 0)],
        "a set that writes a weight turns its weights at one rung"
    );
    assert!(search.members()[0].carries("slots", 4));
    assert_eq!(search.members()[0].attempt_timeout_ms, Some(250));
    assert_eq!(search.failover().timeout_secs, 9);
    assert_eq!(search.failover().max_hops, 1);
    assert_eq!(search.failover().exclusions, [lane("beta")]);
    assert_eq!(
        search.on_exhausted,
        busbar_kernel_egress::OnExhausted::Queue { max_ms: 50 }
    );
    let spare = &seat.member_sets["spare"];
    assert_eq!(
        spare.members()[0].weight,
        2,
        "the set's `weights:` reach its member"
    );
    assert_eq!(
        spare.on_exhausted,
        busbar_kernel_egress::OnExhausted::LeastBad
    );
}

/// BYOK-MODEL at the root: a section member set is read only on a plane that walks no provider-backed member (a
/// plane that does has its sets read by the provider catalog), so whatever its config says
/// (`upstream_credentials: passthrough`), none of its members is a Caller source and its seat captures nothing of
/// any request's head for one.
#[test]
fn a_section_set_stating_passthrough_marks_no_member_passthrough() {
    // Control first: the set's other words reach its walk.
    let read = read_pools(
        "mcp",
        "pools:\n  search:\n    members: [alpha, beta]\n    upstream_credentials: passthrough\n    \
         on_exhausted: least_bad\n",
    )
    .expect("the set reads: the word is refused at config, not by the walk");
    let mut seat = SeatMemberSet::of("mcp", &upstreams()).expect("the seat's pool");
    extend_sections("mcp", &mut seat, &read["mcp"]).expect("the set walks");
    let search = &seat.member_sets["search"];
    assert_eq!(search.members().len(), 2, "control: both members walk");
    assert_eq!(
        search.on_exhausted,
        busbar_kernel_egress::OnExhausted::LeastBad,
        "control: the set's policy reaches its walk"
    );
    assert!(
        caller_fields_of(None).is_none(),
        "a seat with no provider catalog has no Caller-source member: it captures no carrier"
    );
}

// ---- Plane section pools: reading, tiers, breaker carry (P095-41; cut-root/TESTS.tsv rows 172, 173,
// 265-268, 474). ----

/// What the plane named `alias` is handed at open: its section as `plane_instances` serialises it.
fn handed_to_plane(alias: &'static str, section: &str) -> busbar_contract::json::Value {
    // The plane declares its member sets under a `pools:` key of its block, as `pools_declared`
    // states for the boot's read: that key is core's (lifted off the plane's bag) only because the
    // admitted plane declared it there, so the plane is bound stating it.
    busbar_kernel::test_hooks::member_sets::bind(&[
        busbar_kernel::test_hooks::member_sets::Described {
            key: alias,
            fallback: false,
            root_term: alias,
            words: busbar_contract::member_set::MemberSetWords::CORE,
            scope_kinds: &[],
            member_paths: &[],
            member_set_paths: &["/pools/*"],
        },
    ]);
    let value: busbar_contract::yaml::Value =
        busbar_contract::yaml::from_str(section).expect("the section parses");
    let configured = super::super::min3_boot::plane_instances(
        &[super::super::min3_boot::PlaneImage {
            identity: format!("busbar-plane-{alias}"),
            alias: alias.to_owned(),
        }],
        &BTreeMap::from([(alias, value)]),
        &Default::default(),
        &busbar_kernel::config::Grammar::empty(),
    )
    .expect("the plane instance");
    busbar_contract::json::parse_value(&configured[0].config).expect("the plane's section is JSON")
}

/// Each walked member of section pool `pool` on the `mcp` seat (registrations `alpha`, `beta`, the
/// command `files`), in walk order: its lane name and its tier.
fn walked_tiers(section: &str, set: &str) -> Vec<(String, u32)> {
    let read = read_pools("mcp", section).expect("the pools read");
    let mut seat = SeatMemberSet::of("mcp", &upstreams()).expect("the seat's pool");
    extend_sections("mcp", &mut seat, &read["mcp"]).expect("the pools walk");
    seat.member_sets[set]
        .members()
        .iter()
        .map(|member| (member.name.as_str().to_owned(), member.tier))
        .collect()
}

fn lane(member: &str) -> String {
    format!("mcp{}{member}", busbar_kernel::governance::PLANE_LANE_SEP)
}

#[test]
fn canonical_cross_plane_config_preserves_each_resolved_pool() {
    let section = |text: &str| -> busbar_contract::yaml::Value {
        busbar_contract::yaml::from_str(text).expect("the section parses")
    };
    let read = section_groups(
        &BTreeMap::from([
            (
                "tools",
                section(
                    "pools:\n  search:\n    members: [search-us, search-eu]\n    on_exhausted: { \
                 fallback_set: backup }\n    member_granted: true\n  backup:\n    members: \
                 [search-eu, search-us]\n",
                ),
            ),
            (
                "agents",
                section("pools:\n  planner:\n    members: [planner-eu, planner-us]\n"),
            ),
        ]),
        &pools_declared(&["tools", "agents"]),
    )
    .expect("both sections' pools read");
    assert_eq!(read.len(), 2, "each plane's pools under its own section");
    assert_eq!(read["tools"].len(), 2);
    assert_eq!(
        read["tools"]["search"].group,
        SectionMemberSet {
            members: vec!["search-us".into(), "search-eu".into()],
            fallback: Some("backup".into()),
            member_granted: true,
        },
        "members in their written order, the fallback pool and member_granted"
    );
    assert_eq!(
        read["tools"]["backup"].group,
        SectionMemberSet {
            members: vec!["search-eu".into(), "search-us".into()],
            fallback: None,
            member_granted: false,
        }
    );
    assert_eq!(read["agents"].len(), 1);
    assert_eq!(
        read["agents"]["planner"].group,
        SectionMemberSet {
            members: vec!["planner-eu".into(), "planner-us".into()],
            fallback: None,
            member_granted: false,
        },
        "the agents plane's pool resolves onto its own section, never the tools one"
    );
}

#[test]
fn unreleased_tool_and_agent_pool_keys_are_left_for_admission_to_refuse() {
    const SENTINEL: &str = "MIGRATION_PRIVATE_SENTINEL";
    for (instance, key) in [("tools", "tool_pools"), ("agents", "agent_pools")] {
        for value in [
            SENTINEL.to_owned(),
            format!("{{ {SENTINEL}: {{ members: [a] }} }}"),
        ] {
            let refused = read_pools(
                instance,
                &format!("pools:\n  p:\n    members: [a, b]\n    {key}: {value}\n"),
            )
            .expect_err("an unreleased pool key refuses the boot");
            assert!(
                refused.contains(&format!("`{key}`")),
                "the refusal names `{key}`: {refused}"
            );
            assert!(
                !refused.contains(SENTINEL),
                "the refusal never echoes an authored value: {refused}"
            );
        }
    }
}

#[test]
fn a_pool_members_tier_is_read_off_its_member() {
    let read = read_pools(
        "mcp",
        "pools:\n  t:\n    members: [{name: b, tier: 2}, a, {name: c, tier: 1}, {name: d}]\n",
    )
    .expect("the pool reads");
    let t = &read["mcp"]["t"];
    assert_eq!(t.group.members, ["b", "a", "c", "d"]);
    assert_eq!(
        t.tiers,
        [2, 0, 1, 0],
        "a written tier is the member's; one written with none is at tier 0"
    );
    // ... and the walk offers each member at its tier.
    assert_eq!(
        walked_tiers(
            "pools:\n  t:\n    members: [{name: beta, tier: 2}, alpha]\n",
            "t"
        ),
        [(lane("beta"), 2), (lane("alpha"), 0)]
    );
}

#[test]
fn a_member_with_a_bad_tier_is_refused_at_the_section_build() {
    for (what, member) in [
        ("a negative", "{name: a, tier: -1}"),
        ("a float", "{name: a, tier: 1.5}"),
        ("wider than u32", "{name: a, tier: 4294967296}"),
    ] {
        let refused = read_pools(
            "mcp",
            &format!("pools:\n  u:\n    members: [{member}, b]\n"),
        )
        .err()
        .unwrap_or_else(|| panic!("{what}: a member written {member} built"));
        assert!(
            refused.contains("mcp: /pools/u")
                && refused.contains("member `a`")
                && refused.contains("tier"),
            "{what}: the refusal names the pool, the member and its tier: {refused}"
        );
    }
}

#[test]
fn named_definition_pools_are_tiered_in_declared_order_and_never_reach_the_plane() {
    let section = "pools:\n  twins:\n    members: [{name: beta}, alpha]\n";
    let read = read_pools("mcp", section).expect("the pool reads");
    assert_eq!(read["mcp"]["twins"].tiers, [0, 1]);
    assert_eq!(
        walked_tiers(section, "twins"),
        [(lane("beta"), 0), (lane("alpha"), 1)],
        "a pool that writes no tier is walked in its declared order: the first is the primary"
    );
    let handed = handed_to_plane("mcp", section);
    assert_eq!(
        handed["pools"],
        json!(null),
        "the section's `pools` are core's words, never the plane's: {handed}"
    );
    let tiered = handed_to_plane(
        "mcp",
        "canonical_uri: https://tools.example\npools:\n  t:\n    members: [{name: beta, tier: 2}, alpha]\n",
    );
    assert_eq!(
        tiered,
        json!({"canonical_uri": "https://tools.example"}),
        "a pool and its member's tier are the walk's, never the plane's; every other key as written"
    );
}

#[test]
fn a_planes_pool_breaker_block_reaches_its_egress_and_never_the_plane() {
    let section =
        "canonical_uri: https://tools.example\npools:\n  tuned:\n    members: [alpha, beta]\n    breaker: { base_cooldown_secs: 30, \
                   max_cooldown_secs: 300 }\n  plain:\n    members: [alpha, beta]\n";
    let read = read_pools("mcp", section).expect("the pools read");
    let mut seat = SeatMemberSet::of("mcp", &upstreams()).expect("the seat's pool");
    extend_sections("mcp", &mut seat, &read["mcp"]).expect("the pools walk");
    let policy = breaker_policy(&seat, None, &read["mcp"], 0);
    let block = busbar_kernel::config::BreakerCfg {
        base_cooldown_secs: 30,
        max_cooldown_secs: 300,
        ..Default::default()
    };
    assert_eq!(
        policy.for_group("tuned"),
        Some(&busbar_kernel::store::set_breaker_cfg(Some(&block))),
        "the pool's own block, as stated, reaches its walk"
    );
    assert_eq!(
        policy.for_group("plain"),
        Some(&busbar_kernel::store::set_breaker_cfg(None)),
        "no block: the defaults"
    );
    let handed = handed_to_plane("mcp", section);
    assert_eq!(
        handed,
        json!({"canonical_uri": "https://tools.example"}),
        "core keeps the pools and breaker while handing the plane its own settings"
    );
}

#[test]
fn a_sections_core_hooks_and_usage_observations_never_reach_the_plane() {
    // G1: a plane's bag is its root block with core's words lifted. The all-section `hooks:` attach
    // list and `usage_observations:` are core's alone (a plane with a closed grammar, such as
    // plane-streaming's `deny_unknown_fields`, refused the boot on them: BUSBAR-9007). Core still
    // reads both from its own view of the section; the plane's own keys reach it as written. The
    // section's `upstream_credentials` default, `pools` and `work` bounds are core's words too
    // (ARCH-PLAN D1, `docs/configuration.md` reserved tables): core applies or refuses them.
    let section = "session:\n  model: test-model\nhooks: [gate]\n\
                   upstream_credentials: own\nwork: { max_live: 4 }\n\
                   context_window_tokens: 16384\n";
    let handed = handed_to_plane("streaming", section);
    assert_eq!(
        handed,
        json!({
            "session": {"model": "test-model"},
            "context_window_tokens": 16384,
        }),
        "core's section words are lifted; every plane key as written: {handed}"
    );
}

#[test]
fn red_3g_deals_a_root_pool_named_after_a_knob_as_a_pool() {
    // ROOT-TERM-CUT: the 1.5.5 root `pools:` is the llm plane's own block under its term `pools`;
    // a group named after a member knob (`tier`) is a group, and the all-group `hooks` knob is the
    // block's reserved word, never a group.
    use busbar_kernel::config::grammar::{Item, ItemKind, Standing};
    use busbar_kernel::plane_driver::provider_catalog::RouteKind;
    crate::root::linked::register_stores();
    // Core spells no member-set word: the block under `pools` has its member sets at its top
    // because the admitted plane whose root term it is declares them there (`/*`), as the llm
    // plane's describe states.
    let words = busbar_contract::member_set::MemberSetWords {
        set: "pool",
        sets: "pools",
        member: "model",
        members: "models",
    };
    busbar_kernel::test_hooks::member_sets::bind(&[
        busbar_kernel::test_hooks::member_sets::Described {
            key: "llm",
            fallback: true,
            root_term: "pools",
            words,
            scope_kinds: &["pool"],
            member_paths: &["/models/*"],
            member_set_paths: &["/*"],
        },
    ]);
    let grammar =
        busbar_kernel::config::Grammar::new(Default::default(), Default::default(), Vec::new())
            .with_items(vec![Item {
                kind: ItemKind::Section,
                name: "llm".to_owned(),
                module: "busbar-plane-llm".to_owned(),
                image: "linked".to_owned(),
                standing: Standing::Counts,
            }])
            .with_section_keys([("pools".to_owned(), "llm".to_owned())]);
    let defs = busbar_kernel::config::providers::catalog_from_str(
        "p:\n  protocol: dialect-a\n  base_url: https://127.0.0.1:9/api\n",
        &grammar,
    )
    .expect("a provider");
    let deploy = busbar_kernel::config::deploy_from_yaml_str(
        "providers:\n  p: {api_key: none}\nhooks:\n  g: {module: h, kind: gate}\n\
         pools:\n  models:\n    m:\n      provider: p\n  hooks: [g]\n  tier:\n    members: \
         [{model: m, tier: large}]\n    breaker: {base_cooldown_secs: 30}\n  work:\n    members: \
         [{model: m}]\n",
        &grammar,
    )
    .expect("a deployment");
    // The provider's protocol is one the plane declares (step E7's gate).
    let mut resolved = busbar_kernel::config::resolve_with_provider_planes(
        &deploy,
        &defs,
        &[
            busbar_kernel::plane_driver::provider_catalog::ProviderPlane {
                instance: "llm".into(),
                image: "busbar-plane-llm".into(),
                protocols: ["dialect-a".to_owned()].into(),
                schema: r#"{"type":"object","additionalProperties":false}"#.into(),
                member_paths: vec!["/models/*".into()],
                group_paths: vec!["/*".into()],
                words,
                want_keys: vec!["context_max".into()],
                settings_schema: Some(LLM_SETTINGS_SCHEMA.into()),
                caller_carriers: Vec::new(),
            },
        ],
    )
    .unwrap_or_else(|errors| panic!("{errors:?}"));
    let plan = resolved
        .catalogs
        .remove("llm")
        .expect("the plane's catalog");
    let groups: Vec<&str> = plan
        .member_sets()
        .values()
        .filter_map(|set| match &set.kind {
            RouteKind::NamedMemberSet(name) => Some(name.as_str()),
            RouteKind::DirectMember(_) => None,
        })
        .collect();
    assert_eq!(
        groups,
        ["tier", "work"],
        "a group named after the member knob `tier` is a group; the all-group knob `hooks` is no \
         group: exactly the two groups"
    );
    for group in ["tier", "work"] {
        let key = plan.select(group).expect("the group routes on its plane");
        let members: Vec<&str> = plan.member_sets()[key]
            .config
            .members
            .iter()
            .map(|member| member.name())
            .collect();
        assert_eq!(members, ["m"], "{group}");
    }
}

/// THE ONE GROUP READER (D_GROUP_PATH, ROOT-TERM-CUT): a plane that declares where its member groups
/// sit has them read there, past its registrations and core's reserved words, never under a `pools:`
/// key of its own; a plane that declares no group path has no member groups.
#[test]
fn a_plane_declaring_its_group_path_has_its_groups_read_there() {
    let block: busbar_contract::yaml::Value = busbar_contract::yaml::from_str(
        "models:\n  m1: { provider: p }\n  m2: { provider: p }\nlimits:\n  default_max_tokens: 8\n\
         hooks: [h]\nsmart:\n  members: [{name: m2, tier: 1}, m1]\n  on_exhausted: { fallback_set: \
         plain }\nplain:\n  members: [m1, m2]\n",
    )
    .expect("the block parses");
    let declared = DeclaredPaths {
        groups: vec!["/*".into()],
        upstreams: vec!["/models/*".into()],
        catalog: false,
        ..DeclaredPaths::default()
    };
    let read = section_groups(
        &BTreeMap::from([("llm", block.clone())]),
        &BTreeMap::from([("llm".to_owned(), declared)]),
    )
    .expect("the declared groups read");
    let groups = &read["llm"];
    assert_eq!(
        groups.keys().map(String::as_str).collect::<Vec<_>>(),
        ["plain", "smart"],
        "exactly the two groups: not the registrations, the plane's limits or core's words"
    );
    assert_eq!(
        groups["smart"].group,
        SectionMemberSet {
            members: vec!["m2".into(), "m1".into()],
            fallback: Some("plain".into()),
            member_granted: false,
        }
    );
    assert_eq!(groups["smart"].tiers, [1, 0]);
    assert_eq!(
        groups["plain"].tiers,
        [0, 1],
        "no tier written: declared order"
    );

    // The same block under a plane that declares no group path: it has no member groups.
    let undeclared = section_groups(&BTreeMap::from([("llm", block)]), &BTreeMap::new())
        .expect("a plane declaring no group path reads none");
    assert!(undeclared["llm"].is_empty(), "{undeclared:?}");
}

/// The registration table a plane section of `section` declares.
fn table_of(section: busbar_contract::json::Value) -> Arc<ConfiguredUpstreams> {
    Arc::new(
        ConfiguredUpstreams::from_config(
            section.as_object().expect("a map"),
            &BTreeMap::new(),
            &busbar_kernel::plugin_config::upstream_anchor,
        )
        .expect("the upstreams type"),
    )
}

/// OWED-095 G:28, G:36, G:37 (cut-root/TESTS.tsv:483, 491, 492): a plane's learned breaker health
/// across config applies. docs/admin-api.md:857: an apply swaps the running config and "surviving
/// lanes keep their learned health (breakers, latency) by identity"; :884, a reload has "no health
/// amnesia". Each generation below is the seat's egress exactly as an apply composes it
/// (`egress_of`), and destinations are positional: an apply that reorders the routes moves them.
mod breaker_across_applies {
    use super::*;
    use busbar_contract::caps::Route;
    use busbar_kernel::plane_driver::{FarEnd, OutboundRequest, Pick, UnitRoute};
    use busbar_kernel_egress::ports::{DestinationId, Outcome};

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// [`upstreams`] with `aardvark` added before `alpha`: every network member moves one place.
    fn reordered() -> Arc<ConfiguredUpstreams> {
        table_of(json!({
            "aardvark": {"url": "https://aardvark.example/v1"},
            "alpha": {"url": "https://alpha.example/v1", "tls": {"pin_spki": [PIN_HEX]}},
            "beta": {"url": "http://beta.internal:8080"},
            "files": {"command": {"argv": ["/opt/plane-a/files"]}},
        }))
    }

    /// [`reordered`] with `alpha` removed.
    fn removed() -> Arc<ConfiguredUpstreams> {
        table_of(json!({
            "aardvark": {"url": "https://aardvark.example/v1"},
            "beta": {"url": "http://beta.internal:8080"},
            "files": {"command": {"argv": ["/opt/plane-a/files"]}},
        }))
    }

    /// One generation of the `mcp` seat's egress, as an apply composes it over the instance's
    /// `retained` breaker (the root's, `SeatShared::breakers`).
    fn generation(
        set: &SeatMemberSet,
        catalog: Option<&CatalogSeat>,
        retained: &RetainedBreaker,
    ) -> busbar_kernel::plane_driver::Egress {
        let table = Arc::new(Table::default());
        egress_of(
            "mcp",
            seat_owner(7),
            &over(&table),
            set,
            catalog,
            &BTreeMap::new(),
            retained,
            0,
            &Arc::default(),
            0,
            false,
        )
        .expect("the generation's egress composes")
    }

    /// The `mcp` registrations of `table`, with the catalog's model routes when one is given.
    fn seat(table: &Arc<ConfiguredUpstreams>, catalog: Option<&CatalogSeat>) -> SeatMemberSet {
        let mut set = SeatMemberSet::of("mcp", table).expect("the seat's pool");
        if let Some(catalog) = catalog {
            extend_catalog("mcp", &mut set, catalog).expect("the catalog joins the seat");
        }
        set
    }

    /// N1b (MEMBER-SIGNALS): what the operator writes of a set's member (its tags and its tier)
    /// reaches the ordering hooks' candidates, and so the tag restrict, through the production
    /// egress, as 1.5.5 fed every candidate its member's tier and tags (v1.5.5
    /// crates/busbar/src/proxy/hooks.rs:1032-1034).
    #[test]
    fn a_members_written_tags_and_tier_reach_the_hooks_candidates() {
        let section = "pools:\n  tagged:\n    members:\n      - { name: alpha, tags: [baa], tier: gold }\n      - beta\n";
        let read = read_pools("mcp", section).expect("the pools read");
        let mut set = SeatMemberSet::of("mcp", &upstreams()).expect("the seat's pool");
        extend_sections("mcp", &mut set, &read["mcp"]).expect("the pools walk");
        let egress = generation(&set, None, &RetainedBreaker::new());
        let far = egress.unit(UnitRoute {
            member_set: "tagged".into(),
            ..UnitRoute::default()
        });
        let token = busbar_contract::caps::Pass::<Route>::mint(&busbar_kernel::seal::acquire());
        let mut shown = Vec::new();
        assert!(
            far.candidates(&token, Default::default(), &mut |facts, _| shown
                .push(facts))
        );
        let written: Vec<(Vec<String>, Option<String>)> = shown
            .iter()
            .map(|c| (c.tags.to_vec(), c.tier.as_deref().map(str::to_owned)))
            .collect();
        assert_eq!(
            written,
            [
                (vec!["baa".to_owned()], Some("gold".to_owned())),
                (Vec::new(), None)
            ],
            "alpha's written tags and tier; beta wrote none"
        );
    }

    /// The remaining lifetime budget each candidate of `set` shows the ordering hooks.
    fn budgets_shown(egress: &busbar_kernel::plane_driver::Egress, set: &str) -> Vec<Option<i64>> {
        let far = egress.unit(UnitRoute {
            member_set: set.into(),
            ..UnitRoute::default()
        });
        let token = busbar_kernel::test_hooks::tokens::pass::<Route>();
        let mut shown = Vec::new();
        assert!(far.candidates(&token, Default::default(), &mut |facts, _| {
            shown.push(facts.budget_remaining)
        }));
        shown
    }

    /// N1 (MEMBER-SIGNALS, 1B 11:45): a capped member's remaining lifetime budget reaches the
    /// ordering hooks' candidates (`C_HAS_BUDGET`), read from the in-memory budget the walk spends,
    /// as 1.5.5 fed every candidate `budget_remaining` (v1.5.5 crates/busbar/src/proxy/hooks.rs:1037);
    /// an unlimited member shows none. Read through `slow`: the fixture's `fast` excludes its only
    /// member `m` (`failover.exclusions: [m]`), and an excluded member is never a candidate of that
    /// pool; `slow` holds the same `m`, whose budget the two pools share.
    #[tokio::test]
    async fn a_capped_members_remaining_budget_reaches_the_hooks_candidates() {
        let retained = RetainedBreaker::new();
        let (capped, _, slow) = catalog_with_cap(false, false, 3).await;
        let pool = seat(&upstreams(), Some(&capped));
        let dest = pool.member_sets[slow.as_str()].members()[0].destination;
        let egress = generation(&pool, Some(&capped), &retained);
        assert_eq!(budgets_shown(&egress, &slow), [Some(3)]);
        assert!((egress.breaker)().spend_budget(dest));
        assert_eq!(budgets_shown(&egress, &slow), [Some(2)], "one spent");

        let (unlimited, _, slow) = catalog().await;
        let pool = seat(&upstreams(), Some(&unlimited));
        let egress = generation(&pool, Some(&unlimited), &retained);
        assert_eq!(budgets_shown(&egress, &slow), [None], "no cap: no budget");
    }

    fn destination_of(set: &SeatMemberSet, upstream: &str) -> DestinationId {
        set.members
            .iter()
            .find(|member| &*member.upstream == upstream)
            .expect("the registration is a member")
            .destination
    }

    fn failing_request() -> OutboundRequest {
        OutboundRequest {
            text: false,
            member: busbar_contract::kept::Text::EMPTY,
            member_set: busbar_contract::kept::Text::EMPTY,
            attempt_no: 1,
            verb: b"POST".to_vec(),
            target: b"/invoke".to_vec(),
            fields: vec![(b"content-type".to_vec(), b"application/json".to_vec())],
            body: b"{}".to_vec(),
            need: 0,
            scope: None,
            no_member_auth: false,
            open_body: false,
            origin_path: false,
        }
    }

    #[tokio::test]
    async fn a_retiring_route_spends_and_refunds_its_own_budget_after_cap_changes() {
        let retained = RetainedBreaker::new();
        let (capped, fast, slow) = catalog_with_cap(false, false, 1).await;
        let pool = seat(&upstreams(), Some(&capped));
        let fast_dest = pool.member_sets[fast.as_str()].members()[0].destination;
        let slow_dest = pool.member_sets[slow.as_str()].members()[0].destination;
        let capped_walk = (generation(&pool, Some(&capped), &retained).breaker)();
        assert!(capped_walk.spend_budget(fast_dest));
        assert!(
            !capped_walk.admissible(slow_dest),
            "groups share the member's cap"
        );

        let (unlimited, _, _) = catalog().await;
        let pool = seat(&upstreams(), Some(&unlimited));
        let unlimited_walk = (generation(&pool, Some(&unlimited), &retained).breaker)();
        let token = busbar_kernel::test_hooks::tokens::pass::<Route>();
        assert!(unlimited_walk.ready(&fast, fast_dest, 0, &token));
        assert!(unlimited_walk
            .unavailable(&fast, fast_dest, 0, &token)
            .is_none());
        assert!(unlimited_walk.try_admit(&fast, fast_dest, 0).is_ok());
        assert!(unlimited_walk.spend_budget(fast_dest));

        let (fresh, _, _) = catalog_with_cap(false, false, 1).await;
        let pool = seat(&upstreams(), Some(&fresh));
        let fresh_walk = (generation(&pool, Some(&fresh), &retained).breaker)();
        assert!(fresh_walk.spend_budget(slow_dest));
        capped_walk.refund_budget(fast_dest);
        unlimited_walk.refund_budget(fast_dest);
        assert!(!fresh_walk.admissible(fast_dest));
        assert!(
            capped_walk.spend_budget(slow_dest),
            "the old capped request refunded its own ledger"
        );
        assert!(
            !fresh_walk.spend_budget(slow_dest),
            "neither old refund credited the reinstalled cap"
        );
    }

    #[tokio::test]
    async fn preparing_a_lower_cap_preserves_parallel_spends_and_refunds_on_the_live_ledger() {
        let (live, _, _) = catalog_with_cap(false, false, 1_000).await;
        let (published, _) = lifetime_budgets(&live.plan, &live.sealed, None).unwrap();
        let (lower, _, _) = catalog_with_cap(false, true, 1).await;
        let (_, ledger) = published.values().next().unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for _ in 0..500 {
                    assert!(ledger.spend());
                    assert!(ledger.spend());
                    ledger.refund();
                }
            });
            for _ in 0..1_000 {
                let (candidate, routes) =
                    lifetime_budgets(&lower.plan, &lower.sealed, Some(&published)).unwrap();
                assert_eq!(candidate.len(), 1);
                assert!(routes.values().all(|budget| Arc::ptr_eq(budget, ledger)));
                // Dropping the completed candidate simulates refusal after its budgets have been prepared.
            }
        });
        assert_eq!(ledger.remaining(), Some(500));
    }

    /// G:28: across an apply that reorders the routes and one that removes a route, each surviving
    /// route's breaker cells follow its configured name (a registration's upstream; a model's pool
    /// and qualified member), whatever destination it is given; the route that now holds a moved
    /// route's old destination carries nothing of it, and a removed route's cells read nothing in
    /// the generation that removed it, even while a retired generation still records against it.
    #[tokio::test]
    async fn retained_destinations_follow_the_model_name_across_reorder_and_removal() {
        let token = busbar_kernel::test_hooks::tokens::pass::<Route>();
        let at = now();
        let (first, second, third) = (
            seat(&upstreams(), None),
            seat(&reordered(), None),
            seat(&removed(), None),
        );
        let (alpha, moved) = (
            destination_of(&first, "alpha"),
            destination_of(&second, "alpha"),
        );
        assert_ne!(alpha, moved, "the reorder moves alpha's destination");
        assert_eq!(
            destination_of(&second, "aardvark"),
            alpha,
            "another registration now holds alpha's old destination"
        );
        let retained = RetainedBreaker::new();
        let one = generation(&first, None, &retained);
        let retiring = (one.breaker)();
        let _ = retiring.observe("mcp", alpha, Outcome::HardDown, at, &token);
        assert!(
            retiring.cooldown_remaining("mcp", alpha, at, &token) > 0,
            "alpha is tripped hard-down"
        );

        let two = generation(&second, None, &retained);
        let live = (two.breaker)();
        assert!(
            live.cooldown_remaining("mcp", moved, at, &token) > 0 && live.suppressing(moved, at),
            "alpha's learned health follows its name to its new destination"
        );
        for name in ["aardvark", "beta"] {
            let destination = destination_of(&second, name);
            assert!(
                live.ready("mcp", destination, at, &token) && !live.suppressing(destination, at),
                "{name} carries nothing of alpha's"
            );
        }

        let three = generation(&third, None, &retained);
        let live = (three.breaker)();
        let _ = retiring.observe("mcp", alpha, Outcome::HardDown, at, &token);
        for member in &third.members {
            assert!(
                live.ready("mcp", member.destination, at, &token)
                    && !live.suppressing(member.destination, at),
                "{}: the removed alpha's cells read nothing in the generation that removed it",
                member.upstream
            );
        }

        // A model route follows its pool and qualified member the same way.
        let ((before, fast, _), (after, _, _)) = (
            catalog_allocated(false, false).await,
            catalog_allocated(false, true).await,
        );
        let (first, second) = (
            seat(&upstreams(), Some(&before)),
            seat(&upstreams(), Some(&after)),
        );
        let (member_route, moved) = (
            first.member_sets[fast.as_str()].members()[0].destination,
            second.member_sets[fast.as_str()].members()[0].destination,
        );
        assert_ne!(
            member_route, moved,
            "the reorder moves the model route's destination"
        );
        let retained = RetainedBreaker::new();
        let one = generation(&first, Some(&before), &retained);
        let _ = (one.breaker)().observe(&fast, member_route, Outcome::HardDown, at, &token);
        let two = generation(&second, Some(&after), &retained);
        let live = (two.breaker)();
        assert!(
            live.cooldown_remaining(&fast, moved, at, &token) > 0,
            "the model's learned health follows its pool and member to its new destination"
        );
        // Every other catalog route dials the same member of the same endpoint from another walk
        // group: a hard-down is a fact about the shared upstream and trips each of them
        // (docs/circuit-breaker.md "Breaker cell"). No registration carries anything of it.
        let catalogued: Vec<DestinationId> = after
            .sealed
            .associations
            .values()
            .map(|association| association.destination)
            .collect();
        for association in after.sealed.associations.values() {
            if association.destination != moved {
                assert!(
                    live.suppressing(association.destination, at),
                    "{:?} dials the tripped model route's member and endpoint: hard-down with it",
                    association.destination
                );
            }
        }
        for member in second
            .members
            .iter()
            .filter(|member| !catalogued.contains(&member.destination))
        {
            assert!(
                live.ready("mcp", member.destination, at, &token)
                    && !live.suppressing(member.destination, at),
                "{}: carries nothing of the tripped model route's",
                member.upstream
            );
        }
    }

    /// D228: a hard-down the plane read states its reason in its own words, and the serving
    /// breaker keeps that reason on the route's retained destination: the generation after an
    /// apply that moves the route reads the same reason at its new destination, as does every
    /// route dialing the same member endpoint from another walk group; no registration reads it.
    #[tokio::test]
    async fn a_stated_hard_down_s_reason_follows_the_model_route_to_its_new_destination() {
        let token = busbar_kernel::test_hooks::tokens::pass::<Route>();
        let at = now();
        let ((before, fast, _), (after, _, _)) = (
            catalog_allocated(false, false).await,
            catalog_allocated(false, true).await,
        );
        let (first, second) = (
            seat(&upstreams(), Some(&before)),
            seat(&upstreams(), Some(&after)),
        );
        let (member_route, moved) = (
            first.member_sets[fast.as_str()].members()[0].destination,
            second.member_sets[fast.as_str()].members()[0].destination,
        );
        assert_ne!(
            member_route, moved,
            "the reorder moves the model route's destination"
        );
        let retained = RetainedBreaker::new();
        let one = generation(&first, Some(&before), &retained);
        let recorded = (one.breaker)();
        assert_eq!(recorded.hard_down_reason(member_route), None);
        assert!(
            recorded.observe_stated(
                &fast,
                member_route,
                Outcome::HardDown,
                Some("credential rejected"),
                at,
                &token
            ),
            "the stated hard-down trips the model route"
        );
        assert_eq!(
            recorded.hard_down_reason(member_route).as_deref(),
            Some("credential rejected"),
            "the generation that recorded the hard-down reads its stated reason"
        );

        let two = generation(&second, Some(&after), &retained);
        let live = (two.breaker)();
        assert!(
            live.cooldown_remaining(&fast, moved, at, &token) > 0,
            "the model's hard-down follows its pool and member to its new destination"
        );
        assert_eq!(
            live.hard_down_reason(moved).as_deref(),
            Some("credential rejected"),
            "the stated reason follows the model route to its new destination"
        );
        // Every other catalog route dials the same member of the same endpoint from another walk
        // group: the hard-down trips it with the same stated reason (docs/circuit-breaker.md
        // "Breaker cell"). No registration reads the reason.
        let catalogued: Vec<DestinationId> = after
            .sealed
            .associations
            .values()
            .map(|association| association.destination)
            .collect();
        for association in after.sealed.associations.values() {
            if association.destination != moved {
                assert_eq!(
                    live.hard_down_reason(association.destination).as_deref(),
                    Some("credential rejected"),
                    "{:?} dials the tripped model route's member and endpoint: it reads the reason",
                    association.destination
                );
            }
        }
        for member in second
            .members
            .iter()
            .filter(|member| !catalogued.contains(&member.destination))
        {
            assert_eq!(
                live.hard_down_reason(member.destination),
                None,
                "{}: reads no reason of the tripped model route's",
                member.upstream
            );
        }
    }

    /// G:36: a walk that began before an apply (its unit started and its member picked on the
    /// retiring generation) and fails after it records its outcome where the live generation reads
    /// it: on the same route at the destination the apply gave it.
    #[tokio::test]
    async fn a_walk_spanning_a_config_apply_records_into_the_new_store() {
        let token = busbar_kernel::test_hooks::tokens::pass::<Route>();
        let (before, _, _) = catalog_allocated(false, false).await;
        let direct = before
            .plan
            .select("m")
            .expect("the configured model is a direct route")
            .to_owned();
        let first = seat(&upstreams(), Some(&before));
        let retained = RetainedBreaker::new();
        let one = generation(&first, Some(&before), &retained);
        let far = one.unit(UnitRoute {
            member_set: busbar_contract::kept::Text::from(Arc::<str>::from(direct.as_str())),
            ..UnitRoute::default()
        });
        let Pick::Member { name, .. } = far.member(&token, 1).await else {
            panic!("the direct route picks its member");
        };

        // The apply: a candidate that orders the routes differently goes live.
        let (after, _, _) = catalog_allocated(false, true).await;
        let second = seat(&upstreams(), Some(&after));
        let two = generation(&second, Some(&after), &retained);
        let (lane, moved) = (
            first.member_sets[direct.as_str()].members()[0].destination,
            second.member_sets[direct.as_str()].members()[0].destination,
        );
        assert_eq!(
            name.as_str(),
            first.member_sets[direct.as_str()].members()[0]
                .name
                .as_str()
        );
        assert_ne!(
            lane, moved,
            "the apply moves the walked route's destination"
        );

        assert!(!far.send(&token, failing_request()).await, "the dial fails");
        drop(far);
        let at = now();
        let live = (two.breaker)();
        assert!(
            live.cooldown_remaining(&direct, moved, at, &token) > 0,
            "the walk's fault is recorded where the live generation reads its route"
        );
        assert!(
            !live.suppressing(lane, at),
            "the route that now holds the walk's old destination took nothing"
        );
    }

    /// G:37: a seat's egress borrows its breaker from the plane instance's retained owner, never a
    /// breaker of its own generation: once the generation that recorded a trip retires, the next
    /// generation still reads the trip and never reverts to a fresh breaker.
    #[tokio::test]
    async fn live_egress_borrows_its_owner_and_never_reverts_after_that_owner_retires() {
        let token = busbar_kernel::test_hooks::tokens::pass::<Route>();
        let at = now();
        let set = seat(&upstreams(), None);
        let alpha = destination_of(&set, "alpha");
        let retained = RetainedBreaker::new();
        let one = generation(&set, None, &retained);
        let recorded = (one.breaker)();
        let _ = recorded.observe("mcp", alpha, Outcome::HardDown, at, &token);
        let retired = Arc::downgrade(&recorded);
        drop((recorded, one));
        assert!(
            retired.upgrade().is_none(),
            "the generation that recorded the trip has retired"
        );
        let two = generation(&set, None, &retained);
        let live = (two.breaker)();
        assert!(
            live.cooldown_remaining("mcp", alpha, at, &token) > 0 && live.suppressing(alpha, at),
            "the next generation reads the trip: its breaker is the instance's, not its own"
        );
    }
}

/// MCP-UPSTREAM-AUTH: a registration's `auth:` is resolved before its seat composes, and only an
/// opened binding carries it. A `bearer` form is answered with the implicit auth instance core opens
/// for it, holding the form's secret REFERENCE (never a value); its route selects that instance on
/// every pool that walks it. An operator instance is selected by name. A per-caller binding
/// (`caller-connection`, STYLE_CALLER) selects nothing shared: its route requires the caller's own
/// connection. A registration that binds `auth:` with no opened binding does not compose.
#[tokio::test]
async fn a_registration_auth_is_selected_by_its_bound_instance_and_never_dialled_bare() {
    use super::super::min3_outbound_auth::Selection;
    use busbar_kernel::auth_bindings::OperatorAuth;
    let mut split = busbar_kernel::upstreams::declared(
        "mcp",
        &busbar_contract::secure::SecureJson::from_value(&json!({"servers": {
            "keyed": {"url": "https://keyed.internal/plane-a",
                      "auth": {"bearer": {"module": "env", "settings": {"key": "KEYED_TOKEN"}}}},
            "named": {"url": "https://named.internal/plane-a", "auth": "named-auth"},
            "mine": {"url": "https://mine.internal/plane-a", "auth": "caller-auth"},
            "open": {"url": "https://open.internal/plane-a"}
        }}))
        .unwrap(),
        &["/servers/*"],
        &busbar_kernel::plugin_config::upstream_anchor,
    )
    .expect("the registrations split");
    let operator = [
        OperatorAuth {
            name: "named-auth",
            module: "auth-header",
            style: Some("bearer"),
            settings_keys: Vec::new(),
        },
        OperatorAuth {
            name: "caller-auth",
            module: "auth-oauth",
            style: Some("caller-connection"),
            settings_keys: Vec::new(),
        },
    ];
    let implicit = split
        .resolve_bindings(
            &[
                ("auth-header", vec!["bearer"]),
                ("auth-oauth", vec!["caller-connection"]),
            ],
            &operator,
            &|_, style| {
                if style == "caller-connection" {
                    busbar_plugin_sdk::auth::STYLE_CALLER
                } else {
                    0
                }
            },
        )
        .expect("the bindings resolve");
    let [keyed] = implicit.as_slice() else {
        panic!("one implicit instance, for the `bearer` form alone");
    };
    assert_eq!(&*keyed.upstream, "keyed");
    assert_eq!(&*keyed.spec.module, "auth-header");
    assert_eq!(&*keyed.spec.style, "bearer");
    assert_eq!(
        keyed
            .credential
            .as_ref()
            .and_then(|reference| reference.source_module()),
        Some("env"),
        "the implicit instance holds the form's reference, resolved by custody when it opens"
    );
    let set = SeatMemberSet::of("mcp", &split.definitions).expect("the seat's pool");
    let sections = BTreeMap::from([(
        "both".to_owned(),
        ConfiguredSectionGroup {
            group: SectionMemberSet {
                members: vec!["keyed".to_owned(), "open".to_owned()],
                ..SectionMemberSet::default()
            },
            ..ConfiguredSectionGroup::default()
        },
    )]);
    let rows = registration_rows("mcp", &split, &set, Some(&sections));
    let selected: Vec<(String, String, String)> = rows
        .iter()
        .map(|row| {
            let Selection::Instance(instance) = &row.selection else {
                panic!("a registration row selects its bound instance by name");
            };
            (
                row.key.member_set.to_string(),
                row.upstream.to_string(),
                instance.to_string(),
            )
        })
        .collect();
    let lane = |member: &str| format!("mcp{}{member}", busbar_kernel::governance::PLANE_LANE_SEP);
    assert!(rows.iter().all(|row| *row.key.plane == *"mcp"
        && *row.key.member == *lane(&row.upstream)
        && row.source
            == busbar_kernel::auth_bindings::caller_source::UpstreamCredentialSource::Operator));
    assert_eq!(
        selected,
        [
            ("mcp".to_owned(), "keyed".to_owned(), keyed.spec.name.to_string()),
            ("both".to_owned(), "keyed".to_owned(), keyed.spec.name.to_string()),
            ("mcp".to_owned(), "named".to_owned(), "named-auth".to_owned()),
        ],
        "each shared binding on every pool that walks it; no row for a per-caller or unbound registration"
    );
    for member in &set.members {
        assert_eq!(
            set.routes[&member.destination].connection_required,
            &*member.upstream == "mine",
            "{}: only the per-caller registration requires the caller's own connection",
            member.upstream
        );
    }

    // No opened binding for a registration that binds `auth:`: the seat refuses to compose.
    let mut shared = shared(None);
    shared
        .upstreams
        .insert("mcp".to_owned(), Arc::new(split.definitions.clone()));
    let refused = compose(
        &shared,
        "mcp",
        Accept::default(),
        &who(7),
        caller(),
        Arc::new(Quiet),
        &PortRoutes::default(),
    )
    .err()
    .expect("a registration that binds `auth:` with no binding does not compose");
    assert!(
        refused.contains("binds `auth:`"),
        "the refusal names the unbound registration: {refused}"
    );
}

/// UPSTREAM-HTTP-CRED: the held requests of an HTTP channel.
mod held_http_credential {
    use super::*;
    use busbar_contract::conn::SEALED_FIELDS_FIELD;
    use busbar_contract::secure::SecureVec;
    use busbar_kernel::auth_bindings::native::{
        NativeBinding, NativeBindingSpec, NativeRouteBindings, SelectedCredential, SelectedRouteKey,
    };
    use busbar_kernel::auth_bindings::OperatorAuth;
    use busbar_kernel::plane_driver::AuthBinding;
    use busbar_ports::auth::{
        AuthIn, AuthPort, LoginAnswer, LoginIn, OutboundAnswer, ServeIn, ServeOut, UpstreamIn,
        Verify,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// The head each held open was given, and whether it required a secured connection.
    type Opened = (Vec<(String, Vec<u8>)>, bool);

    /// A connection table that records each open's head and required security, and refuses it.
    #[derive(Default)]
    struct HeldTable {
        opened: Mutex<Vec<Opened>>,
        /// Each open's body, as the opening carries it.
        bodies: Mutex<Vec<Vec<u8>>>,
        /// Each open.s `timeout_ms`.
        timeouts: Mutex<Vec<u64>>,
    }

    impl Conns for HeldTable {
        fn open(
            &self,
            caller: InstanceId,
            need: NeedId,
            desc: &OpenDesc<'_>,
        ) -> Result<ConnId, ConnError> {
            self.open_with_security(caller, need, desc, false)
        }
        fn open_with_security(
            &self,
            _: InstanceId,
            _: NeedId,
            desc: &OpenDesc<'_>,
            require_secure: bool,
        ) -> Result<ConnId, ConnError> {
            let fields = desc
                .fields
                .iter()
                .map(|(name, value)| ((*name).to_owned(), value.to_vec()))
                .collect();
            self.opened.lock().unwrap().push((fields, require_secure));
            self.bodies.lock().unwrap().push(desc.body.to_vec());
            self.timeouts.lock().unwrap().push(desc.timeout_ms);
            Err(ConnError::Refused)
        }
        fn write(
            &self,
            _: InstanceId,
            _: ConnId,
            _: &[u8],
            _: bool,
            _: bool,
        ) -> Result<usize, ConnError> {
            Err(ConnError::Refused)
        }
        fn read(
            &self,
            _: InstanceId,
            _: ConnId,
            _: Ticket,
            _: &mut [u8],
        ) -> Result<Piece, ConnError> {
            Err(ConnError::Refused)
        }
        fn wait(&self, _: InstanceId, _: &[ConnId], _: Ticket) -> Result<usize, ConnError> {
            Err(ConnError::Refused)
        }
        fn facts(&self, _: InstanceId, _: ConnId) -> Result<ConnFacts, ConnError> {
            Ok(ConnFacts::default())
        }
        fn close(&self, _: InstanceId, _: ConnId) -> Result<(), ConnError> {
            Ok(())
        }
    }

    impl PollConns for HeldTable {
        fn poll_read(
            &self,
            _: InstanceId,
            _: ConnId,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<Result<Piece, ConnError>> {
            Poll::Ready(Err(ConnError::Refused))
        }
    }

    /// An auth instance that mints one bearer per call, or refuses every call.
    #[derive(Default)]
    struct Minting {
        calls: AtomicUsize,
        refuses: bool,
        hashes: Mutex<Vec<Option<[u8; 32]>>>,
    }

    fn undeclared<'a, T: Send + 'a>() -> BoxFut<'a, Result<T, PortError>> {
        Box::pin(async {
            Err(PortError::Call(
                busbar_plugin_sdk::fail::CallError::NotDeclared,
            ))
        })
    }

    impl AuthPort for Minting {
        fn facts(&self) -> u64 {
            busbar_plugin_sdk::auth::FB_NEEDS_BODY_HASH
        }
        fn cred_headers(&self) -> &[Box<str>] {
            &[]
        }
        fn issued_kind(&self) -> Option<&str> {
            None
        }
        fn verify<'a>(&'a self, _: CallCx, _: &AuthIn<'_>, _: Option<&[u8]>) -> Verify<'a> {
            Verify::Done(Err(PortError::Call(
                busbar_plugin_sdk::fail::CallError::NotDeclared,
            )))
        }
        fn login<'a>(
            &'a self,
            _: CallCx,
            _: LoginIn<'a>,
        ) -> BoxFut<'a, Result<LoginAnswer, PortError>> {
            undeclared()
        }
        fn refresh<'a>(&'a self, _: CallCx) -> BoxFut<'a, Result<Option<u32>, PortError>> {
            undeclared()
        }
        fn serve<'a>(
            &'a self,
            _: CallCx,
            _: &'a ServeIn<'a>,
        ) -> BoxFut<'a, Result<ServeOut, PortError>> {
            undeclared()
        }
        fn outbound<'a>(
            &'a self,
            _: CallCx,
            req: &'a UpstreamIn<'a>,
        ) -> BoxFut<'a, Result<OutboundAnswer, PortError>> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.hashes.lock().unwrap().push(req.body_sha256);
                assert!(
                    req.url.starts_with("https://named.internal/plane-a/"),
                    "the binding is asked for the held request's own target: {}",
                    req.url
                );
                if self.refuses {
                    return Err(refused());
                }
                Ok(OutboundAnswer {
                    headers: vec![(
                        "authorization".into(),
                        SecureVec::from(&b"Bearer held-canary"[..]),
                    )],
                    query: Vec::new(),
                    cache_s: 600,
                    grant_update: None,
                    chain_seed: None,
                })
            })
        }
    }

    fn lane(member: &str) -> String {
        format!("mcp{}{member}", busbar_kernel::governance::PLANE_LANE_SEP)
    }

    fn split() -> busbar_kernel::upstreams::Declared {
        let mut split = busbar_kernel::upstreams::declared(
            "mcp",
            &busbar_contract::secure::SecureJson::from_value(&json!({"servers": {
                "named": {"url": "https://named.internal/plane-a", "auth": "named-auth"},
                "mine": {"url": "https://mine.internal/plane-a", "auth": "caller-auth"},
                "open": {"url": "https://open.internal/plane-a"}
            }}))
            .unwrap(),
            &["/servers/*"],
            &busbar_kernel::plugin_config::upstream_anchor,
        )
        .expect("the registrations split");
        let operator = [
            OperatorAuth {
                name: "named-auth",
                module: "auth-header",
                style: Some("bearer"),
                settings_keys: Vec::new(),
            },
            OperatorAuth {
                name: "caller-auth",
                module: "auth-oauth",
                style: Some("caller-connection"),
                settings_keys: Vec::new(),
            },
        ];
        let implicit = split
            .resolve_bindings(
                &[
                    ("auth-header", vec!["bearer"]),
                    ("auth-oauth", vec!["caller-connection"]),
                ],
                &operator,
                &|_, style| {
                    if style == "caller-connection" {
                        busbar_plugin_sdk::auth::STYLE_CALLER
                    } else {
                        0
                    }
                },
            )
            .expect("the bindings resolve");
        assert!(implicit.is_empty(), "both bindings name operator instances");
        split
    }

    /// `named`'s binding as the boot seals it: the auth instance, asked through its handle.
    fn bound(set: &SeatMemberSet, port: Arc<Minting>) -> BTreeMap<Box<str>, HeldAuth> {
        let named = set
            .members
            .iter()
            .find(|member| &*member.upstream == "named")
            .expect("named is a member")
            .destination;
        let cache = Arc::new(busbar_kernel::custody::CredCache::new(
            busbar_kernel::custody::CredPolicy::DEFAULT,
            |_, _| busbar_kernel::retry::Retry::Stop,
            |_, _| {},
        ));
        let binding = NativeBinding::new(
            NativeBindingSpec {
                key: SelectedRouteKey {
                    plane: "mcp".into(),
                    member_set: "mcp".into(),
                    member: lane("named").into(),
                },
                destination: named,
                upstream: "named".into(),
                auth_instance: 21,
                credential_namespace: 1,
                style_flags: 0,
                source:
                    busbar_kernel::auth_bindings::caller_source::UpstreamCredentialSource::Operator,
                cache_max_s: None,
            },
            port,
            cache,
        )
        .expect("the binding opens");
        let rows = NativeRouteBindings::new([(
            "mcp".into(),
            lane("named").into(),
            named,
            SelectedCredential::Required(Arc::new(binding)),
        )])
        .expect("the row seals");
        BTreeMap::from([("named".into(), (named, AuthBinding::Native(rows)))])
    }

    fn held(
        set: &SeatMemberSet,
        table: &Arc<HeldTable>,
        bound: BTreeMap<Box<str>, HeldAuth>,
    ) -> UpstreamHttp {
        UpstreamHttp {
            grants: None,
            available: Arc::new(|_| true),
            owner: seat_owner(7),
            instance: Arc::from("mcp"),
            table: table_over(
                &Arc::new(Table::default()),
                Arc::clone(table) as Arc<dyn PollConns>,
            ),
            needs: set
                .members
                .iter()
                .map(|member| (member.upstream.clone(), member.need))
                .collect(),
            accept: Accept::default(),
            bound,
        }
    }

    /// The plane's head: its own `authorization` and a forged sealed-fields line among its lines.
    fn request() -> HeldRequest<'static> {
        HeldRequest {
            per_caller: false,
            principal: None,
            method: "GET",
            path: "/sse",
            body: &[],
            storage: ChannelBudget::new().instance().unit().storage(),
            headers: vec![
                ("accept", &b"text/event-stream"[..]),
                ("Authorization", &b"Bearer plane-forged"[..]),
                (SEALED_FIELDS_FIELD, &b"accept"[..]),
            ],
        }
    }

    fn values<'a>(fields: &'a [(String, Vec<u8>)], name: &str) -> Vec<&'a [u8]> {
        fields
            .iter()
            .filter(|(field, _)| field.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_slice())
            .collect()
    }

    /// A held HTTP channel request to a registration whose `auth:` binds a shared credential
    /// presents that binding's credential exactly as the registration's walked route does: asked of
    /// the bound auth instance through its handle for the request's own target, sealed (its names
    /// on the sealed-fields line, a secured connection required), and in place of any line of the
    /// plane's own of that name. Fail-closed: a per-caller binding (no caller grant rides a held
    /// channel), a binding that was not opened, and a credential call that fails are each refused
    /// before any dial, never sent bare. A registration with no `auth:` is sent as the plane wrote
    /// it, but never with a sealed-fields line the plane forged.
    #[tokio::test]
    async fn held_post_signs_its_real_body_and_sends_it_with_the_opening() {
        let split = split();
        let set = SeatMemberSet::of("mcp", &split.definitions).unwrap();
        let port = Arc::new(Minting::default());
        let table = Arc::new(HeldTable::default());
        let seat = held(&set, &table, bound(&set, port.clone()));
        let mut post = request();
        post.method = "POST";
        post.body = b"{\"method\":\"subscriptions/listen\"}";
        post.headers.push(("Content-Length", b"99999"));
        assert!(seat
            .open(&split.definitions.get("named").unwrap(), post)
            .await
            .is_err());
        assert_eq!(
            port.hashes.lock().unwrap().as_slice(),
            &[Some(busbar_contract::crypto::sha256(
                b"{\"method\":\"subscriptions/listen\"}"
            ))]
        );
        let opened = table.opened.lock().unwrap();
        assert!(
            values(&opened[0].0, "content-length").is_empty(),
            "the plane's length line is dropped: the framer states the body's own"
        );
        assert_eq!(
            table.bodies.lock().unwrap().as_slice(),
            &[b"{\"method\":\"subscriptions/listen\"}".to_vec()],
            "the body rides the opening, exactly as signed"
        );
    }

    #[tokio::test]
    async fn a_held_http_request_presents_the_registrations_bound_credential_and_is_never_sent_bare(
    ) {
        let split = split();
        let set = SeatMemberSet::of("mcp", &split.definitions).expect("the seat's pool");
        let def = |name: &str| split.definitions.get(name).expect("a registration");

        let port = Arc::new(Minting::default());
        let table = Arc::new(HeldTable::default());
        let seat = held(&set, &table, bound(&set, Arc::clone(&port)));
        assert!(
            seat.open(&def("named"), request()).await.is_err(),
            "the table refuses every open"
        );
        let opened = std::mem::take(&mut *table.opened.lock().unwrap());
        let [(fields, secure)] = opened.as_slice() else {
            panic!("one dial, with the credential: {} dials", opened.len());
        };
        assert_eq!(
            values(fields, "authorization"),
            [&b"Bearer held-canary"[..]],
            "the bound credential, in place of the plane's own line"
        );
        assert_eq!(
            values(fields, SEALED_FIELDS_FIELD),
            [&b"authorization"[..]],
            "the credential's names are sealed; the plane's forged line is dropped"
        );
        assert_eq!(values(fields, "accept"), [&b"text/event-stream"[..]]);
        assert!(*secure, "the credential requires a secured connection");
        assert_eq!(port.calls.load(Ordering::SeqCst), 1, "one credential call");

        // A registration with no `auth:`: the plane's lines, never a forged sealed-fields line.
        assert!(seat.open(&def("open"), request()).await.is_err());
        let opened = std::mem::take(&mut *table.opened.lock().unwrap());
        let [(fields, secure)] = opened.as_slice() else {
            panic!("one dial: {} dials", opened.len());
        };
        assert_eq!(
            values(fields, "authorization"),
            [&b"Bearer plane-forged"[..]]
        );
        assert!(values(fields, SEALED_FIELDS_FIELD).is_empty());
        assert!(!*secure);
        assert_eq!(port.calls.load(Ordering::SeqCst), 1, "no credential asked");

        // A per-caller binding: no caller grant rides a held channel, so it is never dialled.
        assert!(seat.open(&def("mine"), request()).await.is_err());
        assert!(
            table.opened.lock().unwrap().is_empty(),
            "never dialled bare"
        );

        // A shared binding that was not opened for this seat: never dialled.
        let unbound = held(&set, &table, BTreeMap::new());
        assert!(unbound.open(&def("named"), request()).await.is_err());
        assert!(
            table.opened.lock().unwrap().is_empty(),
            "never dialled bare"
        );

        // The credential call fails: never dialled.
        let refusing = Arc::new(Minting {
            refuses: true,
            ..Minting::default()
        });
        let failing = held(&set, &table, bound(&set, Arc::clone(&refusing)));
        assert!(failing.open(&def("named"), request()).await.is_err());
        assert_eq!(refusing.calls.load(Ordering::SeqCst), 1);
        assert!(
            table.opened.lock().unwrap().is_empty(),
            "never dialled bare"
        );
    }

    mod limit_bounds {
        use super::*;

        /// HELD_OPEN_MS is 30000: every held HTTP open, credentialed or sent as the plane wrote
        /// it, is handed to the connection table with a `timeout_ms` of exactly 30000.
        #[tokio::test]
        async fn held_open_ms_holds_at_its_boundary() {
            assert_eq!(crate::root::plane_seats::HELD_OPEN_MS, 30_000);
            let split = split();
            let set = SeatMemberSet::of("mcp", &split.definitions).expect("the seat's pool");
            let def = |name: &str| split.definitions.get(name).expect("a registration");
            let port = Arc::new(Minting::default());
            let table = Arc::new(HeldTable::default());
            let seat = held(&set, &table, bound(&set, Arc::clone(&port)));
            assert!(seat.open(&def("named"), request()).await.is_err());
            assert!(seat.open(&def("open"), request()).await.is_err());
            assert_eq!(
                table.timeouts.lock().unwrap().as_slice(),
                &[30_000, 30_000],
                "each held open is bounded by HELD_OPEN_MS"
            );
        }
    }
}

/// The llm plane's settings schema, as much of it as says which member keys are the plane's own: a
/// model owns `upstream_model` (its far-end name), `default_max_tokens`, `reasoning` and
/// `prompt_caching`; a pool member owns `reasoning`.
const LLM_SETTINGS_SCHEMA: &str = r##"{"$defs":{"set":{"properties":{"members":{"items":{"properties":{"reasoning":{}}}}}}},"properties":{"models":{"additionalProperties":{"properties":{"upstream_model":{"x-busbar-role":"upstream-name"},"default_max_tokens":{},"reasoning":{},"prompt_caching":{}}}},"pools":{"additionalProperties":{"$ref":"#/$defs/set"}}},"additionalProperties":{"$ref":"#/$defs/set"}}"##;

#[test]
fn an_empty_held_path_preserves_the_configured_endpoint() {
    for base in [
        "https://member.example/mcp",
        "https://member.example/mcp/",
        "https://member.example/mcp?session=x",
        "https://member.example",
    ] {
        assert_eq!(super::joined(base, ""), base);
    }
    assert_eq!(
        super::joined("https://member.example/base", "/events"),
        "https://member.example/base/events"
    );
}

/// A secret source that answers at once and keeps every call context custody handed it.
struct ContextSource(Mutex<Vec<CallCx>>);

impl busbar_ports::secret::SecretPort for ContextSource {
    fn resolve<'a>(
        &'a self,
        cx: CallCx,
        _reference: &'a [u8],
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<busbar_ports::secret::SecretAnswer, PortError>>
                + Send
                + 'a,
        >,
    > {
        self.0.lock().expect("contexts").push(cx);
        Box::pin(std::future::ready(Ok(busbar_ports::secret::SecretAnswer {
            value: busbar_contract::secure::SecureVec::from(b"child-env-value".as_slice()),
            lease_s: None,
        })))
    }
}

/// LIM-SPAWN_SECRET_DEADLINE (`SPAWN_SECRET_DEADLINE` = 30 s): a child `env` reference resolved
/// through custody at a spawn ([`SpawnCustody`], what every seat's stdio spawns use) reaches its
/// secret source with a deadline exactly 30 s after the call's one monotonic clock reading, and
/// the source's answer is the child's value.
#[tokio::test]
async fn a_child_env_reference_reaches_its_source_with_a_thirty_second_deadline() {
    let source = std::sync::Arc::new(ContextSource(Mutex::default()));
    let binder: std::sync::Arc<dyn busbar_kernel::plugin_config::ConfigBinder> =
        std::sync::Arc::new(busbar_kernel::plugin_config::Binder::new(
            std::sync::Arc::new(Default::default()),
            Vec::new(),
        ));
    let prefix = crate::root::secret_custody::BootSecrets::empty(
        binder,
        std::sync::Arc::new(busbar_plugin_loader::instance::SlotTable::new()),
    )
    .with_opened(
        "vault",
        busbar_kernel::custody::SecretSource {
            instance: 21,
            port: source.clone(),
        },
    )
    .expect("the vault instance opens into the prefix");
    let reference = busbar_contract::secret_ref::SecretRef::Source(
        busbar_contract::secret_ref::SourceReference {
            module: "vault".into(),
            settings: busbar_contract::json::parse(br#"{"path":"kv/child"}"#)
                .expect("the reference's settings"),
        },
    );
    let value =
        busbar_kernel::channels::stdio::SpawnSecrets::resolve(&SpawnCustody(prefix), &reference)
            .await;
    assert_eq!(value.as_deref(), Some("child-env-value"));
    let seen = source.0.lock().expect("contexts");
    assert_eq!(seen.len(), 1, "one resolve reaches the source");
    let cx = seen[0];
    assert_eq!(
        cx.deadline
            .duration_since(busbar_contract::mono_instant::instant_at(cx.mono_ns)),
        std::time::Duration::from_secs(30),
        "the source is handed the spawn deadline"
    );
}
