// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! K9: what a MIN-3 plane seat forwards and attaches through, composed at boot from the instance's configured
//! upstreams (ABI-MIN3-INTERFACE §12.1, §12.3, §12.19; PLANE-DRIVER.md "BOOT (K9)").
//!
//! One upstream table per boot ([`ConfiguredUpstreams`]) is shared by every seat's egress walk and its carrier.
//! For each seat:
//!
//! * **Egress** ([`PortEgress`]): the seat's [`SeatMemberSet`] (one member per `url` upstream) over the connector's
//!   connection table, under a seat owner of its own ([`seat_owner`]); each member's need is declared on the table
//!   with no pinned target, so the guard judges every dial, and its anchors (operator CA, SPKI pin) are sealed
//!   there before the first dial. Every dial is also judged by `transport_verdict` under the instance's core-held
//!   `accept` (`UnitRoute::accept`). Probes: when the plane states FB_PROBES, [`EgressProbes`] drives
//!   `PortProbes` in recovery mode (a member is probed only while the breaker holds it off), and a probe whose
//!   plane breaks a once rule charges its image.
//! * **Carrier** ([`PortCarrier`]): a [`ChannelDriver`] over [`ProcessWires`] (stdio children started by
//!   [`ContainedSpawn`], so dropping a generation stops the child's whole process tree; `env` references resolved
//!   through custody at every spawn, [`SpawnCustody`]; held HTTP requests through [`UpstreamHttp`], judged like
//!   every dial), the plane's `demux`, the process's signal registry and [`SeatEvents`].
//!
//! `insecure_transport` (TRANSPORT-SECURITY-POLICY §4): a seat whose `accept` is not empty is logged (BUSBAR-3162)
//! and audited (`config.insecure_transport_accepted`) at every boot; every refused dial is audited
//! (`egress.insecure_transport_refused`). A dial `accept: unverified_tls` admits is still verified on this path:
//! the connection table's open has no unverified mode, which is stricter than the acceptance, never looser.

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use busbar_contract::conn::codes::{DIRECTION_OUTBOUND, EGRESS_DEFAULT, KEEP_ALL_EXCEPT_DENIED};
use busbar_contract::conn::{
    ConnError, ConnId, DeclaredConns, InstanceId, NeedId, OpenDesc, OwnedHead, PieceKind, PollConns,
};
use busbar_contract::rendering::{ReadBlob, ReadNeed};
use busbar_contract::secret_ref::SecretRef;
use busbar_contract::secure::SecureVec;
use busbar_contract::services::Caller;
use busbar_contract::transport::trust::Anchors;
use busbar_contract::transport::wire::WireStatusClass;
use busbar_core_connector::child_job::ContainedChild;
use busbar_kernel::auth_bindings::native::NativeCredential;
use busbar_kernel::channels::budget::InstanceBudget;
use busbar_kernel::channels::carrier::{ChannelDriver, Events};
use busbar_kernel::channels::signals::SignalRegistry;
use busbar_kernel::channels::stdio::{
    ChildSpawn, HeldHttp, HeldRequest, ProcessWires, SpawnSecrets, Spawned,
};
use busbar_kernel::channels::SessionSignals;
use busbar_kernel::plane_driver::port_carrier::PortCarrier;
use busbar_kernel::plane_driver::port_channels::PortDemuxer;
use busbar_kernel::plane_driver::port_egress::{
    upstream_targets, EgressProbes, PortEgress, PortUpstream, ProbeTarget, SeatMemberSet, Targets,
};
use busbar_kernel::plane_driver::port_intents::Namespace;
use busbar_kernel::plane_driver::port_probes::PortProbes;
use busbar_kernel::plane_driver::port_routes::PortRoutes;
use busbar_kernel::plane_driver::port_session::Effects;
use busbar_kernel::plane_driver::provider_catalog::{CatalogMemberSet, CatalogPlan, RouteKind};
use busbar_kernel::plane_driver::request_admission::{RequestRoutes, SectionMemberSet};
use busbar_kernel::plane_driver::route_input::HealthModeInput;
use busbar_kernel::plane_driver::EgressConns;
use busbar_kernel::plugin_records::RecordsDenied;
use busbar_kernel::probe::{run_probers, ProbeCfg, ProbeMember, ProbeSchedule};
use busbar_kernel::teller::Kernel;
use busbar_kernel::upstreams::{ConfiguredUpstreams, UpstreamDef, Upstreams};
use busbar_kernel_breaker::budget::LifetimeBudget;
use busbar_kernel_egress::ports::{Dispatched, DurabilityUnavailable, Journal};
use busbar_plugin_sdk::host_side::caller::{transport_verdict, Accept, BoxFut, Verdict};
use busbar_plugin_sdk::need::need_flag::{TLS_NONE, TLS_REQUIRED};
use busbar_plugin_sdk::plane::CARRIER_DEFAULT;
use busbar_ports::plane::PlanePort;
use tokio::io::{AsyncRead, ReadBuf};
use tokio::process::Command;

use super::secret_custody::BootSecrets;

/// How long resolving one child `env` reference may take.
const SPAWN_SECRET_DEADLINE: Duration = Duration::from_secs(30);
/// How long a held HTTP request may take to open (dial, TLS and the request head written).
const HELD_OPEN_MS: u64 = 30_000;
/// The read buffer of one held HTTP response.
const HELD_BUF: usize = 16 * 1024;
/// The seat owners sit above every dispatch handle id (24 bits) and below the connector's test owners.
const SEAT_OWNER_BASE: u64 = 1 << 40;
/// The audit action of a seat that runs with an `insecure_transport` acceptance (TRANSPORT-SECURITY-POLICY §4).
pub(crate) const INSECURE_ACCEPTED: &str =
    busbar_kernel::config::listener_acceptance::INSECURE_ACCEPTED;
/// The audit action of a held HTTP dial the instance's acceptance does not cover (the connector's own action).
const INSECURE_REFUSED: &str = "egress.insecure_transport_refused";
/// The audit action of a stdio channel that tripped (IF §12.19: the fifth child end inside 60 s).
pub(crate) const CHILD_TRIPPED: &str = "upstream_child_tripped";

/// Declare a member's need on the table: `(owner, need, spec, target, trust)`, the connector's `declare`.
pub(crate) type DeclareFn = Arc<
    dyn Fn(InstanceId, NeedId, &ReadNeed, Option<&str>, Option<&str>) -> Result<(), ConnError>
        + Send
        + Sync,
>;

/// Seal the trust anchors of a declared need: `(owner, need, member, target, anchors)`, the connector's
/// `anchor`.
pub(crate) type AnchorFn =
    Arc<dyn Fn(InstanceId, NeedId, &str, &str, &Anchors) -> Result<(), ConnError> + Send + Sync>;

/// The connection table core's own upstream exchanges ride (the process's connector). The seat's
/// declaring calls are plain closures over the one connector, not a trait; `conns` is the connector's
/// connection calls as the kernel walk takes them, built once over it: the seat's walk and its held
/// requests ride the same value.
#[derive(Clone)]
pub(crate) struct ConnTable {
    /// The connector's `declare`.
    pub(crate) declare: DeclareFn,
    /// The connector's `anchor`.
    pub(crate) anchor: AnchorFn,
    /// The connector's connection calls (the kernel walk's table, R42-S5-S2-S2).
    pub(crate) conns: Arc<EgressConns>,
}

impl ConnTable {
    /// The installed connector's table; `None` before the connector is built (a seat then walks nothing).
    pub(crate) fn installed() -> Option<Self> {
        let connector = super::connector::installed()?;
        let (declaring, anchoring) = (Arc::clone(connector), Arc::clone(connector));
        Some(Self {
            // By path: the connector's inherent two-argument `declare` would shadow the table's.
            declare: Arc::new(
                move |owner: InstanceId,
                      need: NeedId,
                      spec: &ReadNeed,
                      target: Option<&str>,
                      trust: Option<&str>| {
                    DeclaredConns::declare(&*declaring, owner, need, spec, target, trust)
                },
            ),
            anchor: Arc::new(
                move |owner: InstanceId,
                      need: NeedId,
                      member: &str,
                      target: &str,
                      anchors: &Anchors| {
                    PollConns::anchor(&*anchoring, owner, need, member, target, anchors)
                },
            ),
            conns: super::connector::egress_conns(connector),
        })
    }
}

/// Immutable member routing facts and sealed destinations from one candidate.
pub(crate) struct CatalogSeat {
    pub(crate) plan: Arc<CatalogPlan>,
    pub(crate) sealed: super::min3_provider_catalog::SealedCatalog,
    pub(crate) groups: BTreeMap<String, CatalogMemberSet>,
    pub(crate) budgets: RouteBudgets,
}

/// What every seat of one boot composes over.
pub(crate) struct SeatShared {
    /// Per-instance registration tables; a seat never sees another plane's registrations.
    pub(crate) upstreams: BTreeMap<String, Arc<ConfiguredUpstreams>>,
    /// Auth-sealed member destinations and owned group policy from this same candidate.
    pub(crate) catalogs: BTreeMap<String, Arc<CatalogSeat>>,
    /// Root-retained stable instance accounts, shared with every serving/draining generation.
    pub(crate) channel_budgets: BTreeMap<String, InstanceBudget>,
    /// Root-retained instance breakers, shared the same way: learned health survives an apply.
    pub(crate) breakers: BTreeMap<String, Arc<super::adapters::RetainedBreaker>>,
    pub(crate) signals: Arc<SignalRegistry>,
    pub(crate) secrets: Arc<dyn SpawnSecrets>,
    pub(crate) kernel: Arc<Kernel>,
    /// `None` = no connection table: no seat walks or holds an HTTP request (a CHANNEL to a stdio upstream still
    /// opens).
    pub(crate) table: Option<ConnTable>,
    /// Each instance's section member groups (members, fallback, `member_granted`), walked natively (#108).
    pub(crate) section_groups: SectionGroupsByInstance,
    /// The serving kernel's trust judge, which every seat's walk runs Verify against (ONE-PATH step
    /// 2). `None` = no durable trust record is attached: no book holds a destination.
    pub(crate) trust: Option<Arc<busbar_kernel::trust::book::TrustBook>>,
    /// The native planes' trust book over the same judge (`KernelServices::plane_trust_book`): where a seat's
    /// probe service records the sightings it runs (IF §12.14 `due`, DX_RESIGHT). `None` = no seat sights.
    pub(crate) plane_trust: Option<Arc<busbar_kernel::trust::plane_book::CoreTrustBook>>,
    /// Each instance's registration auth bindings, by the registration's destination: the binding
    /// its `auth:` names, opened in this generation's auth set. A registration with none is absent.
    pub(crate) registration_auth: BTreeMap<String, Arc<RegistrationAuth>>,
    /// The seat's caller-mode presentation over its own caller connections (`SeatGrants`): what each
    /// caller-mode registration's route asks for the walk's verified subject's own grant. `None` = the
    /// seat holds no caller connections (no `public_url`, signing key or auth set): such a registration's
    /// route presents nothing and is never dialled.
    pub(crate) caller_grants:
        Option<Arc<busbar_kernel::connections::SeatGrants<super::min3_boot::Records>>>,
    /// The generation's one dispatch journal every seat's walk records its dials in, bound to the
    /// generation's end post once that exists.
    pub(crate) journal: Arc<SeatJournal>,
    /// Whether this generation's configuration holds a hook declaring the p95 head time
    /// (`candidate_latency_p95_ms`): only then does an answer write its route's p95 ring.
    pub(crate) samples_head_times: bool,
}

/// One instance's registration auth bindings, by destination ([`registration_rows`] sealed by
/// `min3_outbound_auth::prepare`). Each holds the auth instance and asks it per attempt; no binding
/// holds a credential's bytes, and the plane is handed none.
pub(crate) type RegistrationAuth =
    BTreeMap<busbar_kernel_egress::ports::DestinationId, busbar_kernel::plane_driver::AuthBinding>;

/// The selected auth rows of `instance`'s registrations whose `auth:` binds a shared credential
/// (`Declared::resolve_bindings` already ran): one per group that walks the registration, its own
/// group and every section group naming it, each selecting the auth instance the binding names. A
/// per-caller binding (`upstream_credentials: connection`) has no row: it presents the caller's
/// own grant ([`SeatMemberSet::presenting`] marks its route `connection_required`), never a shared one.
pub(crate) fn registration_rows(
    instance: &str,
    declared: &busbar_kernel::upstreams::Declared,
    seat: &SeatMemberSet,
    sections: Option<&BTreeMap<String, ConfiguredSectionGroup>>,
) -> Vec<super::min3_outbound_auth::SelectedRow> {
    use super::min3_outbound_auth::{SelectedRow, Selection};
    use busbar_kernel::auth_bindings::native::SelectedRouteKey;
    let mut rows = Vec::new();
    for member in &seat.members {
        let Some(auth) = declared
            .definitions
            .get(&member.upstream)
            .and_then(|def| def.auth.clone())
            .filter(|auth| !auth.caller)
        else {
            continue;
        };
        let mode = declared
            .parsed
            .get(&member.upstream)
            .and_then(|cfg| cfg.upstream_credentials)
            .unwrap_or(busbar_contract::config::UpstreamCreds::Own);
        let lane = format!(
            "{instance}{}{}",
            busbar_kernel::governance::PLANE_LANE_SEP,
            member.upstream
        );
        let walked = sections.into_iter().flatten().filter(|(name, section)| {
            name.as_str() != instance
                && section
                    .group
                    .members
                    .iter()
                    .any(|listed| *listed == *member.upstream)
        });
        for group in std::iter::once(instance).chain(walked.map(|(name, _)| name.as_str())) {
            rows.push(SelectedRow {
                key: SelectedRouteKey {
                    plane: instance.into(),
                    member_set: group.into(),
                    member: lane.as_str().into(),
                },
                destination: member.destination,
                upstream: member.upstream.clone(),
                selection: Selection::Instance(auth.instance.clone()),
                // The one mapping (P6, `caller_source::source_of`). A registration is never a Caller source (only a
                // provider catalog member has a carrier fixed at assembly): `passthrough` here is refused at config,
                // and fails closed as a connection row would.
                source: busbar_kernel::auth_bindings::caller_source::source_of(mode, None).unwrap_or(
                    busbar_kernel::auth_bindings::caller_source::UpstreamCredentialSource::Connection,
                ),
                cache_max_s: auth.cache_max_s,
            });
        }
    }
    rows
}

/// What one seat runs over.
pub(crate) struct SeatWiring {
    /// The exact registration and catalog inventory used for this generation's request admission.
    pub(crate) request_routes: Arc<RequestRoutes>,
    /// Shared with the channel driver; original unit admission derives its account exactly once.
    pub(crate) channel_budget: InstanceBudget,
    /// Actual registration table shared with CHANNEL and the physical inventory builder.
    pub(crate) inventory_upstreams: Arc<dyn Upstreams>,
    /// Actual exact-pair resolver shared with egress and the physical inventory builder.
    pub(crate) inventory_targets: Targets,
    /// `None` = no connection table: a FORWARD fails `NotDriven`.
    pub(crate) upstream: Option<Arc<dyn PortUpstream>>,
    pub(crate) carrier: Arc<PortCarrier>,
    /// Dormant probe work that retains its target until stopped by the generation owner.
    pub(crate) probes: Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
}

/// The connection-table owner of a seat's upstream exchanges: its own identity, never a dispatch handle's.
#[must_use]
pub(crate) fn seat_owner(instance: u64) -> InstanceId {
    InstanceId(SEAT_OWNER_BASE | (instance & (SEAT_OWNER_BASE - 1)))
}

/// The need an upstream member's connections open on: outbound, the URL's own scheme as its transport, egress class
/// DEFAULT (core config names the upstream: `judged_class` treats it as configured), no pinned target (the guard
/// judges every dial), the far end's head kept but for the kernel's own deny list.
#[must_use]
pub(crate) fn upstream_need(url: &str) -> ReadNeed {
    let transport = url
        .split_once("://")
        .map_or(String::new(), |(scheme, _)| scheme.to_ascii_lowercase());
    ReadNeed {
        direction: DIRECTION_OUTBOUND,
        egress_class: EGRESS_DEFAULT,
        transport,
        auth: String::new(),
        target_from: String::new(),
        trust_from: String::new(),
        details: ReadBlob {
            fmt: 0,
            flags: 0,
            bytes: Vec::new(),
        },
        timeout_ms: 0,
        keep_mode: KEEP_ALL_EXCEPT_DENIED,
        keep_response_headers: Vec::new(),
        deny_response_headers: Vec::new(),
    }
}

/// Whether `url` may be dialled under `accept` (`transport_verdict` with the URL's scheme as its TLS mode).
#[must_use]
pub(crate) fn admitted(accept: Accept, url: &str) -> bool {
    let tls = if names_tls(url) {
        TLS_REQUIRED
    } else {
        TLS_NONE
    };
    !matches!(transport_verdict(accept, tls, url), Verdict::Refuse)
}

/// Whether `url` names TLS from its first byte (`https://`, `wss://`). An [`admitted`] URL that does
/// not was admitted by the seat's PLAINTEXT acceptance, which its open carries to the connector
/// (`OpenDesc::plaintext_accepted`, #297 option A).
fn names_tls(url: &str) -> bool {
    let named = |prefix: &str| {
        url.get(..prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
    };
    named("https://") || named("wss://")
}

/// The `accept` words as the audit row and the warning print them.
#[must_use]
pub(crate) fn accept_words(accept: Accept) -> Vec<&'static str> {
    let mut words = Vec::new();
    if accept.0 & Accept::PLAINTEXT != 0 {
        words.push("plaintext");
    }
    if accept.0 & Accept::UNVERIFIED_TLS != 0 {
        words.push("unverified_tls");
    }
    words
}

/// A seat that runs with an acceptance: the BUSBAR-3162 line and the `config.insecure_transport_accepted` row.
/// Answers whether it wrote them (an empty acceptance writes nothing).
pub(crate) fn audit_acceptance(instance: &str, accept: Accept, upstreams: &SeatMemberSet) -> bool {
    let words = accept_words(accept);
    if words.is_empty() {
        return false;
    }
    let endpoints: Vec<String> = upstreams
        .members
        .iter()
        .map(|member| shown(&member.url).to_owned())
        .collect();
    busbar_kernel::audit_ring::AUDIT.record_by(
        INSECURE_ACCEPTED,
        &format!("plane:{instance}:accept={}", words.join(",")),
        busbar_kernel::audit_ring::OUTCOME_APPLIED,
        "system",
    );
    let dests = if endpoints.is_empty() {
        "no declared endpoint uses this yet".to_owned()
    } else {
        endpoints.join(", ")
    };
    tracing::warn!(
        "BUSBAR-3162: plane.{instance} runs with insecure_transport: accept [{}] for {dests}. Anything sent to \
         it, credentials included, can be read and altered by anyone who can intercept the network path. Remove \
         its insecure_transport once the server offers verifiable TLS.",
        words.join(", ")
    );
    true
}

/// The destination as a row or a line may name it: no scheme, userinfo, path or query.
fn shown(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let rest = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    rest.rsplit_once('@').map_or(rest, |(_, host)| host)
}

/// The dispatch journal of every seat's walk in one generation: that generation's end post, where
/// its port units' records-to-be are open, so a dial names the lane the sealed record states as its
/// destination. The seats are composed before the post exists; the generation binds it once
/// ([`SeatJournal::bind`]) when its served planes are composed. A port session's money lives on its
/// own `PlaneMoney` (PLANE-BILLING), so a dispatch never waits on a durable write: it is admitted at
/// once, before the post is bound and for a unit no record is open for alike.
#[derive(Default)]
pub(crate) struct SeatJournal {
    post: std::sync::OnceLock<Arc<super::plane_node::NodeEndPost>>,
}

impl SeatJournal {
    /// The generation's end post, onto which every later dial of its seats' walks is recorded.
    pub(crate) fn bind(&self, post: &Arc<super::plane_node::NodeEndPost>) {
        if self.post.set(Arc::clone(post)).is_err() {
            tracing::warn!(
                "a generation's seat journal was bound to a second end post: the first is kept"
            );
        }
    }
}

impl Journal for SeatJournal {
    fn dispatched(&self, record: &Dispatched) -> Result<(), DurabilityUnavailable> {
        if let Some(post) = self.post.get() {
            post.dialled(record);
        }
        Ok(())
    }

    fn abandoned(&self, record: &Dispatched) {
        if let Some(post) = self.post.get() {
            post.dial_abandoned(record);
        }
    }
}

/// What a probe exchange does with a line-carrier emit: nothing (a probe has no carrier).
struct ProbeEffects;

impl Effects for ProbeEffects {
    fn emit(&self, carrier: u64, _bytes: &[u8]) {
        tracing::debug!(carrier, "a plane probe emitted to a line carrier: dropped");
    }
}

/// The carrier's events for one seat: a tripped channel is an audit row; a resight asks the seat's probe schedule
/// to sight that member now ([`SightAsks`]).
struct SeatEvents {
    instance: Arc<str>,
    sights: Arc<SightAsks>,
}

/// Where a seat's channels ask for sightings (DX_RESIGHT): its probe schedule and each member's place in it, bound
/// once the seat's probes are built. Unbound (the plane states no probes, or no trust book is attached): an ask
/// is only logged.
type SightSchedule = (Arc<ProbeSchedule>, BTreeMap<Box<str>, Vec<usize>>);

#[derive(Default)]
struct SightAsks {
    bound: std::sync::OnceLock<SightSchedule>,
}

impl SightAsks {
    /// Ask a sighting of every probe-schedule member named `upstream`. `false`: nothing sights it.
    fn ask(&self, upstream: &str) -> bool {
        let Some((schedule, members)) = self.bound.get() else {
            return false;
        };
        let Some(indices) = members.get(upstream) else {
            return false;
        };
        for index in indices {
            schedule.ask_sight(*index);
        }
        true
    }
}

type SeatSightings = busbar_kernel::plane_driver::port_probes::Sightings;

impl Events for SeatEvents {
    fn tripped(&self, upstream: &str) {
        busbar_kernel::audit_ring::AUDIT.record_by(
            CHILD_TRIPPED,
            &format!("upstream:{upstream}:{}", self.instance),
            busbar_kernel::audit_ring::OUTCOME_DEGRADED,
            "system",
        );
        tracing::warn!(
            instance = %self.instance,
            upstream,
            "upstream_child_tripped: the upstream's child ended five times inside 60 s; attaches fail until it is \
             declared again"
        );
    }

    fn resight(&self, upstream: &str) {
        if !self.sights.ask(upstream) {
            tracing::debug!(
                instance = %self.instance,
                upstream,
                "a channel asked for a sighting this seat does not run"
            );
        }
    }
}

/// Child `env` references resolved through the process's custody at every spawn (§12.2: by reference, an empty
/// call stack, no source named in an error).
pub(crate) struct SpawnCustody(pub(crate) Arc<BootSecrets>);

impl SpawnSecrets for SpawnCustody {
    fn resolve<'a>(&'a self, secret: &'a SecretRef) -> BoxFut<'a, Option<String>> {
        Box::pin(async move {
            let value = self
                .0
                .resolve_ref(
                    busbar_kernel::store::monotonic_ns(),
                    SPAWN_SECRET_DEADLINE,
                    secret,
                )
                .await
                .ok()?;
            String::from_utf8(value[..].to_vec()).ok()
        })
    }
}

/// Children started in an owned process tree (the connector's [`ContainedChild`]: a Unix process group, a Windows
/// Job), so dropping a generation stops every process the child started, not the child alone.
pub(crate) struct ContainedSpawn;

impl ChildSpawn for ContainedSpawn {
    fn spawn<'a>(&'a self, command: &'a mut Command) -> BoxFut<'a, Option<Spawned>> {
        Box::pin(async move {
            let mut child = match ContainedChild::spawn(command).await {
                Ok(child) => child,
                Err(error) => {
                    tracing::warn!(?error, "could not start a contained helper");
                    return None;
                }
            };
            let stdin = child.take_stdin()?;
            let stdout = child.take_stdout()?;
            Some(Spawned {
                stdin,
                stdout,
                hold: Box::new(child),
            })
        })
    }
}

/// The held HTTP requests of one seat (held-request channels) over the connection table, on the needs its members
/// declared: every dial judged by the guard and by `transport_verdict` under the instance's `accept`. A refused
/// dial, a failed open or a non-2xx head is `Unavailable`.
pub(crate) struct UpstreamHttp {
    owner: InstanceId,
    instance: Arc<str>,
    table: ConnTable,
    needs: BTreeMap<Box<str>, NeedId>,
    accept: Accept,
    /// Each registration's shared auth binding (the one its walked route carries), by its name: the
    /// destination it is selected under and the binding. A registration whose `auth:` binds a
    /// credential and has none here is never sent bare.
    bound: BTreeMap<Box<str>, HeldAuth>,
    available: Arc<dyn Fn(&str) -> bool + Send + Sync>,
    /// The seat's caller-mode presentation (`SeatGrants`): what a CH_PER_CALLER held request to a caller-mode
    /// registration presents, its subject's own grant. `None` = the seat holds no caller connections, so such a
    /// request is never sent.
    grants: Option<Arc<busbar_kernel::connections::SeatGrants<super::min3_boot::Records>>>,
}

/// One registration's auth binding on a held request: its destination and the binding itself.
type HeldAuth = (
    busbar_kernel_egress::ports::DestinationId,
    busbar_kernel::plane_driver::AuthBinding,
);

/// `path` joined onto `base` (one `/` between them).
fn joined(base: &str, path: &str) -> String {
    if path.is_empty() {
        return base.to_owned();
    }
    let base = base.trim_end_matches('/');
    if path.starts_with('/') {
        format!("{base}{path}")
    } else {
        format!("{base}/{path}")
    }
}

/// The path and query of `url` (`/` when it names none).
fn head_target(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    match rest.find('/') {
        Some(at) => &rest[at..],
        None => "/",
    }
}

impl UpstreamHttp {
    /// The credential a held request to a CALLER-MODE registration presents: only on a CH_PER_CALLER channel (one
    /// verified subject's own), the subject's own connection grant through the seat's caller-mode presentation, as
    /// its walked route presents it. A shared channel, no principal, no caller connections in this seat, no grant
    /// held (connect required) or a failed presentation are each refused with the reason: never sent bare, and
    /// never with another caller's grant. The channel's lifetime bounds how long a revoked grant stays presented
    /// (`ChannelDriver::with_caller_reauth`).
    async fn caller_credential(
        &self,
        upstream: &UpstreamDef,
        request: &HeldRequest<'_>,
        target: &str,
        owned: &[Box<str>],
    ) -> Result<NativeCredential, &'static str> {
        use busbar_kernel::connections::CallerPresented;
        use busbar_plugin_sdk::types::Pair;
        if !request.per_caller {
            return Err(
                "its registration presents each caller's own connection, which a shared held channel does not carry",
            );
        }
        let Some(grants) = self.grants.as_ref() else {
            return Err("this seat holds no caller connections");
        };
        let Some(subject) = request.principal else {
            return Err("a per-caller held channel has no verified subject");
        };
        let head = busbar_kernel::auth::upstream_binding::UpstreamHead::<_, Pair<'_>> {
            plane: request.headers.as_slice(),
            defaults: &[],
            owned,
        };
        let input = busbar_ports::auth::UpstreamIn {
            method: request.method,
            url: target,
            headers: busbar_ports::auth::Head::Lent(&head),
            body_sha256: Some(busbar_contract::crypto::sha256(request.body)),
            caller_cred: &[],
            scope: None,
            caller_grant: None,
            min_valid_s: 0,
            framed: false,
        };
        let cx = busbar_ports::CallCx {
            deadline: std::time::Instant::now() + Duration::from_millis(HELD_OPEN_MS),
            request_id: 0,
            stack: Default::default(),
            mono_ns: 0,
            ledger: busbar_ports::ledger::LedgerKey::NONE,
        };
        match grants
            .present(cx, Some(subject), &upstream.name, &input)
            .await
        {
            CallerPresented::Credential(answer)
                if !answer.headers.is_empty() || !answer.query.is_empty() =>
            {
                Ok(NativeCredential::Direct(answer))
            }
            // C1's uncredentialed first contact needs a caller to carry the member's challenge back to connect; a
            // held channel has none, so it is refused as connect required, never dialled bare.
            CallerPresented::ConnectRequired(_) | CallerPresented::Uncredentialed => {
                Err("the channel's subject holds no connection to it (connect required)")
            }
            CallerPresented::Credential(_) | CallerPresented::Failed => {
                Err("the subject's connection could not be presented")
            }
        }
    }

    /// The credential a held request to `upstream` presents, asked of the auth instance its
    /// registration's `auth:` binds, through the binding's handle, for this request's own
    /// `target`, exactly as its walked route asks it per attempt; `None` when the registration
    /// binds none. Fail-closed: a per-caller binding (a held channel carries no caller grant), a
    /// binding this seat did not open, and a failed credential call are each `Unavailable`, so the
    /// request is never sent bare.
    async fn credential(
        &self,
        upstream: &UpstreamDef,
        request: &HeldRequest<'_>,
        target: &str,
        owned: &[Box<str>],
    ) -> Result<Option<NativeCredential>, RecordsDenied> {
        use busbar_kernel::auth_bindings::native::SelectedCredential;
        use busbar_kernel::plane_driver::AuthBinding;
        use busbar_plugin_sdk::types::Pair;
        let Some(auth) = upstream.auth.as_ref() else {
            return Ok(None);
        };
        let refused = |why: &str| {
            tracing::warn!(
                instance = %self.instance,
                upstream = %upstream.name,
                "a held upstream request was refused: {why}"
            );
            RecordsDenied::Unavailable
        };
        if auth.caller {
            return self
                .caller_credential(upstream, request, target, owned)
                .await
                .map(Some)
                .map_err(&refused);
        }
        let Some((destination, AuthBinding::Native(rows))) = self.bound.get(&*upstream.name) else {
            return Err(refused("its registration's auth binding was not opened"));
        };
        let member = format!(
            "{}{}{}",
            self.instance,
            busbar_kernel::governance::PLANE_LANE_SEP,
            upstream.name
        );
        let Ok(SelectedCredential::Required(binding)) =
            rows.select(&self.instance, &member, *destination)
        else {
            return Err(refused(
                "its registration's auth binding selects no credential",
            ));
        };
        // The head the binding is lent: the plane's lines, read in place (a held channel has no defaults),
        // less the lines the carrying transport declares it writes itself.
        let head = busbar_kernel::auth::upstream_binding::UpstreamHead::<_, Pair<'_>> {
            plane: request.headers.as_slice(),
            defaults: &[],
            owned,
        };
        // Sign the exact body the held request sends.
        let input = busbar_ports::auth::UpstreamIn {
            method: request.method,
            url: target,
            headers: busbar_ports::auth::Head::Lent(&head),
            body_sha256: binding
                .needs_body_hash()
                .then(|| busbar_contract::crypto::sha256(request.body)),
            caller_cred: &[],
            scope: None,
            caller_grant: None,
            min_valid_s: 0,
            framed: false,
        };
        let cx = busbar_ports::CallCx {
            deadline: std::time::Instant::now() + Duration::from_millis(HELD_OPEN_MS),
            request_id: 0,
            stack: Default::default(),
            mono_ns: 0,
            ledger: busbar_ports::ledger::LedgerKey::NONE,
        };
        binding
            .credential(cx, &input, None)
            .await
            .map(Some)
            .map_err(|_| refused("its registration's credential is unavailable"))
    }
}

/// The head a held request opens with: the credential's lines first, then the plane's own lines,
/// less any the credential names, any line the carrying transport declares it writes itself (`owned`,
/// its `D_OWNED_HEAD`; when a credential rides) and any sealed-fields line the plane wrote; then the
/// credential's names on the one sealed-fields line, as a walked route's head carries them. Answers whether the head requires a secured connection.
fn held_head(
    request: &HeldRequest<'_>,
    owned: &[Box<str>],
    credential: Option<NativeCredential>,
) -> (OwnedHead, bool) {
    use busbar_contract::conn::{is_sealed_fields_field, SEALED_FIELDS_FIELD};
    let mut head = OwnedHead::with_capacity(request.headers.len() + 2);
    let bound = credential.is_some();
    let (sealed, require_secure) = credential.as_ref().map_or((Vec::new(), false), |found| {
        (found.sealed_names(), found.require_secure())
    });
    if let Some(found) = credential {
        found.append_to(&mut head);
    }
    for (name, value) in &request.headers {
        let dropped = name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
            || is_sealed_fields_field(name.as_bytes())
            || (bound
                && (busbar_kernel::auth::upstream_binding::framer_owned(owned, name)
                    || sealed.iter().any(|own| own.eq_ignore_ascii_case(name))));
        if !dropped {
            head.push((*name).to_owned(), value.to_vec());
        }
    }
    if !sealed.is_empty() {
        head.push(
            SEALED_FIELDS_FIELD.to_owned(),
            sealed.join(",").into_bytes(),
        );
    }
    (head, require_secure)
}

impl HeldHttp for UpstreamHttp {
    fn available(&self, upstream: &UpstreamDef) -> bool {
        (self.available)(&upstream.name)
    }
    fn open<'a>(
        &'a self,
        upstream: &'a UpstreamDef,
        mut request: HeldRequest<'a>,
    ) -> BoxFut<'a, Result<Box<dyn AsyncRead + Send + Unpin>, RecordsDenied>> {
        Box::pin(async move {
            if !self.available(upstream) {
                return Err(RecordsDenied::Unavailable);
            }
            // The hop-by-hop lines the walked route strips (far_end `strip_re_derived`) are never signed nor sent
            // from a held head either: dropped before the credential and the head are built.
            request.headers.retain(|(n, _)| {
                !busbar_kernel_egress::upstream::re_derived(n, std::iter::empty())
            });
            let need = *self
                .needs
                .get(&*upstream.name)
                .ok_or(RecordsDenied::Unavailable)?;
            let base = upstream.url.as_deref().ok_or(RecordsDenied::Invalid)?;
            let target = joined(base, request.path);
            if !admitted(self.accept, &target) {
                busbar_kernel::audit_ring::AUDIT.record_by(
                    INSECURE_REFUSED,
                    &format!("dest:{}:{}", shown(&target), self.instance),
                    busbar_kernel::audit_ring::OUTCOME_REJECTED,
                    "system",
                );
                tracing::warn!(
                    action = INSECURE_REFUSED,
                    destination = shown(&target),
                    "a held upstream request was refused: no insecure_transport acceptance covers it"
                );
                return Err(RecordsDenied::Unavailable);
            }
            // The lines the transport carrying this need declares it writes itself (`D_OWNED_HEAD`): never
            // signed, never sent from the plane's head.
            let (located, _) = self
                .table
                .conns
                .locate_head(self.owner, need, &target, HELD_OPEN_MS, CARRIER_DEFAULT)
                .map_err(|_| RecordsDenied::Unavailable)?;
            // Subscribe before presenting: a revoke racing the grant read/open is
            // observed by this request, not only by its next reauthentication.
            let mut revoked =
                if request.per_caller && upstream.auth.as_ref().is_some_and(|auth| auth.caller) {
                    self.grants
                        .as_ref()
                        .zip(request.principal)
                        .map(|(grants, subject)| grants.revoked(subject, &upstream.name))
                } else {
                    None
                };
            let credential = self
                .credential(upstream, &request, &target, &located.owned)
                .await?;
            let (head, require_secure) = held_head(&request, &located.owned, credential);
            let buffer = busbar_kernel::limits::output::OutputBuffer::with_source(
                &request.storage,
                HELD_BUF,
            )
            .map_err(|_| RecordsDenied::Unavailable)?;
            let conn = self
                .table
                .conns
                .open_owned(
                    self.owner,
                    need,
                    &OpenDesc {
                        target: &target,
                        timeout_ms: HELD_OPEN_MS,
                        method: request.method.as_bytes(),
                        head_target: head_target(&target).as_bytes(),
                        member: &upstream.name,
                        plaintext_accepted: !names_tls(&target),
                        // The body rides the opening; the framer states its length (a plane-stated
                        // content-length or transfer-encoding line was dropped from the head).
                        body: bytes::Bytes::copy_from_slice(request.body),
                        ..OpenDesc::default()
                    },
                    head,
                    require_secure,
                    None,
                )
                .map_err(|_| RecordsDenied::Unavailable)?;
            let mut body = HeldBody {
                conns: Arc::clone(&self.table.conns),
                owner: self.owner,
                conn,
                buf: buffer,
                at: 0,
                done: false,
                revoked: None,
            };
            if let Some(cancelled) = revoked.as_mut() {
                tokio::select! {
                    biased;
                    () = cancelled => return Err(RecordsDenied::Unavailable),
                    result = body.head() => result?,
                }
            } else {
                body.head().await?;
            }
            body.revoked = revoked;
            Ok(Box::new(body) as Box<dyn AsyncRead + Send + Unpin>)
        })
    }
}

/// The streamed body of one held response; dropping it closes the connection.
struct HeldBody {
    conns: Arc<EgressConns>,
    owner: InstanceId,
    conn: ConnId,
    buf: busbar_kernel::limits::output::OutputBuffer,
    at: usize,
    done: bool,
    revoked: Option<BoxFut<'static, ()>>,
}

impl HeldBody {
    /// Reads the response head: a 2xx opens the body, anything else (or no head) is `Unavailable`.
    async fn head(&mut self) -> Result<(), RecordsDenied> {
        // The head is judged by its status alone; a field block the connector moves aside is
        // dropped with this buffer.
        let mut fields = SecureVec::new();
        let piece = std::future::poll_fn(|cx| {
            let buffer = match self.buf.read_loan() {
                Ok(buffer) => buffer,
                Err(_) => return Poll::Ready(Err(busbar_contract::conn::ConnError::Refused)),
            };
            self.conns
                .poll_read_fields(self.owner, self.conn, cx, buffer, &mut fields)
        })
        .await
        .map_err(|_| RecordsDenied::Unavailable)?;
        self.buf.clear();
        match piece.kind {
            // The far end's head is the answer's first piece (`PieceKind::Fields`), status and all.
            PieceKind::Fields | PieceKind::HookReply => {
                let success = piece.status == Some(WireStatusClass::Success)
                    || piece
                        .status_code
                        .is_some_and(|code| (200..300).contains(&code));
                if success {
                    Ok(())
                } else {
                    Err(RecordsDenied::Unavailable)
                }
            }
            PieceKind::Body => Err(RecordsDenied::Invalid),
            PieceKind::Completion => Err(RecordsDenied::Unavailable),
        }
    }
}

impl AsyncRead for HeldBody {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this
            .revoked
            .as_mut()
            .is_some_and(|cancelled| cancelled.as_mut().poll(cx).is_ready())
        {
            this.done = true;
            this.buf.clear();
            return Poll::Ready(Err(io::Error::other("caller connection revoked")));
        }
        loop {
            if this.at < this.buf.as_ref().len() {
                let n = (this.buf.as_ref().len() - this.at).min(out.remaining());
                out.put_slice(&this.buf.as_ref()[this.at..this.at + n]);
                this.at += n;
                return Poll::Ready(Ok(()));
            }
            if this.done {
                return Poll::Ready(Ok(()));
            }
            // Only body bytes stream out; a field block (head or trailers) is not, and each piece
            // reads into a fresh field buffer.
            let mut fields = SecureVec::new();
            let buffer = match this.buf.read_loan() {
                Ok(buffer) => buffer,
                Err(_) => {
                    return Poll::Ready(Err(io::Error::other("hold buffer budget exhausted")))
                }
            };
            let piece =
                match this
                    .conns
                    .poll_read_fields(this.owner, this.conn, cx, buffer, &mut fields)
                {
                    Poll::Pending => {
                        this.buf.clear();
                        return Poll::Pending;
                    }
                    Poll::Ready(Ok(piece)) => piece,
                    Poll::Ready(Err(_)) => {
                        this.buf.clear();
                        this.done = true;
                        return Poll::Ready(Err(io::Error::other(
                            "the held upstream request failed",
                        )));
                    }
                };
            match piece.kind {
                PieceKind::Body => {
                    this.buf.truncate(piece.len);
                    this.at = 0;
                }
                PieceKind::Completion => {
                    this.buf.clear();
                    this.done = true;
                }
                PieceKind::Fields | PieceKind::HookReply => {
                    this.buf.clear();
                    this.at = 0;
                }
            }
        }
    }
}

impl Drop for HeldBody {
    fn drop(&mut self) {
        let _closed = self.conns.close(self.owner, self.conn);
    }
}

/// Join only the exact sealed associations to the candidate's configured group policies.
/// Registration membership remains in its own default group and CHANNEL table.
/// Each plane instance's section groups, by instance name.
pub(crate) type SectionGroupsByInstance =
    BTreeMap<String, Arc<BTreeMap<String, ConfiguredSectionGroup>>>;

/// One plane section group as configured: what its walk and its request admission read, and its
/// `breaker:` block, which goes to its walk (never to the plane).
#[derive(Clone, Debug, Default)]
pub(crate) struct ConfiguredSectionGroup {
    pub(crate) group: SectionMemberSet,
    /// Each member's core-owned tier, in `group.members`' order (`declared_groups`): the walk offers
    /// the lowest tier first, so a group that writes no tier and no weight is walked in its
    /// declared order ([`walk_tiers`]).
    pub(crate) tiers: Vec<u32>,
    pub(crate) breaker: Option<busbar_kernel::config::BreakerCfg>,
    /// The member set as the one reader read it, every policy word core owns, its own knobs folded
    /// into its members: what its walk is built from ([`member_set_walk`]), as a catalog set's is.
    pub(crate) config: busbar_kernel::config::member_sets::MemberSetCfg,
}

/// Where one instance's plane image says its member groups and its registrations sit in its block
/// (D_GROUP_PATH, D_UPSTREAM_PATH), as its admitted description states them. A plane that states no
/// group path has no member groups.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DeclaredPaths {
    pub(crate) groups: Vec<String>,
    pub(crate) upstreams: Vec<String>,
    /// The plane states its wire forms and declares member paths: its members and groups are the
    /// provider catalog's (ROOT-TERM-CUT G4), so no section walk is read for it.
    pub(crate) catalog: bool,
    /// The capacities a request may need of one of its members (D_WANT_KEY): a set member key so
    /// named is read as that capacity.
    pub(crate) want_keys: Vec<String>,
    /// Its member schema (D_PROVIDER_SCHEMA), whose properties a set member may write for the
    /// plane.
    pub(crate) member_schema: Option<String>,
    /// Its settings schema (D_SCHEMA): the member keys it states at its set paths are a set
    /// member's to write for the plane, as on a catalog plane.
    pub(crate) settings_schema: Option<String>,
}

/// Each plane section's member sets, read where its plane declares them, every plane alike: their
/// members, `on_exhausted` fallback, `member_granted` and each member's tier by the one group
/// reader (`busbar_kernel::plane_driver::request_admission::declared_groups_in`, what request
/// admission reads), and every policy word core owns by THE ONE MEMBER-SET READER
/// (`busbar_kernel::config::member_sets::read_sets`, the reader a catalog plane's sets are read
/// by). These become native walks (#108). `paths` holds each instance's declared paths; an
/// instance absent from it declares none. A catalog plane's sets are the provider catalog's
/// (ROOT-TERM-CUT G4): none is read here, so no set is read by both.
///
/// # Errors
/// A set either reader refuses (a `members` that is no list, a tier that is no `u32`, one name at
/// two group paths, a word no member set knows), or a set under a set key the plane declared that
/// is no member set's shape, as BUSBAR-3127 naming the instance and where it was written; a
/// member that names no entry, and a set the member-set rules refuse, under that rule's own number
/// (BUSBAR-3105 to 3110) in the plane's words.
pub(crate) fn section_groups(
    sections: &BTreeMap<&'static str, busbar_contract::yaml::Value>,
    paths: &BTreeMap<String, DeclaredPaths>,
) -> Result<SectionGroupsByInstance, String> {
    let undeclared = DeclaredPaths::default();
    sections
        .iter()
        .map(|(instance, section)| {
            let declared = paths.get(*instance);
            if declared.is_some_and(|paths| paths.catalog) {
                return Ok(((*instance).to_owned(), Arc::new(BTreeMap::new())));
            }
            let by_name = section_member_sets(instance, section, declared.unwrap_or(&undeclared))?;
            Ok(((*instance).to_owned(), Arc::new(by_name)))
        })
        .collect()
}

/// One plane section's member sets ([`section_groups`]), read and judged.
fn section_member_sets(
    instance: &str,
    section: &busbar_contract::yaml::Value,
    declared: &DeclaredPaths,
) -> Result<BTreeMap<String, ConfiguredSectionGroup>, String> {
    use busbar_contract::member_set::SET_MEMBERS_KEY;
    use busbar_kernel::config::member_sets::{read_sets_folded, MemberSetDecl, SchemaKeys};
    let groups: Vec<&str> = declared.groups.iter().map(String::as_str).collect();
    let upstreams: Vec<&str> = declared.upstreams.iter().map(String::as_str).collect();
    let want_keys: Vec<&str> = declared.want_keys.iter().map(String::as_str).collect();
    let key = section_key(instance);
    let words = busbar_kernel::plane_driver::registry::words_of(instance);
    // A plane that declares no member-set path has no member sets.
    if groups.is_empty() {
        return Ok(BTreeMap::new());
    }
    // A set key the plane declared (`/<key>/*`) is core's in its block, so there every entry is a
    // member set and is held to a member set's shape; at a set path the plane declares at its
    // block's top, an entry that writes no `members` is the plane's own setting.
    for set_key in groups
        .iter()
        .copied()
        .filter_map(busbar_contract::section::declared_path_key)
    {
        declared_set_key_judged(instance, section, set_key)?;
    }
    unnamed_members_refused(instance, section, &groups, &upstreams, words)?;
    let set_paths = &declared.groups;
    let read = busbar_kernel::plane_driver::request_admission::declared_groups_in(
        section,
        &groups,
        &upstreams,
        Some(words.member),
    )
    .map_err(|why| plane_group_invalid(format!("{key}: {why}")))?;
    // A set member key the plane's own schemas state is kept for it, never refused: its settings
    // schema at its set members (as on a catalog plane) and its member schema. A plane stating
    // neither owns no member key.
    let set_members: Vec<String> = set_paths
        .iter()
        .map(|set| format!("{set}/{SET_MEMBERS_KEY}/*"))
        .collect();
    let settings = SchemaKeys::of(
        declared.settings_schema.as_deref(),
        set_members.iter().map(String::as_str),
    );
    let member = SchemaKeys::of(declared.member_schema.as_deref(), [""]);
    let owns = |member_key: &str| settings.owns(member_key) || member.owns(member_key);
    let decl = MemberSetDecl {
        instance,
        // Each refusal is named below under the section key, in the section sets' own shape
        // (`<key>: <pointer>: <why>`), so the reader names only the pointer.
        root_term: "",
        member_paths: &upstreams,
        set_paths: &groups,
        scope_kinds: &[],
        words,
        want_keys: &want_keys,
    };
    let mut sets = read_sets_folded(section, &decl, &owns).map_err(|refused| {
        refused
            .iter()
            .map(|why| plane_group_invalid(format!("{key}: {why}")))
            .collect::<Vec<_>>()
            .join("\n")
    })?;
    let mut refused = Vec::new();
    for (name, set) in &sets {
        // A set's `hooks:` list is read by a catalog plane's hook plan alone: on a section's walk
        // it would change nothing, so it is refused rather than silently ignored.
        if !set.gates.is_empty() || set.base_named {
            refused.push(plane_group_invalid(format!(
                "{key}: member group `{name}`: `hooks` is not honoured on a `{key}:` {}; its walk \
                 runs no hook of its own",
                words.set
            )));
        }
    }
    for (name, set) in &sets {
        busbar_kernel::config_validate::judge_member_set(
            words,
            name,
            set,
            &|target| sets.contains_key(target),
            &mut refused,
        );
    }
    if !refused.is_empty() {
        return Err(refused.join("\n"));
    }
    Ok(read
        .into_iter()
        .map(|(name, group)| {
            let config = sets.remove(&name).unwrap_or_default();
            let configured = ConfiguredSectionGroup {
                group: group.member_set,
                tiers: walk_tiers(group.tiers, &config),
                breaker: config.breaker.clone(),
                config,
            };
            (name, configured)
        })
        .collect())
}

/// Each member's walk rung, in its set's written order: as the group reader gave them (a written
/// rung, else the written order) for a set that writes no weight. A set that writes weights (its
/// `weights:` or a member's `weight`) and no rung keeps every member at rung 0, so its weights turn
/// among them as on a catalog set.
fn walk_tiers(read: Vec<u32>, set: &busbar_kernel::config::member_sets::MemberSetCfg) -> Vec<u32> {
    let weighted = !set.weights.is_empty()
        || set
            .members
            .iter()
            .any(|member| member.weight != busbar_kernel::config::default_weight());
    let rung_written = set.members.iter().any(|member| {
        member
            .tier
            .as_deref()
            .is_some_and(|tier| tier.parse::<u32>().is_ok())
    });
    if weighted && !rung_written {
        vec![0; read.len()]
    } else {
        read
    }
}

/// A plane section group's refusal under its own code (BUSBAR-3127).
fn plane_group_invalid(detail: String) -> String {
    busbar_kernel::diagnostics::coded::config_plane_member_set_invalid(detail).to_string()
}

/// The top-level key plane instance `instance`'s section is written under (its root term,
/// DESIGN-REFINE G2), as the start grammar records it: what a refusal's path names.
fn section_key(instance: &str) -> &str {
    crate::root::boot::images::start_images_grammar()
        .map_or(instance, |grammar| grammar.section_key_of(instance))
}

/// Each entry under the set key `set_key` the plane declared in `section` (`D_GROUP_PATH`
/// `/<set_key>/*`) held to a member set's shape (the 1.5.5 boot refusals that are about that key's
/// shape, restored): a declared set key is core's in the plane's block, so it holds a map of named
/// sets, each a map that writes `members:`, a boolean `member_granted` and a `breaker:` block of the
/// breaker's own fields. Every other word of a set is the one member-set reader's to read and
/// refuse, and its rules the member-set rules' ([`section_member_sets`]); a set of one member is a
/// set.
///
/// # Errors
/// The first entry that is no member set's shape, as BUSBAR-3127 naming where it was written.
fn declared_set_key_judged(
    instance: &str,
    section: &busbar_contract::yaml::Value,
    set_key: &str,
) -> Result<(), String> {
    use busbar_contract::member_set::{SET_MEMBERS_KEY, SET_MEMBER_GRANTED_KEY};
    use busbar_contract::yaml::{MappingExt as _, Value, ValueExt as _};
    let key = section_key(instance);
    let at = format!("{key}: /{}", set_key.replace('~', "~0").replace('/', "~1"));
    let declared = match section.as_mapping().and_then(|map| map.get_key(set_key)) {
        None | Some(Value::Null) => return Ok(()),
        Some(Value::Map(declared)) => declared,
        Some(_) => {
            return Err(plane_group_invalid(format!(
            "{at}: must be a map of named member groups (`<name>: {{ {SET_MEMBERS_KEY}: [..] }}`)"
        )))
        }
    };
    for (name, group) in declared {
        let Some(name) = name.as_str() else {
            return Err(plane_group_invalid(format!(
                "{at}: a member group's name must be a string"
            )));
        };
        // Where the one group reader says it is (an RFC 6901 token).
        let here = format!("{at}/{}", name.replace('~', "~0").replace('/', "~1"));
        if group.as_mapping().is_none() {
            return Err(plane_group_invalid(format!(
                "{here}: a member group must be a map (`{SET_MEMBERS_KEY}: [..]`)"
            )));
        }
        // A `members` that is no list is the group reader's to refuse, in its words.
        if group.get(SET_MEMBERS_KEY).is_none() {
            return Err(plane_group_invalid(format!(
                "{here}: `{SET_MEMBERS_KEY}:` is no list of member names"
            )));
        }
        if group
            .get(SET_MEMBER_GRANTED_KEY)
            .is_some_and(|written| written.as_bool().is_none())
        {
            return Err(plane_group_invalid(format!(
                "{here}: `{SET_MEMBER_GRANTED_KEY}` must be true or false"
            )));
        }
        if let Some(block) = group.get(SET_BREAKER_KEY) {
            busbar_contract::yaml::from_value::<busbar_kernel::config::BreakerCfg>(block.clone())
                .map_err(|e| plane_group_invalid(format!("{here}/{SET_BREAKER_KEY}: {e}")))?;
        }
    }
    Ok(())
}

/// Each member of a member set at the plane's set paths that names no entry: a mapping that writes
/// neither `name` nor the plane's own word for one member (`busbar_kernel::config::member_sets::
/// names_entry`; a member keyed by another plane's member word names nothing there). Refused
/// under core's member-set members rule, naming the plane's own member key, before either reader
/// reads the set.
///
/// # Errors
/// Every such member, as BUSBAR-3105 naming where it is written, one per line.
fn unnamed_members_refused(
    instance: &str,
    section: &busbar_contract::yaml::Value,
    groups: &[&str],
    upstreams: &[&str],
    words: busbar_contract::member_set::MemberSetWords,
) -> Result<(), String> {
    use busbar_contract::member_set::SET_MEMBERS_KEY;
    use busbar_contract::yaml::ValueExt as _;
    use busbar_kernel::config::member_sets::{names_entry, unnamed_member};
    let key = section_key(instance);
    let entries =
        busbar_kernel::plane_driver::request_admission::group_entries(section, groups, upstreams)
            .map_err(|why| plane_group_invalid(format!("{key}: {why}")))?;
    let mut refused = Vec::new();
    for (_, at, entry) in entries {
        let Some(members) = entry
            .get(SET_MEMBERS_KEY)
            .and_then(busbar_contract::yaml::Value::as_sequence)
        else {
            continue;
        };
        for (position, member) in members.iter().enumerate() {
            if member.as_mapping().is_some() && !names_entry(member, words) {
                refused.push(
                    busbar_kernel::diagnostics::coded::member_set_members_invalid(format!(
                        "{key}: {at}: `{SET_MEMBERS_KEY}` {position}: {}",
                        unnamed_member(words)
                    ))
                    .to_string(),
                );
            }
        }
    }
    if refused.is_empty() {
        Ok(())
    } else {
        Err(refused.join("\n"))
    }
}

/// A member set's core-owned `breaker:` block: read for its walk, and never handed to the plane
/// (the section's member sets are core's words, [`plane_section`]).
const SET_BREAKER_KEY: &str = "breaker";

/// The section a plane is handed: its block as written under `section_key`, less core's own words
/// (G1, ARCH-PLAN D1: `busbar_kernel::config::prepass::plane_bag`): the section's `hooks`,
/// `upstream_credentials`, `usage_observations`, member groups and `work`, beside the rate card, fees,
/// transport acceptance and routes the read already lifted. The same bag the document read carries
/// (`DeployCfg::door_sections`); each plane key reaches the plane as written, in its order. Core
/// keeps reading every lifted word from its own view of the section.
pub(crate) fn plane_section(
    section_key: &str,
    section: &busbar_contract::yaml::Value,
) -> busbar_contract::yaml::Value {
    busbar_kernel::config::prepass::plane_bag(section_key, section)
}

/// The section groups this seat walks: each group keeps only its members that are walked URL
/// registrations (a command is never walked; it is reached by registration selection). A group
/// left with no walked member is no walk. Each kept group joins egress beside the registration group.
///
/// # Errors
/// A section group name collides with a group this seat already walks.
fn extend_sections(
    instance: &str,
    seat: &mut SeatMemberSet,
    sections: &BTreeMap<String, ConfiguredSectionGroup>,
) -> Result<BTreeMap<String, SectionMemberSet>, String> {
    let walked: BTreeMap<String, SectionMemberSet> = sections
        .iter()
        .map(|(name, configured)| (name, &configured.group))
        .filter_map(|(name, group)| {
            let members: Vec<String> = group
                .members
                .iter()
                .filter(|member| seat.members.iter().any(|m| &*m.upstream == member.as_str()))
                .cloned()
                .collect();
            (!members.is_empty()).then(|| {
                let group = SectionMemberSet {
                    members,
                    ..group.clone()
                };
                (name.clone(), group)
            })
        })
        .collect();
    for (name, routed) in &walked {
        if seat.member_sets.contains_key(name.as_str()) {
            return Err(format!(
                "section member group `{name}` collides with a group this plane already walks"
            ));
        }
        let Some(declared) = sections.get(name.as_str()) else {
            continue;
        };
        let mut members = Vec::with_capacity(routed.members.len());
        let mut described = foldhash::HashMap::default();
        for member in &routed.members {
            let Some(registration) = seat
                .members
                .iter()
                .find(|m| &*m.upstream == member.as_str())
            else {
                continue;
            };
            // What the set writes for the member and its tier, read off its declared position.
            let at = declared
                .group
                .members
                .iter()
                .position(|listed| listed == member);
            let written = at.and_then(|at| declared.config.members.get(at));
            let taken = section_member(
                instance,
                registration.destination,
                member,
                at.and_then(|at| declared.tiers.get(at).copied())
                    .unwrap_or(0),
                written,
            )?;
            if let Some(facts) = written.and_then(written_facts) {
                described.insert(taken.name.as_str().to_owned(), facts);
            }
            members.push(taken);
        }
        let mut walk = member_set_walk(instance, name, members, &declared.config, &|fallback| {
            // A fallback that walks nothing here sheds instead.
            Ok(walked.contains_key(fallback).then(|| fallback.to_owned()))
        })?;
        walk.once = true;
        if !described.is_empty() {
            seat.described
                .insert(walk.name.clone(), Arc::new(described));
        }
        // Keyed by the set's own name: one shared text for both.
        seat.member_sets.insert(walk.name.clone(), walk);
    }
    // A fallback that is not itself walked is dropped from the routing record as from egress.
    Ok(walked
        .iter()
        .map(|(name, group)| {
            let group = SectionMemberSet {
                fallback: group
                    .fallback
                    .clone()
                    .filter(|fallback| walked.contains_key(fallback)),
                ..group.clone()
            };
            (name.clone(), group)
        })
        .collect())
}

/// Each of a plane's section groups against the registrations of every plane of this boot: a group
/// named like one of its own section's registrations, a member that is another plane's
/// registration, or a member no registration of its section defines refuses the plane
/// (BUSBAR-3127), naming it.
///
/// # Errors
/// The first such group, as above.
fn judge_section_groups(
    instance: &str,
    upstreams: &BTreeMap<String, Arc<ConfiguredUpstreams>>,
    sections: &BTreeMap<String, ConfiguredSectionGroup>,
) -> Result<(), String> {
    let defines = |plane: &str, name: &str| {
        upstreams
            .get(plane)
            .is_some_and(|table| table.names().any(|registered| registered == name))
    };
    let key = section_key(instance);
    for (name, configured) in sections {
        let here = format!("{key}: member group `{name}`");
        if defines(instance, name) {
            return Err(plane_group_invalid(format!(
                "{here}: `{name}` is also the name of a `{key}:` registration; give the group \
                 its own name"
            )));
        }
        for member in &configured.group.members {
            if defines(instance, member) {
                continue;
            }
            let other = upstreams
                .keys()
                .find(|plane| plane.as_str() != instance && defines(plane, member));
            return Err(plane_group_invalid(match other {
                Some(other) => format!(
                    "{here}: member `{member}` is a registration of the `{}:` section; a \
                     member group may not straddle two planes",
                    section_key(other)
                ),
                None => format!(
                    "{here}: member `{member}` names no registration of the `{key}:` section"
                ),
            }));
        }
    }
    Ok(())
}

/// A section group's listed member reads as the same registration target as on the seat's own
/// registration walk. An unlisted pair is left to `registrations` (which refuses it).
fn section_targets(
    instance: &str,
    registrations: Targets,
    sections: Arc<BTreeMap<String, SectionMemberSet>>,
) -> Targets {
    let instance = instance.to_owned();
    let prefix = format!("{instance}{}", busbar_kernel::governance::PLANE_LANE_SEP);
    Arc::new(move |group, member| {
        let listed = sections.get(group).is_some_and(|section| {
            member
                .strip_prefix(prefix.as_str())
                .is_some_and(|name| section.members.iter().any(|listed| listed == name))
        });
        if listed {
            registrations(&instance, member)
        } else {
            registrations(group, member)
        }
    })
}

/// The seat's Caller-source routes (CALLER-KEY rules 5 and 8), from the one source each catalog member's association
/// fixed at assembly, by the member set (walk group) the association is of: what a walk of that set captures of the
/// admitted head, and the set's own refusal latch. Only a provider catalog's members can be Caller sources (a
/// section set or a registration never is), so a seat with no catalog, or none of whose members is a Caller
/// source, holds none and captures nothing (`None`, rule 9). No plane is named.
pub(crate) fn caller_fields_of(
    catalog: Option<&CatalogSeat>,
) -> Option<Arc<busbar_kernel::plane_driver::CallerRoutes>> {
    busbar_kernel::plane_driver::CallerRoutes::of(
        catalog
            .into_iter()
            .flat_map(|catalog| catalog.sealed.associations.iter())
            .map(|((walk, _), association)| (walk.as_str(), &association.source)),
    )
}

fn extend_catalog(
    instance: &str,
    seat: &mut SeatMemberSet,
    catalog: &CatalogSeat,
) -> Result<(), String> {
    if catalog.sealed.instance != instance || catalog.plan.instance != instance {
        return Err("catalog belongs to another plane instance".into());
    }
    for (name, configured) in &catalog.groups {
        if seat.member_sets.contains_key(name.as_str()) {
            return Err("catalog member group collides with the registration group".into());
        }
        let cfg = &configured.config;
        let mut described = foldhash::HashMap::default();
        let members = cfg
            .members
            .iter()
            .map(|member| {
                let qualified = format!(
                    "{instance}{}{name}",
                    busbar_kernel::governance::PLANE_LANE_SEP,
                    name = member.name()
                );
                let association = catalog
                    .sealed
                    .associations
                    .get(&(name.clone(), qualified.clone()))
                    .ok_or("catalog group member has no sealed association")?;
                // The member's capacities (`capacity.<name>=<decimal>` tags, and each capacity it
                // carries under one of its plane's want keys) are what a plane's needs (W_NEEDS)
                // are met by; a capacity tag core cannot read refuses the group.
                let walked = busbar_kernel_egress::Member::new(
                    association.destination,
                    qualified,
                    member.weight,
                )
                .with_capacity_tags(member.tags.iter().map(String::as_str))?;
                let mut walked = with_written_capacity(walked, member.name(), Some(member))?;
                walked.attempt_timeout_ms = association.attempt_timeout_ms;
                if let Some(facts) = written_facts(member) {
                    described.insert(walked.name.as_str().to_owned(), facts);
                }
                Ok(walked)
            })
            .collect::<Result<Vec<_>, String>>()?;
        let walk = member_set_walk(instance, name, members, cfg, &|fallback| {
            let (actual, _) = catalog
                .groups
                .iter()
                .find(|(_, group)| {
                    matches!(&group.kind, RouteKind::NamedMemberSet(logical) if logical == fallback)
                })
                .ok_or("catalog fallback has no member group in this plane")?;
            Ok(Some(actual.clone()))
        })?;
        if !described.is_empty() {
            seat.described
                .insert(walk.name.clone(), Arc::new(described));
        }
        // Keyed by the set's own name: one shared text for both.
        seat.member_sets.insert(walk.name.clone(), walk);
    }
    for (destination, route) in &catalog.sealed.routes {
        if seat.routes.insert(*destination, route.clone()).is_some() {
            return Err("catalog destination collides with a registration".into());
        }
    }
    seat.members.extend(catalog.sealed.members.iter().cloned());
    Ok(())
}

/// THE ONE SET HALF of a seat's walks, every plane alike: member set `name`'s policy (its failover
/// budget and exclusions, what it does when every member is out) applied over its walked `members`,
/// each built by its own path's member half (a catalog member from its sealed provider association,
/// a section member from its registration, [`section_member`]). `fallback` resolves the member set
/// an `on_exhausted` fallback names to the walk it falls back to: `None` when that set
/// walks nothing on this seat (the walk sheds instead), an error when the plane holds no such set.
///
/// # Errors
/// The `fallback` resolution's.
fn member_set_walk(
    instance: &str,
    name: &str,
    members: Vec<busbar_kernel_egress::Member>,
    set: &busbar_kernel::config::member_sets::MemberSetCfg,
    fallback: &dyn Fn(&str) -> Result<Option<String>, String>,
) -> Result<busbar_kernel_egress::MemberSet, String> {
    use busbar_kernel::config::OnExhaustedCfg;
    use busbar_kernel_egress::OnExhausted;
    let mut walk = busbar_kernel_egress::MemberSet::new(name, members);
    if let Some(failover) = &set.failover {
        walk.set_failover(busbar_kernel_egress::Failover {
            timeout_secs: failover.timeout_secs,
            max_hops: failover.max_hops,
            exclusions: failover
                .exclusions
                .iter()
                .flatten()
                .map(|member| busbar_kernel::config::member_sets::lane(instance, member))
                .collect(),
        });
    }
    walk.affinity_header = set.affinity.as_ref().map(|affinity| {
        affinity
            .header_name
            .as_deref()
            .unwrap_or("x-session-id")
            .to_ascii_lowercase()
            .into()
    });
    walk.on_exhausted = match &set.on_exhausted {
        None | Some(OnExhaustedCfg::Reject) => OnExhausted::Status503,
        Some(OnExhaustedCfg::LeastBad) => OnExhausted::LeastBad,
        Some(OnExhaustedCfg::Queue { max_ms }) => OnExhausted::Queue { max_ms: *max_ms },
        Some(OnExhaustedCfg::FallbackMemberSet(target)) => match fallback(target)? {
            Some(actual) => OnExhausted::FallbackMemberSet(actual),
            None => OnExhausted::Status503,
        },
    };
    Ok(walk)
}

/// `walked` with each capacity its set member carries under one of its plane's want keys (the
/// reader's `MemberRef::capacity`) added to the capacities its tags stated: what a plane's needs
/// (W_NEEDS) are met by, every path alike (a catalog member's window reaches the walk this way).
///
/// # Errors
/// One capacity stated twice (by a tag and a want key).
fn with_written_capacity(
    mut walked: busbar_kernel_egress::Member,
    member: &str,
    written: Option<&busbar_kernel::config::member_sets::MemberRef>,
) -> Result<busbar_kernel_egress::Member, String> {
    let Some(written) = written.filter(|written| !written.capacity.is_empty()) else {
        return Ok(walked);
    };
    let mut capacity = (*walked.capacity).clone();
    for (name, amount) in &written.capacity {
        if capacity.insert(name.clone(), *amount).is_some() {
            return Err(format!(
                "member `{member}`: capacity `{name}` is stated twice"
            ));
        }
    }
    walked.capacity = Arc::new(capacity);
    Ok(walked)
}

/// What the operator wrote of a set's member for the ordering hooks: its tags and its tier, as
/// 1.5.5 fed every candidate its member's (v1.5.5 crates/busbar/src/proxy/hooks.rs:1032-1034).
/// `None` for a member that wrote neither. Core states no price of a member (its prices are the
/// plane's rates), so no cost is written here.
fn written_facts(
    written: &busbar_kernel::config::member_sets::MemberRef,
) -> Option<busbar_kernel::plane_driver::MemberFacts> {
    (!written.tags.is_empty() || written.tier.is_some()).then(|| {
        busbar_kernel::plane_driver::MemberFacts {
            tags: written.tags.iter().cloned().collect(),
            tier: written
                .tier
                .as_deref()
                .map(|tier| busbar_contract::kept::Text::from(Arc::<str>::from(tier))),
            ..busbar_kernel::plane_driver::MemberFacts::default()
        }
    })
}

/// THE SECTION MEMBER HALF: registration `member` of a section member set as its walk offers it, at
/// `destination` and walk rung `tier`, with what its set member writes for it (`written`: its
/// weight, per-attempt cap, capacity tags and the capacities its plane's want keys name). It is never a
/// Caller source: a section set is read only on a plane that walks no provider-backed member (a plane that
/// does has its sets read by its provider catalog, [`section_groups`]), so whatever the set states for
/// `upstream_credentials`, the seat captures nothing for it ([`caller_fields_of`]).
///
/// # Errors
/// A capacity tag core cannot read, or one capacity stated twice.
fn section_member(
    instance: &str,
    destination: busbar_kernel_egress::ports::DestinationId,
    member: &str,
    tier: u32,
    written: Option<&busbar_kernel::config::member_sets::MemberRef>,
) -> Result<busbar_kernel_egress::Member, String> {
    let weight = written.map_or_else(busbar_kernel::config::default_weight, |written| {
        written.weight
    });
    let walked = busbar_kernel_egress::Member::new(
        destination,
        busbar_kernel::config::member_sets::lane(instance, member),
        weight,
    )
    .with_capacity_tags(
        written
            .into_iter()
            .flat_map(|written| written.tags.iter().map(String::as_str)),
    )?;
    let mut walked = with_written_capacity(walked, member, written)?;
    if let Some(written) = written {
        walked.attempt_timeout_ms = written.attempt_timeout_ms;
    }
    walked.tier = tier;
    Ok(walked)
}

/// Every probe retains the selected group/member pair, including repeated members across groups. A member with no
/// credential of its own (a Caller source: the caller brings the key, CALLER-KEY rule 6) is not assembled into the
/// probe set: a probe would hold no key to present, and none is skipped at run time.
fn probe_targets(seat: &SeatMemberSet, catalog: Option<&CatalogSeat>) -> Vec<ProbeTarget> {
    // By member (its walk group and qualified name, its association's key), never by destination: an Operator
    // member at a destination a Caller-source association also names is still probed.
    let callers: std::collections::BTreeSet<(&str, &str)> = catalog
        .into_iter()
        .flat_map(|catalog| catalog.sealed.associations.iter())
        .filter(|(_, association)| {
            matches!(
                association.source,
                busbar_kernel::auth_bindings::caller_source::UpstreamCredentialSource::Caller(_)
            )
        })
        .map(|((walk, member), _)| (walk.as_str(), member.as_str()))
        .collect();
    let mut targets: Vec<_> = seat
        .member_sets
        .values()
        .flat_map(|walked| {
            let set = walked.name.as_str();
            let callers = &callers;
            walked
                .members()
                .iter()
                .filter(move |member| !callers.contains(&(set, member.name.as_str())))
                .map(|member| ProbeTarget {
                    destination: member.destination,
                    member_set: walked.name.as_str().to_owned(),
                    qualified_member: member.name.as_str().to_owned(),
                })
        })
        .collect();
    targets.sort_by(|a, b| {
        (&a.member_set, &a.qualified_member).cmp(&(&b.member_set, &b.qualified_member))
    });
    targets
}

/// The breaker cell of each group the seat walks: a catalog group's configured block, a section group's
/// configured block, else the default cell. A plane stating `FB_TRIP_ONLY` in `facts` holds every one
/// of them to refuse on a trip and nothing less (docs/circuit-breaker.md, the breaker section for planes other than the default
/// one): a failure below the trip threshold benches no cell of its seat.
fn breaker_policy(
    seat: &SeatMemberSet,
    catalog: Option<&CatalogSeat>,
    sections: &BTreeMap<String, ConfiguredSectionGroup>,
    facts: u64,
) -> super::adapters::BreakerPolicy {
    let trip_only = facts & busbar_plugin_sdk::plane::FB_TRIP_ONLY != 0;
    let cell = |configured: Option<&busbar_kernel::config::BreakerCfg>| {
        let mut cfg = busbar_kernel::store::set_breaker_cfg(configured);
        if trip_only {
            cfg.bench_below_trip_threshold = false;
        }
        cfg
    };
    seat.member_sets.keys().fold(
        super::adapters::BreakerPolicy::new().with_default_cell(cell(None)),
        |policy, name| {
            let configured = catalog
                .and_then(|catalog| catalog.groups.get(name.as_str()))
                .and_then(|group| group.config.breaker.as_ref())
                .or_else(|| {
                    sections
                        .get(name.as_str())
                        .and_then(|section| section.breaker.as_ref())
                });
            policy.with_group(name.as_str(), cell(configured))
        },
    )
}

/// Each catalog destination's lifetime request budget (each catalog member's `max_requests`): one budget per
/// configured member, shared by that member's destinations in every group it is a member of (the
/// budget is lane-global, docs/circuit-breaker.md), as its concurrency slots are. A member with no
/// cap (`-1`, the default) declares none. A capped route with no sealed destination refuses: a cap
/// that reaches no destination would serve it uncapped.
pub(crate) fn lifetime_budgets(
    plan: &CatalogPlan,
    sealed: &super::min3_provider_catalog::SealedCatalog,
    prior: Option<&MemberBudgets>,
) -> Result<(MemberBudgets, RouteBudgets), String> {
    let mut by_member = MemberBudgets::new();
    let mut routes = RouteBudgets::default();
    for (pair, target) in plan.targets() {
        if target.max_requests < 0 {
            continue;
        }
        let destination = sealed
            .associations
            .get(pair)
            .ok_or("a member's max_requests has no sealed destination to cap")?
            .destination;
        let member = target.member.as_str();
        let (_, budget) = by_member.entry(member.to_owned()).or_insert_with(|| {
            let budget = prior
                .and_then(|prior| prior.get(member))
                .map(|(_, budget)| Arc::clone(budget))
                .unwrap_or_else(|| Arc::new(LifetimeBudget::limited(target.max_requests)));
            (target.max_requests, budget)
        });
        routes.insert(destination, Arc::clone(budget));
    }
    Ok((by_member, routes))
}

/// One ledger per capped catalog member. A lower cap is applied only at publication.
pub(crate) type MemberBudgets = BTreeMap<String, (i64, Arc<LifetimeBudget>)>;
type RouteBudgets = foldhash::HashMap<busbar_kernel_breaker::DestinationId, Arc<LifetimeBudget>>;

/// Each destination the seat walks, with the route its learned breaker health is kept under across
/// applies: a catalog member's route by its walk group and qualified member (its catalog association), a
/// registration by its upstream's name, each with the endpoint it dials.
fn breaker_routes(
    seat: &SeatMemberSet,
    catalog: Option<&CatalogSeat>,
) -> Vec<(
    busbar_kernel_egress::ports::DestinationId,
    super::adapters::RouteIdentity,
)> {
    let catalogued: foldhash::HashMap<_, _> = catalog
        .into_iter()
        .flat_map(|catalog| catalog.sealed.associations.iter())
        .map(|(pair, association)| (association.destination, pair))
        .collect();
    seat.members
        .iter()
        .map(|member| {
            let route = seat.routes.get(&member.destination);
            let base_url = route
                .map(|route| route.base_url.clone())
                .unwrap_or_default();
            let identity = match catalogued.get(&member.destination) {
                Some((walk, qualified)) => super::adapters::RouteIdentity::Member {
                    group: walk.clone(),
                    member: qualified.clone(),
                    provider: route
                        .map(|route| route.provider.as_str().to_owned())
                        .unwrap_or_default(),
                    base_url,
                },
                None => super::adapters::RouteIdentity::Registration {
                    upstream: member.upstream.to_string(),
                    base_url,
                },
            };
            (member.destination, identity)
        })
        .collect()
}

/// The seat's egress walk over `table`: its members' needs declared and their anchors sealed, then the walk,
/// recording into the instance's `retained` breaker.
/// `stated_ceiling_secs`: the session ceiling the seat's plane states (D_SESSION_CEILING_S, `0` = none),
/// the same value the listener bounds the seat's upgraded sessions by.
/// `journal`: the generation's dial journal ([`SeatJournal`]), shared by every seat it composes.
/// `facts`: the plane's describe fact bits (its breaker posture, [`breaker_policy`]).
/// `samples_head_times`: whether the generation holds a hook declaring the p95 head time
/// ([`SeatShared::samples_head_times`]).
#[allow(clippy::too_many_arguments)] // wiring signature; each argument is a distinct handle or fact
fn egress_of(
    instance: &str,
    owner: InstanceId,
    table: &ConnTable,
    seat: &SeatMemberSet,
    catalog: Option<&CatalogSeat>,
    sections: &BTreeMap<String, ConfiguredSectionGroup>,
    retained: &super::adapters::RetainedBreaker,
    stated_ceiling_secs: u64,
    journal: &Arc<SeatJournal>,
    facts: u64,
    samples_head_times: bool,
) -> Result<busbar_kernel::plane_driver::Egress, String> {
    for member in &seat.members {
        (table.declare)(owner, member.need, &upstream_need(&member.url), None, None)
            .map_err(|refused| {
                format!(
                    "upstream `{}` of plane `{instance}` cannot be reached: the connection table refused its \
                     URL's scheme or target ({refused:?})",
                    member.upstream
                )
            })?;
        if let Some(route) = seat.routes.get(&member.destination) {
            (table.anchor)(
                owner,
                member.need,
                &route.provider,
                &route.base_url,
                &route.anchors,
            )
            .map_err(|refused| {
                format!(
                    "upstream `{}` of plane `{instance}`: its trust anchors could not be sealed \
                             ({refused:?})",
                    member.upstream
                )
            })?;
            // Every need the member rides (the spelling it rides) is declared over its own scheme and
            // held to the member's anchors and private reach exactly as its own need is.
            for need in route.rides.keys() {
                let base_url = route
                    .ride(need.0.checked_add(1).ok_or("ride need IDs exhausted")?)
                    .ok_or("a member's ride has no base URL")?
                    .base_url;
                (table.declare)(owner, *need, &upstream_need(base_url), None, None)
                    .map_err(|refused| {
                        format!(
                            "upstream `{}` of plane `{instance}` cannot be reached over the spelling \
                             it rides: the connection table refused its scheme or target ({refused:?})",
                            member.upstream
                        )
                    })?;
                (table.anchor)(owner, *need, &route.provider, base_url, route.anchors_for(*need))
                    .map_err(|refused| {
                        format!(
                            "upstream `{}` of plane `{instance}`: its trust anchors could not be sealed \
                             on the spelling it rides ({refused:?})",
                            member.upstream
                        )
                    })?;
            }
        }
    }
    let names: Vec<(busbar_kernel_egress::ports::DestinationId, String)> = seat
        .member_sets
        .values()
        .flat_map(|walked| walked.members().iter())
        .map(|member| (member.destination, member.name.as_str().to_owned()))
        .collect();
    let policy = breaker_policy(seat, catalog, sections, facts);
    let limits = busbar_kernel::config::limits::installed();
    let (hard_down_cooldown_secs, max_honored_retry_after_secs) = limits.as_ref().map_or(
        (
            busbar_kernel::config::limits::DEFAULT_HARD_DOWN_COOLDOWN_SECS,
            busbar_kernel::config::limits::DEFAULT_MAX_HONORED_RETRY_AFTER_SECS,
        ),
        |l| (l.hard_down_cooldown_secs, l.max_honored_retry_after_secs),
    );
    // The instance's retained breaker, never one of this generation's own: what the seat learned
    // survives the apply on each route that survives it (docs/admin-api.md, "by identity").
    let breaker = retained
        .generation(
            breaker_routes(seat, catalog),
            policy,
            (hard_down_cooldown_secs, max_honored_retry_after_secs),
            catalog
                .map(|catalog| catalog.budgets.clone())
                .unwrap_or_default(),
        )
        .map_err(|why| format!("plane `{instance}`: {why}"))?
        .sampling_head_times(samples_head_times);
    // `/stats` reads each lane through the instance's retained breaker by this generation's names,
    // and the admin rows its capped members' free slots by the catalog's slots the walk takes.
    let no_slots = BTreeMap::new();
    retained.name_lanes_with_slots(
        &breaker,
        names
            .iter()
            .map(|(destination, name)| (*destination, name.as_str())),
        catalog.map_or(&no_slots, |catalog| &catalog.sealed.capacity),
    );
    let egress = busbar_kernel::plane_driver::Egress {
        caller: owner,
        conns: Arc::clone(&table.conns),
        breaker: busbar_kernel::plane_driver::fixed_breaker(Arc::new(breaker)),
        capacity: Arc::new(busbar_kernel_egress::ports::MemberPermits::shared(
            catalog.into_iter().flat_map(|catalog| {
                catalog
                    .sealed
                    .capacity
                    .iter()
                    .map(|(destination, slots)| (*destination, Arc::clone(slots)))
            }),
        )),
        clock: busbar_contract::clock::HostClock::system(super::egress_ports::tokio_sleep),
        journal: Arc::clone(journal) as Arc<dyn Journal>,
        telemetry: Arc::new(
            busbar_kernel::plane_driver::walk_telemetry::WalkTelemetry::new(names)
                .on_plane(instance),
        ),
        member_sets: seat.member_sets.clone(),
        routes: seat.routes.clone(),
        stream_ceiling_secs: limits.as_ref().map_or(
            busbar_kernel::config::limits::DEFAULT_UPSTREAM_REQUEST_TIMEOUT_SECS,
            |l| l.upstream_request_timeout_secs,
        ),
        stated_ceiling_secs,
        error_body_max: limits
            .as_ref()
            .map_or(busbar_kernel::plane_driver::DEFAULT_ERROR_BODY_MAX, |l| {
                l.upstream_error_body_max_bytes
            }),
        request_body_max: limits.as_ref().map_or(
            busbar_kernel::config::limits::default_request_body_max_bytes(),
            |l| l.request_body_max_bytes,
        ),
        caller_fields: caller_fields_of(catalog),
        described: seat.described.clone(),
    };
    // RC2: every member set holding a passthrough member has its own caller route (its carriers and its refusal
    // latch); a seat that would count one set's refusals under no latch of its own is refused here.
    egress
        .caller_routes_cover()
        .map_err(|why| format!("plane `{instance}`: {why}"))?;
    Ok(egress)
}

/// Probes for a seat whose plane states FB_PROBES. A provider-backed member runs by its provider entry's
/// `health:` block (docs/configuration.md "Health probing": `mode` default `none`, a keyless provider never
/// probed); a member no provider entry states (a registration or section upstream) gets recovery probes only
/// (`HealthModeInput::Dead`: probed while the breaker holds it off). An unstated interval or timeout is the
/// process-wide `health.default_probe_*`. `None` = the plane states no probes or walks no member.
fn probes_of(
    port: &Arc<dyn PlanePort>,
    egress: &PortEgress,
    seat: &SeatMemberSet,
    catalog: Option<&CatalogSeat>,
    sighting: Option<(SeatSightings, &SightAsks)>,
) -> Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>> {
    use busbar_kernel::config::providers::HealthMode;
    if port.facts() & busbar_plugin_sdk::plane::FB_PROBES == 0 || seat.members.is_empty() {
        return None;
    }
    let (default_interval, default_timeout) = busbar_kernel::config::limits::installed().map_or(
        (
            busbar_kernel::config::limits::DEFAULT_PROBE_INTERVAL_SECS,
            busbar_kernel::config::limits::DEFAULT_PROBE_TIMEOUT_SECS,
        ),
        |l| (l.default_probe_interval_secs, l.default_probe_timeout_secs),
    );
    let members = probe_targets(seat, catalog);
    let schedule = Arc::new(ProbeSchedule::new(members.len()));
    let probers: Vec<ProbeMember> = members
        .iter()
        .enumerate()
        .map(|(index, member)| {
            let cfg = match catalog.and_then(|catalog| {
                catalog
                    .plan
                    .target(&member.member_set, &member.qualified_member)
            }) {
                Some(target) => {
                    let health = target.health.as_ref();
                    let mode = match health.map(|health| health.mode) {
                        Some(HealthMode::Active) => HealthModeInput::Active,
                        Some(HealthMode::Dead) => HealthModeInput::Dead,
                        Some(HealthMode::None) | None => HealthModeInput::None,
                    };
                    ProbeCfg::resolve(
                        mode,
                        health.and_then(|health| health.interval_secs),
                        health.and_then(|health| health.timeout_secs),
                        default_interval,
                        default_timeout,
                    )
                }
                None => ProbeCfg::resolve(
                    HealthModeInput::Dead,
                    None,
                    None,
                    default_interval,
                    default_timeout,
                ),
            };
            ProbeMember {
                index,
                name: member.name().to_owned(),
                cfg,
            }
        })
        .collect();
    let wire_form = port
        .protocols()
        .first()
        .map(ToString::to_string)
        .unwrap_or_default();
    // Each member's place in the schedule, by its name: where a channel's DX_RESIGHT asks a sighting.
    let mut by_name: BTreeMap<Box<str>, Vec<usize>> = BTreeMap::new();
    for (index, member) in members.iter().enumerate() {
        by_name.entry(member.name().into()).or_default().push(index);
    }
    let far: EgressProbes = egress.probes(members);
    let mut target = PortProbes::new(
        Arc::clone(port),
        Arc::new(far),
        wire_form,
        String::new(),
        Arc::new(ProbeEffects),
    )
    .charging(Arc::clone(port));
    // IF §12.14: with a trust book, the same per-member schedule runs each member's re-verification (the book's
    // `due`) and every sighting a channel asks for (DX_RESIGHT).
    if let Some((sightings, asks)) = sighting {
        target = target.sighting(Arc::new(sightings));
        if asks.bound.set((Arc::clone(&schedule), by_name)).is_err() {
            tracing::debug!("a seat's sighting asks were already bound");
        }
    }
    Some(Box::pin(run_probers(Arc::new(target), schedule, probers)))
}

/// Build the real channel driver over the retained account, never a generation-local replacement.
fn channels_of(
    shared: &SeatShared,
    budget: InstanceBudget,
    who: &Namespace,
    caller: Caller,
    port: Arc<dyn PlanePort>,
    held: Option<Arc<dyn HeldHttp>>,
    sights: Arc<SightAsks>,
) -> ChannelDriver {
    let wires =
        ProcessWires::new(Arc::clone(&shared.secrets), held).spawning(Arc::new(ContainedSpawn));
    ChannelDriver::new(
        who.instance,
        caller,
        budget,
        Arc::new(wires),
        Arc::new(PortDemuxer::new(port)),
        Arc::clone(&shared.signals) as Arc<dyn SessionSignals>,
        Arc::new(SeatEvents {
            instance: Arc::clone(&who.name),
            sights,
        }),
    )
    .with_caller_reauth(Duration::from_secs(
        busbar_kernel::config::limits::installed()
            .map_or(60, |limits| limits.caller_watch_reauth_s),
    ))
}

/// Composes one seat's egress and carrier (see the module docs). `accept` is the instance's core-held
/// `insecure_transport.accept` (`InstanceSpec.limits.accept`).
///
/// # Errors
/// An upstream states a TLS check this path cannot enforce, its `tls.client_identity` does not resolve through
/// custody to a certificate chain and its key, or the connection table refused a member's need or anchors (its
/// client identity among them): the plane does not open (a configured upstream is never silently unreachable,
/// unchecked, or stripped of the identity it is configured to present).
pub(crate) fn compose(
    shared: &SeatShared,
    instance: &str,
    accept: Accept,
    who: &Namespace,
    caller: Caller,
    port: Arc<dyn PlanePort>,
    routes: &PortRoutes,
) -> Result<SeatWiring, String> {
    let channel_budget = shared
        .channel_budgets
        .get(instance)
        .cloned()
        .ok_or_else(|| format!("plane {instance}: no retained channel account was supplied"))?;
    // Where this seat's channels ask for sightings (DX_RESIGHT): bound to its probe schedule below, if it sights.
    let sight_asks = Arc::new(SightAsks::default());
    let upstreams = shared.upstreams.get(instance).ok_or_else(|| {
        format!("plane {instance}: no declared registration table was built for this generation")
    })?;
    let mut registration = SeatMemberSet::of(instance, upstreams)?;
    // Each registration's shared auth binding, opened in this generation's auth set, rides its
    // route: the walk asks the bound instance for the credential per attempt, so neither the
    // route nor the plane ever holds its bytes. A registration whose `auth:` binds a shared
    // credential and has no binding here does not compose: it is never dialled bare.
    let bindings = shared.registration_auth.get(instance);
    for (destination, binding) in bindings.into_iter().flat_map(|bound| bound.iter()) {
        registration
            .routes
            .get_mut(destination)
            .ok_or_else(|| {
                format!("plane {instance}: a registration auth binding has no registration route")
            })?
            .auth = Some(binding.clone());
    }
    // Each caller-mode registration (its style is STYLE_CALLER) presents the walk's verified
    // subject's own connection through this seat's caller connections, never a shared credential;
    // with none held the exchange fails connect-required with core's consent address.
    if let Some(grants) = &shared.caller_grants {
        for member in &registration.members {
            let caller = upstreams
                .get(&member.upstream)
                .and_then(|def| def.auth.clone())
                .is_some_and(|auth| auth.caller);
            if let Some(route) = registration
                .routes
                .get_mut(&member.destination)
                .filter(|_| caller)
            {
                route.auth = Some(busbar_kernel::plane_driver::AuthBinding::Caller(
                    busbar_kernel::auth_bindings::native::CallerRouteBinding {
                        upstream: member.upstream.clone(),
                        grants: Arc::clone(grants),
                    },
                ));
            }
        }
    }
    for member in &registration.members {
        let shared_binding = upstreams
            .get(&member.upstream)
            .and_then(|def| def.auth.clone())
            .is_some_and(|auth| !auth.caller);
        let bound = registration
            .routes
            .get(&member.destination)
            .is_some_and(|route| route.auth.is_some());
        if shared_binding && !bound {
            return Err(format!(
                "plane {instance}: registration `{}` binds `auth:`, but no auth binding was opened for it",
                member.upstream
            ));
        }
    }
    let registration = Arc::new(registration);
    // Held HTTP channels present the same binding the walked route carries.
    let held_auth: BTreeMap<Box<str>, HeldAuth> = registration
        .members
        .iter()
        .filter_map(|member| {
            let auth = registration.routes.get(&member.destination)?.auth.clone()?;
            Some((member.upstream.clone(), (member.destination, auth)))
        })
        .collect();
    let catalog = shared.catalogs.get(instance);
    let mut seat = SeatMemberSet {
        member_set: registration.member_set.clone(),
        member_sets: registration.member_sets.clone(),
        routes: registration.routes.clone(),
        members: registration.members.clone(),
        described: registration.described.clone(),
    };
    // The section's own groups walk natively over these registrations (#108), each judged first
    // against the registrations of every plane of this boot.
    let no_sections = BTreeMap::new();
    let configured_sections = shared
        .section_groups
        .get(instance)
        .map_or(&no_sections, |groups| groups.as_ref());
    judge_section_groups(instance, &shared.upstreams, configured_sections)?;
    let sections = Arc::new(extend_sections(instance, &mut seat, configured_sections)?);
    // No kind is inferred, from the instance, the image or the seat carrying a catalog: the plane
    // states it. The kind this seat's walk judges a key under is the walk kind its routes' records
    // state: a key's `allowed_<kind>s` grant is judged for that plane-declared kind, and a
    // restricted key reaches only the members it names. A seat none of whose routes walks
    // states no kind, and only an unrestricted key passes a walk it should never start.
    let stated = routes
        .data
        .iter()
        .chain(&routes.upgrade)
        .map(|mounted| &mounted.record);
    let scope_kind = match busbar_kernel::auth::route_record::seat_walk_kind(stated) {
        Ok(kind) => kind.map(Arc::<str>::from),
        Err((first, second)) => {
            return Err(format!(
                "plane {instance}: its routes walk two scope kinds, `{first}` and `{second}`"
            ))
        }
    };
    let request_routes = Arc::new(
        RequestRoutes::new(
            instance,
            scope_kind,
            catalog.map(|catalog| Arc::clone(&catalog.plan)),
            Some(Arc::clone(&registration)),
        )
        .and_then(|routes| routes.with_registrations(Arc::clone(upstreams)))
        .and_then(|routes| routes.with_section_member_sets(sections.as_ref().clone()))
        .map_err(|_| format!("plane {instance}: inconsistent request routing inventory"))?,
    );
    // Held HTTP channels receive only the registration domain, before catalog destinations join egress.
    let registration_needs = seat
        .members
        .iter()
        .map(|member| (member.upstream.clone(), member.need))
        .collect();
    // PV-2: each registration stating its own acceptance is that connection's, audited beside the seat's.
    for member in &seat.members {
        if let Some(own) = upstreams
            .get(&member.upstream)
            .and_then(|def| def.insecure_transport.clone())
        {
            busbar_kernel::upstreams::audit_connection_acceptance(
                &format!("{instance}:{}", member.upstream),
                &own,
            );
        }
    }
    if let Some(catalog) = catalog {
        extend_catalog(instance, &mut seat, catalog)?;
    }
    audit_acceptance(instance, accept, &seat);
    let owner = seat_owner(who.instance);
    let table_upstreams: Arc<dyn Upstreams> = Arc::clone(upstreams) as Arc<dyn Upstreams>;
    let registrations = section_targets(
        instance,
        upstream_targets(instance, Arc::clone(&table_upstreams)),
        Arc::clone(&sections),
    );
    let targets: Targets = match catalog {
        Some(catalog) => {
            let catalog = Arc::clone(catalog);
            Arc::new(move |group, member| {
                (catalog.sealed.targets)(group, member).or_else(|| registrations(group, member))
            })
        }
        None => registrations,
    };
    let inventory_upstreams = Arc::clone(&table_upstreams);
    let inventory_targets = Arc::clone(&targets);
    let (upstream, held, probes) = match &shared.table {
        Some(table) => {
            let retained = shared
                .breakers
                .get(instance)
                .ok_or_else(|| format!("plane {instance}: no retained breaker was supplied"))?;
            let egress = egress_of(
                instance,
                owner,
                table,
                &seat,
                catalog.map(Arc::as_ref),
                configured_sections,
                retained,
                busbar_kernel::plane_driver::port::session_ceiling_secs(port.as_ref()),
                &shared.journal,
                port.facts(),
                shared.samples_head_times,
            )?;
            let walk = PortEgress::new(
                Arc::new(egress),
                Arc::clone(&shared.kernel),
                seat.member_set.clone(),
                accept,
                targets,
                busbar_kernel::plane_driver::verify_step::SeatVerify::new(
                    shared.trust.clone(),
                    instance,
                ),
            );
            let sighting = shared
                .plane_trust
                .clone()
                .map(|book| (SeatSightings::new(book, who.clone()), &*sight_asks));
            let probes = probes_of(&port, &walk, &seat, catalog.map(Arc::as_ref), sighting);
            let held: Arc<dyn HeldHttp> = Arc::new(UpstreamHttp {
                owner,
                instance: Arc::from(instance),
                table: table.clone(),
                needs: registration_needs,
                accept,
                bound: held_auth,
                available: walk.hold_admission(
                    registration
                        .members
                        .iter()
                        .map(|member| (member.upstream.to_string(), member.destination))
                        .collect::<foldhash::HashMap<_, _>>(),
                ),
                grants: shared.caller_grants.clone(),
            });
            let walk: Arc<dyn PortUpstream> = Arc::new(walk);
            (Some(walk), Some(held), probes)
        }
        None => (None, None, None),
    };
    let channels = channels_of(
        shared,
        channel_budget.clone(),
        who,
        caller,
        port,
        held,
        sight_asks,
    )
    .with_watch_limits(upstreams.watch_limits());
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> =
        Arc::new(busbar_plugin_sdk::host_side::host_vt::vt::mono);
    let carrier = PortCarrier::new(
        Arc::new(channels),
        table_upstreams,
        Arc::clone(&shared.signals),
        who.clone(),
        clock,
    );
    Ok(SeatWiring {
        request_routes,
        channel_budget,
        inventory_upstreams,
        inventory_targets,
        upstream,
        carrier: Arc::new(carrier),
        probes,
    })
}

#[cfg(test)]
#[path = "tests/plane_seats.rs"]
mod tests;
