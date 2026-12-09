// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The boot's MIN-3 registry (ROOT-BOOT; ABI-MIN3-INTERFACE §11.2, §12.10 item 4, §13).
//!
//! Bootstrap Secret and Store opens use permanently restricted record and directory capabilities.
//! After the deployment identity is established and rechecked, serving opens receive complete shared
//! record and directory owners and the immutable prefix of successfully opened secret instances.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use super::boot::restricted::{BootstrapDirectory, BootstrapRecords};
use super::boot::walk::{deployment_bytes, BootSteps, DeploymentRead};
use busbar_contract::secret_ref::{SecretRef, Sugars};
use busbar_contract::secure::SecureVec;
use busbar_core_connector::guard::Guard;
use busbar_core_connector::need::judge::Judge;
use busbar_core_connector::need::network::{
    BootstrapConnector, NetworkInputs, ServingConnector, SharedResolver,
};
use busbar_core_connector::need::{ConnectorIo, HostNeeds, NeedLimits};
use busbar_kernel::auth::native_ticket::{IssuerBound, Issuers, TicketDesk, TicketDoor};
use busbar_kernel::channels::signals::SignalRegistry;
use busbar_kernel::channels::SessionSignals;
use busbar_kernel::config::{PluginsCfg, RootCfg};
use busbar_kernel::connections::{ConnectLogins, StoreConnections};
use busbar_kernel::directory::{KernelDirectory, LogEvents};
use busbar_kernel::host_services::Standing;
use busbar_kernel::host_services::{DestJudge, KernelServices};
use busbar_kernel::host_work::WorkBounds;
use busbar_kernel::persistence::boot_identity::BootIdentity;
use busbar_kernel::persistence::startup::Startup;
use busbar_kernel::plane_driver::plane_judge::PlaneJudge;
use busbar_kernel::plane_driver::port::{PortDriver, PortSeat};
use busbar_kernel::plane_driver::port_intents::{
    DurableDecider, DurableWork, KernelIntents, Namespace, RunUsageSink,
};
use busbar_kernel::plane_driver::port_serve::TicketGate;
use busbar_kernel::plane_driver::port_services::Services;
use busbar_kernel::plane_driver::port_work::{Binder as WorkBinder, StoreWork};
use busbar_kernel::plane_grants::{
    SealedTickets, TicketAdmitted, TicketDenied, TicketMint, Tickets,
};
use busbar_kernel::plugin_config::ConfigBinder;
use busbar_kernel::plugin_records::{PluginRecords, RecordsDenied, StoreRecords};
use busbar_kernel::push::StorePushQueue;
use busbar_kernel::retry::Policy as RetryPolicyImpl;
use busbar_kernel::trust::plane_book::{CoreTrustBook, StagedTrust};
use busbar_plugin_loader::admit::Admitted;
use busbar_plugin_loader::instance::{
    InstanceSpec, OpenError, OpenedPort, PreparedInstance, Registry,
};
use busbar_plugin_sdk::host_side::caller::{BoxFut, Caller as LoaderCaller};
use busbar_plugin_sdk::types::KindCode;
use busbar_ports::store::StoreHandle;

use busbar_kernel::teller::Kernel;

use super::plane_seats::{compose as compose_seat, ConnTable, SeatShared, SpawnCustody};
use super::secret_custody::{BootCustody, BootSecrets};

/// The complete records owner shared by serving Needs, replay and plane drivers.
pub(crate) type Records = Arc<StoreRecords>;
/// The complete directory owner shared by serving DIRECTORY Needs.
pub(crate) type Directory = Arc<KernelDirectory>;
/// The Need handlers the registry runs every plugin under.
pub(crate) type Needs = HostNeeds<BootCustody, Records, Directory>;
type BootstrapNeeds = HostNeeds<BootCustody, BootstrapRecords, BootstrapDirectory>;
#[path = "min3_hooks.rs"]
pub(crate) mod hooks;
/// The process's MIN-3 registry.
pub(crate) type MinRegistry = Registry;

/// How long a core-internal secret may take to resolve at boot.
pub(crate) const CORE_SECRET_DEADLINE: Duration = Duration::from_secs(30);

/// The budget of one native call (a hook call, a provisioning call) whose instance states no
/// `timeout_ms` of its own: the one second the old dispatcher's default call budget gave.
pub(crate) const DEFAULT_CALL_BUDGET: Duration = Duration::from_secs(1);

/// The timeout of one native call: `call_budget` when the instance states no `timeout_ms`, else
/// the smaller of the two.
pub(crate) fn call_timeout(call_budget: Duration, timeout_ms: u32) -> Duration {
    if timeout_ms == 0 {
        call_budget
    } else {
        call_budget.min(Duration::from_millis(u64::from(timeout_ms)))
    }
}

/// Core's own secrets, resolved at boot through the secret kind into owned values (IF §11.2: the operator token,
/// the signing key). `None` = the config states no such reference.
#[derive(Default)]
pub(crate) struct CoreSecrets {
    pub(crate) operator_token: Option<SecureVec>,
    pub(crate) signing_key: Option<SecureVec>,
}

/// The serving instances' shared owners, constructed after the Store deployment checks.
struct Shared {
    records: Records,
    push: Arc<StorePushQueue>,
    signals: Arc<SignalRegistry>,
    /// Durable WORK for every seat (rows are scoped by instance name).
    work: Arc<StoreWork>,
    /// Where every seat's run money goes (RUN-ONCE-WIRE ruling (e)): decided once for the generation
    /// ([`super::durability::money_tails::run_usage_sink`]), installed on its StoreWork and every seat.
    runs: Arc<dyn RunUsageSink>,
    /// The verified principals being served on each plane instance: who a ticket minted now is for. One book
    /// for the process, shared by every seat's ticket store and desk.
    issuers: Arc<Issuers>,
}

/// The ticket store of a deployment with no usable `auth.signing_key`: nothing is a ticket and nothing mints
/// (fail closed). Every seat holds either this or the sealed store the host key opened.
struct ClosedTickets;

impl Tickets for ClosedTickets {
    fn mint<'a>(
        &'a self,
        _who: &'a LoaderCaller<'_>,
        _m: TicketMint<'a>,
    ) -> BoxFut<'a, Result<(Box<str>, u64), RecordsDenied>> {
        Box::pin(core::future::ready(Err(RecordsDenied::Unavailable)))
    }

    fn is_ticket(&self, _credential: &str) -> bool {
        false
    }

    fn admit<'a>(
        &'a self,
        _plane: &'a LoaderCaller<'_>,
        _audience: &'a str,
        _credential: &'a str,
        _now_s: u64,
    ) -> BoxFut<'a, Result<TicketAdmitted, TicketDenied>> {
        Box::pin(core::future::ready(Err(TicketDenied::Unavailable)))
    }
}

/// The ticket store every plane seat is built with (IF §12.11): its host key is derived from core's
/// `auth.signing_key`, which the walk resolves (the secret instances are open before any plane, step 2a) before
/// the seat is built. Without a signing key, or when the key cannot be derived, the store is shut.
///
/// The sealed store is never handed out bare: it is wrapped in [`IssuerBound`], so every ticket a plane mints
/// carries its issuer's governed key and no door redeems one around the issuer check. `issuers`: the process's
/// one book of principals being served. `standing`: a key as it stands now (the serving generation's own
/// re-check); without it a ticket could outlive its issuer, so the store is shut.
fn ticket_store<R: PluginRecords + Clone + 'static>(
    records: &R,
    signing: Option<&SecureVec>,
    issuers: &Arc<Issuers>,
    standing: Option<Standing>,
) -> TicketStore {
    let Some(signing) = signing else {
        tracing::info!("no auth.signing_key: plane tickets are not admitted");
        return TicketStore::shut();
    };
    let Some(standing) = standing else {
        tracing::warn!(
            "no live standing re-check is attached: plane tickets are not admitted (a ticket must die with its issuer key)"
        );
        return TicketStore::shut();
    };
    let mut key = SecureVec::zeroed(32);
    if busbar_contract::crypto::hkdf_sha256(
        b"busbar.ticket-host.v1",
        &signing[..],
        b"host-key",
        &mut key[..],
    )
    .is_err()
    {
        tracing::warn!("the ticket host key could not be derived: plane tickets are not admitted");
        return TicketStore::shut();
    }
    match SealedTickets::new(records.clone(), &key[..], busbar_kernel::store::now) {
        Some(sealed) => {
            let bound = Arc::new(IssuerBound::new(
                sealed,
                Arc::clone(issuers),
                standing,
                busbar_kernel::store::now,
            ));
            TicketStore {
                tickets: Arc::clone(&bound) as Arc<dyn Tickets>,
                door: Some(bound as Arc<TicketDoor>),
            }
        }
        None => {
            tracing::warn!("the ticket store refused its host key: plane tickets are not admitted");
            TicketStore::shut()
        }
    }
}

/// What a plane seat is given of core's ticket store: one bound store behind both, or neither.
struct TicketStore {
    /// A plane's ticket issuing (I_ISSUE_FOR_RESOURCE) and the plane driver's own door ([`TicketGate`]).
    tickets: Arc<dyn Tickets>,
    /// The door the instance's native ticket routes redeem at ([`TicketDesk`]); `None`: the store is shut, and
    /// no ticket route of the instance is mounted.
    door: Option<Arc<TicketDoor>>,
}

impl TicketStore {
    fn shut() -> Self {
        Self {
            tickets: Arc::new(ClosedTickets),
            door: None,
        }
    }
}

#[path = "min3_entitle.rs"]
mod entitle;

/// The services every plane seat's intents run on (IF §12.1, §12.11): what the boot can build. JUDGE is the
/// deployment's one destination judge, or the fail-closed one (every destination internal, BUSBAR-7108) when the
/// process has none. TICKETS is the ticket store the seat is built with.
/// SIGHT and TRUST are the serving kernel's trust book over its durable decision record
/// ([`KernelServices::plane_trust_book`]), the one the admin trust verbs decide in; `None` (no kernel, or no Store
/// attached to the record) answers unknown for every check. ENTITLE is not built here: the seat adds it over the
/// serving generation's standing re-check ([`entitle::install`]), and without one it answers no. CONNECTIONS is the
/// seat's caller connections (`RF_CONNECT_URL`) ([`Steps::caller_connections`]), `None` without them.
/// RENDEZVOUS is each seat's own ([`seat_media`]), set over these by the seat; here it is `None`. The member-set
/// health reader is the serving kernel's reader of the published App's lanes ([`KernelServices::plane_sets`]);
/// `None` answers `R_UNSUPPORTED` to every member-set health ask.
fn plane_services(
    tickets: Arc<dyn Tickets>,
    judge: Option<Arc<dyn DestJudge>>,
    trust: Option<Arc<CoreTrustBook>>,
    connections: Option<Arc<StoreConnections<Records>>>,
    sets: Option<Arc<busbar_kernel::plane_driver::LiveMemberSets>>,
) -> Services {
    Services {
        judge: Some(judge.map_or_else(PlaneJudge::unavailable, PlaneJudge::new)),
        tickets: Some(tickets),
        trust,
        connections,
        sets,
        ..Services::default()
    }
}

/// RENDEZVOUS of plane instance `instance` (§12.13, D-MEDIA-GENERIC-PATH): built over the generation's media
/// inputs for the routes its mounted `port` declares media sessions on (D_ROUTE_MEDIA); `None` without those
/// inputs or such a route, so its RV_ACCEPT and rendezvous dial answer `Unavailable`.
fn seat_media(
    media: Option<&super::min3_media::MediaBoot>,
    instance: &str,
    port: Arc<dyn busbar_ports::plane::PlanePort>,
) -> Option<super::min3_media::SeatRendezvous> {
    media?.rendezvous(instance, |route| {
        busbar_ports::plane::PlanePort::route_media(&*port, route).is_some()
    })
}

/// Whether a WORK_OPEN target (a path and query) lies on one of the instance's ROUTE_RECOVERY patterns.
fn recovery_matcher(patterns: Vec<Box<str>>) -> Box<dyn Fn(&str) -> bool + Send + Sync> {
    use busbar_contract::route::{path_matches, PATH_PATTERN};
    Box::new(move |target| {
        let path = target.split(['?', '#']).next().unwrap_or_default();
        patterns
            .iter()
            .any(|pattern| path_matches(PATH_PATTERN, pattern, path))
    })
}

/// Each plane instance's own WORK bounds, by instance name: only the instances whose section writes a `work:`
/// block (the rest keep [`WorkBounds::DEFAULT`]).
type WorkBoundsByInstance = Vec<(Arc<str>, WorkBounds)>;

/// Each plane section's `work:` bounds (`max_live`, `retain_s`), read once when its generation is admitted
/// ([`WorkBounds::of_section`]) and held by that generation's own [`StoreWork`]: a reload that is dropped,
/// rejected or refused at commit builds a custody that never serves, so the live bounds stay as they were.
/// `section_key`: where the instance's block is written, named in a refusal.
///
/// # Errors
/// A `work:` block that is no map, names a key that is no work bound, or holds a value that is not a whole
/// number (`max_live` above zero): the generation is refused.
fn work_bounds<'a>(
    sections: &'a std::collections::BTreeMap<&'static str, busbar_contract::yaml::Value>,
    section_key: impl Fn(&'a str) -> &'a str,
) -> Result<WorkBoundsByInstance, String> {
    use busbar_contract::section::RESERVED_WORK_KEY;
    use busbar_contract::yaml::ValueExt as _;
    sections
        .iter()
        .filter(|(_, section)| section.get(RESERVED_WORK_KEY).is_some())
        .map(|(instance, section)| {
            WorkBounds::of_section(section_key(instance), section, WorkBounds::DEFAULT)
                .map(|bounds| (Arc::from(*instance), bounds))
        })
        .collect()
}

impl Shared {
    fn new(
        records: Records,
        push: Arc<StorePushQueue>,
        store: Arc<busbar_kernel::persistence::facade::CoreStore>,
        binder: Arc<WorkBinder>,
        work_bounds: WorkBoundsByInstance,
        ticket_caps: busbar_kernel::auth::native_ticket::TicketCaps,
    ) -> Self {
        // RUN-ONCE-WIRE ruling (e): the node's money sink when its money book is bound, else the
        // refusing sink; decided here once for the generation.
        let runs = super::durability::money_tails::run_usage_sink(&super::plane_node::node().tails);
        Self {
            records,
            push,
            signals: SignalRegistry::new(),
            // This generation's own custody, held to the bounds its sections wrote.
            work: Arc::new(
                StoreWork::new(store, binder, Arc::new(busbar_kernel::store::now_ms))
                    .with_instance_bounds(work_bounds)
                    .with_runs(Arc::clone(&runs)),
            ),
            runs,
            // `auth.tickets`, checked at load: a reload builds a new generation and so a new book.
            issuers: Issuers::with_caps(ticket_caps),
        }
    }
}

/// What a boot through the MIN-3 registry leaves running.
pub(crate) struct Booted {
    pub(crate) registry: Arc<MinRegistry>,
    _bootstrap_registry: Arc<MinRegistry>,
    channel_accounts: Arc<ChannelAccounts>,
    staged_budgets: Mutex<Option<RequestBudgets>>,
    staged_limits: Mutex<Vec<(usize, Arc<busbar_kernel_egress::ports::MemberSlots>)>>,
    pub(crate) framers: super::min3_framers::NativeFramers,
    pub(crate) transport_sources: TransportSources,
    pub(crate) inventories: Arc<super::min3_physical::Inventories>,
    _native_invocations: Vec<busbar_kernel::host_services::NativeInvocationAdmission>,
    _opened: Vec<(
        u32,
        busbar_plugin_loader::instance::BootPhase,
        Option<OpenedPort>,
    )>,
    pub(crate) auth: Arc<super::min3_auth::AuthSet>,
    pub(crate) provisioning: Vec<Arc<super::provisioning_mount::ProvisionMount>>,
    /// Every seat's caller connections: core's `/auth/connect` and `connect_callback` routes (`connect_mount`).
    pub(crate) connects: Arc<super::connect_mount::Seats>,
    pub(crate) config_version: u64,
    pub(crate) seats: Vec<PortSeat>,
    pub(crate) core: Arc<CoreSecrets>,
    pub(crate) resolver: Arc<busbar_kernel::config::secret::SecretResolver>,
    /// Every plane instance's retained breaker, as `/stats` reads the served path (D5008): what the
    /// root registers on the App with these seats.
    pub(crate) breakers: Arc<dyn busbar_kernel::breaker_readout::BreakerReadout>,
    pub(crate) deployment: [u8; 16],
    /// Durable WORK of every seat: what the recovery scheduler scans ([`recover_ports`]).
    work: Arc<StoreWork>,
    /// This generation's run work is attached to the node's money tick ([`attach_run_work`]).
    runs_attached: AtomicBool,
    /// A later generation's trust admissions, not yet in the shared book (TRUST-RELOAD-STAGE): the candidate
    /// hands them to its App ([`busbar_kernel::state::App::stage_trust`]), whose publication commits them. `None`
    /// for the initial boot, which committed its own.
    pub(crate) staged_trust: Option<Arc<StagedTrust>>,
    /// The dispatch journal every seat of this generation walks with: bound to the generation's end post
    /// once its served planes are composed, so a port unit's dials reach its record-to-be.
    pub(crate) journal: Arc<super::plane_seats::SeatJournal>,
    /// The metric sinks this generation's opens staged, published once it serves
    /// ([`Self::publish_metrics`]).
    metrics: Mutex<Option<busbar_kernel::recorder::StagedMetrics>>,
    /// INTERFACE-MOVE row 26: the authorization origins this generation's auth opens stated, compared with the
    /// last installed generation's and audited once it serves ([`Self::publish_authorization_origins`]).
    authorization_origins: busbar_plugin_loader::instance::authorization::StagedOrigins,
}

impl std::fmt::Debug for Booted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Booted")
            .field("seats", &self.seats)
            .finish_non_exhaustive()
    }
}

impl Booted {
    /// Whether this generation's run work (its StoreWork with the node's governance) is attached
    /// to the node's money tick ([`attach_run_work`]).
    #[cfg(test)]
    pub(crate) fn runs_attached(&self) -> bool {
        self.runs_attached.load(Ordering::Acquire)
    }

    /// Commit this generation's capped members once, immediately before request admission switches.
    pub(crate) fn publish_request_budgets(&self) {
        for (limit, slots) in self
            .staged_limits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
        {
            slots.set_limit(limit);
        }
        if let Some(next) = self
            .staged_budgets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            let mut published = self
                .channel_accounts
                .request_budgets
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for members in next.values() {
                for (cap, ledger) in members.values() {
                    ledger.cap_remaining(*cap);
                }
            }
            *published = next;
        }
    }

    /// Publishes the metric sinks this generation's opens staged into the process recorder (once:
    /// the generation now serves). A generation that never serves never publishes, so a refused
    /// candidate leaves the live series as they were (DES-NATIVE-HOOKS-PARITY r3 B-3).
    pub(crate) fn publish_metrics(&self) {
        let staged = self
            .metrics
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(staged) = staged {
            staged.publish(busbar_kernel::recorder::process());
        }
    }

    /// INTERFACE-MOVE row 26, once this generation serves: one audit row per auth instance whose stated
    /// authorization origin differs from the last installed generation's, and that memory moved. A refused
    /// candidate never reaches here, so it writes no row and moves no memory (designer 2B 16:08).
    pub(crate) fn publish_authorization_origins(&self) {
        self.authorization_origins
            .publish(&mut |instance, module, change| {
                busbar_kernel::audit_ring::AUDIT.record_row(
                    busbar_kernel::config_validate::authorization_origin::origin_changed_row(
                        instance,
                        module,
                        change.before.as_deref(),
                        change.after.as_deref(),
                    ),
                );
            });
    }

    /// The boot's one summary line: what ran, never a value.
    fn describe(&self) -> String {
        let held = |secret: &Option<SecureVec>| {
            if secret.is_some() {
                "resolved"
            } else {
                "not configured"
            }
        };
        format!(
            "MIN-3 boot: {} planes served through ports, {} shorthands declared, deployment dep_{}, \
             store attached: true; core secrets: operator token {}, signing key {}",
            self.seats.len(),
            self.registry.sugars().len(),
            hex::encode(self.deployment),
            held(&self.core.operator_token),
            held(&self.core.signing_key),
        )
    }
}

/// How long one recovery scan, and one recovery poll, may take (today's scheduler's per-poll deadline).
const RECOVERY_POLL: Duration = Duration::from_secs(30);

/// The cap each seat's inventory inputs carry: it bounds each validated configuration output, not aggregate
/// process memory.
pub(crate) const RESOURCE_INVENTORY_OUTPUT_BYTES: usize = 1_048_576;

/// One recovery scan or poll, abandoned once it has run [`RECOVERY_POLL`].
async fn within_recovery_poll<T>(step: impl std::future::Future<Output = T>) -> Option<T> {
    tokio::time::timeout(RECOVERY_POLL, step).await.ok()
}

/// The request ids of core-originated recovery polls (non-zero, unique for the process life).
static RECOVERY_REQUESTS: AtomicU64 = AtomicU64::new(1);

/// The recovery scheduler runs (`true`) or stopped (`false`): WORK_OPEN answers `R_UNSUPPORTED` while it does not
/// (core cannot recover, IF §12.24 step 1). A boot that took the old path has no MIN-3 instances.
/// RUN-ONCE-WIRE ruling (a): recovery is ready only where the assembled run sink bills runs; under the refusing
/// sink every WORK_OPEN answers `R_UNSUPPORTED` and nothing is dispatched (never a run whose usage core refuses).
pub(crate) fn set_recovery_ready(booted: &Booted, ready: bool) {
    recovery_ready(&booted.work, ready);
}

/// [`set_recovery_ready`] on one generation's custody: ready only where its assembled run sink bills runs.
pub(crate) fn recovery_ready(work: &StoreWork, ready: bool) {
    work.set_recovery_ready(ready && work.bills_runs());
}

/// THE RUN-ONCE JOIN's work (IX-J): the published generation's durable WORK and the node's
/// governance, attached to the node's money tail book so its money tick expires, rides, ends and
/// settles runs (`TailBook::commit`). Decided once at config PUBLICATION (SW-ATTACH): the boot
/// generation when it is published (`min3_candidate::Workers::start`) and every later publication
/// (`Workers::activate`, the publication callback), so a reload's new StoreWork becomes the
/// published one as it is published, while the draining generation's StoreWork stays on the tick
/// until it is gone (`TailBook::publish_runs`); never on the recovery scheduler's cadence. No
/// governance: nothing.
pub(crate) fn attach_run_work(booted: &Booted, app: &busbar_kernel::state::App) {
    if let Some(gov) = app.governance.as_ref() {
        super::plane_node::node()
            .tails
            .publish_runs(Arc::clone(&booted.work), Arc::clone(gov));
        booted.runs_attached.store(true, Ordering::Release);
    }
}

/// One recovery pass over the MIN-3 plane seats (IF §12.24 step 3), on the scheduler's cadence: per seat with a
/// ROUTE_RECOVERY route, the live rows no recovery session holds (`DurableWork::recoverable`); for each whose binding
/// still restores (`restore_for_app` + `standing_over`, today's standing and expiry rules) one poll as the restored
/// principal (`PortSeat::recover`), the row held for the poll's life. Core never infers settlement: a row stays live
/// until the plane settles it. Answers how many polls were attempted.
pub(crate) async fn recover_ports(booted: &Booted, app: Arc<busbar_kernel::state::App>) -> usize {
    if app.governance.is_none() {
        return 0;
    }
    let mut attempted = 0;
    for seat in &booted.seats {
        if seat.driver.routes().recovery.is_empty() {
            continue;
        }
        let who = seat.who.caller();
        let found = within_recovery_poll(booted.work.recoverable(&who)).await;
        let work = match found {
            Some(Ok(work)) => work,
            Some(Err(error)) => {
                tracing::warn!(instance = %seat.instance, error, "durable work recovery scan failed");
                continue;
            }
            None => continue,
        };
        for work in work {
            let now = busbar_kernel::store::now();
            let Some(key) = work.restore_for_app(&app, now) else {
                continue;
            };
            if busbar_kernel::plane_driver::standing_over(Arc::clone(&app))(&key, now).is_none() {
                continue;
            }
            let request_id = RECOVERY_REQUESTS.fetch_add(1, Ordering::Relaxed);
            match Box::pin(within_recovery_poll(
                seat.recover(&work, &key.id, request_id),
            ))
            .await
            {
                Some(Ok(())) => {}
                Some(Err(refused)) => {
                    tracing::warn!(instance = %seat.instance, ?refused, "a durable work poll was not delivered");
                }
                None => {
                    tracing::warn!(instance = %seat.instance, "a durable work poll ran past its deadline");
                }
            }
            attempted += 1;
            drop(work);
        }
    }
    attempted
}

/// The MIN-3 images the plugins directory's scan holds, each with its signed manifest's `alias` (a plane instance is
/// named by it, [`plane_instances`]). The scan verified each one; admission re-verifies the same bytes. An image that
/// is not MIN-3 (a refusal at admit) stays on the old path, which judges it as before.
pub(crate) fn admit_images(
    plugins: &PluginsCfg,
    scanned: &super::loader::PluginRegistry,
) -> Result<Vec<(Admitted, String)>, String> {
    let mut admitted = admit_linked_images(crate::LINKED.images)?;
    admit_dropped_images(plugins, scanned, &mut admitted)?;
    Ok(admitted)
}

fn admit_linked_images(
    rows: &[super::linked::LinkedImage],
) -> Result<Vec<(Admitted, String)>, String> {
    rows.iter()
        .map(|row| {
            (row.admit)()
                .map(|image| (image, row.alias.to_owned()))
                .map_err(|refusal| refusal.to_string())
        })
        .collect()
}

/// Admit every loadable image of the plugins directory, on Linux, macOS and Windows alike
/// ([`busbar_plugin_loader::admit::LOADS_DROPPED_IN_PLUGINS`]).
fn admit_dropped_images(
    plugins: &PluginsCfg,
    scanned: &super::loader::PluginRegistry,
    admitted: &mut Vec<(Admitted, String)>,
) -> Result<(), String> {
    let policy = super::boot::trust_policy(plugins, busbar_contract::release::RELEASE)
        .map_err(|error| format!("plugins.trust is invalid: {error}"))?;
    // Decision 16: an image of a retired carrier plugin (tcp, stdio) left in the plugins directory is accepted
    // and ignored, with one notice per carrier. It is never admitted, and never a refusal of the boot.
    let mut told = Vec::new();
    for row in scanned.loadable() {
        if let Some(carrier) = super::retired_carriers::retired(&row.manifest.name) {
            if !told.contains(&carrier) {
                told.push(carrier);
                tracing::warn!(
                    plugin = %row.manifest.name,
                    "{}",
                    carrier.notice("an image in the plugins directory")
                );
            }
            continue;
        }
        // Owner rule (drop in or compiled in is the same to core): an image that does not admit refuses the boot
        // exactly as a linked one does (`admit_linked_images`). There is no other path for it to stay on.
        let image =
            busbar_plugin_loader::admit::admit_bytes(&row.lib_bytes, &row.manifest, &policy)
                .map_err(|refusal| format!("plugin `{}`: {refusal}", row.manifest.name))?;
        admitted.push((image, row.manifest.alias.clone()));
    }
    Ok(())
}

/// One configured instance, owned until the plan borrows it. Its bag (`config`) is in custody: wiped when it
/// drops.
#[derive(Clone)]
pub(crate) struct Configured {
    pub(crate) kind: KindCode,
    pub(crate) identity: String,
    pub(crate) name: String,
    pub(crate) config: SecureVec,
    pub(crate) limits: busbar_plugin_sdk::host_side::caller::InstanceLimits,
    /// H-OUTBOUND-AUTHZ §3.10: the instance's parsed `private_reach` (`appbuild::instance_reach`); empty = no lift.
    pub(crate) private_reach: Box<[busbar_ports::binder::ReachOrigin]>,
}

/// Field by field; the bag by its bytes (`SecureVec` has no `PartialEq` of its own).
impl PartialEq for Configured {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.identity == other.identity
            && self.name == other.name
            && self.config.as_slice() == other.config.as_slice()
            && self.limits == other.limits
            && self.private_reach == other.private_reach
    }
}

impl Eq for Configured {}

/// The published generation's capped members, keyed by the catalog's admitted image and instance name.
type RequestBudgets =
    std::collections::BTreeMap<(String, String), super::plane_seats::MemberBudgets>;

type MemberSlotsByIdentity = std::collections::BTreeMap<
    (String, String, String),
    std::sync::Weak<busbar_kernel_egress::ports::MemberSlots>,
>;

/// Process accounts shared by every live generation of the configured identity.
struct ChannelAccounts {
    member_slots: Mutex<MemberSlotsByIdentity>,
    request_budgets: Mutex<RequestBudgets>,
    process: busbar_kernel::channels::budget::ChannelBudget,
    instances: Mutex<
        std::collections::BTreeMap<
            (String, String),
            busbar_kernel::channels::budget::InstanceBudget,
        >,
    >,
    breakers:
        Mutex<std::collections::BTreeMap<(String, String), Arc<super::adapters::RetainedBreaker>>>,
}

impl ChannelAccounts {
    fn new() -> Self {
        Self {
            process: busbar_kernel::channels::budget::ChannelBudget::new(),
            request_budgets: Mutex::default(),
            member_slots: Mutex::default(),
            instances: Mutex::default(),
            breakers: Mutex::default(),
        }
    }

    /// Each configured plane instance's breaker, retained under the same (admitted image identity,
    /// instance name) as its channel account, so learned health survives an apply
    /// (docs/admin-api.md: "surviving lanes keep their learned health ... by identity").
    fn breakers_for_instances(
        &self,
        registry: &MinRegistry,
        configured: &[Configured],
    ) -> Result<std::collections::BTreeMap<String, Arc<super::adapters::RetainedBreaker>>, String>
    {
        let mut retained = self.breakers.lock().unwrap_or_else(PoisonError::into_inner);
        retained.retain(|_, owner| owner.is_shared());
        let mut selected = std::collections::BTreeMap::new();
        for instance in configured.iter().filter(|one| one.kind == KindCode::Plane) {
            let identity = registry
                .identity_of(&instance.identity)
                .ok_or("breaker plane image is not admitted")?;
            let retained_instance = retained
                .entry((identity, instance.name.clone()))
                .or_insert_with(|| Arc::new(super::adapters::RetainedBreaker::new()));
            let breaker = Arc::new(retained_instance.generation_view());
            if selected.insert(instance.name.clone(), breaker).is_some() {
                return Err("breaker repeats configured plane name".into());
            }
        }
        Ok(selected)
    }

    fn for_instances(
        &self,
        registry: &MinRegistry,
        configured: &[Configured],
        limits: &busbar_kernel::config::LimitsResolved,
    ) -> Result<
        std::collections::BTreeMap<String, busbar_kernel::channels::budget::InstanceBudget>,
        String,
    > {
        let mut retained = self
            .instances
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        retained.retain(|_, owner| owner.is_shared());
        let mut selected = std::collections::BTreeMap::new();
        for instance in configured.iter().filter(|one| one.kind == KindCode::Plane) {
            let identity = registry
                .identity_of(&instance.identity)
                .ok_or("channel account plane image is not admitted")?;
            let account = retained
                .entry((identity, instance.name.clone()))
                .or_insert_with(|| self.process.instance())
                .clone();
            account.watch_limits(limits.plane_watch_lines, limits.watch_memory_bytes);
            if selected.insert(instance.name.clone(), account).is_some() {
                return Err("channel account repeats configured plane name".into());
            }
        }
        Ok(selected)
    }
}

/// One admitted MIN-3 plane image: its identity and its signed manifest's `alias` (today's plane name, IF §12.10;
/// empty when the manifest states none).
pub(crate) struct PlaneImage {
    pub(super) identity: String,
    pub(super) alias: String,
}

/// The plane instances the admitted MIN-3 plane images make (W2-SW-PLANE), by LAW 7 (ONE-PATH.md:26-28, DESIGN-REFINE
/// section 16): an admitted plane image whose section the document does not write (after migrate moved any legacy root
/// it adopts) makes no instance, so it is not opened, routed, ticked or logged; it stays admitted. A present section,
/// empty included, opens it: writing the section is serving it, and no `enabled` word exists (IF §12.23 rule 1: "no
/// config word is added"). An instance's name is the image's alias, so it keeps today's plane name (ADMIN-API A-1),
/// else its identity. Its config is the document's section of that instance, the plane's 1.x bag, which its own
/// `migrate` converts (IF §12.10 item 2). The config grammar has no `planes.<name>` block, so a plane runs at the
/// kind's default limits; its `accept` is its own section's `insecure_transport` (TRANSPORT-SECURITY-POLICY §4,
/// AGREED 2026-11-16), which the config read lifted off the section into `accepted` (keyed (instance, instance)), so
/// the bag never carries it. Two images answering one name are refused, whether or not the document writes it. A
/// section's `${VAR}` fills are bound at the document path the config read recorded them under: the section's
/// top-level key as `grammar` records it (a plane's own key), never the instance name, so a filled credential is
/// handed as its handle (F:154).
pub(super) fn plane_instances(
    images: &[PlaneImage],
    sections: &std::collections::BTreeMap<&'static str, busbar_contract::yaml::Value>,
    accepted: &busbar_kernel::config::min3::InsecureTransportMap,
    grammar: &busbar_kernel::config::Grammar,
) -> Result<Vec<Configured>, String> {
    let mut named: Vec<(&str, &str)> = Vec::with_capacity(images.len());
    let mut out: Vec<Configured> = Vec::with_capacity(images.len());
    for image in images {
        let name = instance_name(image);
        if let Some((_, first)) = named.iter().find(|(one, _)| *one == name) {
            return Err(format!(
                "the plane images `{first}` and `{}` both answer to the instance name `{name}`; remove one",
                image.identity
            ));
        }
        named.push((name, image.identity.as_str()));
        let Some(section) = sections.get(name) else {
            continue;
        };
        // The section reaches the plane as written but for core's words
        // (`plane_seats::plane_section`: the section's `hooks:`, `upstream_credentials:`,
        // `usage_observations:`, the reserved member group key and `work:`): the plane owns and
        // validates the rest of its documented block,
        // `canonical_uri` included (the plane settles it onto core's route audiences, [`settled_route_audiences`]).
        // A credential `${VAR}` fill is bound back to its reference (`filled::plane_bound`), so
        // the plane is handed a handle at a position it declared and never the bytes (F:154).
        // The fill is recorded under the section's document key, which is the instance name
        // only when the grammar records no other key for it.
        let config = busbar_kernel::config::filled::plane_bound_bytes(
            &[grammar.section_key_of(name)],
            &super::plane_seats::plane_section(grammar.section_key_of(name), section),
        )
        .map_err(|error| format!("{name}: {error}"))?;
        out.push(Configured {
            kind: KindCode::Plane,
            identity: image.identity.clone(),
            limits: busbar_kernel::appbuild::limits_of(accepted, name, name),
            private_reach: Box::default(),
            name: name.to_owned(),
            config,
        });
    }
    Ok(out)
}

/// A plane image's instance name (IF §12.23 rule 1): its alias, else its identity.
fn instance_name(image: &PlaneImage) -> &str {
    if image.alias.is_empty() {
        &image.identity
    } else {
        &image.alias
    }
}

/// The admitted plane images whose section the document writes: the ones [`plane_instances`] opens (LAW 7). An
/// image the document does not write is not a plane the boot serves, so no judgement over "the configured planes"
/// (`--stdio`'s) counts it.
pub(super) fn written_planes<'a>(
    planes: &'a [PlaneImage],
    sections: &std::collections::BTreeMap<&'static str, busbar_contract::yaml::Value>,
) -> Vec<&'a PlaneImage> {
    planes
        .iter()
        .filter(|image| sections.contains_key(instance_name(image)))
        .collect()
}

/// A top-level key of the document: its text and where it sits (1-based line and column).
struct TopKeys(Vec<(String, (u64, u64))>);

impl<'de> serde::Deserialize<'de> for TopKeys {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Keys;
        impl<'de> serde::de::Visitor<'de> for Keys {
            type Value = TopKeys;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a YAML mapping")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<TopKeys, A::Error> {
                let mut keys = Vec::new();
                while let Some((key, _)) = map
                    .next_entry::<busbar_contract::yaml::Spanned<String>, serde::de::IgnoredAny>()?
                {
                    keys.push((key.value, (key.referenced.line(), key.referenced.column())));
                }
                Ok(TopKeys(keys))
            }
        }
        deserializer.deserialize_map(Keys)
    }
}

/// G:18 (DESIGN-REFINE section 16): a plane refusing its section is reported with 1.5.5's text and the position of
/// the section key itself in `text` (config.yaml): `config.yaml: invalid YAML: <key>: <why> at line L column C`.
/// A document that cannot be read again, or does not write `key` at its top, gives the text with no position.
pub(super) fn section_refusal(text: &str, key: &str, why: &str) -> String {
    let at = busbar_contract::yaml::from_str::<TopKeys>(text)
        .ok()
        .and_then(|keys| keys.0.into_iter().find(|(one, _)| one == key))
        .map(|(_, at)| at);
    match at {
        Some((line, column)) => {
            format!("config.yaml: invalid YAML: {key}: {why} at line {line} column {column}")
        }
        None => format!("config.yaml: invalid YAML: {key}: {why}"),
    }
}

/// The one plane instance `--stdio` binds: the single CONFIGURED plane instance (LAW 7: an admitted
/// image whose section the document does not write makes no instance, [`plane_instances`]) whose
/// image declares a ROUTE_LINE route, read off its describe before any instance opens (WP1-GAP r3
/// §1.3, A-C4). The serve step chooses over the opened instances alike
/// (`off_path::serve_lines::one_line_plane`), so an admitted but unconfigured line plane never
/// passes boot only to be refused at serve. None or several refuse the boot (exit 1), naming the
/// instances.
pub(crate) fn stdio_line_plane(
    images: &busbar_plugin_loader::instance::Images,
    planes: &[PlaneImage],
    sections: &std::collections::BTreeMap<&'static str, busbar_contract::yaml::Value>,
) -> Result<String, String> {
    busbar_plugin_loader::instance::plane_sections::stdio_instance(
        written_planes(planes, sections)
            .into_iter()
            .map(|image| (instance_name(image), images.serves_lines(&image.identity))),
    )
    .map(str::to_owned)
    .map_err(|refusal| refusal.to_string())
}

/// Every configured instance of a kind the MIN-3 path serves, in config order: the secret instances, the store, then
/// the plane instances ([`plane_instances`]). A later switch-over adds its kind here and nowhere else (the walk is
/// generic).
fn configured(cfg: &RootCfg, planes: &[PlaneImage]) -> Result<Vec<Configured>, String> {
    use busbar_kernel::appbuild::{instance_limits, STORE_INSTANCE};
    let seal = busbar_kernel::seal::lend();
    let mut out = configured_secrets(cfg)?;
    // UD-09: no store named is no store: the boot plan has no 2b instance at all.
    let Some(store) = cfg.store.as_ref() else {
        return configured_after_store(cfg, planes, out);
    };
    let config = SecureVec::from(
        store
            .settings
            .encode()
            .map_err(|error| format!("store: {error}"))?
            .into_exposed(&seal),
    );
    out.push(Configured {
        kind: KindCode::Store,
        identity: store.module.clone(),
        name: STORE_INSTANCE.to_owned(),
        config,
        limits: instance_limits(cfg, STORE_INSTANCE, STORE_INSTANCE),
        private_reach: busbar_kernel::appbuild::instance_reach(cfg, STORE_INSTANCE, STORE_INSTANCE),
    });
    configured_after_store(cfg, planes, out)
}

/// The configured and implicit (shorthand) secret instances, in the grammar's order: the first rows of
/// [`configured`], and the instances `--validate` opens ([`validate_outbound_credentials`]).
fn configured_secrets(cfg: &RootCfg) -> Result<Vec<Configured>, String> {
    use busbar_kernel::appbuild::instance_limits;
    let seal = busbar_kernel::seal::lend();
    let mut out = Vec::new();
    let grammar = cfg.grammar().map_err(|error| error.0)?;
    for (name, source) in &grammar.secret_instances {
        let config = match cfg.secrets.get(name) {
            Some(secret) => SecureVec::from(
                secret
                    .settings
                    .encode()
                    .map_err(|error| format!("secrets.{name}: {error}"))?
                    .into_exposed(&seal),
            ),
            None => SecureVec::from(&b"{}"[..]),
        };
        out.push(Configured {
            kind: KindCode::Secret,
            identity: source.identity.clone(),
            name: name.clone(),
            config,
            limits: instance_limits(cfg, "secrets", name),
            private_reach: busbar_kernel::appbuild::instance_reach(cfg, "secrets", name),
        });
    }
    Ok(out)
}

/// The rows of [`configured`] after the Store: planes, hooks, identity providers and exports, appended to `out`.
fn configured_after_store(
    cfg: &RootCfg,
    planes: &[PlaneImage],
    mut out: Vec<Configured>,
) -> Result<Vec<Configured>, String> {
    use busbar_kernel::appbuild::instance_limits;
    let seal = busbar_kernel::seal::lend();
    out.extend(plane_instances(
        planes,
        &cfg.instance_sections(),
        &cfg.min3.insecure_transport,
        cfg.grammar().map_err(|error| error.0)?,
    )?);
    out.extend(hooks::configured(cfg)?);
    let mut providers = cfg.identity_providers.iter().collect::<Vec<_>>();
    providers.sort_by_key(|(name, _)| *name);
    for (name, provider) in providers {
        if !super::min3_auth::opens_instance(provider) {
            continue;
        }
        out.push(Configured {
            kind: KindCode::Auth,
            identity: provider.module.clone(),
            name: name.clone(),
            config: SecureVec::from(
                provider
                    .settings
                    .encode()
                    .map_err(|error| format!("identity-providers.{name}: {error}"))?
                    .into_exposed(&seal),
            ),
            limits: instance_limits(cfg, "identity-providers", name),
            private_reach: busbar_kernel::appbuild::instance_reach(cfg, "identity-providers", name),
        });
    }
    for (name, def) in &cfg.export_defs {
        // An instance no installed plugin answers to that its `uninstalled` acceptance lets the configuration
        // skip was left out of `cfg.export.plugins` where the configuration resolved (`resolve_export_in`): it
        // is not opened and exports nothing.
        if def.uninstalled.is_some()
            && !cfg.export.plugins.iter().any(|opened| opened.name == *name)
        {
            continue;
        }
        out.push(Configured {
            kind: KindCode::Export,
            identity: def.module.clone(),
            name: name.clone(),
            config: SecureVec::from(
                def.settings
                    .encode()
                    .map_err(|error| format!("export.{name}: {error}"))?
                    .into_exposed(&seal),
            ),
            limits: instance_limits(cfg, "export", name),
            private_reach: busbar_kernel::appbuild::instance_reach(cfg, "export", name),
        });
    }
    Ok(out)
}

/// The admitted plane images of `images` (`aliases`: each admitted image's identity with its alias): what
/// [`configured`] makes plane instances of. The walk and [`plugin_breakers`] read the same list.
fn admitted_planes(
    images: &busbar_plugin_loader::instance::Images,
    aliases: &[(String, String)],
) -> Vec<PlaneImage> {
    aliases
        .iter()
        .filter(|(identity, _)| {
            images
                .described(identity)
                .is_some_and(|facts| facts.kind == KindCode::Plane)
        })
        .cloned()
        .map(|(identity, alias)| PlaneImage { identity, alias })
        .collect()
}

/// Every admitted transport image's identity, dropped-in and compiled-in alike: a transport has no config
/// section, so each is one instance named by its identity ([`transports::configured`]). The walk and
/// [`plugin_breakers`] read the same list.
fn admitted_transports(images: &busbar_plugin_loader::instance::Images) -> Vec<String> {
    images
        .identities()
        .filter(|identity| {
            images
                .described(identity)
                .is_some_and(|facts| facts.kind == KindCode::Transport)
        })
        .map(str::to_owned)
        .collect()
}

/// PLUGIN-FAULT-POLICY N3 point 3 (charter rule 8: dropped-in and compiled-in are the same to core): THE judge
/// of every `plugins.breakers.<instance>` block of `cfg`, over the ONE enumerator of the plugin instances the walk
/// opens: [`configured`] (secrets, the store, the written plane sections of `planes`, hooks, the identity
/// providers that open an instance, exports) and one transport per admitted transport image (`transports`, by
/// identity). A block naming none of them is refused under BUSBAR-3110, as is a name under two kinds or a block
/// out of range; the rest resolve, merged over their kind's default. Boot and every apply build their breaker
/// cells from this ([`install_plugin_breakers`]); the root's rules run it for every configuration they judge
/// ([`plugin_breaker_refusals`]: boot, apply, admin validate and `--validate`). No block written: nothing to judge.
pub(crate) fn plugin_breakers(
    cfg: &RootCfg,
    planes: &[PlaneImage],
    transports: &[String],
) -> Result<busbar_kernel::config::PluginBreakers, Vec<String>> {
    let written = cfg.plugin_breakers.as_written();
    if written.is_empty() {
        return Ok(cfg.plugin_breakers.clone());
    }
    let mut instances: Vec<(KindCode, String)> = configured(cfg, planes)
        .map_err(|refused| vec![refused])?
        .into_iter()
        .map(|one| (one.kind, one.name))
        .collect();
    instances.extend(
        transports
            .iter()
            .map(|identity| (KindCode::Transport, identity.clone())),
    );
    let mut errors = Vec::new();
    let judged = busbar_kernel::config::judge_plugin_breakers(
        written,
        instances.iter().map(|(kind, name)| {
            (
                name.as_str(),
                busbar_plugin_loader::boot::abi_kind_of(*kind),
            )
        }),
        &mut errors,
    );
    if errors.is_empty() {
        Ok(judged)
    } else {
        Err(errors)
    }
}

/// [`plugin_breakers`] over the images `cfg` was read under (its prepared read's admitted images), refusals
/// only: what the root's rules judge every configuration by ([`super::door_steps::offline_root_rules`]). A read
/// that retains no admitted images places no plane image and no transport.
pub(crate) fn plugin_breaker_refusals(cfg: &RootCfg) -> Result<(), Vec<String>> {
    if cfg.plugin_breakers.as_written().is_empty() {
        return Ok(());
    }
    let (planes, transports) = cfg
        .grammar
        .prepared()
        .and_then(|read| read.context::<super::boot::images::FileImages>())
        .map_or_else(Default::default, |files| {
            (
                admitted_planes(&files.images, &files.aliases),
                admitted_transports(&files.images),
            )
        });
    plugin_breakers(cfg, &planes, &transports).map(drop)
}

/// The breaker source of `breakers` (judged by [`plugin_breakers`]): `(kind, configured name)` to the cell
/// configuration its block resolved to over its kind's default.
fn breaker_cfgs_of(
    breakers: busbar_kernel::config::PluginBreakers,
) -> busbar_plugin_loader::instance::BreakerCfgs {
    Arc::new(move |kind, name: &str| {
        breakers.cell_cfg(busbar_plugin_loader::boot::abi_kind_of(kind), name)
    })
}

/// Install `cfgs` as the process's breaker source: where every instance leased from here on through a registry
/// that carries none of its own takes its cell configuration. Boot installs its own at once; an apply's comes
/// into force only when that apply is published ([`ServingReady::breaker_cfgs`]), never from a refused one.
pub(crate) fn install_plugin_breakers(
    process: &busbar_plugin_loader::process::ProcessResources,
    cfgs: busbar_plugin_loader::instance::BreakerCfgs,
) {
    process.slots().set_breaker_cfgs(cfgs);
}

/// The boot's configured upstreams (IF §12.1): one table, shared by every plane seat's egress walk and carrier,
/// typed over the config's `upstreams:` section and each entry's parsed binding (`cfg.min3`, W1-K7). The load
/// already typed the same section once (`config::resolve`), so a refusal here means the config changed shape
/// between load and boot; a binding naming an upstream with no entry still refuses the boot. A registration naming a
/// `providers:` entry (`provider: <name>`) takes its connection from `library` ([`RegistrationLibrary`]).
pub(crate) fn declared_planes(
    registry: &MinRegistry,
    instances: &mut [Configured],
    library: &RegistrationLibrary,
) -> Result<std::collections::BTreeMap<String, busbar_kernel::upstreams::Declared>, String> {
    let mut declarations = std::collections::BTreeMap::new();
    for instance in instances
        .iter_mut()
        .filter(|one| matches!(one.kind, KindCode::Plane))
    {
        let described = registry
            .described(&instance.identity)
            .ok_or_else(|| format!("{}: the plane image has not been admitted", instance.name))?;
        let pointers: Vec<_> = described.registration_paths().collect();
        let authored = busbar_contract::secure::SecureJson::parse(&instance.config)
            .map_err(|e| format!("{}: its authored config is invalid: {e}", instance.name))?;
        let declared = library
            .declared(
                &instance.name,
                &section_key(&described, &instance.name),
                &authored,
                &pointers,
            )
            .map_err(|errors| errors.join("; "))?;
        instance.config = declared.visible_bag.to_secure_vec().map_err(|e| {
            format!(
                "{}: its visible config cannot be encoded: {e}",
                instance.name
            )
        })?;
        declarations.insert(instance.name.clone(), declared);
    }
    Ok(declarations)
}

/// The route auth facts core writes at each plane instance's D_ROUTE_AUTH_PATH (1.6 growth), by
/// instance name, for every plane instance whose image declares that position
/// ([`busbar_kernel::auth::route_auth_facts`]): read from the configuration and the admitted
/// describes before any instance opens. The auth instances a route's chain may be chosen from are the
/// listener's ([`super::min3_listener_plan::route_readers`]): never one configured for the admin chain
/// alone. Field names, scheme words and the images' own challenge texts only: no setting, secret or
/// credential reaches a plane through it.
///
/// # Errors
/// A declaring plane or a configured auth instance whose admitted describe cannot be read, the `keys`
/// carriers refused, or a chain member core holds no facts for.
pub(crate) fn route_auth(
    cfg: &RootCfg,
    registry: &MinRegistry,
    instances: &[Configured],
) -> Result<std::collections::BTreeMap<String, busbar_contract::json::Value>, String> {
    use busbar_kernel::auth::route_auth_facts::{
        keys_member, route_auth_facts, MemberFacts, PlaneRoute,
    };
    use busbar_kernel::auth::route_chain::ConfiguredAuth;
    let mut out = std::collections::BTreeMap::new();
    let mut planes = Vec::new();
    for one in instances.iter().filter(|one| one.kind == KindCode::Plane) {
        // An image no admitted entry answers to is refused by its own open.
        let Some(described) = registry.described(&one.identity) else {
            continue;
        };
        if described
            .paths(busbar_plugin_sdk::plane::tag::D_ROUTE_AUTH_PATH)
            .next()
            .is_none()
        {
            continue;
        }
        let plane = described
            .plane_describe()
            .ok_or_else(|| format!("{}: the admitted plane describe does not decode", one.name))?;
        planes.push((one, plane));
    }
    if planes.is_empty() {
        return Ok(out);
    }
    let auth = cfg.auth.as_ref();
    let data_chain: Vec<&str> = auth
        .into_iter()
        .flat_map(|auth| &auth.chain)
        .map(|entry| entry.name.as_str())
        .collect();
    let admin_chain: Vec<&str> = auth
        .into_iter()
        .flat_map(|auth| &auth.admin_auth)
        .map(|entry| entry.name.as_str())
        .collect();
    let explicit = &cfg.min3.route_auth_instances;
    let mut stated = Vec::new();
    for one in instances.iter().filter(|one| one.kind == KindCode::Auth) {
        let facts = registry
            .described(&one.identity)
            .and_then(|described| described.auth_stated())
            .ok_or_else(|| format!("{}: the admitted auth describe does not decode", one.name))?;
        stated.push((one.name.as_str(), facts));
    }
    let listed = |name: &str, list: &[&str]| list.contains(&name);
    let configured: Vec<ConfiguredAuth<'_>> = stated
        .iter()
        .filter(|(name, _)| {
            let name: &str = name;
            !listed(name, &admin_chain)
                || listed(name, &data_chain)
                || explicit
                    .values()
                    .any(|bound| bound.iter().any(|entry| &**entry == name))
        })
        .map(|(name, _)| ConfiguredAuth { name })
        .collect();
    let mut members: Vec<MemberFacts<'_>> = stated
        .iter()
        .map(|(name, facts)| MemberFacts {
            name,
            carriers: facts.carriers.to_vec(),
            challenge: facts.challenge.as_deref(),
        })
        .collect();
    let key_carriers = auth
        .map(|auth| auth.key_carriers())
        .transpose()?
        .unwrap_or_default();
    for entry in auth
        .into_iter()
        .flat_map(|auth| &auth.chain)
        .filter(|entry| entry.module == busbar_kernel::config::KEYS_MODULE)
    {
        members.push(keys_member(&entry.name, &key_carriers));
    }
    for (one, plane) in &planes {
        let routes: Vec<PlaneRoute> = plane
            .routes
            .iter()
            .map(|route| PlaneRoute {
                id: route.route,
                admin: route.flags & busbar_plugin_sdk::plane::ROUTE_ADMIN != 0,
                signed: plane.route_callers.iter().any(|(id, class)| {
                    *id == route.route && *class == busbar_plugin_sdk::plane::CALLER_SIGNED
                }),
            })
            .collect();
        let facts = route_auth_facts(
            &one.name,
            &routes,
            explicit,
            &configured,
            &data_chain,
            &members,
        )?;
        out.insert(one.name.clone(), facts);
    }
    Ok(out)
}

/// The `providers:` connection library a plane registration resolves against (ARCH-PLAN D2a): every entry the
/// operator's document states, laid over its catalog definition as the load resolved it, and every admitted plane
/// with the config block it is written in and the upstream protocol words it declares. A registration writing
/// `provider: <name>` takes its connection from the entry; the entry belongs to the plane declaring its
/// `protocol`, so a reference to a name the operator's document does not state, or to an entry another plane (or
/// no plane) speaks, is refused as the library refuses it (`config::providers::resolve_connection`).
pub(crate) struct RegistrationLibrary {
    /// The operator's entries, each already laid over its catalog definition, in the library's one grammar.
    deployed: busbar_contract::json::Map,
    /// Every admitted plane instance: (its config block, its declared upstream protocol words).
    planes: Vec<(String, Vec<String>)>,
    /// Inline defaults declared by registration planes, indexed by section key.
    registration_defaults: std::collections::BTreeMap<String, String>,
    /// The grammar of the read the registrations belong to: each one's `auth:` secret reference is read under it,
    /// so a shorthand an admitted secret module declares reads there as it reads in the rest of the document.
    sugars: Sugars,
}

impl RegistrationLibrary {
    /// The library over the load's resolved providers and the admitted plane `instances` of `registry`, its
    /// registrations read under `sugars` (the load's grammar).
    pub(crate) fn of(
        registry: &MinRegistry,
        instances: &[Configured],
        providers: &busbar_kernel::config::ResolvedProviders,
        sugars: Sugars,
    ) -> Result<Self, String> {
        let mut registration_defaults = std::collections::BTreeMap::new();
        let planes = instances
            .iter()
            .filter(|one| matches!(one.kind, KindCode::Plane))
            .map(|instance| {
                let described = registry.described(&instance.identity).ok_or_else(|| {
                    format!("{}: the plane image has not been admitted", instance.name)
                })?;
                let block = section_key(&described, &instance.name);
                if let Some(word) = described
                    .paths(busbar_plugin_sdk::plane::tag::D_REGISTRATION_DEFAULT_PROTOCOL)
                    .next()
                {
                    registration_defaults.insert(block.clone(), word.to_owned());
                }
                Ok((
                    instance.identity.as_str(),
                    (block, plane_protocols(&described)),
                ))
            })
            .collect::<Result<Vec<_>, String>>()?;
        refuse_shared_protocol_words(&planes)?;
        let planes = planes.into_iter().map(|(_, plane)| plane).collect();
        Self::new(providers, planes).map(|library| Self {
            sugars,
            registration_defaults,
            ..library
        })
    }

    /// The library over `providers` (the operator's entries merged with the catalog's) and `planes` (each admitted
    /// plane's block and protocol words). The entry is written in the library's grammar: `url` (the resolved
    /// `base_url`), the credential reference only when the operator wrote one (`api_key: none` states none), the
    /// auth style word, and every other key the entry carries, opaque, for the owning plane to judge.
    /// Its registrations are read under no shorthand grammar (canonical references only); [`Self::of`] carries the
    /// load's.
    pub(crate) fn new(
        providers: &busbar_kernel::config::ResolvedProviders,
        planes: Vec<(String, Vec<String>)>,
    ) -> Result<Self, String> {
        use busbar_contract::json::{to_value, Map, Value};
        let seal = busbar_kernel::seal::acquire();
        let mut names: Vec<&String> = providers.keys().collect();
        names.sort();
        let mut deployed = Map::new();
        for name in names {
            let provider = &providers[name];
            let encode = |key: &str, value: Result<Value, busbar_contract::json::Error>| {
                value.map_err(|_| format!("providers.{name}.{key}: cannot be read as a connection"))
            };
            let mut entry = Map::new();
            for (key, value) in &provider.table {
                if !value.is_null() {
                    entry.insert(key, encode(key, to_value(value))?);
                }
            }
            if !provider.base_url.is_empty() {
                entry.insert(&"url", Value::from(provider.base_url.as_str()));
            }
            if !matches!(provider.api_key, SecretRef::None) {
                entry.insert(
                    &"api_key",
                    encode("api_key", to_value(&provider.api_key.authoring(&seal)))?,
                );
            }
            if let Some(auth) = &provider.auth {
                entry.insert(&"auth", Value::from(auth.as_str()));
            }
            if let Some(health) = &provider.health {
                entry.insert(&"health", encode("health", to_value(health))?);
            }
            // The entry's TLS identity (`tls.pin_spki`, `tls.trust`, `tls.client_identity`) is core's and
            // the load keeps it out of the plane table: carry it, so a registration naming the entry dials
            // under it and its `trust:` approvals have the root it states.
            if let Some(tls) = &provider.tls {
                entry.insert(&"tls", encode("tls", to_value(tls))?);
            }
            for (key, value) in [
                ("path", &provider.path),
                ("path_base", &provider.path_base),
                ("token_url", &provider.token_url),
                ("scope", &provider.scope),
                ("subject", &provider.subject),
            ] {
                if let Some(value) = value {
                    entry.insert(&key, Value::from(value.as_str()));
                }
            }
            if !provider.allow_metadata_hosts.is_empty() {
                entry.insert(
                    &"allow_metadata_hosts",
                    encode(
                        "allow_metadata_hosts",
                        to_value(&provider.allow_metadata_hosts),
                    )?,
                );
            }
            deployed.insert(name, Value::from(entry));
        }
        Ok(Self {
            deployed,
            planes,
            registration_defaults: Default::default(),
            sugars: Sugars::default(),
        })
    }

    /// Plane instance `instance`'s registrations at `pointers` in its `authored` block (written under `block`),
    /// each `provider: <name>` resolved against this library with the plane of `block` as the referrer. A plane
    /// declaring no protocol word owns no library entry (an entry belongs to the plane declaring its protocol), so
    /// its registrations are read as before the library: inline connections only, and every `provider:`
    /// reference refused as naming nothing configured.
    pub(crate) fn declared(
        &self,
        instance: &str,
        block: &str,
        authored: &busbar_contract::secure::SecureJson,
        pointers: &[&str],
    ) -> Result<busbar_kernel::upstreams::Declared, Vec<String>> {
        use busbar_kernel::config::providers::{Library, LibraryPlane, Referrer};
        let words: Vec<Vec<&str>> = self
            .planes
            .iter()
            .map(|(_, protocols)| protocols.iter().map(String::as_str).collect())
            .collect();
        let admitted: Vec<LibraryPlane<'_>> = self
            .planes
            .iter()
            .zip(&words)
            .map(|((plane_block, _), protocols)| LibraryPlane {
                block: plane_block.as_str(),
                protocols: protocols.as_slice(),
                schema: None,
            })
            .collect();
        let anchor = &busbar_kernel::plugin_config::upstream_anchor;
        let shipped = busbar_contract::json::Map::new();
        let Some(plane) = admitted
            .iter()
            .find(|one| one.block == block && !one.protocols.is_empty())
            .copied()
        else {
            return busbar_kernel::upstreams::declared_with_library(
                instance,
                authored,
                pointers,
                &Library {
                    shipped: &shipped,
                    deployed: &shipped,
                },
                None,
                &self.sugars,
                anchor,
            );
        };
        busbar_kernel::upstreams::declared_with_library(
            instance,
            authored,
            pointers,
            &Library {
                shipped: &shipped,
                deployed: &self.deployed,
            },
            Some(&Referrer {
                plane,
                admitted: &admitted,
                registration_default: self.registration_defaults.get(block).map(String::as_str),
            }),
            &self.sugars,
            anchor,
        )
    }
}

/// BUSBAR-3412 at admission: no protocol word (D_PROVIDER_PROTOCOL) is declared by two admitted plane images. `planes` pairs
/// each configured plane instance's image identity with its (block, words); an image run as several instances
/// declares its words once, so only distinct images can share one. Refused here, where the admitted planes are
/// joined into the library, so boot, `--validate` and a configuration reload all judge it, and refused even when
/// no entry or registration names the word (a hook word is refused only on use).
fn refuse_shared_protocol_words(planes: &[(&str, (String, Vec<String>))]) -> Result<(), String> {
    let mut seen = std::collections::BTreeSet::new();
    let once: Vec<&(String, Vec<String>)> = planes
        .iter()
        .filter(|(identity, _)| seen.insert(*identity))
        .map(|(_, plane)| plane)
        .collect();
    let words: Vec<Vec<&str>> = once
        .iter()
        .map(|(_, protocols)| protocols.iter().map(String::as_str).collect())
        .collect();
    let admitted: Vec<busbar_kernel::config::providers::LibraryPlane<'_>> = once
        .iter()
        .zip(&words)
        .map(
            |((block, _), protocols)| busbar_kernel::config::providers::LibraryPlane {
                block: block.as_str(),
                protocols: protocols.as_slice(),
                schema: None,
            },
        )
        .collect();
    busbar_kernel::config::providers::refuse_shared_protocol_words(&admitted).map_err(|refused| {
        format!(
            "{}: {refused}",
            busbar_kernel::diagnostics::CONFIG_PROTOCOL_WORD_SHARED.banner()
        )
    })
}

/// The upstream protocol words plane image `described` declares (D_PROVIDER_PROTOCOL), in describe order.
fn plane_protocols(described: &busbar_plugin_loader::instance::Described) -> Vec<String> {
    described
        .paths(busbar_plugin_sdk::plane::tag::D_PROVIDER_PROTOCOL)
        .map(str::to_owned)
        .collect()
}

/// The instances a registration pass returns, and each implicit instance's admitted style by name.
type RegistrationBindings = (
    Vec<Configured>,
    std::collections::BTreeMap<Box<str>, super::min3_outbound_auth::AdmittedStyle>,
);

/// Every plane instance's registration `auth:` bindings resolved against the admitted auth images
/// (IF §12.18 upstream bindings, `upstreams::Declared::resolve_bindings`): each registration's
/// definition takes its binding (the auth instance, the caller/scoped/per-request flags its style
/// declares), and each core-vocabulary form (`bearer`, `api_key`, `token_exchange`, `connection`) is
/// answered with the implicit auth instance it needs, configured as the provider bindings' are: its
/// credential is the form's secret REFERENCE, which the auth instance resolves through custody when
/// it opens. No credential value is read here, and none reaches a plane. Also answered: each implicit
/// instance's admitted style flags, keyed by its name. `operator_names` = the authored auth
/// instances among `instances` (the ones a registration may name).
///
/// # Errors
/// A registration whose binding names no configured instance, an instance whose module declares no
/// such style, a form no admitted auth image declares the style of, or a refused credential mode:
/// the boot is refused (an `auth:` is never dropped and its upstream dialled bare).
pub(crate) fn registration_bindings(
    registry: &MinRegistry,
    instances: &[Configured],
    operator_names: &std::collections::BTreeSet<String>,
    declared: &mut std::collections::BTreeMap<String, busbar_kernel::upstreams::Declared>,
) -> Result<RegistrationBindings, String> {
    struct Operator<'c> {
        name: &'c str,
        module: &'c str,
        config: busbar_contract::secure::SecureJson,
    }
    let operators = instances
        .iter()
        .filter(|one| one.kind == KindCode::Auth && operator_names.contains(&one.name))
        .map(|one| {
            // The bag stays in custody: the style word and the settings' key names are read from it in place.
            let config = busbar_contract::secure::SecureJson::parse(&one.config)
                .map_err(|_| format!("auth.{}: its settings are not valid JSON", one.name))?;
            Ok(Operator {
                name: &one.name,
                module: &one.identity,
                config,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let views: Vec<_> = operators
        .iter()
        .map(|one| {
            let config = one.config.view();
            busbar_kernel::auth_bindings::OperatorAuth {
                name: one.name,
                module: one.module,
                style: config
                    .get("style")
                    .and_then(|style| style.as_text())
                    .map(busbar_contract::secure::SecretText::expose),
                settings_keys: config
                    .get("settings")
                    .map(|settings| settings.members().map(|(key, _)| key.expose()).collect())
                    .unwrap_or_default(),
            }
        })
        .collect();
    let styles = registry.outbound_styles();
    let flags = |module: &str, style: &str| registry.style_flags(module, style);
    let seal = busbar_kernel::seal::acquire();
    let mut opened = Vec::new();
    let mut admitted = std::collections::BTreeMap::new();
    for (plane, split) in declared.iter_mut() {
        let implicit = split
            .resolve_bindings(&styles, &views, &flags)
            .map_err(|errors| format!("plane `{plane}`: {}", errors.join("; ")))?;
        for one in implicit {
            let credential = one
                .credential
                .as_ref()
                .map(|reference| serde_json::to_string(&reference.authoring(&seal)))
                .transpose()
                .map_err(|_| {
                    format!(
                        "plane `{plane}`: the credential reference of registration `{}` cannot be encoded",
                        one.upstream
                    )
                })?;
            admitted.insert(
                one.spec.name.clone(),
                super::min3_outbound_auth::AdmittedStyle {
                    flags: registry.style_flags(&one.spec.module, &one.spec.style),
                },
            );
            opened.push(Configured {
                kind: KindCode::Auth,
                identity: one.spec.module.to_string(),
                name: one.spec.name.to_string(),
                config: SecureVec::from(one.spec.config_json(credential.as_deref()).into_bytes()),
                // H-OUTBOUND-AUTHZ §3.10: the implicit instance's own keys, taken off its `connection` form by core.
                limits: busbar_plugin_sdk::host_side::caller::InstanceLimits {
                    accept: one
                        .implicit
                        .insecure_transport
                        .as_ref()
                        .map(|accepted| accepted.accept)
                        .unwrap_or_default(),
                    ..Default::default()
                },
                private_reach: one.implicit.private_reach.clone(),
            });
        }
    }
    Ok((opened, admitted))
}

/// Each plane instance's declared group and registration paths (D_GROUP_PATH, D_UPSTREAM_PATH), read
/// off its admitted image's description: where the one group reader finds the instance's member
/// groups ([`super::plane_seats::section_groups`]).
///
/// # Errors
/// A plane instance whose image has no admitted description.
pub(crate) fn declared_paths(
    registry: &MinRegistry,
    instances: &[Configured],
) -> Result<std::collections::BTreeMap<String, super::plane_seats::DeclaredPaths>, String> {
    use busbar_plugin_sdk::plane::tag::{D_GROUP_PATH, D_UPSTREAM_PATH};
    instances
        .iter()
        .filter(|one| matches!(one.kind, KindCode::Plane))
        .map(|instance| {
            let described = registry.described(&instance.identity).ok_or_else(|| {
                format!("{}: the plane image has not been admitted", instance.name)
            })?;
            let paths = super::plane_seats::DeclaredPaths {
                groups: described.paths(D_GROUP_PATH).map(str::to_owned).collect(),
                upstreams: described
                    .paths(D_UPSTREAM_PATH)
                    .map(str::to_owned)
                    .collect(),
                // A plane that states member paths has its members and groups resolved by the
                // provider catalog (ROOT-TERM-CUT G4): no section walk reads them twice.
                catalog: described.member_paths().next().is_some(),
                // What the one member-set reader reads a section set's members by: the plane's
                // capacities, its member schema and its settings schema.
                want_keys: described
                    .plane_describe()
                    .map(|describe| {
                        describe
                            .want_keys
                            .iter()
                            .map(|key| key.to_string())
                            .collect()
                    })
                    .unwrap_or_default(),
                member_schema: described
                    .paths(busbar_plugin_sdk::plane::tag::D_PROVIDER_SCHEMA)
                    .next()
                    .map(str::to_owned),
                settings_schema: described.schema.as_deref().map(str::to_owned),
            };
            Ok((instance.name.clone(), paths))
        })
        .collect()
}

/// The registry over the production Need handlers, every image added, the binder told the shorthands and the
/// schemas, custody attached to the binder and the registry's scrub sets, and the kernel's sides installed.
/// `store` carries what the deployment step fills.
struct Built {
    registry: Arc<MinRegistry>,
    sugars: Sugars,
    secrets: Arc<BootSecrets>,
    binder: Arc<dyn ConfigBinder>,
    network: NetworkOwner,
}

/// The stage's one retained native network owner (#298 option B, SECURITY-297-298-r3): the file-era
/// owner for S5/S6 bootstrap Needs, a separate owner for the effective configuration's serving Needs.
/// Every Need of a stage shares its frozen guard, resolver, trust and proxy choice.
enum NetworkOwner {
    Bootstrap(BootstrapConnector),
    Serving(ServingConnector),
}

impl NetworkOwner {
    fn io(&self) -> ConnectorIo {
        match self {
            Self::Bootstrap(owner) => owner.io(),
            Self::Serving(owner) => owner.io(),
        }
    }

    fn judge(&self) -> Judge<SharedResolver> {
        match self {
            Self::Bootstrap(owner) => owner.judge(),
            Self::Serving(owner) => owner.judge(),
        }
    }
}

/// The complete network inputs of one stage, read before any native instance opens: `guard` frozen,
/// the system resolver, `outbound.tls` validated into its trust store, the process proxy choice and
/// `outbound.proxy_resolution`.
fn network_inputs(cfg: &RootCfg, guard: &Guard) -> Result<NetworkInputs, String> {
    Ok(NetworkInputs {
        runtime: tokio::runtime::Handle::try_current()
            .map_err(|_| "native networking is built on the boot runtime".to_owned())?,
        guard: guard.freeze(),
        resolver: Arc::new(busbar_core_connector::guard::SystemResolver),
        trust: super::connector::trust_store_of(&cfg.outbound_tls)
            .map_err(|errors| errors.join("\n"))?,
        proxy: busbar_core_connector::proxy::from_env()?,
        resolution: cfg.proxy_resolution,
        observations: Arc::default(),
    })
}

impl Built {
    fn bootstrap_needs_for(&self, prefix: Arc<BootSecrets>) -> Arc<BootstrapNeeds> {
        Arc::new(HostNeeds::new(
            self.network.io(),
            self.network.judge(),
            BootCustody(prefix),
            BootstrapRecords,
            BootstrapDirectory,
            Arc::clone(&self.binder),
            NeedLimits::default(),
        ))
    }

    fn needs_for(
        &self,
        prefix: Arc<BootSecrets>,
        records: Records,
        directory: Directory,
    ) -> Arc<Needs> {
        Arc::new(HostNeeds::new(
            self.network.io(),
            self.network.judge(),
            BootCustody(prefix),
            records,
            directory,
            Arc::clone(&self.binder),
            NeedLimits::default(),
        ))
    }
}

fn build(
    process: &busbar_plugin_loader::process::ProcessResources,
    guard: Guard,
    cfg: &RootCfg,
    images: busbar_plugin_loader::instance::Images,
    ledger: Option<busbar_ports::ledger::LedgerTx>,
) -> Result<Built, String> {
    super::native_secrets::NATIVE.publish_instances(cfg.grammar().map_err(|error| error.0)?);
    let sugars = cfg.grammar().map_err(|error| error.0)?.sugars.clone();
    let binder = super::min3_candidate_secrets::new_binder(cfg.grammar().map_err(|error| error.0)?);
    // The process's one secret kind, built over the binder and kept for the life of the process.
    let secrets = BootSecrets::empty(Arc::clone(&binder), Arc::clone(process.slots()));
    // R1-CHECK-ENDPOINTS point 7: a refused private-reach check (BUSBAR-3164) writes one rejected audit row per
    // instance per window. Installed once per process, before any check runs.
    busbar_plugin_loader::instance::operator_hosts::set_reach_audit(|instance, module| {
        busbar_kernel::audit_ring::AUDIT.record_row(
            busbar_kernel::config_validate::private_reach::private_reach_refused_row(
                instance, module,
            ),
        );
    });
    let registry = Registry::new(images, Arc::clone(&binder), Arc::clone(process.ids()))
        .with_plane_max_out(cfg.limits.request_body_max_bytes);
    // SDK rc.2: every ledger door this registry makes sends its rows down core's ledger channel.
    let registry = match ledger {
        Some(ledger) => registry.with_ledger(ledger),
        None => registry,
    };
    // Both boot and --validate build this registry before opening any instance. A named
    // store must resolve here, before unrelated semantic errors can hide its refusal.
    // A blank module names no image: it is not resolved here, so the config validator's collecting
    // pass refuses it ("store.module must be non-empty", BUSBAR-3120) beside every other fault.
    if let Some(store) = cfg
        .store
        .as_ref()
        .filter(|store| !store.module.trim().is_empty())
    {
        let identity = registry.identity_of(&store.module).ok_or_else(|| {
            busbar_contract::upgrade::unknown_module(format!(
                "store.module: '{}' has no admitted MIN-3 image; install a signed store plugin \
                 and select its name with store.module",
                store.module
            ))
        })?;
        if !registry
            .described(&identity)
            .is_some_and(|described| described.kind == KindCode::Store)
        {
            return Err(format!(
                "store.module: '{}' names an admitted image that is not kind store; select a store plugin",
                store.module
            ));
        }
    }
    // The process's one plugin metrics recorder: every instance opened from here on records its declared
    // METRIC observations into it, and `/metrics/hooks` serves its hooks scope (#456). Made once, here at the
    // latest, auditing into core's audit log.
    busbar_kernel::recorder::process();

    let network = NetworkOwner::Bootstrap(BootstrapConnector::new(network_inputs(cfg, &guard)?));
    let registry = Arc::new(registry);
    Ok(Built {
        registry,
        sugars,
        secrets,
        binder,
        network,
    })
}

/// S5/S6-only authority. No serving service or worker exists in this step owner.
struct BootstrapSteps<'r> {
    registry: &'r MinRegistry,
    instances: &'r [(KindCode, InstanceSpec<'r>)],
    deployment: &'r DeploymentRead,
    store_seal: busbar_plugin_loader::instance::StoreSeal,
    secrets: Mutex<Arc<BootSecrets>>,
    built: &'r Built,
    at_rest: Option<SecretRef>,
    /// The process-scoped deployment id of a config that names no store (UD-09), kept through
    /// core's own process table before the walk; `None` when a store is named.
    storeless: Option<[u8; 16]>,
}

impl BootstrapSteps<'_> {
    fn prefix(&self) -> Arc<BootSecrets> {
        Arc::clone(&self.secrets.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl BootSteps for BootstrapSteps<'_> {
    type Opened = Option<OpenedPort>;

    fn open(&self, index: u32) -> BoxFut<'_, Result<Self::Opened, OpenError>> {
        let Some((kind, spec)) = self.instances.get(index as usize) else {
            return Box::pin(async {
                Err(OpenError::Unknown("unconfigured bootstrap step".into()))
            });
        };
        match kind {
            KindCode::Secret => Box::pin(async move {
                let prefix = self.prefix();
                let needs = self.built.bootstrap_needs_for(Arc::clone(&prefix));
                let prepared = self.registry.reserve(spec)?;
                let id = prepared.id();
                let port = self
                    .registry
                    .open_secret_reserved(prepared, &needs, &prefix.refs())
                    .await?;
                let port = super::secret_custody::lifted::for_source(
                    port,
                    spec.identity,
                    &self.built.sugars,
                );
                let next = prefix
                    .with_opened(
                        spec.name,
                        busbar_kernel::custody::SecretSource {
                            instance: id,
                            port: Arc::clone(&port),
                        },
                    )
                    .map_err(|_| OpenError::Unknown("secret prefix extension refused".into()))?;
                *self.secrets.lock().unwrap_or_else(PoisonError::into_inner) = next;
                Ok(Some(OpenedPort::Secret(port)))
            }),
            KindCode::Store => Box::pin(async move {
                // The secret prefix resolves the key once; only its nonsecret verdict enters this open.
                let secrets = self.prefix();
                let verdict = publish_at_rest(self.at_rest.as_ref(), |what, reference| {
                    let secrets = Arc::clone(&secrets);
                    async move {
                        secrets
                            .resolve_ref(
                                busbar_kernel::store::monotonic_ns(),
                                CORE_SECRET_DEADLINE,
                                &reference,
                            )
                            .await
                            .map_err(|denied| format!("{what} could not be resolved ({denied:?})"))
                    }
                })
                .await;
                let admission = Arc::new(
                    busbar_plugin_sdk::host_side::entry::StoreMigrationAdmission::new(matches!(
                        &verdict,
                        Ok(true)
                    )),
                );
                let spec = InstanceSpec {
                    purpose: spec.purpose,
                    store_migration: Some(Arc::clone(&admission)),
                    identity: spec.identity,
                    name: spec.name,
                    config_json: spec.config_json,
                    limits: spec.limits,
                    public_url: spec.public_url,
                    caller_upstreams: spec.caller_upstreams,
                    token_exchange_upstreams: spec.token_exchange_upstreams,
                    route_auth: spec.route_auth,
                    expected_units: spec.expected_units,
                    private_reach: spec.private_reach,
                };
                let needs = self.built.bootstrap_needs_for(self.prefix());
                let opened = self
                    .registry
                    .open_store(&spec, &needs, &secrets.refs(), Arc::clone(&self.store_seal))
                    .await;
                if let Some(count) = admission.first_refused() {
                    let _denied = busbar_plugin_sdk::host_side::entry::MigrationScope::deny();
                    drop(opened);
                    return Err(OpenError::Config {
                        code: busbar_plugin_sdk::fail::refused::R_CONFIG,
                        text: super::migrate::native_admission_refusal(count, verdict),
                        error: None,
                    });
                }
                opened.map(OpenedPort::Store).map(Some)
            }),
            _ => Box::pin(async {
                Err(OpenError::Unknown(
                    "serving instance requested before S7".into(),
                ))
            }),
        }
    }

    fn check(&self, index: u32) -> BoxFut<'_, Result<(), OpenError>> {
        match self.instances.get(index as usize) {
            Some((_, spec)) => self.registry.check(spec),
            None => {
                Box::pin(async { Err(OpenError::Unknown("unconfigured bootstrap step".into())) })
            }
        }
    }

    fn deployment<'a>(&'a self, store: &'a Self::Opened) -> BoxFut<'a, Result<[u8; 16], String>> {
        match store {
            Some(OpenedPort::Store(port)) => (self.deployment)(port),
            _ => Box::pin(async { Err("bootstrap did not open the Store".into()) }),
        }
    }

    fn storeless(&self) -> bool {
        self.storeless.is_some()
    }

    fn deployment_without_store(&self) -> BoxFut<'_, Result<[u8; 16], String>> {
        let id = self
            .storeless
            .ok_or_else(|| "this boot names a store".to_owned());
        Box::pin(core::future::ready(id))
    }
}

/// S8 steps hold the completed S5 secret prefix. They cannot extend or replace it.
struct Steps<'r> {
    images: &'r super::boot::images::FileImages,
    registry: &'r MinRegistry,
    instances: &'r [(KindCode, InstanceSpec<'r>)],
    services: Option<Arc<KernelServices>>,
    /// SIGHT and TRUST of every seat: the serving kernel's trust book ([`KernelServices::plane_trust_book`]);
    /// `None` = no durable decision record, so every native trust check answers unknown.
    trust: Option<Arc<CoreTrustBook>>,
    /// Every plane instance's trust admission ([`Steps::admit_trust`]), held until the generation is published
    /// (TRUST-RELOAD-STAGE): the book is shared by every generation, so a refused one must leave it untouched.
    staged_trust: StagedTrust,
    seats: Mutex<Vec<PortSeat>>,
    inventory_inputs:
        Mutex<std::collections::BTreeMap<String, super::min3_physical::InventoryInputs>>,
    invocations: Mutex<Vec<busbar_kernel::host_services::NativeInvocationAdmission>>,
    shared: Arc<Shared>,
    directory: Directory,
    /// `auth.signing_key`: the reference the ticket host key is derived from (IF §12.11).
    core: Arc<CoreSecrets>,
    /// The process's secret kind: the open secret instances and the custody that resolves through them.
    secrets: Arc<BootSecrets>,
    built: &'r Built,
    /// K9: what every seat's egress walk and carrier are composed over (the boot's one upstream table).
    seat: SeatShared,
    /// Dormant probes prepared while opening seats, consumed only at publication.
    probes: Mutex<Vec<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>>>,
    /// Each plane instance's audience: the route audiences its written and settled block binds
    /// ([`with_route_audiences`], [`settled_route_audiences`]): what its seat is bound to.
    audiences: std::collections::BTreeMap<String, String>,
    /// The generation's `trust:` approvals by plane section key ([`busbar_kernel::config::min3::Min3Config::trust`]):
    /// what [`Steps::admit_trust`] admits each instance's counterparties with.
    trust_approvals: busbar_kernel::config::min3::TrustEntries,
    /// The opened auth instances a caller connection logs in through; set once they are open, before any plane.
    logins: Option<Arc<ConnectLogins>>,
    /// Every seat's caller connections, by instance: what core's connect and callback routes answer through.
    connects: Mutex<super::connect_mount::Seats>,
    /// What every seat's RENDEZVOUS is built over, once for the generation; set once the carrier table is bound,
    /// before any plane is composed. `None`: no seat has one ([`super::min3_media::MediaBoot::of`]).
    media: Option<super::min3_media::MediaBoot>,
}

impl Steps<'_> {
    fn prefix(&self) -> Arc<BootSecrets> {
        Arc::clone(&self.secrets)
    }

    async fn open_port(
        &self,
        index: u32,
        prepared: PreparedInstance,
    ) -> Result<OpenedPort, OpenError> {
        let prefix = self.prefix();
        let refs = prefix.refs();
        let needs =
            self.built
                .needs_for(prefix, self.shared.records.clone(), self.directory.clone());
        let Some((kind, _spec)) = self.instances.get(index as usize) else {
            return Err(OpenError::Unknown("unconfigured serving step".into()));
        };
        match kind {
            KindCode::Auth => self
                .registry
                .open_auth_reserved(prepared, &needs, &refs)
                .await
                .map(OpenedPort::Auth),
            KindCode::Hook => self
                .registry
                .open_hook_reserved(prepared, &needs, &refs)
                .await
                .map(OpenedPort::Hook),
            KindCode::Export => self
                .registry
                .open_export_reserved(prepared, &needs, &refs)
                .await
                .map(OpenedPort::Export),
            KindCode::Transport => self
                .registry
                .open_transport_reserved(prepared, &needs, &refs)
                .await
                .map(OpenedPort::Transport),
            KindCode::Plane => self
                .registry
                .open_plane_reserved(prepared, &needs, &refs)
                .await
                .map(OpenedPort::Plane),
            _ => Err(OpenError::Unknown("bootstrap kind in serving step".into())),
        }
    }

    /// Stage plane instance `instance`'s admission into the seats' trust book: each upstream configured for it a
    /// counterparty with its `trust.<section key>.<upstream>` approval (keyed like the instance's own section, by
    /// its root term), or with nothing approved ([`super::min3_trust::counterparties`]; an approval for an upstream
    /// it does not configure refuses the generation), then every decision and quarantine the durable record keeps
    /// for it replayed (P059's rule: a decision made while the rows are read, or after, is never undone by them).
    /// The admission is held in [`Steps::staged_trust`] and enters the book only when the generation is published
    /// (TRUST-RELOAD-STAGE): a generation refused at any later step leaves the book exactly as it was. A record
    /// that cannot be read refuses the generation; with no book there is nothing to admit and every check answers
    /// unknown.
    async fn admit_trust(&self, instance: &str) -> Result<(), String> {
        let Some(book) = &self.trust else {
            return Ok(());
        };
        let section = self.images.grammar.section_key_of(instance);
        let approvals = self.trust_approvals.get(section);
        let counterparties = match self.seat.upstreams.get(instance) {
            Some(upstreams) => {
                let parties =
                    super::min3_trust::counterparties(section, upstreams.names(), approvals)?;
                super::min3_trust::unrooted_items(section, &**upstreams, approvals)?;
                parties
            }
            None => super::min3_trust::counterparties(section, std::iter::empty(), approvals)?,
        };
        let admission = book
            .stage(instance, counterparties)
            .await
            .map_err(|denied| {
                format!(
                    "plane `{instance}`: its kept trust rulings could not be read ({denied:?}); \
                     nothing is served on trust it cannot read"
                )
            })?;
        self.staged_trust.stage(admission);
        Ok(())
    }

    /// Plane instance `instance`'s caller connections (`RF_CONNECT_URL`) over its own upstream table, sealed
    /// under keys derived from core's `auth.signing_key`, entered in [`Steps::connects`] for core's browser routes.
    /// `None` (`RF_CONNECT_URL` answers its fail-closed value) without the auth instances, a signing key of at least 32
    /// bytes, the instance's public URL or an upstream table.
    fn caller_connections(
        &self,
        plugin: &str,
        instance: &str,
        public_url: Option<&str>,
    ) -> Option<Arc<StoreConnections<Records>>> {
        let upstreams = self.seat.upstreams.get(instance)?;
        let connections = Arc::new(StoreConnections::new(
            Arc::clone(&self.shared.records),
            self.core.signing_key.as_ref()?.as_slice(),
            Arc::clone(upstreams) as Arc<dyn busbar_kernel::upstreams::Upstreams>,
            Arc::clone(self.logins.as_ref()?),
            public_url?,
        )?);
        let mut connects = self.connects.lock().unwrap_or_else(PoisonError::into_inner);
        connects.insert(plugin, instance, Arc::clone(&connections));
        for name in upstreams.names() {
            if let Some(callback) = busbar_kernel::upstreams::Upstreams::get(&**upstreams, name)
                .and_then(|def| def.auth.as_ref()?.connect_callback.clone())
            {
                connects.add_callback(&callback);
            }
        }
        Some(connections)
    }

    fn compose_plane(
        &self,
        spec: &InstanceSpec<'_>,
        who: Namespace,
        port: Arc<dyn busbar_ports::plane::PlanePort>,
        hooks: &hooks::Environment,
        opened_hooks: &std::collections::BTreeMap<String, hooks::Opened>,
    ) -> Result<(), OpenError> {
        let services = self.services.clone().ok_or_else(|| {
            OpenError::Unknown(
                "the kernel services are not installed: a plane cannot compose".into(),
            )
        })?;
        let seal = busbar_kernel::seal::acquire();
        let caller = busbar_contract::services::Caller::issue(
            &seal,
            Arc::from(spec.name),
            busbar_contract::kinds::codes::KindCode::Plane,
        );
        let prefix = self.prefix();
        let driver = PortDriver::new(
            port,
            Arc::clone(&services),
            caller.clone(),
            // Core's words, and the reject MESSAGE of each hook the operator exposed.
            Arc::new(hooks.refusals()),
            // The operator's `routes.<id>.auth` choice arrives with the K7 config (slice 9 leaves it unset).
            &|_| None,
        )
        .map_err(|error| {
            OpenError::Unknown(format!(
                "plane `{}` route declaration refused: {error}",
                spec.name
            ))
        })?;
        let driver = hooks
            .bind(self.registry, spec.name, driver, opened_hooks)
            .map_err(OpenError::Unknown)?;
        let invocation = services
            .admit_native_invocation(&caller)
            .map_err(|why| OpenError::Unknown(why.into()))?;
        // Tickets: the host key is resolved here (the secret instances are open, step 2a), so the gate and the
        // ticket store are built whole, with the key, before the seat exists.
        // The store is bound to its issuers (`IssuerBound`) and to the serving generation's standing re-check;
        // the same bound store is the seat's ticket issuer, its driver's door and its native ticket desk.
        let TicketStore { tickets, door } = ticket_store(
            &self.shared.records,
            self.core.signing_key.as_ref(),
            &self.shared.issuers,
            services.standing(),
        );
        let driver =
            driver.with_tickets(Arc::new(TicketGate::new(Arc::clone(&tickets), who.clone())));
        // The plane's root term (D_ROOT_TERM): the kind a credential core issued for a scope-none route of this
        // instance must name to be admitted there.
        let root_term = self
            .registry
            .described(spec.identity)
            .and_then(|described| described.plane_describe())
            .and_then(|describe| describe.root_term);
        let driver = driver.with_root_term(root_term.as_deref());
        // The desk of the instance's ticket routes: the door every one of them redeems at (`TICKET_DOOR`, the
        // audience an issued credential that states none is made for) and the book its served principals are entered in.
        let driver = match door {
            Some(door) => driver.with_ticket_desk(TicketDesk::new(
                door,
                who.clone(),
                Arc::clone(&self.shared.issuers),
            )),
            None => driver,
        };
        // The instance's caller connections: `RF_CONNECT_URL` and the consent address are served over them, and
        // each caller-mode registration's walk presents the verified caller's own grant through them.
        let connections = self.caller_connections(&who.plugin, spec.name, spec.public_url);
        let caller_grants = connections.as_ref().map(|connections| {
            Arc::new(busbar_kernel::connections::SeatGrants::new(
                Arc::clone(connections),
                who.clone(),
            ))
        });
        // K9: the seat's egress walk and carrier over the boot's upstream table, under the instance's core-held
        // `insecure_transport.accept`. Neither holds a runtime handle: a session awaits them on its own task.
        let seat = SeatShared {
            upstreams: self.seat.upstreams.clone(),
            catalogs: self.seat.catalogs.clone(),
            channel_budgets: self.seat.channel_budgets.clone(),
            breakers: self.seat.breakers.clone(),
            signals: Arc::clone(&self.seat.signals),
            secrets: Arc::new(SpawnCustody(prefix)),
            kernel: Arc::clone(&self.seat.kernel),
            table: self.seat.table.clone(),
            section_groups: self.seat.section_groups.clone(),
            trust: self.seat.trust.clone(),
            plane_trust: self.seat.plane_trust.clone(),
            registration_auth: self.seat.registration_auth.clone(),
            caller_grants,
            journal: Arc::clone(&self.seat.journal),
            samples_head_times: self.seat.samples_head_times,
        };
        let wiring = compose_seat(
            &seat,
            spec.name,
            spec.limits.accept,
            &who,
            driver.caller().clone(),
            driver.port(),
            driver.routes(),
        )
        .map_err(|why| OpenError::Unknown(format!("plane `{}`: {why}", spec.name)))?;
        if self
            .inventory_inputs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                spec.name.to_owned(),
                super::min3_physical::InventoryInputs {
                    upstreams: wiring.inventory_upstreams,
                    targets: wiring.inventory_targets,
                    byte_limit: RESOURCE_INVENTORY_OUTPUT_BYTES,
                },
            )
            .is_some()
        {
            return Err(OpenError::Unknown(
                "duplicate native inventory source owner".into(),
            ));
        }
        if let Some(probes) = wiring.probes {
            self.probes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(probes);
        }
        // WORK is opened only for a target on this instance's ROUTE_RECOVERY routes.
        let recovers = recovery_matcher(
            driver
                .routes()
                .recovery
                .iter()
                .map(|route| route.pattern.clone())
                .collect(),
        );
        let work: Arc<dyn DurableWork> = Arc::clone(&self.shared.work) as Arc<dyn DurableWork>;
        let judge = self
            .services
            .as_ref()
            .and_then(|s| s.installed_dest_judge());
        let sets = services.plane_sets();
        let intents = KernelIntents::new(
            Arc::new(self.shared.records.clone()),
            self.shared.push.clone(),
            Arc::clone(&self.shared.signals) as Arc<dyn SessionSignals>,
            who.clone(),
        )
        .with_work(Arc::new(DurableDecider::new(work, recovers)))
        .with_run_usage(Arc::clone(&self.shared.runs))
        .with_retain_max(driver.retain_max())
        // The member-set health intent is answered only on the instance's operator admin routes.
        .with_admin_routes(
            driver
                .routes()
                .admin
                .iter()
                .map(|route| route.route)
                .collect(),
        )
        // An offer is accepted, and a leg dialled, only on a route that declares D_ROUTE_MEDIA (the
        // resolver's re-check).
        .with_media_routes(driver.media_routes())
        // DATA-PUSH-HELD-TARGET: the held-target table exists only for a plane that declares held push.
        .with_held_push(driver.held_push())
        .with_services(entitle::install(
            Services {
                media: seat_media(self.media.as_ref(), spec.name, driver.port()),
                ..plane_services(tickets, judge, self.trust.clone(), connections, Some(sets))
            },
            services.standing(),
        ));
        // The audience the seat is bound to ([`seat_audience`]). A plane that states a protected
        // resource is never served unbound to it.
        let audience = seat_audience(
            self.audiences.get(spec.name).map(String::as_str),
            driver.port().mount(),
            driver.routes(),
            spec.public_url,
        )
        .map_err(|why| OpenError::Unknown(format!("plane `{}`: {why}", spec.name)))?;
        if let Some(audience) = audience.as_deref() {
            // A key minted for this seat's audience is the one its consent address is visited with.
            self.connects
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .bind_audience(spec.name, audience);
        }
        self.seats
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(PortSeat {
                public_url: spec.public_url.map(str::to_owned),
                image: self
                    .images
                    .plane_identity(&who.plugin)
                    .map_err(OpenError::Unknown)?,
                instance: spec.name.to_owned(),
                lane: PortSeat::instance_lane(spec.name),
                driver: Arc::new(driver),
                audience,
                intents: Arc::new(intents),
                who,
                request_routes: wiring.request_routes,
                channel_budget: wiring.channel_budget,
                upstream: wiring.upstream,
                carrier: Some(wiring.carrier),
            });
        self.invocations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(invocation);
        Ok(())
    }
}

/// The route audiences (D6 `<term>.routes.<id>.audience`) each plane instance's settled block binds,
/// by instance name (`plane_of` names the plane instance a settled answer's index is, `None` for any
/// other kind). Core reads an audience only there (CC-53): a plane's own audience word (such as
/// `canonical_uri`) is the plane's to settle onto its routes, so the boot that first reads a block
/// still stating it serves the seat bound to what the plane settled (the write-back lands it for the
/// next boot), and core never reads the word. A settled audience that is not an absolute http(s) URI
/// naming a host, or carries a fragment (RFC 8707 §2), or sits under a key that is not a route
/// number, refuses the boot: a plane is never served bound to an audience no token can name, nor
/// silently unbound.
fn settled_route_audiences<'i>(
    settled: &[busbar_migrate::Settled],
    plane_of: impl Fn(u32) -> Option<&'i str>,
) -> Result<busbar_kernel::config::min3::RouteAudiences, String> {
    use busbar_kernel::config::prepass::{
        is_resource_indicator, PLANE_ROUTES_KEY, PLANE_ROUTE_AUDIENCE_KEY,
    };
    let mut audiences = busbar_kernel::config::min3::RouteAudiences::new();
    for answer in settled {
        let Some(instance) = plane_of(answer.index) else {
            continue;
        };
        let Some(settings) = answer.settings.as_ref() else {
            continue;
        };
        // A plane's settled answer, in custody: only the audiences (route facts) leave it.
        let bag = busbar_contract::secure::SecureJson::parse_settled(settings.as_str().as_bytes())
            .map_err(|_| format!("CONFIG: plane `{instance}` settled invalid settings"))?;
        let Some(routes) = bag
            .view()
            .get(PLANE_ROUTES_KEY)
            .filter(|routes| !routes.is_null())
        else {
            continue;
        };
        if !routes.is_object() {
            return Err(format!(
                "plane `{instance}`: the settled `{PLANE_ROUTES_KEY}` is not a mapping"
            ));
        }
        for (key, route) in routes.members() {
            let key = key.expose();
            let id = key.parse::<u32>().map_err(|_| {
                format!(
                    "plane `{instance}`: the settled `{instance}.{PLANE_ROUTES_KEY}.{key}` is not a \
                     route number"
                )
            })?;
            let Some(written) = route
                .get(PLANE_ROUTE_AUDIENCE_KEY)
                .filter(|audience| !audience.is_null())
            else {
                continue;
            };
            let audience = written
                .as_text()
                .map(|uri| uri.expose())
                .filter(|uri| is_resource_indicator(uri))
                .ok_or_else(|| {
                    format!(
                        "`{instance}.{PLANE_ROUTES_KEY}.{id}.{PLANE_ROUTE_AUDIENCE_KEY}` must be an \
                         absolute http(s) URI naming a host, with no fragment (RFC 8707 section 2): \
                         it is the audience every token presented to `{instance}` must carry"
                    )
                })?;
            audiences.insert((Box::from(instance), id), Box::from(audience));
        }
    }
    Ok(audiences)
}

/// Each plane instance's audience with the route audiences its block binds (D6
/// `<term>.routes.<id>.audience`, read and checked by `config::min3`) folded in. A seat has one
/// audience: two routes of one instance bound to two resources, or a route resource beside a different
/// one already bound, refuse the boot rather than serve one of them unbound.
fn with_route_audiences(
    mut audiences: std::collections::BTreeMap<String, String>,
    routes: &busbar_kernel::config::min3::RouteAudiences,
) -> Result<std::collections::BTreeMap<String, String>, String> {
    for ((instance, route), audience) in routes {
        match audiences.get(&**instance) {
            Some(bound) if **bound != **audience => {
                return Err(format!(
                    "plane `{instance}`: route {route}'s audience `{audience}` differs from \
                     `{bound}`: one plane instance is bound to one audience"
                ))
            }
            Some(_) => {}
            None => {
                audiences.insert(instance.to_string(), audience.to_string());
            }
        }
    }
    Ok(audiences)
}

/// The audience a plane instance's seat is bound to (D6): the one the operator wrote; else the
/// resource the plane states it is (D_MOUNT `mount`): `<public_url><mount>`, an RFC 8707 resource
/// indicator; else the one its routes' challenge declares ([`declared_audience`]). A route
/// challenge naming a resource other than the mount's refuses the instance: its seat has one
/// audience. `Ok(None)` with a stated mount: no public URL is configured, so no resource can be
/// named, and no route of the instance that reads a credential is mounted
/// (`NativeDataRoute::admits`).
pub(crate) fn seat_audience(
    written: Option<&str>,
    mount: Option<&str>,
    routes: &busbar_kernel::plane_driver::port_routes::PortRoutes,
    public_url: Option<&str>,
) -> Result<Option<String>, String> {
    if let Some(written) = written {
        return Ok(Some(written.to_owned()));
    }
    let declared = declared_audience(routes, public_url)?;
    let (Some(mount), Some(public_url)) = (mount, public_url) else {
        return Ok(declared);
    };
    let resource = format!("{}{mount}", public_url.trim_end_matches('/'));
    if !resource_indicator(&resource) {
        return Err(format!(
            "its mount `{mount}` under `public_url` names `{resource}`, which is not an absolute \
             http(s) URI naming a host with no fragment (RFC 8707 section 2)"
        ));
    }
    match declared {
        Some(challenged) if challenged != resource => Err(format!(
            "it states the mount `{mount}`, the protected resource `{resource}`, and a route \
             challenge naming `{challenged}`: one plane instance is bound to one audience"
        )),
        _ => Ok(Some(resource)),
    }
}

// RFC 9728 §3.1: the well-known path segment a protected resource's metadata document is published
// under, inserted between the resource identifier's authority and its path: the name the issuer
// crate declared (`resource_metadata::well_known`); core spells none.

/// The `WWW-Authenticate` auth-param (RFC 9728 §5.1) naming a protected resource's metadata URL.
const RESOURCE_METADATA_PARAM: &str = "resource_metadata=\"";

/// The audience a plane instance declares for itself: the RFC 8707 resource its routes' 401
/// challenge names. A route whose challenge points a caller at the protected-resource metadata
/// `{public_url}<declared well-known path><path>` states that the route is the protected
/// resource `<public_url><path>` (RFC 9728 §3.1; §3.3: the document's `resource` is exactly the
/// identifier its well-known URL was built from), so the route is bound to that audience: a plane
/// that tells callers which resource to obtain a token for is never served admitting a token
/// minted for another resource, or for none. Read from what the plane's routes state, never from
/// its name. `Ok(None)`: no route declares a resource, or the one it declares is under a public URL
/// the operator configured none of (such a route is not mounted where a credential is read,
/// `NativeDataRoute::admits`). Two routes of one instance declaring two resources, or a resource
/// that is not an RFC 8707 resource indicator, refuse the instance: its seat has one audience.
fn declared_audience(
    routes: &busbar_kernel::plane_driver::port_routes::PortRoutes,
    public_url: Option<&str>,
) -> Result<Option<String>, String> {
    let mut declared: Option<String> = None;
    let challenged = routes
        .data
        .iter()
        .chain(&routes.upgrade)
        .chain(&routes.line)
        .filter_map(|route| route.record.challenge.as_deref().map(|c| (route.route, c)));
    for (route, challenge) in challenged {
        let Some(resource) = challenge_resource(challenge, public_url)
            .map_err(|why| format!("route {route}: {why}"))?
        else {
            continue;
        };
        if !resource_indicator(&resource) {
            return Err(format!(
                "route {route} declares the protected resource `{resource}`, which is not an \
                 absolute http(s) URI naming a host with no fragment (RFC 8707 section 2)"
            ));
        }
        match &declared {
            Some(first) if *first != resource => {
                return Err(format!(
                    "route {route} declares the protected resource `{resource}` beside \
                     `{first}`: one plane instance is bound to one audience"
                ))
            }
            Some(_) => {}
            None => declared = Some(resource),
        }
    }
    Ok(declared)
}

/// The resource one route's challenge text declares through its `resource_metadata` parameter
/// (RFC 9728 §5.1), with `{public_url}` written in as the mounted challenge writes it
/// (`RouteRecord::mounted_challenge`). `Ok(None)`: the challenge names no metadata, or names it
/// under a public URL that is not configured. A metadata URL that is not a well-known protected
/// resource metadata URL is refused: no resource can be read from it.
fn challenge_resource(challenge: &str, public_url: Option<&str>) -> Result<Option<String>, String> {
    use busbar_kernel::auth::route_record::CHALLENGE_PUBLIC_URL;
    let lower = challenge.to_ascii_lowercase();
    let Some(at) = lower
        .match_indices(RESOURCE_METADATA_PARAM)
        .find_map(|(at, _)| {
            // An auth-param name starts the text or follows a space or a comma (RFC 7235 §2.1).
            let starts = lower[..at]
                .chars()
                .next_back()
                .is_none_or(|before| before == ' ' || before == ',');
            starts.then_some(at + RESOURCE_METADATA_PARAM.len())
        })
    else {
        return Ok(None);
    };
    let value = challenge[at..]
        .split('"')
        .next()
        .filter(|value| !value.is_empty())
        .ok_or("its challenge's `resource_metadata` names no URL")?;
    let unreadable = || {
        format!(
            "its challenge's `resource_metadata` `{value}` is not a protected resource metadata \
             URL (RFC 9728 section 3.1), so no resource can be read from it"
        )
    };
    if let Some(rest) = value.strip_prefix(CHALLENGE_PUBLIC_URL) {
        let path = rest
            .strip_prefix(
                busbar_kernel::auth::resource_metadata::well_known().ok_or_else(unreadable)?,
            )
            .filter(|path| path.is_empty() || path.starts_with('/'))
            .ok_or_else(unreadable)?;
        return Ok(public_url.map(|url| format!("{}{path}", url.trim_end_matches('/'))));
    }
    if value.contains(CHALLENGE_PUBLIC_URL) {
        return Err(unreadable());
    }
    // A written URL: the resource is its origin and the path after the well-known segment.
    let (scheme, rest) = value.split_once("://").ok_or_else(unreadable)?;
    let authority_end = rest.find('/').ok_or_else(unreadable)?;
    let path = rest[authority_end..]
        .strip_prefix(busbar_kernel::auth::resource_metadata::well_known().ok_or_else(unreadable)?)
        .filter(|path| path.is_empty() || path.starts_with('/'))
        .ok_or_else(unreadable)?;
    Ok(Some(format!("{scheme}://{}{path}", &rest[..authority_end])))
}

/// RFC 8707 §2: a resource indicator is an absolute URI and does not include a fragment; an http(s)
/// one names an authority.
fn resource_indicator(uri: &str) -> bool {
    let Some(rest) = uri
        .strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    !authority.is_empty()
        && !uri.contains('#')
        && !uri.chars().any(|c| c.is_whitespace() || c.is_control())
}

impl Steps<'_> {
    async fn open_reserved(
        &self,
        index: u32,
        prepared: PreparedInstance,
    ) -> Result<Option<OpenedPort>, OpenError> {
        let Some((kind, _)) = self.instances.get(index as usize) else {
            return Err(OpenError::Unknown("unconfigured serving step".into()));
        };
        match kind {
            KindCode::Secret | KindCode::Store => Err(OpenError::Unknown(
                "bootstrap instances cannot reopen in the serving stage".into(),
            )),
            _ => self.open_port(index, prepared).await.map(Some),
        }
    }
}

/// S6 attaches the Store and establishes its deployment identity without constructing serving dependencies.
#[cfg(test)]
fn deployment_read(startup: Arc<Mutex<Option<Startup>>>) -> Box<DeploymentRead> {
    deployment_read_over(startup, |backend| backend)
}

/// The Store's deployment read admitting the Store over the backend `decorate` returns for the opened one.
fn deployment_read_over(
    startup: Arc<Mutex<Option<Startup>>>,
    decorate: impl Fn(
            busbar_contract::persistence::axis::OpenedBackend,
        ) -> busbar_contract::persistence::axis::OpenedBackend
        + Send
        + Sync
        + 'static,
) -> Box<DeploymentRead> {
    Box::new(
        move |handle: &StoreHandle| -> BoxFut<'static, Result<[u8; 16], String>> {
            let backend = decorate(handle.backend.clone());
            let startup = Arc::clone(&startup);
            Box::pin(async move {
                let admitted = super::boot::admit_format(backend, true).await?;
                let core = admitted
                    .store()
                    .ok_or("the Store admission has no core store")?;
                let kept = BootIdentity::new(core)?.keep_deployment_id().await?;
                *startup.lock().unwrap_or_else(PoisonError::into_inner) = Some(admitted);
                deployment_bytes(&kept)
            })
        },
    )
}

/// A config that names no store (UD-09: config is literal, no store named = no store): no store image is
/// admitted and no store instance opens. Core's own startup is admitted over its process table
/// ([`busbar_kernel::persistence::unpersisted`], ephemeral, never a plugin), and the deployment id is minted
/// there once for this process (owner log, 19 Nov 23:24): it changes at every restart, and the boot says so.
async fn storeless_startup(slot: &Arc<Mutex<Option<Startup>>>) -> Result<[u8; 16], String> {
    use busbar_kernel::persistence::unpersisted::{Unpersisted, STORELESS_NOTICE};
    let table: busbar_contract::persistence::axis::OpenedBackend = Unpersisted::open()?;
    let admitted = super::boot::admit_format(table, true).await?;
    let core = admitted
        .store()
        .ok_or("the process table's admission has no core store")?;
    let kept = BootIdentity::new(core)?.keep_deployment_id().await?;
    tracing::warn!(deployment_id = %kept, "{STORELESS_NOTICE}");
    eprintln!("[warn] {STORELESS_NOTICE}; this process's deployment id is {kept}");
    *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(admitted);
    deployment_bytes(&kept)
}

/// Core's own secrets, through the secret kind (§12.2: by reference, an empty call stack, no source named in an
/// error). A reference naming no open secret instance refuses the boot.
async fn core_secrets_of(cfg: &RootCfg, secrets: &BootSecrets) -> Result<CoreSecrets, String> {
    // One reading for the whole read of core's secrets: every reference shares its deadline.
    let mono_ns = busbar_kernel::store::monotonic_ns();
    let resolve = |what: &'static str, reference: &busbar_contract::secret_ref::SecretRef| {
        let reference = reference.clone();
        async move {
            secrets
                .resolve_ref(mono_ns, CORE_SECRET_DEADLINE, &reference)
                .await
                .map_err(|denied| format!("{what} could not be resolved ({denied:?})"))
        }
    };
    let mut out = CoreSecrets::default();
    if let Some(auth) = &cfg.auth {
        if let Some((instance, reference)) = auth.operator_token() {
            out.operator_token = Some(
                resolve("the operator token", reference)
                    .await
                    .map_err(|why| format!("`identity-providers.{instance}`: {why}"))?,
            );
        }
        if let Some(reference) = &auth.signing_key {
            out.signing_key = Some(resolve("the signing key", reference).await?);
        }
    }
    Ok(out)
}

/// THE RECOVERABLE GATE's key on this path (MIGRATE-ON-BOOT §3 step 2 (a)): the walk opens every secret instance
/// (2a) before the store (2b), so `credentials.at_rest` is resolved through them here, parsed exactly as the records
/// step parses it, and published for `root::migrate::admit_for_host` before the store's open asks. `resolve` is the
/// walk's core-secret resolution (by reference, the text naming only `what`).
async fn publish_at_rest<F, Fut>(at_rest: Option<&SecretRef>, resolve: F) -> Result<bool, String>
where
    F: Fn(&'static str, SecretRef) -> Fut,
    Fut: std::future::Future<Output = Result<SecureVec, String>>,
{
    let verdict = match at_rest {
        None => Ok(false),
        Some(keys) => at_rest_resolves(keys, resolve).await,
    };
    busbar_kernel::appbuild::publish_bootstrap_at_rest(verdict.clone());
    verdict
}

/// Whether `keys` resolve and parse as at-rest keys; `Err` the first refusal's text.
async fn at_rest_resolves<F, Fut>(keys: &SecretRef, resolve: F) -> Result<bool, String>
where
    F: Fn(&'static str, SecretRef) -> Fut,
    Fut: std::future::Future<Output = Result<SecureVec, String>>,
{
    let key = resolve("the signing key", keys.clone()).await?;
    busbar_kernel::appbuild::records_keys_from(Some(&*key)).map(|parsed| parsed.at_rest.is_some())
}

/// S6 owners. No serving instance has opened when this value is returned.
pub(crate) struct BootstrapReady {
    sources: Arc<BootstrapSources>,
    pub(crate) core: Arc<CoreSecrets>,
    converting: bool,
    normalization_source: Option<(std::path::PathBuf, busbar_contract::secure::SecureString)>,
    /// SDK rc.2: the receiving end of core's ledger channel, until the boot's build takes it (`None` for a
    /// runtime candidate: the running governor already drains it).
    ledger: Option<busbar_ports::ledger::LedgerRx>,
}

/// Only the immutable S5/S6 authorities survive across serving generations.
/// No request-serving Registry, App, resolved core credential or worker is retained here.
pub(crate) struct BootstrapSources {
    candidate_secrets: super::min3_candidate_secrets::BootstrapSecrets,
    channel_accounts: Arc<ChannelAccounts>,
    registry: Arc<MinRegistry>,
    instances: Vec<Configured>,
    leases: super::boot::walk::BootstrapLeases<Option<OpenedPort>>,
}

impl BootstrapSources {
    /// Core's ledger channel, the one every generation's ledger doors and units send down.
    pub(crate) fn ledger(&self) -> busbar_ports::ledger::LedgerTx {
        self.candidate_secrets.ledger().clone()
    }

    fn leases(&self) -> Result<super::boot::walk::BootstrapLeases<Option<OpenedPort>>, String> {
        let opened = self
            .leases
            .opened
            .iter()
            .map(|(index, phase, port)| {
                let port = match port {
                    Some(OpenedPort::Store(store)) => {
                        Some(OpenedPort::Store(busbar_ports::store::StoreHandle {
                            backend: Arc::clone(&store.backend),
                        }))
                    }
                    Some(OpenedPort::Secret(secret)) => {
                        Some(OpenedPort::Secret(Arc::clone(secret)))
                    }
                    None => None,
                    _ => return Err("bootstrap custody contains a serving instance".into()),
                };
                Ok((*index, *phase, port))
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(super::boot::walk::BootstrapLeases {
            opened,
            deployment: self.leases.deployment,
        })
    }
}

impl BootstrapSources {
    /// Capture one runtime candidate before kernel fields move. The resolver returned
    /// by ServingReady is the exact prefix used later for its native opens.
    pub(crate) async fn prepare_next(
        self: &Arc<Self>,
        process: &busbar_plugin_loader::process::ProcessResources,
        cfg: &RootCfg,
        guard: Guard,
        transports: &TransportSources,
    ) -> Result<ServingReady, String> {
        let read = cfg
            .grammar
            .prepared()
            .ok_or("native candidate has no retained read")?;
        let images = read
            .context::<super::boot::images::FileImages>()
            .ok_or("native candidate read has no admitted image owner")?;
        let catalogs = cfg
            .grammar
            .provider_catalogs()
            .ok_or("native candidate has no resolved provider catalogs")?;
        let secrets = super::min3_candidate_secrets::CandidateSecrets::prepare(
            &self.candidate_secrets,
            images,
            cfg,
            process,
        )?;
        // Resolve candidate core references through this exact new binder/prefix.
        // Bootstrap protects the sources, not the previous generation's resolved values.
        let core = Arc::new(core_secrets_of(cfg, secrets.prefix()).await?);
        prepare_serving_owned(
            BootstrapReady {
                sources: Arc::clone(self),
                core,
                converting: false,
                normalization_source: None,
                ledger: None,
            },
            (*images).clone(),
            cfg,
            catalogs,
            guard,
            secrets,
            Some(transports.clone()),
        )
    }
}

/// Immutable physical transport authority, independent of a serving App or Registry.
#[derive(Clone)]
pub(crate) struct TransportSources {
    framers: super::min3_framers::NativeFramers,
    configured: Vec<Configured>,
    images: std::collections::BTreeMap<String, Option<[u8; 32]>>,
}

impl TransportSources {
    fn check(
        &self,
        images: &super::boot::images::FileImages,
        instances: &[Configured],
    ) -> Result<(), String> {
        let transports: Vec<_> = instances
            .iter()
            .filter(|one| one.kind == KindCode::Transport)
            .cloned()
            .collect();
        let changed =
            || "native physical transport images or settings changed; restart required".to_owned();
        if self.images != images.transport_images() || self.configured.len() != transports.len() {
            return Err(changed());
        }
        for (boot, next) in self.configured.iter().zip(&transports) {
            let same = boot.kind == next.kind
                && boot.identity == next.identity
                && boot.name == next.name
                && boot.limits == next.limits
                && boot.private_reach == next.private_reach
                && (boot.config.as_slice() == next.config.as_slice()
                    || transports::restart_only(&boot.config)?
                        == transports::restart_only(&next.config)?);
            if !same {
                return Err(changed());
            }
        }
        Ok(())
    }
}

/// S4b's effective registry and its retained bootstrap leases, before serving opens.
pub(crate) struct ServingReady {
    candidate_secrets: super::min3_candidate_secrets::CandidateSecrets,
    fixed_transports: Option<TransportSources>,
    images: Arc<super::boot::images::FileImages>,
    channel_accounts: Arc<ChannelAccounts>,
    channel_limits: busbar_kernel::config::LimitsResolved,
    hook_plan: hooks::Plan,
    provider_plan: super::min3_provider_plan::Plan,
    provider_catalogs: busbar_kernel::plane_driver::provider_catalog::ProviderCatalogs,
    implicit_auth: std::collections::BTreeSet<String>,
    staged_catalogs:
        std::collections::BTreeMap<String, super::min3_provider_catalog::StagedCatalog>,
    auth_policy: busbar_kernel::config::min3::Min3Config,
    /// This generation's egress guard: what every far address a datagram session names is judged by
    /// ([`super::min3_media::MediaBoot`]).
    datagram_guard: Guard,
    /// The fields the `keys` chain member reads a key from (`auth.chain` `keys` entry `carriers`).
    key_carriers: busbar_kernel::issued::KeyCarriers,
    request_body_cap: usize,
    built: Built,
    instances: Vec<Configured>,
    /// The `providers:` library the registrations resolved against; the settled document is judged against it.
    library: RegistrationLibrary,
    declared: std::collections::BTreeMap<String, busbar_kernel::upstreams::Declared>,
    /// Each registration's selected auth rows ([`super::plane_seats::registration_rows`]), sealed with
    /// the catalogs' rows once this generation's auth set is open.
    registration_rows: Vec<super::min3_outbound_auth::SelectedRow>,
    /// The secret instances the boot opened for a shorthand alone (`{ env: .. }`), with no `secrets.<name>` block in the
    /// document: a conversion has no block of theirs to settle.
    shorthand_only: std::collections::BTreeSet<String>,
    leases: super::boot::walk::BootstrapLeases<Option<OpenedPort>>,
    reserved: Vec<(u32, PreparedInstance)>,
    provisioning: Vec<busbar_kernel::directory::ProvisioningInstance>,
    core: Arc<CoreSecrets>,
    public_url: Option<String>,
    prefix: Arc<BootSecrets>,
    converting: bool,
    /// The config names no `store:` (UD-09): core runs on its process table, and a seat verify must
    /// have a trust book attached to it.
    storeless: bool,
    normalization_source: Option<(std::path::PathBuf, busbar_contract::secure::SecureString)>,
    /// Each plane section's member groups, walked natively (#108, route-classes K2 amendment).
    section_groups: super::plane_seats::SectionGroupsByInstance,
    /// Each plane section's `work:` bounds ([`work_bounds`]): the custody this generation builds holds them.
    work_bounds: WorkBoundsByInstance,
    /// Each plane instance's audience its written route audiences bind, by instance name
    /// ([`with_route_audiences`]); the settled ones are folded in before any seat is composed.
    audiences: std::collections::BTreeMap<String, String>,
    plane_facts: PlaneConfigFacts,
    _bootstrap_registry: Arc<MinRegistry>,
    /// This generation's judged breaker source (N3 point 3): its own registry's leases already take it; it becomes
    /// the process's source only when this generation is published ([`Self::breaker_cfgs`]).
    breaker_cfgs: busbar_plugin_loader::instance::BreakerCfgs,
    /// SDK rc.2: the receiving end of core's ledger channel, until the boot's build takes it
    /// ([`Self::take_ledger`]).
    ledger: Option<busbar_ports::ledger::LedgerRx>,
}

impl ServingReady {
    /// The receiving end of core's ledger channel, taken once by the boot's build (`None` for a runtime
    /// candidate, or once taken).
    pub(crate) fn take_ledger(&mut self) -> Option<busbar_ports::ledger::LedgerRx> {
        self.ledger.take()
    }

    /// This generation's judged breaker source (N3 point 3): what the process's source becomes when the
    /// generation is published ([`install_plugin_breakers`]), never for one refused before.
    pub(crate) fn breaker_cfgs(&self) -> busbar_plugin_loader::instance::BreakerCfgs {
        Arc::clone(&self.breaker_cfgs)
    }

    pub(crate) fn resolver(&self) -> Arc<busbar_kernel::config::secret::SecretResolver> {
        Arc::clone(self.candidate_secrets.resolver())
    }

    /// D295: this candidate's plane instances, narrated through the registry that admitted them.
    pub(crate) fn narration(&self) -> PlaneNarration {
        PlaneNarration {
            registry: Arc::clone(&self.built.registry),
            planes: self
                .instances
                .iter()
                .filter(|one| one.kind == KindCode::Plane)
                .cloned()
                .collect(),
            public_url: self.public_url.clone(),
            // Narration reads no route auth instances. Registration bindings are already resolved.
            facts: PlaneConfigFacts {
                registrations: self.plane_facts.registrations.clone(),
                ..Default::default()
            },
            converting: self.converting,
        }
    }

    /// Reserve the complete candidate before any export pump receives a producer handle: the
    /// exports this generation opens (a runtime candidate opens none).
    pub(crate) fn export_names(&self) -> impl Iterator<Item = String> + '_ {
        self.reserved
            .iter()
            .filter(|(_, prepared)| prepared.kind() == KindCode::Export)
            .map(|(_, prepared)| prepared.name().to_owned())
    }

    /// This build's join onto its generation's library view: the admitted planes its registrations
    /// resolved against (block and protocol words) and each registration naming a `providers:` entry.
    pub(crate) fn library_join(&self) -> busbar_kernel::config::library_view::LibraryJoin {
        busbar_kernel::config::library_view::LibraryJoin {
            planes: self.library.planes.clone(),
            references: self
                .declared
                .values()
                .flat_map(|declared| declared.references.iter().cloned())
                .collect(),
        }
    }
}

/// D295: one candidate's sessionless plane narration ([`ServingReady::narration`]): each configured plane
/// instance's bag, bound as its serving open binds it, answered by the plane's `narrate` over the lanes core
/// holds. A plane image that does not state `FMT_NARRATES` narrates nothing.
pub(crate) struct PlaneNarration {
    registry: Arc<MinRegistry>,
    planes: Vec<Configured>,
    public_url: Option<String>,
    facts: PlaneConfigFacts,
    converting: bool,
}

impl busbar_kernel::appbuild::BootNarrator for PlaneNarration {
    fn narrate<'a>(
        &'a self,
        lanes: &'a [busbar_plugin_sdk::plugin::Lane<'a>],
    ) -> BoxFut<'a, Result<Vec<busbar_kernel::appbuild::BootLine>, String>> {
        use busbar_kernel::appbuild::BootLine;
        use busbar_plugin_loader::instance::BootLineKind;
        Box::pin(async move {
            let mut lines = Vec::new();
            for (_, spec) in specifications(
                &self.planes,
                self.public_url.as_deref(),
                &self.facts,
                self.converting,
            ) {
                let narrated = self
                    .registry
                    .narrate(&spec, lanes)
                    .await
                    .map_err(|error| super::boot::walk::OpenText(&error).to_string())?;
                lines.extend(narrated.into_iter().map(|line| match line.kind {
                    BootLineKind::Stderr => BootLine::Stderr(line.text),
                    BootLineKind::Info => BootLine::Info(line.text),
                }));
            }
            Ok(lines)
        })
    }
}

impl BootstrapReady {
    pub(crate) fn sources(&self) -> Arc<BootstrapSources> {
        Arc::clone(&self.sources)
    }

    pub(crate) fn converting(&self) -> bool {
        self.converting
    }
}

pub(crate) async fn prepare_bootstrap(
    runtime: tokio::runtime::Handle,
    process: &busbar_plugin_loader::process::ProcessResources,
    file_images: super::boot::images::FileImages,
    cfg: &RootCfg,
    guard: Guard,
    stdio: Option<&std::collections::BTreeMap<&'static str, busbar_contract::yaml::Value>>,
) -> Result<Option<(BootstrapReady, Startup)>, String> {
    prepare_bootstrap_over(
        runtime,
        process,
        file_images,
        cfg,
        guard,
        stdio,
        |backend| backend,
    )
    .await
}

/// [`prepare_bootstrap`] admitting the configured Store over the backend `decorate` returns for
/// the opened one (a test observes or shapes the Store's persistence calls).
pub(crate) async fn prepare_bootstrap_over(
    runtime: tokio::runtime::Handle,
    process: &busbar_plugin_loader::process::ProcessResources,
    file_images: super::boot::images::FileImages,
    cfg: &RootCfg,
    guard: Guard,
    stdio: Option<&std::collections::BTreeMap<&'static str, busbar_contract::yaml::Value>>,
    decorate: impl Fn(
            busbar_contract::persistence::axis::OpenedBackend,
        ) -> busbar_contract::persistence::axis::OpenedBackend
        + Send
        + Sync
        + 'static,
) -> Result<Option<(BootstrapReady, Startup)>, String> {
    let protected_images = Arc::new(file_images.protect(cfg)?);
    let protected_instances = Arc::new(super::boot::inputs::BootInstances::capture(cfg));
    let images = file_images.images;
    // The walk's one enumerator (N3 point 3): the plane and transport images it opens instances of, the
    // same lists `plugin_breakers` judges a `plugins.breakers` block over.
    let transport_images = admitted_transports(&images);
    let planes = admitted_planes(&images, &file_images.aliases);
    // WP1-GAP r3 §1.3, A-C4, B1: `--stdio` is judged over the admitted planes' describe here, before
    // `build` and the boot plan open any instance, so a refusal leaves the Store untouched. The
    // planes it chooses among are the ones the document writes (LAW 7): `cfg` is the Store bootstrap
    // projection, which carries no plane section, so the caller hands the document's own.
    if let Some(sections) = stdio {
        stdio_line_plane(&images, &planes, sections)?;
    }
    // SDK rc.2: core's ledger channel, made before any instance opens. Every ledger door sends its rows down
    // it; the boot's build drains it into the governor once that exists, so a row the store states before
    // then waits here and is delivered first.
    let (ledger, ledger_rx) = busbar_ports::ledger::channel();
    let built = build(process, guard, cfg, images, Some(ledger.clone()))?;
    // PLUGIN-FAULT-POLICY v3, N3 point 3: each instance the bootstrap leases gets the breaker cell its block
    // resolved to over its kind's default, judged by the one enumerator before anything opens.
    install_plugin_breakers(
        process,
        breaker_cfgs_of(
            plugin_breakers(cfg, &planes, &transport_images)
                .map_err(|refused| refused.join("\n"))?,
        ),
    );
    let converting = !super::migrate::stamped();
    let normalization_source = super::migrate::normalization_source()?;
    let mut instances = configured(cfg, &planes)?;
    // Transports have no config section: one instance per admitted image (its schema is the registry's).
    if !converting {
        instances.extend(transports::configured(
            cfg,
            &built.registry,
            &transport_images,
        )?);
    }
    // Bootstrap opens no planes. Their facts are collected from the resolved serving configuration.
    let no_plane_facts = PlaneConfigFacts::default();
    let specs = specifications(
        &instances,
        cfg.public_url.as_deref(),
        &no_plane_facts,
        converting,
    );
    let mut core_modules = busbar_kernel::appbuild::core_secret_modules(cfg);
    core_modules.extend(
        instances
            .iter()
            .filter(|instance| instance.kind == KindCode::Secret)
            .map(|instance| instance.name.clone()),
    );
    core_modules.sort();
    core_modules.dedup();
    let core_refs: Vec<&str> = core_modules.iter().map(String::as_str).collect();
    let startup: Arc<Mutex<Option<Startup>>> = Arc::default();
    let reader = deployment_read_over(Arc::clone(&startup), decorate);
    let storeless = match cfg.store {
        Some(_) => None,
        None => Some(storeless_startup(&startup).await?),
    };
    let bootstrap_steps = BootstrapSteps {
        registry: &built.registry,
        instances: &specs,
        deployment: &*reader,
        store_seal: Arc::new(|| Box::new(busbar_kernel::seal::lend())),
        secrets: Mutex::new(Arc::clone(&built.secrets)),
        built: &built,
        at_rest: cfg.auth.as_ref().and_then(|a| a.signing_key.clone()),
        storeless,
    };
    let plan = built
        .registry
        .boot_plan_with_core(&specs, &built.sugars, &core_refs)
        .map_err(|error| format!("{error:?}"))?;
    let bootstrap = super::boot::walk::bootstrap(&plan, &bootstrap_steps)
        .await
        .map_err(|refused| refused.to_string())?;
    let prefix = bootstrap_steps.prefix();
    drop(bootstrap_steps);
    // The boot's full resolution follows this step and reads references (an export sink's
    // `{ env: .. }` settings among them) through the kernel's secret axis: publish the instances
    // step 2a opened as that axis now, as `--validate` does ([`ValidateOpened::open`]). The serving
    // candidate republishes its own prefix over the same instances.
    super::native_secrets::NATIVE.publish_opened(&prefix, runtime.clone());
    let startup = startup
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
        .ok_or("S6 did not retain the admitted Store")?;
    drop(specs);
    let core = Arc::new(core_secrets_of(cfg, &prefix).await?);
    Ok(Some((
        BootstrapReady {
            sources: Arc::new(BootstrapSources {
                candidate_secrets: super::min3_candidate_secrets::BootstrapSecrets::new(
                    Arc::clone(&prefix),
                    protected_images,
                    protected_instances,
                    runtime,
                    ledger,
                ),
                channel_accounts: Arc::new(ChannelAccounts::new()),
                registry: built.registry,
                instances,
                leases: bootstrap.into_leases(),
            }),
            core,
            converting,
            normalization_source,
            ledger: Some(ledger_rx),
        },
        startup,
    )))
}

#[derive(Default)]
struct PlaneConfigFacts {
    route_auth: std::collections::BTreeMap<String, busbar_contract::json::Value>,
    /// SDK rc.2 (money ruling): each plane instance's `expected_units` (the operator's expectation per request of
    /// its ledger things), by instance name: what its port fills its declared things with at open.
    expected_units: std::collections::BTreeMap<String, std::collections::BTreeMap<String, f64>>,
    registrations: std::collections::BTreeMap<String, RegistrationFacts>,
}

#[derive(Clone)]
struct RegistrationFacts {
    callers: Vec<Box<str>>,
    token_exchanges: Vec<Box<str>>,
}

fn registration_facts(
    declared: &std::collections::BTreeMap<String, busbar_kernel::upstreams::Declared>,
) -> std::collections::BTreeMap<String, RegistrationFacts> {
    declared
        .iter()
        .map(|(name, split)| {
            (
                name.clone(),
                RegistrationFacts {
                    callers: split.caller_upstreams(),
                    token_exchanges: split.token_exchange_upstreams.clone(),
                },
            )
        })
        .collect()
}

fn specifications<'a>(
    instances: &'a [Configured],
    public_url: Option<&'a str>,
    facts: &'a PlaneConfigFacts,
    converting: bool,
) -> Vec<(KindCode, InstanceSpec<'a>)> {
    instances
        .iter()
        .map(|one| {
            let registrations = facts
                .registrations
                .get(&one.name)
                .filter(|_| one.kind == KindCode::Plane);
            (
                one.kind,
                InstanceSpec {
                    store_migration: None,
                    purpose: if converting {
                        busbar_plugin_loader::instance::OpenPurpose::ConvertUnstamped
                    } else {
                        busbar_plugin_loader::instance::OpenPurpose::Canonical
                    },
                    identity: &one.identity,
                    name: &one.name,
                    config_json: one.config.as_slice(),
                    limits: one.limits,
                    public_url,
                    caller_upstreams: registrations.map_or(&[], |r| r.callers.as_slice()),
                    token_exchange_upstreams: registrations
                        .map_or(&[], |r| r.token_exchanges.as_slice()),
                    route_auth: facts
                        .route_auth
                        .get(&one.name)
                        .filter(|_| one.kind == KindCode::Plane),
                    expected_units: facts
                        .expected_units
                        .get(&one.name)
                        .filter(|_| one.kind == KindCode::Plane),
                    private_reach: &one.private_reach,
                },
            )
        })
        .collect()
}

pub(crate) async fn prepare_serving(
    mut ready: BootstrapReady,
    process: &busbar_plugin_loader::process::ProcessResources,
    effective_images: super::boot::images::FileImages,
    cfg: &RootCfg,
    catalogs: &busbar_kernel::plane_driver::provider_catalog::ProviderCatalogs,
    guard: Guard,
) -> Result<ServingReady, String> {
    let candidate_secrets = super::min3_candidate_secrets::CandidateSecrets::prepare(
        &ready.sources.candidate_secrets,
        &effective_images,
        cfg,
        process,
    )?;
    ready.core = Arc::new(core_secrets_of(cfg, candidate_secrets.prefix()).await?);
    let serving = prepare_serving_owned(
        ready,
        effective_images,
        cfg,
        catalogs,
        guard,
        candidate_secrets,
        None,
    )?;
    // Boot's serving generation is the one that serves (a refusal ends the boot): its judged breaker source is
    // the process's from here on. An apply's waits for its publication (`min3_candidate::install_prepared`).
    install_plugin_breakers(process, serving.breaker_cfgs());
    Ok(serving)
}

fn prepare_serving_owned(
    ready: BootstrapReady,
    effective_images: super::boot::images::FileImages,
    cfg: &RootCfg,
    catalogs: &busbar_kernel::plane_driver::provider_catalog::ProviderCatalogs,
    guard: Guard,
    candidate_secrets: super::min3_candidate_secrets::CandidateSecrets,
    fixed_transports: Option<TransportSources>,
) -> Result<ServingReady, String> {
    let effective_images = Arc::new(effective_images);
    let mut provider_plan = super::min3_provider_plan::capture(&effective_images, cfg, catalogs)?;
    let BootstrapReady {
        sources,
        core,
        converting,
        normalization_source,
        ledger,
    } = ready;
    let channel_accounts = Arc::clone(&sources.channel_accounts);
    let before = &sources.instances;
    let images = effective_images.images.clone();
    // The walk's one enumerator (N3 point 3): the transport and plane images it opens instances of, the same
    // lists `plugin_breakers` judges a `plugins.breakers` block over.
    let transports = admitted_transports(&images);
    let planes = admitted_planes(&images, &effective_images.aliases);
    let sugars = candidate_secrets.sugars().clone();
    let binder = Arc::clone(candidate_secrets.binder());
    let prefix = Arc::clone(candidate_secrets.prefix());
    let registry = Arc::clone(candidate_secrets.registry());
    // PLUGIN-FAULT-POLICY v3, N3 point 3: boot's serving step and every apply judge each block over the
    // instances this generation opens. Every instance this generation's own registry leases gets the cell its
    // block resolved to; the process's source is left as it is until this generation is published (boot at
    // once, `prepare_serving`; an apply at its publication, `ServingReady::breaker_cfgs`).
    let breaker_cfgs = breaker_cfgs_of(
        plugin_breakers(cfg, &planes, &transports).map_err(|refused| refused.join("\n"))?,
    );
    if !registry.set_breaker_cfgs(Arc::clone(&breaker_cfgs)) {
        return Err("this generation's registry already carries a breaker source".into());
    }
    let mut instances = configured(cfg, &planes)?;
    let authored_auth: std::collections::BTreeSet<_> = instances
        .iter()
        .filter(|instance| instance.kind == KindCode::Auth)
        .map(|instance| instance.name.clone())
        .collect();
    let mut implicit_auth: std::collections::BTreeSet<String> = provider_plan
        .auth
        .iter()
        .filter(|instance| !authored_auth.contains(&instance.name))
        .map(|instance| instance.name.clone())
        .collect();
    instances.retain(|instance| instance.kind != KindCode::Auth);
    instances.extend(std::mem::take(&mut provider_plan.auth));
    if !converting {
        instances.extend(transports::configured(cfg, &registry, &transports)?);
    }
    let library = RegistrationLibrary::of(&registry, &instances, &cfg.providers, sugars.clone())?;
    let mut declared = if converting {
        Default::default()
    } else {
        declared_planes(&registry, &mut instances, &library)?
    };
    // The registrations' secret references resolve before anything serves, as `--validate` judges them
    // (`plane_refusals`): an unset `env:`, a missing `file:` or an undeclared secret instance refuses
    // the boot, never a member served with a credential it cannot read.
    for split in declared.values() {
        let owned = split.secret_refs();
        let unresolved = busbar_kernel::config_validate::unresolved_refs(
            owned.iter().map(|(what, r)| (what.clone(), r)),
            &super::native_secrets::NATIVE,
            candidate_secrets.resolver(),
        );
        if !unresolved.is_empty() {
            return Err(format!(
                "a registration's secret reference did not resolve: {}",
                unresolved.join("; ")
            ));
        }
    }
    // Each registration's `auth:` is bound before any seat composes over its table, and the
    // implicit instance its form needs is opened with the operator's: its credential stays a
    // reference the instance resolves through custody; the plane's bag never held it.
    let (registration_auth, registration_styles) =
        registration_bindings(&registry, &instances, &authored_auth, &mut declared)?;
    // H-OUTBOUND-AUTHZ §3.10: an implicit instance's `private_reach` and `insecure_transport` (taken off its
    // `connection` form) are logged and audited as an authored instance's are.
    busbar_kernel::config::min3::announce_implicit(
        declared
            .values()
            .flat_map(|split| split.implicit_keys())
            .collect::<Vec<_>>(),
    );
    implicit_auth.extend(registration_auth.iter().map(|one| one.name.clone()));
    instances.extend(registration_auth);
    provider_plan.styles.extend(registration_styles);
    let mut staged_catalogs = std::collections::BTreeMap::new();
    let registrations = declared
        .iter()
        .map(|(name, split)| {
            busbar_kernel::plane_driver::port_egress::SeatMemberSet::of(name, &split.definitions)
                .map(|seat| (name.clone(), seat))
        })
        .collect::<Result<std::collections::BTreeMap<_, _>, _>>()?;
    let mut next_destination = registrations
        .values()
        .flat_map(|seat| seat.members.iter().map(|member| member.destination.get()))
        .max()
        .map_or(Ok(0), |last| {
            last.checked_add(1)
                .ok_or("catalog destination IDs exhausted")
        })?;
    let mut next_need = registrations
        .values()
        .flat_map(|seat| seat.needs().map(|need| need.0))
        .max()
        .map_or(Ok(0), |last| {
            last.checked_add(1).ok_or("catalog Need IDs exhausted")
        })?;
    let mut allocate_need = || {
        let need = busbar_contract::conn::NeedId(next_need);
        next_need = next_need
            .checked_add(1)
            .ok_or("catalog Need IDs exhausted")?;
        Ok::<_, &str>(need)
    };
    // A converting boot declares no plane and serves nothing: its catalogs only select the providers
    // whose auth bindings open and settle (`provider_plan` above), so no catalog is staged.
    for (name, catalog) in catalogs.iter().filter(|_| !converting) {
        let registration = registrations
            .get(name)
            .ok_or_else(|| format!("plane {name}: catalog has no admitted registration owner"))?;
        let definitions = &declared
            .get(name)
            .ok_or("catalog owner lost its definitions")?
            .definitions;
        let mut allocations = super::min3_provider_catalog::Allocations::new();
        for pair in catalog.targets().keys() {
            let destination = busbar_kernel_egress::ports::DestinationId::new(next_destination);
            next_destination = next_destination
                .checked_add(1)
                .ok_or("catalog destination IDs exhausted")?;
            let need = allocate_need()?;
            let upgrade_need = allocate_need()?;
            allocations.insert(
                pair.clone(),
                super::min3_provider_catalog::Allocation {
                    destination,
                    need,
                    upgrade_need,
                    upstream: format!("catalog-{}", destination.get()).into(),
                },
            );
        }
        let staged = provider_plan.stage(cfg, catalog, &allocations, registration, definitions)?;
        staged_catalogs.insert(name.clone(), staged);
    }
    // The seats' hook plan is captured before the serving plan is drawn, so the implicit strategy
    // instances its member sets need (a member set naming a strategy word no configured hook
    // carries) are opened with the configured instances; a converting boot binds no seat and
    // opens none. Each seat's hooks also walk its section's member sets (XC-F10: a set whose
    // members attach differing `hooks:` lists refuses the configuration here).
    let section_groups = super::plane_seats::section_groups(
        &cfg.instance_sections(),
        &declared_paths(&registry, &instances)?,
    )?;
    let hook_plan = hooks::Plan::capture_pooled(cfg, &instances, &section_groups)?;
    if !converting {
        let implicit = hook_plan.implicit(cfg, &registry, &instances);
        instances.extend(implicit);
    }
    let mut leases = sources.leases()?;
    for (index, _, _) in &mut leases.opened {
        let old = before
            .get(*index as usize)
            .ok_or("bootstrap lease has no configured owner")?;
        let (next, candidate) = instances
            .iter()
            .enumerate()
            .find(|(_, one)| one.kind == old.kind && one.name == old.name)
            .ok_or("effective configuration removed a bootstrap instance")?;
        if old.identity != candidate.identity
            || old.config.as_slice() != candidate.config.as_slice()
            || old.limits != candidate.limits
            || old.private_reach != candidate.private_reach
        {
            return Err("effective configuration changes an opened bootstrap instance".into());
        }
        *index = u32::try_from(next).map_err(|_| "too many effective instances")?;
    }
    let core_names: Vec<&str> = instances
        .iter()
        .filter(|one| one.kind == KindCode::Secret)
        .map(|one| one.name.as_str())
        .collect();
    let plane_facts = PlaneConfigFacts {
        route_auth: route_auth(cfg, &registry, &instances)?,
        expected_units: cfg.plane_expected_units.clone(),
        registrations: registration_facts(&declared),
    };
    let specs = specifications(
        &instances,
        cfg.public_url.as_deref(),
        &plane_facts,
        converting,
    );
    let plan = registry
        .boot_plan_with_core(&specs, &sugars, &core_names)
        .map_err(|error| format!("{error:?}"))?;
    let mut rest = Vec::new();
    for (index, phase) in plan.steps {
        if phase == busbar_plugin_loader::instance::BootPhase::Rest {
            rest.push(index);
        } else if !leases
            .opened
            .iter()
            .any(|(held, held_phase, _)| *held == index && *held_phase == phase)
        {
            return Err("effective configuration introduces a new bootstrap dependency".into());
        }
    }
    if let Some(fixed) = &fixed_transports {
        fixed.check(&effective_images, &instances)?;
    }
    // A runtime candidate (it carries the boot's fixed transports) reopens neither the boot's
    // physical transports nor its exports: both stay the boot's instances for the process. The
    // kernel projects the candidate's export routes onto the boot sinks and marks a changed export
    // membership pending restart.
    let reserved = rest
        .into_iter()
        .filter(|index| {
            fixed_transports.is_none()
                || instances
                    .get(*index as usize)
                    .is_none_or(|one| !matches!(one.kind, KindCode::Transport | KindCode::Export))
        })
        .map(|index| {
            let (_, spec) = specs
                .get(index as usize)
                .ok_or("serving plan index is not configured")?;
            registry
                .reserve(spec)
                .map(|prepared| (index, prepared))
                .map_err(|error| format!("{error:?}"))
        })
        .collect::<Result<Vec<_>, String>>()?;
    drop(specs);
    let auth = reserved
        .iter()
        .filter(|(_, prepared)| prepared.kind() == KindCode::Auth)
        .map(|(_, prepared)| {
            let described = registry
                .described(prepared.identity())
                .ok_or("reserved auth image has no admitted description")?;
            let inbound = cfg.auth.as_ref().is_some_and(|auth| {
                auth.chain
                    .iter()
                    .chain(&auth.admin_auth)
                    .any(|entry| entry.name == prepared.name())
            });
            Ok(super::provisioning::ProvisioningAuth::described(
                prepared.name(),
                prepared.identity(),
                prepared.id(),
                inbound,
                described.facts,
                described.methods,
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let provisioning = super::provisioning::specifications(&cfg.min3, &auth)
        .map_err(|refusals| refusals.join("\n"))?;
    let work_bounds = work_bounds(&cfg.instance_sections(), |instance| {
        effective_images.grammar.section_key_of(instance)
    })?;
    let registration_rows = declared
        .iter()
        .filter_map(|(name, split)| {
            registrations.get(name).map(|seat| {
                super::plane_seats::registration_rows(
                    name,
                    split,
                    seat,
                    section_groups.get(name).map(|groups| groups.as_ref()),
                )
            })
        })
        .flatten()
        .collect();
    let built = Built {
        registry,
        sugars,
        secrets: Arc::clone(&prefix),
        binder,
        network: NetworkOwner::Serving(ServingConnector::new(network_inputs(cfg, &guard)?)),
    };
    Ok(ServingReady {
        candidate_secrets,
        fixed_transports,
        images: effective_images,
        channel_accounts,
        channel_limits: cfg.limits.clone(),
        hook_plan,
        provider_plan,
        provider_catalogs: catalogs.clone(),
        implicit_auth,
        staged_catalogs,
        auth_policy: cfg.min3.clone(),
        datagram_guard: guard.clone(),
        key_carriers: cfg
            .auth
            .as_ref()
            .map(|auth| auth.key_carriers())
            .transpose()?
            .unwrap_or_default(),
        request_body_cap: cfg.limits.request_body_max_bytes,
        built,
        shorthand_only: instances
            .iter()
            .filter(|instance| {
                instance.kind == KindCode::Secret && !cfg.secrets.contains_key(&instance.name)
            })
            .map(|instance| instance.name.clone())
            .collect(),
        instances,
        declared,
        library,
        registration_rows,
        leases,
        reserved,
        provisioning,
        core,
        prefix,
        public_url: cfg.public_url.clone(),
        converting,
        storeless: cfg.store.is_none(),
        normalization_source,
        section_groups,
        work_bounds,
        audiences: with_route_audiences(Default::default(), &cfg.min3.route_audiences)?,
        plane_facts,
        _bootstrap_registry: Arc::clone(&sources.registry),
        breaker_cfgs,
        ledger,
    })
}

pub(crate) struct ServingEnvironment<'a> {
    app: &'a busbar_kernel::state::App,
}

impl<'a> ServingEnvironment<'a> {
    pub(crate) fn new(app: &'a busbar_kernel::state::App) -> Self {
        Self { app }
    }
}

pub(crate) async fn finish(
    ready: ServingReady,
    startup: Startup,
    services: Option<Arc<KernelServices>>,
    work_binder: Arc<WorkBinder>,
    environment: Option<ServingEnvironment<'_>>,
    export_observers: &super::export_observer::ExportReservation,
) -> Result<
    (
        Startup,
        super::boot::workers::PreparedWorkers,
        super::exports::ports::Exports,
        Arc<Booted>,
    ),
    String,
> {
    let store = startup
        .store()
        .ok_or("S6 did not retain the admitted Store")?;
    let (startup, workers, exports, native) = finish_with_store(
        ready,
        store,
        Some(startup),
        services,
        work_binder,
        environment,
        export_observers,
    )
    .await?;
    Ok((
        startup.ok_or("initial native completion lost its admitted startup owner")?,
        workers,
        exports,
        native,
    ))
}

/// Initial boot retains Startup for conversion/re-exec; later generations borrow the admitted
/// CoreStore instead of reopening or reconstructing its writer. Both use the same actual opens.
pub(super) async fn finish_with_store(
    ready: ServingReady,
    core: Arc<busbar_kernel::persistence::facade::CoreStore>,
    startup: Option<Startup>,
    services: Option<Arc<KernelServices>>,
    work_binder: Arc<WorkBinder>,
    environment: Option<ServingEnvironment<'_>>,
    export_observers: &super::export_observer::ExportReservation,
) -> Result<
    (
        Option<Startup>,
        super::boot::workers::PreparedWorkers,
        super::exports::ports::Exports,
        Arc<Booted>,
    ),
    String,
> {
    if ready.converting && startup.is_none() {
        return Err("configuration conversion requires the original admitted startup owner".into());
    }
    // Runtime completion must use the durable reservation attached by the actual
    // configuration transaction, before any native OPEN. Initial completion runs
    // only after root boot has installed its confirmed NodeBook generation.
    let initial = startup.is_some();
    let generation = match (initial, environment.as_ref()) {
        (false, Some(environment)) => Some(
            environment
                .app
                .prepared_generation()
                .ok_or("native candidate has no reserved publication generation")?,
        ),
        (false, None) => return Err("serving composition has no candidate authority".into()),
        (true, Some(environment)) => Some(
            environment
                .app
                .config_generation
                .load(std::sync::atomic::Ordering::Acquire),
        ),
        (true, None) => None,
    };
    let ServingReady {
        candidate_secrets,
        fixed_transports,
        images,
        channel_accounts,
        channel_limits,
        hook_plan,
        provider_plan,
        mut provider_catalogs,
        implicit_auth,
        mut staged_catalogs,
        auth_policy,
        datagram_guard,
        key_carriers,
        request_body_cap,
        built,
        instances,
        declared,
        library,
        registration_rows,
        shorthand_only,
        leases,
        reserved,
        provisioning,
        _bootstrap_registry,
        breaker_cfgs: _,
        core: core_secrets,
        ledger: _,
        public_url,
        prefix,
        converting,
        storeless,
        normalization_source,
        section_groups,
        work_bounds,
        audiences,
        plane_facts,
    } = ready;
    // Decided at assembly, before the plan goes to the hook environment.
    let samples_head_times = hook_plan.samples_head_times();
    // A serving composition has a candidate environment; only a configuration conversion runs
    // without one.
    if environment.is_some() == converting {
        return Err("serving composition lost its candidate authority".into());
    }
    let hook_environment = environment
        .as_ref()
        .map(|environment| hooks::Environment::new(hook_plan, environment.app))
        .transpose()?;
    let hooks = hook_environment.as_ref();
    if let Some(hooks) = hooks {
        hooks.check_groups(&instances)?;
    }
    let specs = specifications(&instances, public_url.as_deref(), &plane_facts, converting);
    // REC_SEALED records (H-OUTBOUND-AUTHZ N1) are sealed under keys derived from core's at-rest key, the node's
    // `auth.signing_key` (as caller connections); without one, or with no `store:`, every sealed Need answers
    // DENIED (permanent), never UNAVAILABLE (an outage).
    let records = Arc::new(
        StoreRecords::new(Arc::clone(&core))
            .with_at_rest_key(core_secrets.signing_key.as_ref().map(|key| key.as_slice()))
            .with_storeless(storeless),
    );
    let super::provisioning::PreparedProvisioning {
        directory,
        holds,
        refresh,
    } = super::provisioning::prepare(Arc::clone(&core), Arc::new(LogEvents), provisioning).await?;
    // A push that names an operator CA (`PUSH_TRUST`) is resolved through the binder its instance was bound by.
    let push = Arc::new(
        StorePushQueue::new(Arc::clone(&core), Arc::new(RetryPolicyImpl::default()))
            .with_binder(Arc::clone(&built.binder))
            // DATA-PUSH-HELD-TARGET: held push targets are sealed under keys derived from the node's signing
            // secret and run as subjects the serving generation's standing re-check judges; without either no
            // target is held.
            .with_custody(
                core_secrets.signing_key.as_ref().map(|key| key.as_slice()),
                services.as_ref().and_then(|kernel| kernel.standing()),
            ),
    );
    let shared = Arc::new(Shared::new(
        records.clone(),
        push,
        core,
        work_binder,
        work_bounds,
        auth_policy.ticket_caps,
    ));
    // One trust book for every seat of this generation: the serving kernel's own judge over its durable
    // decision record, so the admin trust verbs and the planes' SIGHT/TRUST_* read and write the same book.
    let trust = services
        .as_ref()
        .and_then(|kernel| kernel.plane_trust_book())
        .map(Arc::new);
    // SEC-REVIEW-P2: a seat verify with no trust book approves every configured member. A node whose
    // config names no store binds its trust record to its process table; if that ever failed, it
    // refuses to serve rather than verify its planes' members against no book.
    if trust.is_none() && storeless {
        return Err(
            "this config names no `store:` and no trust decision record is attached to the \
             process table, so no plane member could be verified against a trust book; the node \
             refuses to serve"
                .into(),
        );
    }
    if trust.is_none() {
        tracing::warn!(
            "no durable trust decision record is attached: every native plane trust check answers unknown \
             (nothing a plane sights is served on trust)"
        );
    }
    // The generation's one dial journal, bound to its end post when its served planes are composed.
    let journal = Arc::new(super::plane_seats::SeatJournal::default());
    let seat = SeatShared {
        upstreams: declared
            .iter()
            .map(|(name, split)| (name.clone(), Arc::new(split.definitions.clone())))
            .collect(),
        catalogs: Default::default(),
        channel_budgets: channel_accounts.for_instances(
            &built.registry,
            &instances,
            &channel_limits,
        )?,
        breakers: channel_accounts.breakers_for_instances(&built.registry, &instances)?,
        signals: Arc::clone(&shared.signals),
        secrets: Arc::new(SpawnCustody(Arc::clone(&prefix))),
        kernel: Arc::new(Kernel::new()),
        table: ConnTable::installed(),
        section_groups,
        // Every seat's walk verifies its members against the same judge (ONE-PATH step 2).
        trust: trust.as_ref().map(|book| Arc::clone(book.judge())),
        plane_trust: trust.clone(),
        registration_auth: Default::default(),
        caller_grants: None,
        journal: Arc::clone(&journal),
        samples_head_times,
    };
    let mut steps = Steps {
        images: &images,
        registry: &built.registry,
        instances: &specs,
        services,
        trust,
        staged_trust: StagedTrust::default(),
        seats: Mutex::default(),
        inventory_inputs: Mutex::default(),
        invocations: Mutex::default(),
        shared: Arc::clone(&shared),
        directory: Arc::clone(&directory),
        core: Arc::clone(&core_secrets),
        secrets: prefix,
        built: &built,
        seat,
        probes: Mutex::default(),
        audiences,
        trust_approvals: auth_policy.trust.clone(),
        logins: None,
        connects: Mutex::default(),
        media: None,
    };
    // LEGACY-KEYFILE-MARKER r2 §3: before any converting open, hand the registry the plan's side-table
    // marks; the loader checks each against the image's D_SECRET_PATH and writes `$migrated` into the
    // bag of that one open only.
    let legacy_marks = if converting {
        super::migrate::legacy_marks()?
    } else {
        Vec::new()
    };
    for (name, pointers) in &legacy_marks {
        let pointers: Vec<&str> = pointers.iter().map(String::as_str).collect();
        built.registry.mark_legacy(name, &pointers);
    }
    let mut opened = leases.opened;
    let mut opened_auth = Vec::new();
    let mut export_doors = Vec::new();
    let mut opened_hooks = std::collections::BTreeMap::new();
    let mut opened_planes = Vec::new();
    // INTERFACE-MOVE row 26: the authorization origins the auth opens state, published at install.
    let staged_origins = busbar_plugin_loader::instance::authorization::StagedOrigins::default();
    // The opens stage their metric sinks: a candidate refused after this point leaves every
    // live series untouched; its generation publishes them when it serves
    // (`Booted::publish_metrics`).
    let (opens, staged_metrics) = busbar_kernel::recorder::staging(async {
        for (index, prepared) in reserved {
            let instance_id = prepared.id();
            let who = Namespace {
                plugin: Arc::from(prepared.identity()),
                name: Arc::from(prepared.name()),
                instance: prepared.id(),
                slot: prepared.slot(),
            };
            let plane = (prepared.kind() == KindCode::Plane).then(|| who.clone());
            let port = if prepared.kind() == KindCode::Auth {
                let prefix = steps.prefix();
                let needs = built.needs_for(
                    Arc::clone(&prefix),
                    Arc::clone(&records),
                    Arc::clone(&directory),
                );
                let opening = built
                    .registry
                    .open_auth_reserved_with_metadata(prepared, &needs, &prefix.refs())
                    .await
                    .map_err(|error| serving_auth_refusal(index, &who.name, &error))?;
                // INTERFACE-MOVE row 26: staged here, compared and audited only when this generation is
                // installed (`Booted::publish_authorization_origins`): a refused candidate writes nothing.
                staged_origins.stage(
                    &who.name,
                    &who.plugin,
                    opening.authorization.stated.as_deref(),
                );
                let port = Arc::clone(&opening.port);
                opened_auth.push(super::min3_auth::OpenedAuth {
                    who,
                    port: opening.port,
                    methods: opening.methods,
                    limits: opening.limits,
                    out_of_process: false,
                });
                Some(OpenedPort::Auth(port))
            } else if prepared.kind() == KindCode::Hook {
                // The line an admin hook write reads back: its own hook's refused open is
                // `hook_no_ack`, another's is `config_candidate_refused` naming it.
                let hook = hooks::open(
                    &built,
                    prepared,
                    steps.prefix(),
                    Arc::clone(&records),
                    Arc::clone(&directory),
                )
                .await
                .map_err(|error| {
                    busbar_kernel::config::open_refusal::line(
                        KindCode::Hook.word(),
                        &who.name,
                        format_args!(
                            "serving hook {index}: {}",
                            super::boot::walk::OpenText(&error)
                        ),
                    )
                })?;
                let port = Arc::clone(&hook.port);
                opened_hooks.insert(hook.who.name.to_string(), hook);
                Some(OpenedPort::Hook(port))
            } else {
                let kind = prepared.kind();
                steps
                    .open_reserved(index, prepared)
                    .await
                    .map_err(|error| match (&plane, &error) {
                        // G:18: a plane refusing its section is reported at the section key's own
                        // position in config.yaml, in 1.5.5's words.
                        (Some(who), OpenError::Config { text, .. }) => section_refusal(
                            &super::migrate::config_text().unwrap_or_default(),
                            images.grammar.section_key_of(&who.name),
                            text,
                        ),
                        _ => busbar_kernel::config::open_refusal::line(
                            kind.word(),
                            &who.name,
                            format_args!("serving open {index}: {error:?}"),
                        ),
                    })?
            };
            if let (Some(who), Some(OpenedPort::Plane(port))) = (plane, &port) {
                opened_planes.push((index, who, Arc::clone(port)));
            }
            if let Some(OpenedPort::Export(port)) = &port {
                let instance = instances
                    .get(index as usize)
                    .ok_or("opened export has no configured owner")?;
                let disk = Arc::new(busbar_kernel::export::pump::BoundDisk::new(
                    instance_id,
                    Arc::clone(&built.binder),
                    super::linked::disk_lane(),
                ));
                let door = busbar_kernel::export::pump::PortDoor::prepare(
                    &instance.name,
                    Arc::clone(port),
                    disk,
                    &instance.limits,
                    export_observers
                        .observer(&instance.name)
                        .ok_or("opened export has no reserved observation owner")?,
                    busbar_contract::clock::HostClock::system(super::egress_ports::tokio_sleep),
                );
                export_doors.push((instance.name.clone(), door));
            }
            opened.push((index, busbar_plugin_loader::instance::BootPhase::Rest, port));
        }
        Ok::<(), String>(())
    })
    .await;
    opens?;
    let walked = super::boot::walk::Booted {
        opened,
        deployment: leases.deployment,
    };
    if converting {
        let mut settled = Vec::new();
        let mut plane_checks = Vec::new();
        for (index, instance) in instances.iter().enumerate() {
            let identity = built
                .registry
                .identity_of(&instance.identity)
                .ok_or("CONFIG: settlement image is no longer admitted")?;
            let described = built
                .registry
                .described(&identity)
                .ok_or("CONFIG: settlement image has no describe")?;
            if instance.kind == KindCode::Plane {
                plane_checks.push((
                    section_key(&described, &instance.name),
                    described.registration_paths().map(str::to_owned).collect(),
                ));
            }
            let settlement_registry = if matches!(instance.kind, KindCode::Secret | KindCode::Store)
            {
                &_bootstrap_registry
            } else {
                &built.registry
            };
            if instance.kind == KindCode::Secret && shorthand_only.contains(&instance.name) {
                // Opened for a shorthand only: the document holds no `secrets.<name>` block to settle into.
                let _ = settlement_registry.take_settled(&instance.name);
                continue;
            }
            let answer = settlement_registry
                .take_settled(&instance.name)
                .ok_or_else(|| {
                    format!("CONFIG: instance {index} did not settle its converting CONFIG")
                })?;
            let marked = legacy_marks
                .iter()
                .find(|(name, _)| instance.kind == KindCode::Auth && *name == instance.name);
            if let Some((_, marked)) = marked {
                guard_legacy_marks(instance, &described, marked, &answer, &candidate_secrets)
                    .await?;
            }
            let index =
                u32::try_from(index).map_err(|_| "CONFIG: too many configured instances")?;
            if instance.kind == KindCode::Auth && implicit_auth.contains(&instance.name) {
                // Core's implicit binding of a provider has no authored block (as at normalization):
                // only a marked 1.5.5 credential is filed, as that provider's `api_key`, the
                // documented 1.6 shape.
                if marked.is_none() {
                    continue;
                }
                let provider = provider_plan
                    .bindings
                    .implicit
                    .iter()
                    .find(|one| *one.name == *instance.name)
                    .and_then(|one| match &one.credential {
                        busbar_kernel::auth_bindings::CredentialFrom::ProviderApiKey(p) => {
                            Some(p.to_string())
                        }
                        _ => None,
                    })
                    .ok_or_else(|| {
                        format!(
                            "CONFIG: `auth.{}`: a marked 1.5.5 credential binds no provider's api_key",
                            instance.name
                        )
                    })?;
                settled.push(settlement::provider_credential(index, &provider, answer)?);
                continue;
            }
            if instance.kind == KindCode::Auth
                && busbar_kernel::config::names_operator(instance.identity.trim())
            {
                // The operator definition is core's own: its credential is the 1.5.5 `token:` that
                // step 5 resolves and writes as `settings: {sha256}` once the instances opened.
                // The instance opened on the document as judged (the digest of no token), so its
                // settled bag is that placeholder, never an answer to file beside the `token:`.
                continue;
            }
            settled.push(settlement::migrating_answer(
                index, instance, &described, answer,
            )?);
        }
        // Temporary planes are never composed into seats or published. Keep bootstrap owners
        // while the record/config writers run, then close them before replacing this process.
        drop(opened_planes);
        let mut opened = walked.opened;
        opened.retain(|(index, _, _)| instances[*index as usize].kind != KindCode::Plane);
        let admission = startup.ok_or("CONFIG: conversion lost its admitted startup owner")?;
        let core = admission
            .store()
            .ok_or("CONFIG: conversion has no admitted core store")?;
        let keys = super::migrate_records::Keys::from_core(&core_secrets)?;
        let written = super::migrate::convert_and_finish_checked(
            Arc::clone(&core),
            keys,
            settled,
            Arc::new(move |text| settlement::candidate(text, &plane_checks, &library)),
        )
        .await?
        .ok_or("CONFIG: conversion lost its pending source plan")?;
        super::migrate::record_completed_changes(&written);
        drop(steps);
        drop(specs);
        return Err(super::migrate::restart(
            written,
            (
                opened,
                admission,
                core,
                built,
                shared,
                _bootstrap_registry,
                candidate_secrets,
                images,
            ),
            drop,
            super::migrate::reexec,
        ));
    }
    let mut normalized = Vec::new();
    let mut plane_checks = Vec::new();
    for (index, instance) in instances.iter().enumerate() {
        // Provider bindings synthesize these instances from admitted style metadata. They
        // have no authored identity-provider block to rewrite during normalization.
        if instance.kind == KindCode::Auth && implicit_auth.contains(&instance.name) {
            continue;
        }
        let identity = built
            .registry
            .identity_of(&instance.identity)
            .ok_or("CONFIG: normalization image is no longer admitted")?;
        let described = built
            .registry
            .described(&identity)
            .ok_or("CONFIG: normalization image has no describe")?;
        if instance.kind == KindCode::Plane {
            plane_checks.push((
                section_key(&described, &instance.name),
                described.registration_paths().map(str::to_owned).collect(),
            ));
        }
        let settlement_registry = if matches!(instance.kind, KindCode::Secret | KindCode::Store) {
            &_bootstrap_registry
        } else {
            &built.registry
        };
        let Some(mut answer) = settlement_registry.take_settled(&instance.name) else {
            continue;
        };
        if instance.kind == KindCode::Transport {
            let before = busbar_contract::secure::SecureJson::parse(&instance.config)
                .map_err(|_| "CONFIG: invalid transport config")?;
            let after =
                busbar_contract::secure::SecureJson::parse_settled(answer.config_json.as_slice())
                    .map_err(|_| "CONFIG: invalid transport CONFIG")?;
            if !before.view().same(after.view()) {
                return Err("CONFIG: a transport cannot normalize core-owned config".to_owned());
            }
            continue;
        }
        if !initial {
            // A runtime candidate (apply, reload, rollback, settings) builds its generation as a
            // stamped boot does (docs/migration-1.6.md, "Conversion and canonical settings"): an
            // instance that settles a supported older shape of its bag serves the canonical
            // settings it settled, which boot would also serve when its write-back fails. A
            // runtime candidate writes no file (an apply is live until the next reload or
            // restart), so what it cannot carry is refused: core config the instance hands back
            // for core to file (a conversion, which only a conversion boot files), and another
            // value at a position core writes before every open.
            let refused = || {
                format!(
                    "CONFIG: instance `{}` requires a new normalized configuration read",
                    instance.name
                )
            };
            if !answer.core_cfg.is_empty() {
                return Err(refused());
            }
            let (_, spec) = specs
                .get(index)
                .ok_or("CONFIG: normalized instance has no open specification")?;
            // Core's values are core's on both sides, kind-neutrally (the describe names the
            // positions): a plane may echo them in its settled bag or leave them out.
            let mut authored = busbar_contract::secure::SecureJson::parse(&instance.config)
                .map_err(|_| "CONFIG: invalid candidate authoring settings")?;
            described
                .write_core_values(
                    &mut authored,
                    spec.public_url,
                    spec.caller_upstreams,
                    spec.token_exchange_upstreams,
                    spec.route_auth,
                    spec.name,
                )
                .map_err(|error| format!("CONFIG: {error:?}"))?;
            let mut settled =
                busbar_contract::secure::SecureJson::parse_settled(answer.config_json.as_slice())
                    .map_err(|_| "CONFIG: invalid candidate normalized settings")?;
            described
                .write_core_values(
                    &mut settled,
                    spec.public_url,
                    spec.caller_upstreams,
                    spec.token_exchange_upstreams,
                    spec.route_auth,
                    spec.name,
                )
                .map_err(|_| refused())?;
            if !authored.view().same(settled.view()) {
                tracing::warn!(
                    instance = %instance.name,
                    "the candidate's settings for this instance are an older shape: it serves the \
                     canonical settings it settled; config.yaml is not rewritten at runtime \
                     (a restart writes them back)"
                );
            }
        }
        if let Some(retained) = declared.get(&instance.name) {
            let visible =
                busbar_contract::secure::SecureJson::parse_settled(answer.config_json.as_slice())
                    .map_err(|_| "CONFIG: invalid plane CONFIG")?;
            let complete = retained
                .reattach(&visible)
                .map_err(|errors| errors.join("; "))?;
            answer.config_json = complete
                .to_secure_vec()
                .map_err(|_| "CONFIG: cannot encode normalized plane config")?;
        }
        normalized.push(settlement::answer(
            u32::try_from(index).map_err(|_| "CONFIG: too many configured instances")?,
            instance,
            &described,
            answer,
        )?);
    }
    // A plane that converted an older section holding the operator's root inline handed the root back;
    // the normalization files it at `trust.<section>.<upstream>` (refusing one that differs from an
    // approval the operator holds), and this boot admits those counterparties with it.
    let settled_approvals = super::min3_trust::settled_approvals(&normalized)?;
    // CC-53: a plane settles its own audience word onto core's route audiences; this boot binds each
    // seat to them (the write-back files them for the next), so a plane is never served unbound.
    let settled_audiences = settled_route_audiences(&normalized, |index| {
        instances
            .get(index as usize)
            .filter(|instance| instance.kind == KindCode::Plane)
            .map(|instance| instance.name.as_str())
    })?;
    steps.audiences =
        with_route_audiences(std::mem::take(&mut steps.audiences), &settled_audiences)?;
    super::migrate::normalize_settled(
        normalization_source,
        normalized,
        Arc::new(move |text| settlement::candidate(text, &plane_checks, &library)),
    )
    .await?;
    for (section, approvals) in settled_approvals {
        let held = steps.trust_approvals.entry(section).or_default();
        for (upstream, approval) in approvals {
            held.entry(upstream).or_insert(approval);
        }
    }
    let environment = environment.ok_or("serving composition has no candidate authority")?;
    // The issuer of core credentials is settled once, now the planes have settled theirs: its
    // protected resources are the audiences, written and settled, of the plane instances that
    // serve HTTP routes, the same audiences their seats are bound to. Initial boot and every
    // reload pass here; until it is settled the generation's issuer fails closed.
    let mut protected_resources: Vec<String> = steps
        .audiences
        .iter()
        .filter(|(instance, _)| steps.images.grammar.serves_http(instance))
        .map(|(_, audience)| audience.clone())
        .collect();
    protected_resources.sort();
    protected_resources.dedup();
    busbar_kernel::issuer::seam::settle(environment.app.issuer(), protected_resources).await?;
    let generation = generation.ok_or("serving composition has no generation authority")?;
    let owners = super::min3_admin_auth::owners(
        environment.app,
        &auth_policy,
        &opened_auth,
        Arc::clone(&records),
    )?;
    let auth = Arc::new(
        super::min3_auth::AuthSet::new(
            opened_auth,
            &holds,
            owners,
            Duration::from_secs(auth_policy.unknown_key_refresh_s),
        )?
        .reading_keys_from(key_carriers),
    );
    // Hosted login (FINISH-g4 B): each `browser_login` button of this candidate is bound to the
    // auth instance this candidate opened for it, before the generation is published. Boot and
    // every runtime candidate (reload, apply, rollback) pass here. A login with no pinned origin
    // (BUSBAR-3177) is left unserved and warned by the bind, and the generation serves the others.
    // An image that declares no login, invalid login facts, no opened instance or a `public_url`
    // hosted login cannot redirect to refuses the generation: the boot exits with the text, a
    // reload keeps the serving one.
    let _unserved = busbar_kernel::auth::login::bind_native_logins(environment.app, auth.opened())?;
    steps.logins = Some(Arc::new(super::connect_mount::auth_logins(&auth)));
    use busbar_kernel::retry::{RetryPolicy, RetrySite};
    let retry = RetryPolicyImpl::default();
    let cache = Arc::new(busbar_kernel::custody::CredCache::new(
        auth_policy.outbound,
        move |attempt, error| retry.next(RetrySite::AuthOutbound, attempt, error),
        |key, event| {
            let action = match event {
                busbar_kernel::custody::CredEvent::Backoff => "outbound_credential_backoff",
                busbar_kernel::custody::CredEvent::NoLifetime => "outbound_credential_no_lifetime",
            };
            busbar_kernel::audit_ring::AUDIT.record_by(
                action,
                &format!("auth:{}:upstream:{}", key.auth_instance, key.upstream),
                busbar_kernel::audit_ring::OUTCOME_APPLIED,
                "system",
            );
        },
    ));
    let registered: std::collections::BTreeSet<(Box<str>, busbar_contract::dest::DestinationId)> =
        registration_rows
            .iter()
            .map(|row| (row.key.plane.clone(), row.destination))
            .collect();
    let rows = staged_catalogs
        .values_mut()
        .flat_map(super::min3_provider_catalog::StagedCatalog::take_auth_rows)
        .chain(registration_rows)
        .collect();
    let outbound = super::min3_outbound_auth::prepare(
        &provider_plan.bindings,
        rows,
        &auth,
        &provider_plan.styles,
        cache,
    )?;
    for (plane, destination) in registered {
        let binding = outbound.for_destination(&plane, destination)?;
        Arc::make_mut(
            steps
                .seat
                .registration_auth
                .entry(plane.into_string())
                .or_default(),
        )
        .insert(destination, binding);
    }
    let mut next_budgets = RequestBudgets::new();
    let mut next_limits = std::collections::BTreeMap::new();
    // The member-slot lock is held in this block alone: it is a std guard, and the candidate's
    // finish future (which must be `Send`) awaits trust admission right after it.
    {
        let mut retained_slots = channel_accounts
            .member_slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        retained_slots.retain(|_, weak| weak.strong_count() != 0);
        for (name, staged) in staged_catalogs {
            let groups = provider_plan
                .groups
                .get(&name)
                .ok_or("staged catalog has no retained member group policy")?
                .clone();
            let plan = provider_catalogs
                .remove(&name)
                .ok_or("staged catalog lost its exact resolved plan")?;
            let mut sealed = staged.seal(&outbound)?;
            for (pair, target) in plan.targets() {
                let destination = sealed
                    .associations
                    .get(pair)
                    .ok_or("catalog member has no sealed destination")?
                    .destination;
                let slots = sealed
                    .capacity
                    .get_mut(&destination)
                    .ok_or("catalog member has no concurrency account")?;
                let identity = (
                    plan.image.clone(),
                    plan.instance.clone(),
                    target.member.clone(),
                );
                let retained = retained_slots.entry(identity.clone()).or_default();
                if let Some(shared) = retained.upgrade() {
                    *slots = shared;
                } else {
                    *retained = Arc::downgrade(slots);
                }
                next_limits.entry(identity).or_insert_with(|| {
                    (
                        target
                            .max_concurrent
                            .unwrap_or(tokio::sync::Semaphore::MAX_PERMITS),
                        Arc::clone(slots),
                    )
                });
            }
            let key = (plan.image.clone(), plan.instance.clone());
            let (members, budgets) = {
                let published = channel_accounts
                    .request_budgets
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                super::plane_seats::lifetime_budgets(&plan, &sealed, published.get(&key))?
            };
            if !members.is_empty() {
                next_budgets.insert(key, members);
            }
            let catalog = super::plane_seats::CatalogSeat {
                plan: Arc::new(plan),
                sealed,
                groups,
                budgets,
            };
            steps.seat.catalogs.insert(name, Arc::new(catalog));
        }
    }
    let framers = match fixed_transports {
        Some(fixed) => fixed.framers,
        None => {
            // The carrier table is bound once, here, and held for the process: a reload keeps `fixed.framers`.
            let framers = super::min3_framers::NativeFramers::new(transports::table(
                transports::opened(&walked.opened, &specs),
            )?)
            .carrying_assigned()?;
            tracing::info!("{}", framers.carrier_line());
            // The hand-over: the connector dials each assigned carrier through its instance, its sessions charged
            // to the boot's process admission (Data class), once for the process. (A process boots once; only a
            // test process composes a second time, and it keeps the first hand-over, as the connector does.)
            let connector = super::connector::the();
            if !connector.carries_natively() {
                let storage = super::plane_node::node().dial_storage().ok_or(
                    "the native dial has no process account: the boot admission is not bound",
                )?;
                connector.carry_natively(framers.native_carriers(), storage)?;
            }
            framers
        }
    };
    // The generation's datagram carrier inputs, decided once and before any plane is composed: each seat's
    // RENDEZVOUS is built over them ([`Steps::compose_plane`]).
    steps.media = super::min3_media::MediaBoot::of(
        super::min3_media::datagram_transport(&framers),
        super::min3_media::host_certificate,
        datagram_guard,
        &auth_policy.route_media,
    );
    let hooks = hooks.ok_or("native planes have no frozen hook construction inputs")?;
    for (index, who, port) in opened_planes {
        let (_, spec) = specs
            .get(index as usize)
            .ok_or("opened plane has no configured owner")?;
        steps.admit_trust(spec.name).await?;
        steps
            .compose_plane(spec, who, port, hooks, &opened_hooks)
            .map_err(|error| format!("serving plane {index}: {error:?}"))?;
    }
    // TRUST-RELOAD-STAGE: the initial boot publishes nothing before it serves and a refused boot ends the
    // process, so its admissions enter the book now; a later generation's wait for its publication (the App's
    // swap commits them, [`busbar_kernel::state::App::stage_trust`]).
    let staged_trust = Arc::new(std::mem::take(&mut steps.staged_trust));
    let staged_trust = if initial {
        staged_trust.commit();
        None
    } else {
        Some(staged_trust)
    };
    let provisioning = super::provisioning::mounts(
        &auth_policy,
        &auth,
        environment.app,
        generation,
        request_body_cap,
        DEFAULT_CALL_BUDGET,
        Arc::clone(&environment.app.request_id_counter),
    )?;
    // CC-44: from here a plugin's FETCH through this generation's Needs rides the admitted client transport its
    // URL's scheme resolves to (the same carriers, charged to the same account), never a client of core's own.
    let fetch_storage = super::plane_node::node()
        .dial_storage()
        .ok_or("the FETCH transports have no process account: the boot admission is not bound")?;
    steps
        .built
        .network
        .io()
        .carry(framers.native_carriers(), fetch_storage);
    let transport_sources = TransportSources {
        framers: framers.clone(),
        configured: instances
            .iter()
            .filter(|one| one.kind == KindCode::Transport)
            .cloned()
            .collect(),
        images: images.transport_images(),
    };
    let core = core_secrets;
    let seats = steps
        .seats
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    let inventories = Arc::new(super::min3_physical::build_inventories(
        &seats,
        generation,
        &steps
            .inventory_inputs
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner),
    )?);
    let probes = steps
        .probes
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    let invocations = steps
        .invocations
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    let connects = Arc::new(
        steps
            .connects
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner),
    );
    let ticking = seats.clone();
    let booted = Arc::new(Booted {
        channel_accounts,
        staged_budgets: Mutex::new(Some(next_budgets)),
        staged_limits: Mutex::new(next_limits.into_values().collect()),
        resolver: Arc::clone(candidate_secrets.resolver()),
        breakers: Arc::new(super::adapters::SeatBreakers::new(
            steps.seat.breakers.into_values(),
        )),
        registry: built.registry,
        _bootstrap_registry,
        framers,
        transport_sources,
        inventories,
        _native_invocations: invocations,
        _opened: walked.opened,
        auth,
        provisioning,
        connects,
        config_version: environment.app.config_version,
        seats,
        core,
        deployment: walked.deployment,
        work: Arc::clone(&shared.work),
        runs_attached: AtomicBool::new(false),
        staged_trust,
        metrics: Mutex::new(Some(
            staged_metrics.configured(instances.iter().map(|i| (i.kind, i.name.as_str()))),
        )),
        authorization_origins: staged_origins,
        journal,
    });
    // Retain dormant maintenance until root has published the serving routes.
    let mut workers = super::boot::workers::PreparedWorkers::new();
    workers.push(refresh.run());
    for probe in probes {
        workers.push(probe);
    }
    let queue: Arc<StorePushQueue> = shared.push.clone();
    // PUSH-DELIVERY: one delivery worker per seat, woken by its own enqueues, over core's one guarded fetch.
    let fetch: Arc<busbar_kernel::plane_driver::port_fetch::PlaneFetch> =
        Arc::new(super::push_fetch::ConnectorPlaneFetch::root().plane_fetch());
    let push_policy: Arc<dyn busbar_kernel::retry::RetryPolicy> =
        Arc::new(RetryPolicyImpl::default());
    for seat in ticking {
        // DATA-PUSH-HELD-TARGET (designer 2A B4): the held-target refresh is assembled only for an instance whose
        // plane declares held push (D_HELD_PUSH); any other seat has no such task, timer or scan.
        if seat.driver.held_push() {
            workers.push(busbar_kernel::push::worker::refresh(
                Arc::clone(&queue),
                seat.who.clone(),
            ));
        }
        workers.push(busbar_kernel::push::worker::run(
            Arc::clone(&queue),
            seat.who.clone(),
            busbar_kernel::push::ConnectorPushSink::new(Arc::clone(&fetch)),
            Arc::clone(&push_policy),
            Some(Arc::clone(&seat.driver)),
        ));
        let queue = Arc::clone(&queue);
        workers.push(async move { seat.tick_task(queue).await });
    }
    tracing::info!("{}", booted.describe());
    Ok((
        startup,
        workers,
        super::exports::ports::Exports::new(export_doors)?,
        booted,
    ))
}

/// The refusal line when an auth instance does not open: the instance named as the operator wrote it
/// and the open error's own words (never its Debug form).
fn serving_auth_refusal(index: impl std::fmt::Display, name: &str, error: &OpenError) -> String {
    format!(
        "serving auth {index} (identity-providers.{name}): {}",
        super::boot::walk::OpenText(error)
    )
}

/// `--validate`'s line for a credential judgement (1.6 growth, D_JUDGE_CREDENTIAL): the image's refusal is
/// BUSBAR config_provider_credential_invalid naming the provider, the style and the reference as the operator wrote
/// it (`from`, never resolved material), with the image's text verbatim; any other error keeps the binding's
/// own words.
fn judged_credential_refusal(
    provider: &str,
    style: &str,
    from: &str,
    binding: &str,
    error: &OpenError,
) -> String {
    match error {
        OpenError::Config { text, .. } => {
            busbar_kernel::diagnostics::coded::config_provider_credential_invalid(format_args!(
                "provider '{provider}' {style} credential (from {from}) is invalid: {text}"
            ))
            .to_string()
        }
        _ => format!(
            "provider '{provider}' {style} binding `auth.{binding}` was refused: {}",
            super::boot::walk::OpenText(error)
        ),
    }
}

#[cfg(test)]
#[path = "tests/min3_boot.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/refusal_text.rs"]
mod refusal_text_tests;

#[cfg(test)]
#[path = "tests/plane_instances_tests.rs"]
mod plane_instances_tests;

#[cfg(test)]
#[path = "tests/seat_mount.rs"]
mod seat_mount;

/// The transport arm (W2-SW-TRANSPORT): every admitted MIN-3 transport image opened through
/// `Registry::open_transport` and published for the connector.
#[path = "min3_transports.rs"]
pub(crate) mod transports;

#[path = "min3_settled.rs"]
mod settlement;

/// The top-level key plane instance `instance`'s block is written under: the root term its describe
/// states, by core's one rule ([`busbar_kernel::config::recognizer::section_key`]).
fn section_key(described: &busbar_plugin_loader::instance::Described, instance: &str) -> String {
    let root_term = described
        .plane_describe()
        .and_then(|describe| describe.root_term);
    busbar_kernel::config::recognizer::section_key(root_term.as_deref(), instance).to_owned()
}

#[cfg(test)]
#[path = "tests/min3_settled_root_term.rs"]
mod settled_root_term_tests;

/// LEGACY-KEYFILE-MARKER r2 §5/§6 at step 5, for an auth instance the plan marked: each marked slot's
/// original reference is resolved in memory (never logged), the leak guard and B-S2 run over the
/// settled bag, and an instance that gave no settled answer is WARNed (A-M1: only then).
async fn guard_legacy_marks(
    instance: &Configured,
    described: &busbar_plugin_loader::instance::Described,
    marked: &[String],
    answer: &busbar_plugin_loader::instance::Settled,
    secrets: &super::min3_candidate_secrets::CandidateSecrets,
) -> Result<(), String> {
    use busbar_contract::json;
    use busbar_contract::secure::SecureJson;
    let shown = format!("auth.{}", instance.name);
    let bound = SecureJson::parse(&instance.config)
        .map_err(|_| format!("CONFIG: `{shown}`: its bound configuration is not JSON"))?;
    let settled = SecureJson::parse_settled(answer.config_json.as_slice())
        .map_err(|_| format!("CONFIG: `{shown}`: its settled configuration is not JSON"))?;
    let mut originals = std::collections::BTreeMap::new();
    for pointer in marked {
        let Some(slot) = settlement::at(bound.view(), pointer) else {
            continue;
        };
        // The slot's reference leaves the tree only as custody bytes; the reader reads them in place.
        let text = slot
            .to_secure_vec()
            .map_err(|_| format!("CONFIG: `{shown}`: `{pointer}` cannot be read"))?;
        let resolver = Arc::clone(secrets.resolver());
        let sugars = secrets.sugars().clone();
        let resolved = tokio::task::spawn_blocking(move || {
            let mut reader = json::Deserializer::from_slice(text.as_slice());
            let reference: busbar_contract::secret_ref::SecretRef =
                busbar_contract::secret_ref::context::deserialize(&mut reader, &sugars).ok()?;
            let held =
                busbar_contract::secret::SecretResolve::resolve_string(&*resolver, &reference)
                    .ok()?;
            let seal = busbar_kernel::seal::lend();
            // The resolved credential stays in wiping custody (credential typecheck: expose-copy).
            Some(busbar_contract::secure::SecureString::from(
                held.expose(&seal).trim_end_matches(['\r', '\n']),
            ))
        })
        .await
        .ok()
        .flatten();
        originals.insert(pointer.clone(), resolved);
    }
    let patterns: Vec<&str> = described
        .paths(busbar_plugin_sdk::records::tag::D_SECRET_PATH)
        .collect();
    settlement::guard_marked(
        &shown,
        bound.view(),
        settled.view(),
        &patterns,
        marked,
        &|pointer| originals.get(pointer).cloned().flatten(),
        &|file| std::fs::metadata(file).is_ok_and(|meta| meta.is_file()),
    )?;
    if !answer.answered {
        for pointer in marked {
            tracing::warn!(
                "`{shown}`: a 1.5.5 credential at `{pointer}` was kept as written; if it names a \
                 key file, write `{{file: <path>}}`"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/fixture_bootstrap.rs"]
pub(crate) mod fixture;

/// The store kit's open path (DES-STOREKIT r2 §2.1): S6's Needs, registry and seal, with default
/// limits and a new instance per handle; harness builds only.
#[cfg(feature = "test-harness")]
#[path = "tests/min3_store_kit.rs"]
pub(crate) mod store_kit;

/// `--validate`'s offline opener (LEDGER S-R38, P077). The configured secret instances whose images the loader
/// admitted as resolving offline (D_RESOLVES_OFFLINE; env, file: no network) open as boot's step 2a opens
/// them, and the kernel's secret axis resolves through them while this lives; each provider's outbound
/// binding whose credential they resolve then opens on that prefix, so the owning auth image's `open`
/// judges the credential as it does at boot. Nothing serves: every instance closes, and the axis forgets
/// the prefix, when this drops.
pub(crate) struct ValidateOpened {
    built: Built,
    prefix: Arc<BootSecrets>,
    _secrets: Vec<Arc<dyn busbar_ports::secret::SecretPort>>,
}

impl ValidateOpened {
    /// Open the offline secret instances `cfg` configures (its shorthand instances included), in the grammar's
    /// order, over `images`, and publish their prefix as the kernel's secret axis. Runs on the runtime every
    /// later resolution is dispatched onto.
    ///
    /// # Errors
    /// The first instance its image refuses, by name.
    pub(crate) async fn open(
        process: &busbar_plugin_loader::process::ProcessResources,
        images: busbar_plugin_loader::instance::Images,
        cfg: &RootCfg,
        guard: Guard,
    ) -> Result<Self, String> {
        let built = build(process, guard, cfg, images, None)?;
        let mut prefix = Arc::clone(&built.secrets);
        let mut secrets = Vec::new();
        for one in configured_secrets(cfg)? {
            // The loader-admitted fact (D_RESOLVES_OFFLINE, accepted only from a signer allowed to state it), never
            // the arrival: an image without it may need the network or operator settings, so boot judges it.
            let offline = built
                .registry
                .described(&one.identity)
                .is_some_and(|described| described.resolves_offline());
            if !offline {
                continue;
            }
            let spec = InstanceSpec {
                store_migration: None,
                purpose: busbar_plugin_loader::instance::OpenPurpose::Canonical,
                identity: &one.identity,
                name: &one.name,
                config_json: one.config.as_slice(),
                limits: one.limits,
                public_url: None,
                caller_upstreams: &[],
                token_exchange_upstreams: &[],
                route_auth: None,
                expected_units: None,
                private_reach: &one.private_reach,
            };
            let refused = |error: OpenError| {
                format!(
                    "secrets.{}: {}",
                    one.name,
                    super::boot::walk::OpenText(&error)
                )
            };
            let needs = built.bootstrap_needs_for(Arc::clone(&prefix));
            let prepared = built.registry.reserve(&spec).map_err(refused)?;
            let id = prepared.id();
            let port = built
                .registry
                .open_secret_reserved(prepared, &needs, &prefix.refs())
                .await
                .map_err(refused)?;
            let port =
                super::secret_custody::lifted::for_source(port, &one.identity, &built.sugars);
            prefix = prefix
                .with_opened(
                    &one.name,
                    busbar_kernel::custody::SecretSource {
                        instance: id,
                        port: Arc::clone(&port),
                    },
                )
                .map_err(|_| format!("secrets.{}: the secret prefix refused it", one.name))?;
            secrets.push(port);
        }
        // Publishes the prefix as the kernel's secret axis (`native_secrets::NATIVE`).
        drop(prefix.resolver(tokio::runtime::Handle::current(), built.sugars.clone()));
        Ok(Self {
            built,
            prefix,
            _secrets: secrets,
        })
    }

    /// Each admitted plane instance's own dry-run check (`Registry::check`,
    /// the plane's `check`) over exactly the bag a stamped boot opens it with: its section as
    /// [`plane_instances`] carries it, the registrations' core-owned fields lifted ([`declared_planes`]) and
    /// core's public URL and the instance's caller-mode registration names written. What the plane refuses at boot it refuses here, in its own words, so
    /// `--validate` and boot accept the same documents. Nothing opens and nothing serves.
    pub(crate) async fn plane_refusals(
        &self,
        cfg: &RootCfg,
        files: &super::boot::images::FileImages,
    ) -> Vec<String> {
        let registry = &self.built.registry;
        let planes: Vec<PlaneImage> = files
            .aliases
            .iter()
            .filter(|(identity, _)| {
                registry
                    .described(identity)
                    .is_some_and(|described| described.kind == KindCode::Plane)
            })
            .cloned()
            .map(|(identity, alias)| PlaneImage { identity, alias })
            .collect();
        let grammar = match cfg.grammar() {
            Ok(grammar) => grammar,
            Err(refused) => return vec![refused.0],
        };
        let mut instances = match plane_instances(
            &planes,
            &cfg.instance_sections(),
            &cfg.min3.insecure_transport,
            grammar,
        ) {
            Ok(instances) => instances,
            Err(refused) => return vec![refused],
        };
        let library = match RegistrationLibrary::of(
            registry,
            &instances,
            &cfg.providers,
            grammar.sugars.clone(),
        ) {
            Ok(library) => library,
            Err(refused) => return vec![refused],
        };
        let declared = match declared_planes(registry, &mut instances, &library) {
            Ok(declared) => declared,
            Err(refused) => return vec![refused],
        };
        let section_of = |name: &'_ str| -> String { grammar.section_key_of(name).to_owned() };
        let mut refusals = Vec::new();
        // The `trust:` approvals judged as admit judges them ([`Steps::admit_trust`]): one for an upstream its
        // plane does not configure refuses here as it refuses the boot.
        for (name, split) in &declared {
            let section = section_of(name);
            let approvals = cfg.min3.trust.get(&section);
            if let Err(refused) =
                super::min3_trust::counterparties(&section, split.definitions.names(), approvals)
                    .and_then(|_| {
                        super::min3_trust::unrooted_items(&section, &split.definitions, approvals)
                    })
            {
                refusals.push(refused);
            }
        }
        // The registrations' secret references, from the same parse boot opens them from: an unset `env:`, a
        // missing `file:` or an undeclared secret instance refuses here as it refuses the boot.
        for split in declared.values() {
            let owned = split.secret_refs();
            refusals.extend(busbar_kernel::config_validate::unresolved_refs(
                owned.iter().map(|(what, r)| (what.clone(), r)),
                &super::native_secrets::NATIVE,
                &busbar_kernel::config::secret::SecretResolver::builtins_only(),
            ));
        }
        let facts = match self.validation_plane_facts(cfg, files, &instances, declared) {
            Ok(facts) => facts,
            Err(refused) => {
                refusals.push(refused);
                return refusals;
            }
        };
        for (_, spec) in specifications(&instances, cfg.public_url.as_deref(), &facts, false) {
            if let Err(error) = registry.check(&spec).await {
                let section = section_of(spec.name);
                refusals.push(format!(
                    "`{section}`: {}",
                    super::boot::walk::OpenText(&error)
                ));
            }
        }
        refusals
    }

    /// Resolve registration auth only for the planes that consume the result in their dry-run bag.
    fn validation_plane_facts(
        &self,
        cfg: &RootCfg,
        files: &super::boot::images::FileImages,
        instances: &[Configured],
        mut declared: std::collections::BTreeMap<String, busbar_kernel::upstreams::Declared>,
    ) -> Result<PlaneConfigFacts, String> {
        use busbar_plugin_sdk::plane::tag::D_CALLER_UPSTREAMS_PATH;
        let registry = &self.built.registry;
        for one in instances {
            if registry.described(&one.identity).is_none_or(|description| {
                description.paths(D_CALLER_UPSTREAMS_PATH).next().is_none()
            }) {
                declared.remove(&one.name);
            }
        }
        if declared.values().any(|split| !split.parsed.is_empty()) {
            // As at serving boot, registration auth sees the admitted module identity and the
            // provider catalog's filled style, and may name only an authored auth instance.
            let catalogs = cfg
                .grammar
                .provider_catalogs()
                .ok_or("validation has no resolved provider catalogs")?;
            let plan = super::min3_provider_plan::capture(files, cfg, catalogs)?;
            let authored = cfg
                .identity_providers
                .iter()
                .filter(|(_, provider)| super::min3_auth::opens_instance(provider))
                .map(|(name, _)| name.clone())
                .collect();
            registration_bindings(registry, &plan.auth, &authored, &mut declared)?;
        }
        Ok(PlaneConfigFacts {
            registrations: registration_facts(&declared),
            // SDK rc.2: validation opens each plane with the operator's expectations, so an expectation of a
            // thing the plane does not ledger is refused here as at boot.
            expected_units: cfg.plane_expected_units.clone(),
            // Route auth facts describe the auth instances opened by serving.
            ..Default::default()
        })
    }

    /// Each configured export instance's own dry-run check (`Registry::check`, the exporter's `open` with
    /// `OPEN_DRY_RUN`) over the bag boot opens it with: what an export image refuses of its settings at boot
    /// (the request-log webhook's `delivery_timeout_secs: 0`, say) it refuses here, in its own words, as
    /// `export.<name>: <why>`. Nothing opens and nothing serves.
    pub(crate) async fn export_refusals(&self, cfg: &RootCfg) -> Vec<String> {
        use busbar_kernel::appbuild::instance_limits;
        let registry = &self.built.registry;
        let seal = busbar_kernel::seal::lend();
        let mut refusals = Vec::new();
        let refs = self.prefix.refs();
        for (name, def) in &cfg.export_defs {
            let Some(identity) = registry.identity_of(&def.module) else {
                continue;
            };
            if !registry
                .described(&identity)
                .is_some_and(|described| described.kind == KindCode::Export)
            {
                continue;
            }
            let config = match def.settings.encode() {
                Ok(config) => config.into_exposed(&seal),
                Err(error) => {
                    refusals.push(format!("export.{name}: {error}"));
                    continue;
                }
            };
            let reach = busbar_kernel::appbuild::instance_reach(cfg, "export", name);
            let spec = InstanceSpec {
                store_migration: None,
                purpose: busbar_plugin_loader::instance::OpenPurpose::Canonical,
                identity: &identity,
                name,
                config_json: &config,
                limits: instance_limits(cfg, "export", name),
                public_url: None,
                caller_upstreams: &[],
                token_exchange_upstreams: &[],
                route_auth: None,
                expected_units: None,
                private_reach: &reach,
            };
            if let Err(error) = registry.check_endpoints_with_refs(&spec, &refs).await {
                refusals.push(format!(
                    "export.{name}: {}",
                    super::boot::walk::OpenText(&error)
                ));
            }
        }
        refusals
    }

    /// Each provider whose `auth:` names an outbound style an admitted auth image declares, and whose credential
    /// an offline secret instance resolves, opened as boot opens it (its implicit `<provider>-outbound` binding,
    /// `auth_bindings::bind_providers`) and closed at once: the refusal of each one its image refuses, worded as
    /// BUSBAR-3125 "provider '<p>' <style> credential (from <reference>) is invalid: <why>". A credential
    /// served by an image the loader did not admit as resolving offline is not opened here (it may reach the
    /// network): boot judges it.
    pub(crate) async fn outbound_refusals(&self, cfg: &RootCfg, unset: &[String]) -> Vec<String> {
        use busbar_contract::secret::SecretAxis as _;
        use busbar_kernel::auth_bindings::{
            self, CredentialFrom, MemberView, ProviderAuth, ProviderPlan, ProviderView,
        };
        let styles = self.built.registry.outbound_styles();
        // A word no identity-providers instance owns is a style word: an unowned one is refused by
        // `bind_providers` with the published text (docs/configuration.md, the providers `auth` row).
        let checked: Vec<(&str, &str)> = cfg
            .providers
            .iter()
            .filter_map(|(name, provider)| {
                let word = provider.auth.as_ref()?.as_str();
                (!cfg.identity_providers.contains_key(word)).then_some((name.as_str(), word))
            })
            .collect();
        let views: Vec<ProviderView<'_>> = checked
            .iter()
            .filter_map(|&(name, word)| {
                let provider = cfg.providers.get(name)?;
                Some(ProviderView {
                    name,
                    protocol: provider.table.get("protocol").and_then(|p| p.as_str())?,
                    base_url: Some(&provider.base_url),
                    auth: ProviderAuth::Style(word),
                    has_api_key: true,
                    token_url: provider.token_url.as_deref(),
                    scope: provider.scope.as_deref(),
                    subject: provider.subject.as_deref(),
                })
            })
            .collect();
        let members: Vec<MemberView<'_>> = views
            .iter()
            .map(|view| MemberView {
                member: view.name,
                plane: "validate",
                image: "",
                provider: view.name,
                wire_format: None,
            })
            .collect();
        let bindings = match auth_bindings::bind_providers(&ProviderPlan {
            members: &members,
            providers: &views,
            rows: &[],
            styles: &styles,
            operator: &[],
        }) {
            Ok(bindings) => bindings,
            Err(refusals) => return refusals,
        };
        let seal = busbar_kernel::seal::acquire();
        let mut refusals = Vec::new();
        for implicit in &bindings.implicit {
            let CredentialFrom::ProviderApiKey(name) = &implicit.credential else {
                continue;
            };
            let Some(provider) = cfg.providers.get(name.as_ref()) else {
                continue;
            };
            let Ok(reference) = serde_json::to_string(&provider.api_key.authoring(&seal)) else {
                refusals.push(format!(
                    "provider '{name}': its credential reference cannot be encoded"
                ));
                continue;
            };
            let config = implicit.config_json(Some(&reference)).into_bytes();
            let spec = InstanceSpec {
                store_migration: None,
                purpose: busbar_plugin_loader::instance::OpenPurpose::Canonical,
                identity: &implicit.module,
                name: &implicit.name,
                config_json: &config,
                // The limits boot opens it with (`min3_provider_plan::implicit_limits`).
                limits: super::min3_provider_plan::implicit_limits(cfg, implicit),
                public_url: None,
                caller_upstreams: &[],
                token_exchange_upstreams: &[],
                route_auth: None,
                expected_units: None,
                private_reach: &[],
            };
            let described = cfg.grammar().map_or_else(
                |_| provider.api_key.describe(),
                |grammar| shorthand_of(&grammar.sugars, &provider.api_key),
            );
            let refs = self.prefix.refs();
            // Settings and endpoint declarations belong to the auth image even when the
            // credential is unavailable offline. Its ordinary check binds secret handles,
            // so it can judge those settings without resolving or inventing a credential.
            if let Err(error) = self
                .built
                .registry
                .check_endpoints_with_refs(&spec, &refs)
                .await
            {
                refusals.push(format!(
                    "provider '{name}' {} binding `auth.{}` was refused: {}",
                    implicit.style,
                    implicit.name,
                    super::boot::walk::OpenText(&error)
                ));
                continue;
            }
            // A deferred credential remains deferred, but its owner's settings check above
            // always runs. A source the loader did not admit as resolving offline is resolved only at boot.
            if !provider
                .api_key
                .source_module()
                .is_some_and(|module| super::native_secrets::NATIVE.resolves_offline(module))
                || unset.iter().any(|name| {
                    !name.is_empty()
                        && described
                            .split_once(':')
                            .is_some_and(|(_, value)| value == name)
                })
            {
                continue;
            }
            // 1.6 growth (D_JUDGE_CREDENTIAL): an image that states the judgement for this style judges the
            // resolved credential in its pure DRY_RUN check; its refusal is the provider's credential refusal.
            // An image that states none is not called, and its `open` below judges what it judges.
            if let Err(error) = self
                .built
                .registry
                .judge_credential(&spec, &implicit.style, &refs)
                .await
            {
                refusals.push(judged_credential_refusal(
                    name,
                    &implicit.style,
                    &described,
                    &implicit.name,
                    &error,
                ));
                continue;
            }
            let needs = self.built.bootstrap_needs_for(Arc::clone(&self.prefix));
            let opened = match self.built.registry.reserve(&spec) {
                Ok(prepared) => {
                    self.built
                        .registry
                        .open_auth_reserved(prepared, &needs, &refs)
                        .await
                }
                Err(error) => Err(error),
            };
            let Err(error) = opened else {
                continue;
            };
            refusals.push(match &error {
                OpenError::Config { text, .. } | OpenError::Failed { text, .. }
                    if text.starts_with("credential: ") =>
                {
                    busbar_kernel::diagnostics::coded::config_provider_credential_invalid(
                        format_args!(
                            "provider '{name}' {} credential (from {described}) is invalid: {}",
                            implicit.style,
                            &text["credential: ".len()..]
                        ),
                    )
                    .to_string()
                }
                _ => format!(
                    "provider '{name}' {} binding `auth.{}` was refused: {}",
                    implicit.style,
                    implicit.name,
                    super::boot::walk::OpenText(&error)
                ),
            });
        }
        refusals
    }
}

impl Drop for ValidateOpened {
    fn drop(&mut self) {
        super::native_secrets::NATIVE.withdraw_opened(&self.prefix);
    }
}

/// A reference as the operator wrote it: `word:value` (1.5.5's `env:VAR`, `file:/path`) when it is one declared
/// sugar's single setting, the reference's module naming the sugar's word, declaring plugin or one of its aliases
/// (a bound read names the instance the sugar selects); else its source metadata alone. The value is the locator
/// the operator wrote, never resolved material.
fn shorthand_of(sugars: &Sugars, reference: &SecretRef) -> String {
    let SecretRef::Source(source) = reference else {
        return reference.describe();
    };
    // A reference's settings are its locator (a variable name, a path), never resolved material.
    let seal = busbar_kernel::seal::lend();
    let Ok(Some(serde_json::Value::Object(settings))) = source
        .settings
        .encode()
        .map(|encoded| serde_json::from_slice(encoded.expose(&seal)).ok())
    else {
        return reference.describe();
    };
    let mut only = settings.iter();
    let (Some((key, serde_json::Value::String(value))), None) = (only.next(), only.next()) else {
        return reference.describe();
    };
    sugars
        .iter()
        .find(|sugar| {
            sugar.setting == *key
                && (sugar.plugin == source.module
                    || sugar.word == source.module
                    || sugar.aliases.contains(&source.module))
        })
        .map_or_else(
            || reference.describe(),
            |sugar| format!("{}:{value}", sugar.word),
        )
}

#[cfg(test)]
mod limit_bounds {
    /// DEFAULT_CALL_BUDGET is 1 s. It is handed to `hooks::Environment` and
    /// `provisioning::mounts`, which need a booted generation's opened instances; only the value is
    /// pinned here.
    #[test]
    fn default_call_budget_holds_at_its_boundary() {
        assert_eq!(
            super::DEFAULT_CALL_BUDGET,
            std::time::Duration::from_secs(1)
        );
    }
}
