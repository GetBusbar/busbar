// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::HashMap;
use std::sync::Arc;

use busbar_kernel::store::LaneRuntime;

pub use busbar_kernel::topology::{worker_stripe, worker_stripes};

pub use busbar_kernel::plane_driver::slots::runtime_slot_key;

pub mod activation;
mod admission_gate;
/// The publication section's quiet name (`work_count::quiet_sections_named` counts it).
pub use admission_gate::PUBLICATION_SECTION;
mod bound_keys;
mod selected_rates;
pub use selected_rates::SelectedRateAdmission;
pub(crate) use selected_rates::{SelectedCommitRejected, SelectedRateRejected};

/// `Clone` is the config-apply enabler: cloning an `App` shares the live-state `Arc`s (store, auth,
/// governance — the things that must SURVIVE a config change) and deep-copies the
/// config-derived collections (lanes, member sets, hooks, …). So `apply` builds the next snapshot as
/// `let mut next = (*current).clone(); /* mutate config-derived fields */` and `AppHandle::swap`s it,
/// while in-flight requests keep serving on the old snapshot and the SAME breaker/latency state.
#[derive(Clone)]
pub struct App {
    /// TELEMETRY BANK slots for THIS config generation (see `telemetry.rs`): every hot-path metric
    /// site resolves its pre-registered per-thread slot through this table instead of building a
    /// recorder key per emission. Rebuilt whenever a new snapshot changes the member set/lane label space
    /// (`build_app` / config apply); identical label sets re-intern to the same process-lifetime
    /// slots, so counts accumulate monotonically across generations. Observation only — THE RULE:
    /// enforcement counts never go through the bank.
    pub(crate) tslots: Arc<crate::telemetry::AppSlots>,
    /// THE FALLBACK PLANE'S RUNTIME SLOT KEY — the interned `runtime_slot_key` of the plane that
    /// DECLARES itself fallback ([`crate::plane_driver::dispatch::fallback_decl`]; a key naming no plane when none
    /// does), under which THIS config generation's runtime object rides in [`App::plane_slots`], the
    /// same opaque slot every other registered plane carries its own runtime object in. Resolved ONCE
    /// at build (`appbuild` / the test fixture) so the money-path read ([`App::engine_tables_view`])
    /// is a single cheap `plane_slots` lookup + ONE downcast, never the interning `runtime_slot_key`
    /// call.
    /// An ABSENT slot — the featureless binary boots with no fallback plane configured, so none was
    /// inserted — reads as the substrate-resident empty view, never a panic. Neutral: names no wire format.
    pub fallback_runtime_key: &'static str,
    /// Native admin routes retained with this complete application generation.
    pub port_seats: Arc<[crate::plane_driver::port::PortSeat]>,
    /// The served path's breakers as `/stats` reads them, registered by the root with the seats that
    /// record into them ([`crate::breaker_readout`]); `None` = no seat walks a member.
    pub breaker_readout: Option<Arc<dyn crate::breaker_readout::BreakerReadout>>,
    pub exports: Arc<crate::export::plugin::Exports>,
    /// The composition root's rules this generation was built under
    /// ([`crate::appbuild::RootRules`]): every build after it (an apply, a rebuild, a
    /// dry run) is judged by them.
    pub root_rules: Arc<dyn crate::appbuild::RootRules>,
    pub(crate) publication_generation: Option<Arc<crate::config::generation::Reservation>>,
    /// The composition root's projection of the configuration this generation was built from
    /// ([`crate::appbuild::ConfigProjection`]); `None` when the root bound none.
    pub config_projection: Option<Arc<dyn std::any::Any + Send + Sync>>,
    /// Sanitized configuration captured when this generation was built. This contains no raw
    /// settings backup and does not assert physical activation of boot-bound resources.
    pub configured_view: Option<Arc<crate::config::readback::ConfiguredView>>,
    /// Private exact consumed-source binding; contains no raw operator data.
    pub document_source_fingerprints: Option<crate::config::document_patch::SourceFingerprints>,
    /// The base file's operator-backed `identity-providers` definitions as last read from disk
    /// (OPERATOR-FROM-ADMITTED-AUTH §3.6.1): set by boot and `POST /config/reload`, carried
    /// unchanged by every other build. An apply or validate body is held to it.
    pub operator_file_defs: Arc<crate::config::OperatorFileDefs>,
    /// The grammar this generation's configuration was read under: what an admin edit of it reads
    /// the running shorthand by. `Unbound` until a build binds it.
    pub grammar: crate::config::GrammarField,
    /// Configured changes whose physical activation needs a restart. Cleared only at boot.
    pub config_pending_restart: Vec<String>,
    /// The root listener settings this generation serves in the clear under their explicit acceptance
    /// (#359 SEC-L1), named in the `node.boot` posture as `plaintext_listener`.
    pub plaintext_listeners: Vec<&'static str>,
    pub(crate) boot_restart_root: Option<Arc<crate::config::restart::Root>>,
    pub(crate) boot_restart_source: Option<Arc<crate::config::restart::Source>>,
    /// Generation-local observations of synchronous ordinary plane refresh callbacks.
    pub plane_refresh: activation::PlaneRefreshReport,
    /// The kernel's own tables over the member-set and member sections this generation resolved: the
    /// read seam's answer when no plane contributed a runtime of its own (a door-served plane walks
    /// these sections through its door).
    pub config_tables: Arc<busbar_kernel::plane_driver::route_tables::ConfigTables>,
    pub store: Arc<dyn LaneRuntime>,
    /// THE OPERATIONAL LIMITS THIS GENERATION GOES LIVE WITH (`limits:` resolved). Published
    /// process-wide by [`AppHandle::swap`] at the moment the generation is installed — never while it
    /// is being built or judged, so a refused apply's limits are never in force (BUSBAR-1.6.0.md THE
    /// DESIGN §6 item 8). `None` for a hand-built test generation, which publishes nothing.
    pub limits: Option<crate::config::LimitsResolved>,
    /// THE NEUTRAL PER-SESSION SUBSTRATE ([`crate::session::SessionStore`]) — PROCESS-LIFETIME, reused
    /// across `build_app_from_config` applies, because a session's state
    /// (today the gate's cleared-scan set; tomorrow any tenant) must survive a config swap or every
    /// apply would forget every live session. Present unconditionally (an empty bounded map is cheap);
    /// whether the gate hot path CONSULTS it is the operator opt-in `incremental_scan`.
    pub session_store: Arc<crate::session::SessionStore>,
    /// Operator opt-in (env `BUSBAR_INCREMENTAL_SCAN`) for the gate's incremental-scan tenant. `false`
    /// (the default) ⇒ every gate screens the full projection every turn, byte-identical to 1.5.4; the
    /// firing sites pass `incremental: None`. Env-driven, not config, so activating it does not touch
    /// the `config-schema.snapshot.json` baseline.
    pub incremental_scan: bool,
    pub auth: Arc<crate::auth::AuthMiddleware>,
    /// The validated plugin registry: every admitted plugin row, read by the admin plugin surfaces
    /// and the config validation of plugin references. Cheap to clone (Arc-backed).
    pub plugin_registry: Arc<dyn busbar_contract::plugin_rows::PluginRows>,
    /// The raw `hooks:` registry (name → definition) as configured, for the Admin API v1 hooks READ
    /// surface (`GET /api/v1/admin/hooks`). This is the DEFINITION set; the native hook bindings
    /// resolve their own attachments from the configuration they serve. Empty
    /// when no hooks are configured. Read-only after construction; the config-plane mutation surface
    /// swaps a new `App` snapshot rather than mutating this in place.
    pub hook_registry: HashMap<String, crate::config::HookCfg>,
    /// The config generation's UNION OF EXPORT PROJECTIONS — the union across every configured
    /// `export:` instance of the flows (and fields) it subscribes to. Built ONCE per config apply
    /// from the resolved `export:` block, never per request.
    ///
    /// THE COMPUTE GATE:
    /// the read runs ONLY when something declared it, never call-then-discard. Nothing subscribed ⇒
    /// core never assembles the records of that flow at all. It supersedes the one-off
    /// `export::request_log_configured()` boolean this replaced — one mechanism for "did anybody ask
    /// for this", not two.
    pub(crate) export_projections: crate::export::projection::ProjectionUnion,
    /// The `global_hooks:` list — names fired on every request (plus any hook with inline `global:
    /// true`). Carried for the hooks read surface so a definition can report whether it is globally
    /// wired. Read-only after construction.
    pub global_hooks: Vec<String>,
    /// Hook names defined in the BASE config file (pre-overlay). `PUT /api/v1/admin/hooks/{name}` on a
    /// base hook is a 409 (edit the file, don't shadow it); API-registered (overlay) hooks replace
    /// freely. Immutable after boot.
    pub base_hook_names: std::collections::HashSet<String>,
    /// The raw `groups:` registry (name → definition) as the EFFECTIVE config resolves it (base +
    /// overlay), for the Admin API v1 groups READ + MUTATION surface (`GET/POST/PUT/DELETE
    /// /api/v1/admin/groups`). This is the source-of-truth `GroupCfg` map — distinct from the LOSSY
    /// projection in `cost.groups()` (which buckets limits per window and drops `child_default`).
    /// A group mutation swaps a new `App` snapshot (clone → mutate this map → re-validate → rebuild
    /// `cost` via `CostBasis::with_groups`), never mutating in place. Empty when none configured.
    pub groups_registry: std::collections::BTreeMap<String, crate::config::GroupCfg>,
    /// Group names defined in the BASE config file (pre-overlay). A `PUT`/`DELETE` on a base group is
    /// a 409 (edit config.yaml — the API cannot silently shadow or subtract operator file config, and
    /// the additive overlay can't durably remove a base group); API-created (overlay) groups mutate
    /// freely. Immutable after boot — mirrors `base_hook_names`.
    pub base_group_names: std::collections::HashSet<String>,
    /// The EFFECTIVE `identity-providers:` NAMED-DEFINITION map (base `config.yaml` + the overlay's
    /// API-applied entries). The READ side of the generic named-map admin CRUD
    /// (`GET /api/v1/admin/identity-providers[/{name}]`); the WRITE side never mutates this in place
    /// — it rewrites the overlay section and rebuilds a whole `App` from disk, exactly as
    /// `PUT /config/settings` does, because an IdP change re-resolves the auth + admin chains.
    pub identity_providers: crate::config::IdentityProviders,
    /// The EFFECTIVE `export:` NAMED-DEFINITION map — the exporter twin of `identity_providers`,
    /// serving `GET /api/v1/admin/export[/{name}]`. The lowered runtime projection lives in the
    /// recorder / plugin-route table, never here.
    pub export_defs: crate::config::ExportDefs,

    /// Per-principal ADMIN MUTATION rate limiter. Arc-shared across apply snapshots so the
    /// windows survive every swap.
    pub(crate) mutation_limiter: Arc<crate::ratelimit::MutationLimiter>,
    /// THE LOGIN ATTEMPT LIMITER's node state (source buckets, alarm, breakers, admin door, audit
    /// gate), carried across a config reload like `mutation_limiter`; each build publishes its
    /// policy into it.
    pub(crate) login_guard: Arc<crate::auth::login_limits::LoginGuard>,
    /// The admin side's state (the config VERSION HISTORY, typed and filled by the admin service),
    /// behind the admin seam's one slot. Arc-shared across apply snapshots (survives every swap).
    pub admin: Arc<crate::admin::seam::AdminSlot>,
    /// The ADMIN auth chain (`admin_auth:` module names, default: the operator credential) — executed by
    /// the auth middleware for `/admin` paths. Empty identifies no one: there is no open posture.
    pub admin_chain: Vec<String>,
    /// The RESOLVED admin auth modules — every `admin_auth:` entry opened through the auth kind's
    /// registry (1.5.2 admin-plane identity provider). Keyed by the config module name (the same string
    /// `admin_chain` names and `role_bindings.<module>` binds); the operator credential is held apart
    /// (`AdminAuthChain::operator`), opened over its token's digest. Each external module's call
    /// is offloaded off the reactor (a plugin can do blocking JWKS/introspection I/O).
    /// Rebuilt on boot AND reload (`build_app_from_config`), Arc-shared so `App::clone` is cheap.
    pub admin_modules: Arc<crate::auth::AdminAuthChain>,
    pub native_admin: Option<Arc<crate::auth::native_admin::NativeAdmin>>,
    /// The configured data chain, as a listener slot binds it: what judges a head no route carries
    /// (a line session's credential, the token exchange's). `None`: no data chain is configured,
    /// so nobody is admitted there.
    pub native_data: Option<Arc<crate::auth::native_chain::NativeChain>>,
    /// The opened native auth instances' verdict-cache partitions, by identity-provider name: what
    /// `POST /auth/cache/flush` drops. `None`: no native auth instance was opened.
    pub native_verdicts: Option<Arc<crate::auth::verdicts::NativeVerdicts>>,
    /// The RESOLVED hosted-login methods (`auth.methods:`, 1.5.2) — each opened as a login
    /// capable `kind: auth` plugin over ABI v2, keyed by the config method/module name (insertion
    /// order = login-page button order). Carries the CORE-only confidential-client secret and the
    /// `browser_login` flag. `GET /auth/token` renders a button per method with a button and drives
    /// its begin/callback. Rebuilt on boot AND reload; Arc-shared for cheap `App::clone`.
    pub(crate) login_methods: Arc<crate::auth::login::LoginMethods>,
    /// busbar's PUBLIC base origin (top-level `public_url:`, 1.5.2) — the origin the hosted login
    /// page builds its `/auth/token` authorize/redirect links from and shows devs as their BYOK
    /// `base_url` (verbatim, no `/v1`). `None` ⇒ no hosted login (config_validate requires it when
    /// any `browser_login` method is configured). Rebuilt on every apply/reload.
    pub public_url: Option<String>,
    /// THE ISSUER OF CORE CREDENTIALS (the core-issuer design, section 2): built on every boot and reload, with
    /// or without an issuer settings block, and serving nothing until its preconditions hold
    /// (`public_url`, a core store, a protected resource). `None` only in a build that links no
    /// owner (`crate::issuer::seam`); the composition root always installs one.
    ///
    /// OPAQUE: the owner (`busbar-core-oauth2`) depends on the kernel one-way, so the kernel carries
    /// its handle and hands it back through the seam, and never looks inside.
    pub issuer: Option<crate::issuer::seam::IssuerHandle>,
    /// DEMOTIONS THAT OUTLIVE THE PROCESS THAT TOOK THEM — the write side of the durable quarantine
    /// record, and the reason a restart no longer hands a demoted upstream its approval back.
    ///
    /// Arc-shared across config applies for the same reason the two fields above are, and with one
    /// extra: the durable sink is attached to it ONCE at boot, so an instance rebuilt on an apply
    /// would be an instance with no sink — a quarantine that stopped being written down because
    /// somebody edited an unrelated section of config. See [`crate::trust::demotion`].
    pub demotion_record: Arc<crate::trust::demotion::DemotionRecord>,
    /// THE NODE'S AMENDMENT JOURNAL: every hook or export content access this node seals,
    /// and the sink that makes them durable. The SAME instance on every generation — the one the
    /// node's governance owns ([`crate::governance::GovState::amendments`]), carried across every
    /// config apply — and an instance, never a process static, so two nodes never share one. Its
    /// durable sink is bound on it once at boot, as the demotion record's is.
    pub amendments: Arc<crate::audit::amend::NodeAmendments>,
    /// PLANE DISPATCH for this config generation: which plane an inbound path belongs to, and — for
    /// an audience-bound plane — what a token presented there must carry and where a refused caller
    /// is told to go. Consulted by the auth middleware on every request, which is why it is a
    /// prebuilt table rather than a per-request derivation.
    pub planes: Arc<crate::plane_driver::dispatch::PlaneDispatch>,
    /// THE TYPE-ERASED PLANE SLOT MAP, keyed by each plane's stable decl key — the app-state seam
    /// an extracted plane crate contributes its runtime object through, without core naming that
    /// object's type. `PlaneDecl::claims`/`admission` already read a plane's object through exactly
    /// this kind of erasure (`&dyn Any`), and this map generalises it to an owned, `App`-carried slot.
    ///
    /// Every registered plane reads its runtime object ONLY through this map: each plane's own typed
    /// `App` field was deleted, and that plane's own accessor downcasts its slot inside its own
    /// module, so nothing OUTSIDE that module names its runtime type. Every extracted plane follows
    /// the same pattern (the D4 step, now complete, mirrors this across every registered plane).
    ///
    /// Absent from this map is the same fact as an unconfigured plane: a plane the operator did not
    /// configure contributes no slot (see [`crate::plane_driver::registry::PlaneDecl::build`]).
    pub plane_slots: std::collections::BTreeMap<&'static str, Arc<dyn std::any::Any + Send + Sync>>,
    /// LAW 7 — this generation's configured plane sections (`RootCfg::plane_sections`). `None` only on
    /// a test fixture that states none, where every linked plane counts as configured.
    pub plane_sections: Option<std::collections::BTreeSet<&'static str>>,
    /// Per-module `max_admin_scope:` ceilings (from the auth chain entries) - consulted at admin
    /// scope resolution.
    pub auth_scope_caps: std::collections::HashMap<String, String>,
    /// `auth.role_bindings:` - module -> role -> operator policy (nested by module). Read by
    /// the admin authorization resolution and the governance re-key; an unbound role grants
    /// nothing (fail closed). Private: read through [`App::role_bindings`], changed only through
    /// [`App::rebind`] / [`App::role_bindings_mut`], which empty `bound_keys` first, so no key
    /// bound under bindings that changed is ever served.
    role_bindings: crate::config::RoleBindings,
    /// The keys `role_bindings` has bound for the principals this generation admitted
    /// ([`App::bound_key`]). A clone starts empty: a generation never reuses another's keys.
    bound_keys: bound_keys::BoundKeys,
    /// The config.yaml path busbar booted from — `POST /api/v1/admin/config/reload` re-runs the boot
    /// disk-load pipeline against it. `None` (tests / ephemeral) ⇒ reload is `invalid_request`.
    pub config_path: Option<std::path::PathBuf>,
    /// The providers.yaml path (same role as `config_path`).
    pub providers_path: Option<std::path::PathBuf>,
    /// Original CLI/environment catalog override, distinct from the resolved catalog filename.
    /// Without an explicit override, reload must honor the effective providers_file setting.
    pub providers_override: Option<std::path::PathBuf>,
    /// Retired launch variables the root reports as process inputs in the admin config tree. The
    /// root fills it from its retired-variable table; lower crates spell no name.
    pub retired_launch_env: Vec<&'static str>,
    /// The typed Store-backed runtime config anchor. The historical field name is retained for
    /// callers; it never contains a path. `None` is locked management. The base-config Store
    /// remains the anchor across applies, including changes to the effective governance Store.
    pub overlay_path: Option<Arc<crate::config::overlay::OverlayStore>>,
    /// Monotonic config version — `0` at boot, incremented by each API config apply (the swap builds
    /// the next snapshot with `config_version + 1`). Process-local (resets on restart) and not on
    /// `GET /api/v1/admin/info`; drift detection compares `config_generation`.
    pub config_version: u64,
    /// The DURABLE config generation (ADMIN-API-1.6 6.1): the Store row `busbar.config.generation.v1`,
    /// advanced by compare-and-set to `max(stored, prior) + 1` before every publication, so it never
    /// repeats across restarts (unlike `config_version`). One cell is shared by every snapshot of a handle.
    pub config_generation: Arc<std::sync::atomic::AtomicU64>,
    /// `auth.require_if_match`: a guarded config mutation without `If-Match` is 428.
    pub require_if_match: bool,
    /// Anti-sprawl cap on keys BOUND TO ONE GROUP.
    /// Because a `user:<sub>` leaf IS the principal, this is effectively "max keys per principal".
    /// `0` = unlimited (default). Enforced at `POST /keys`; carried on the snapshot so a config apply
    /// can change it (survives `App::clone`).
    pub max_keys_per_principal: usize,
    /// Anti-sprawl cap on the NUMBER of groups a mint may AUTO-PROVISION
    /// (`limits.max_auto_provisioned_groups`). The key cap bounds a group's contents; this bounds
    /// the tree's SHAPE, which a `mint`-scope credential could otherwise grow without bound
    /// `0` = unlimited (default). Carried on the snapshot for the same reason as
    /// `max_keys_per_principal`.
    pub max_auto_provisioned_groups: usize,
    /// governance runtime (virtual keys + budgets/limits store). `None` = disabled.
    pub governance: Option<std::sync::Arc<crate::governance::GovState>>,
    /// The SECRET RESOLVER seam: resolves a config [`crate::config::SecretRef`] to bytes via
    /// the built-in `env`/`file` modules or a loaded `kind: secret` plugin. Held so the TLS listener
    /// (built after `build_app` returns) resolves cert/key/CA references through the same seam that
    /// resolved provider keys and the admin credential at build time.
    pub secret_resolver: std::sync::Arc<crate::config::secret::SecretResolver>,
    /// The resolved COST RULES (rate card + budget groups + flat fee), rebuilt with the config on
    /// every apply/reload while `governance` (the token ledger) survives the swap - which is what
    /// makes a rate-card correction reprice every past and future derived figure on the next read.
    pub cost: std::sync::Arc<crate::cost::CostBasis>,
    /// Current immutable selected-resource rules. Native candidate publication installs this
    /// alongside its CostBasis; absence never authorizes a selected attempt.
    pub selected_policy: Option<Arc<crate::governance::selected_policy::SelectedPolicy>>,
    pub(crate) selected_predecessor:
        Option<Arc<crate::governance::selected_policy::SelectedPolicy>>,
    pending_selected_policy: Option<
        Arc<std::sync::Mutex<Option<crate::governance::selected_policy::PendingSelectedPolicy>>>,
    >,
    /// THIS CANDIDATE'S TRUST ADMISSIONS (TRUST-RELOAD-STAGE): read and judged while it was prepared, put in the
    /// one trust book every generation shares only at its publication ([`AppHandle`]'s swap, after its last
    /// refusal), so a candidate refused at any step leaves the book as it was. Committed once; a copy of a
    /// published App holds an emptied set.
    staged_trust: Option<Arc<crate::trust::plane_book::StagedTrust>>,
    /// The native candidate's one-shot ledger handover at the final admission boundary.
    staged_request_budgets: Option<Arc<dyn Fn() + Send + Sync>>,
    /// The directory the signed plugin tarballs live in (`plugins.dir`, default `plugins`). Carried
    /// on the snapshot so the Admin API plugin catalog (`GET /api/v1/admin/plugins?type=store`) and
    /// the install/remove/reload endpoints operate on the SAME directory the boot store-load
    /// resolves against — one source of truth, and it survives config swaps (`App::clone` copies it).
    pub plugins_dir: std::path::PathBuf,
    /// The whole `plugins.*` block (master switch + trust + floors) — re-used at admin-install to
    /// RE-VERIFY an uploaded plugin server-side (the client is never trusted) and to project each
    /// catalog entry's trust verdict. Carried on the snapshot (not a global) so it is testable and
    /// survives swaps.
    pub plugins_cfg: crate::config::PluginsCfg,
    /// The composition root's PLUGIN ADMISSION ([`crate::preflight::RootInstall`]'s `admission`,
    /// over the one trust builder boot admits plugins under): every admin moment that judges a
    /// plugin (catalog, install, inspect, rollback) resolves `plugins_cfg` through it and through
    /// nothing else, so the operator surface reports the verdict boot reaches. `None` = no root
    /// installed one.
    pub plugin_admission: Option<&'static dyn crate::admission::PluginAdmission>,

    /// The self-serve (token-exchange) key lifetime in seconds, resolved from `auth.key_ttl`
    /// (`parse_duration_secs`, default [`crate::governance::mint_policy::DEFAULT_KEY_TTL_SECS`] = 90d). This is where
    /// the Step-1 `auth.key_ttl` field is finally READ: `POST /auth/token` mints every self key with
    /// `exp = now + self_key_ttl_secs`. Rebuilt on every apply/reload with the rest of the snapshot.
    pub self_key_ttl_secs: u64,
    /// The RESOLVED mint policy (`auth.policy:`, 1.6.0), built once at boot from the config and read
    /// on every mint: the deployment-wide TTL ceiling (`max_ttl`) + allowed binding modes + the
    /// per-role `mint_ceilings` (the delegated-app-admin caps, review H2/H3). `Default` (empty) = no
    /// policy ⇒ byte-identical pre-1.6.0 behavior. See [`crate::governance::mint_policy::MintPolicy`].
    pub mint_policy: std::sync::Arc<crate::governance::mint_policy::MintPolicy>,
    /// Per-request correlation-id generator: `fetch_add(1, Relaxed)` stamps a fresh `u64` on every
    /// inbound request (see [`App::next_request_id`]), so a routing DECISION (the hook seam) can be
    /// joined to its OUTCOME (the response tap) and per-request log lines are correlatable — a
    /// single monotonic atomic, never a UUID/String, so it costs no per-request allocation, RNG
    /// draw, or syscall on the hot path.
    ///
    /// SEEDED ONCE AT BOOT from OS entropy (`state::seed_request_id_counter`), not zero, so ids are
    /// a real cross-restart join key (two runs of the process don't restamp the same small integers
    /// starting at 1) — see that function's doc for the entropy source + fallback.
    ///
    /// Lives on `App` (not a bare `static AtomicU64`) so it is Arc-shared like `store`/
    /// `probe_schedule`: a config apply's `(*current).clone()` and a REBUILD's carry-over from
    /// `prior` (`build_app_from_config`) both keep the SAME counter instance, so ids stay monotonic
    /// across a config reload the way `admin`/`mutation_limiter` already do — and it is
    /// constructible per-test (no hidden global), matching this file's existing "no global mutable
    /// state" convention for live per-process counters (see `QueuedDepth`, `VersionLog`).
    pub request_id_counter: Arc<std::sync::atomic::AtomicU64>,
    /// The live PLUGIN HTTP ROUTE TABLE: the collision-checked, namespace-confined
    /// `{path, method}` → owning-plugin index behind every registered plugin route (`/metrics`, a
    /// hook's `/feedback`). Carried on the snapshot (Arc-shared for cheap `App::clone`) so the mounted
    /// route handler resolves the CURRENT owner on every request — a hot-swapped telemetry plugin never
    /// leaves a stale route. Empty until an export/hook plugin declares a route; an empty table
    /// is inert (no mounts, `declared_auth` returns `None`, so the auth middleware is unaffected).
    pub plugin_routes: Arc<crate::plugin_routes::PluginRouteTable>,
    /// The plugin-route PATHS this PROCESS can actually serve: the [`plugin_routes`] table's path set
    /// as it stood at BOOT, carried forward byte-identical through every rebuild
    /// (`build_app_from_config` inherits it from `prior`; only a fresh boot, `prior == None`, seeds it).
    ///
    /// It is deliberately NOT `plugin_routes.paths()` of the current snapshot: each declared path is
    /// registered on the axum router once, at boot, and a config apply swaps only `Arc<App>` — the
    /// router is never rebuilt. So a config that ADDS a path (an `export:` exposition instance where
    /// none existed at boot) is durably stored and live on the snapshot, yet the path keeps 404ing
    /// until a restart. This is the only thing that knows the difference, and it is what lets a config
    /// mutation tell the operator "restart required" instead of silently no-opping
    /// ([`crate::plugin_routes::paths_awaiting_restart`]).
    pub boot_route_paths: Arc<std::collections::HashSet<String>>,
    /// The plane SECTIONS this generation's configuration writes whose plane the process did not
    /// open at boot ([`crate::appbuild::RootRules::planes_awaiting_restart`]): stored and
    /// validated, given no slot, and served from the next restart. Sorted; empty when every
    /// written plane is served.
    pub planes_awaiting_restart: Vec<String>,
}

pub struct AppParts {
    pub fallback_runtime_key: &'static str,

    /// Native admin routes retained with this complete application generation.
    pub port_seats: Arc<[crate::plane_driver::port::PortSeat]>,
    pub exports: Arc<crate::export::plugin::Exports>,

    pub root_rules: Arc<dyn crate::appbuild::RootRules>,

    pub config_projection: Option<Arc<dyn std::any::Any + Send + Sync>>,

    pub config_tables: Arc<busbar_kernel::plane_driver::route_tables::ConfigTables>,

    pub store: Arc<dyn LaneRuntime>,

    pub limits: Option<crate::config::LimitsResolved>,

    pub session_store: Arc<crate::session::SessionStore>,

    pub incremental_scan: bool,

    pub auth: Arc<crate::auth::AuthMiddleware>,

    pub plugin_registry: Arc<dyn busbar_contract::plugin_rows::PluginRows>,

    pub hook_registry: HashMap<String, crate::config::HookCfg>,

    pub global_hooks: Vec<String>,

    pub base_hook_names: std::collections::HashSet<String>,

    pub groups_registry: std::collections::BTreeMap<String, crate::config::GroupCfg>,

    pub base_group_names: std::collections::HashSet<String>,

    pub identity_providers: crate::config::IdentityProviders,

    pub export_defs: crate::config::ExportDefs,

    pub admin: Arc<crate::admin::seam::AdminSlot>,

    pub admin_chain: Vec<String>,

    pub admin_modules: Arc<crate::auth::AdminAuthChain>,

    pub public_url: Option<String>,

    pub issuer: Option<crate::issuer::seam::IssuerHandle>,

    pub demotion_record: Arc<crate::trust::demotion::DemotionRecord>,

    pub amendments: Arc<crate::audit::amend::NodeAmendments>,

    pub planes: Arc<crate::plane_driver::dispatch::PlaneDispatch>,

    pub plane_slots: std::collections::BTreeMap<&'static str, Arc<dyn std::any::Any + Send + Sync>>,

    pub plane_sections: Option<std::collections::BTreeSet<&'static str>>,

    pub auth_scope_caps: std::collections::HashMap<String, String>,

    pub role_bindings: crate::config::RoleBindings,

    pub config_path: Option<std::path::PathBuf>,

    pub providers_path: Option<std::path::PathBuf>,

    pub overlay_path: Option<Arc<crate::config::overlay::OverlayStore>>,

    pub config_version: u64,

    pub max_keys_per_principal: usize,

    pub max_auto_provisioned_groups: usize,

    pub governance: Option<std::sync::Arc<crate::governance::GovState>>,

    pub secret_resolver: std::sync::Arc<crate::config::secret::SecretResolver>,

    pub cost: std::sync::Arc<crate::cost::CostBasis>,

    pub plugins_dir: std::path::PathBuf,

    pub plugins_cfg: crate::config::PluginsCfg,

    pub plugin_admission: Option<&'static dyn crate::admission::PluginAdmission>,

    pub self_key_ttl_secs: u64,

    pub mint_policy: std::sync::Arc<crate::governance::mint_policy::MintPolicy>,

    pub request_id_counter: Arc<std::sync::atomic::AtomicU64>,

    pub plugin_routes: Arc<crate::plugin_routes::PluginRouteTable>,

    pub boot_route_paths: Arc<std::collections::HashSet<String>>,

    pub planes_awaiting_restart: Vec<String>,
}

#[must_use]
pub fn planes_awaiting_restart_added(installed: &App, previous: &App) -> Vec<String> {
    awaiting_restart_added(
        &installed.planes_awaiting_restart,
        &previous.planes_awaiting_restart,
    )
}

pub(crate) fn awaiting_restart_added(installed: &[String], previous: &[String]) -> Vec<String> {
    installed
        .iter()
        .filter(|s| !previous.contains(s))
        .cloned()
        .collect()
}

struct SnapshotFields {
    root_rules: Arc<dyn crate::appbuild::RootRules>,
    amendments: Arc<crate::audit::amend::NodeAmendments>,
    request_id_counter: Arc<std::sync::atomic::AtomicU64>,
    config_version: u64,
    public_url: Option<String>,
    login_methods: Arc<crate::auth::login::LoginMethods>,
    export_projections: crate::export::projection::ProjectionUnion,
}

fn snapshot_fields(
    root_rules: Arc<dyn crate::appbuild::RootRules>,
    amendments: Arc<crate::audit::amend::NodeAmendments>,
    request_id_counter: Arc<std::sync::atomic::AtomicU64>,
    config_version: u64,
    public_url: Option<String>,
    login_methods: Arc<crate::auth::login::LoginMethods>,
    export_projections: crate::export::projection::ProjectionUnion,
) -> SnapshotFields {
    SnapshotFields {
        root_rules,
        amendments,
        request_id_counter,
        config_version,
        public_url,
        login_methods,
        export_projections,
    }
}

impl App {
    /// `advanced.wait_for_commit` as this generation went live with it: a field of the generation
    /// the request was admitted under (no lock, no lookup, no clone), so a request never sees it
    /// change mid-flight; a new value arrives with the next generation. Off for a generation with
    /// no resolved limits.
    #[must_use]
    #[inline]
    pub fn wait_for_commit(&self) -> bool {
        self.limits
            .as_ref()
            .is_some_and(|limits| limits.wait_for_commit)
    }

    /// Actual predecessor captured by appbuild; never an earlier App or policy history.
    pub fn selected_predecessor(
        &self,
    ) -> Option<&crate::governance::selected_policy::SelectedPolicy> {
        self.selected_predecessor.as_deref()
    }

    pub fn prepare_selected_policy(
        &mut self,
        pending: crate::governance::selected_policy::PendingSelectedPolicy,
    ) -> Result<(), String> {
        if self.prepared_generation().is_none()
            || self.pending_selected_policy.is_some()
            || !pending.matches_candidate(&self.cost, self.selected_predecessor())
        {
            return Err("selected policy does not belong to this reserved candidate".into());
        }
        self.selected_policy = None;
        self.pending_selected_policy = Some(Arc::new(std::sync::Mutex::new(Some(pending))));
        Ok(())
    }

    /// A group-only change on this unpublished copy of the current App (admin group create,
    /// replace, delete; mint auto-provisioning): the groups and the CostBasis are replaced
    /// together, and a current selected policy is re-prepared for the new CostBasis against its
    /// unchanged actual targets. AppHandle's publication gate activates it as it activates a
    /// reload's, so no App is ever published with a policy compiled for other cost rules.
    pub fn replace_groups(
        &mut self,
        groups: std::collections::BTreeMap<String, crate::config::GroupCfg>,
    ) -> Result<(), Vec<String>> {
        if self.pending_selected_policy.is_some() || self.selected_predecessor.is_some() {
            return Err(vec![
                "a group change applies only to the published App, not a prepared candidate".into(),
            ]);
        }
        let cost = Arc::new(self.cost.with_groups(&groups));
        if let Some(current) = self.selected_policy.clone() {
            let pending = current.regroup(&groups, Arc::clone(&cost))?;
            self.selected_policy = None;
            self.selected_predecessor = Some(current);
            self.pending_selected_policy = Some(Arc::new(std::sync::Mutex::new(Some(pending))));
        }
        self.cost = cost;
        self.groups_registry = groups;
        Ok(())
    }

    fn check_selected_preparation(&self, prior: &App) -> Result<(), String> {
        match &self.pending_selected_policy {
            Some(pending) => {
                let pending = pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if pending.as_ref().is_none_or(|pending| {
                    !pending.matches_candidate(&self.cost, prior.selected_policy.as_deref())
                }) {
                    return Err("selected policy candidate has a stale predecessor or cost".into());
                }
                let same_governance = match (&self.governance, &prior.governance) {
                    (Some(next), Some(current)) => Arc::ptr_eq(next, current),
                    _ => false,
                };
                if !same_governance {
                    return Err(
                        "selected policy candidate requires the original shared governor".into(),
                    );
                }
            }
            None if self.selected_predecessor.is_some() => {
                return Err("selected policy candidate has no prepared replacement".into());
            }
            None => {
                if self
                    .selected_policy
                    .as_ref()
                    .is_some_and(|policy| !policy.matches_cost(&self.cost))
                {
                    return Err("selected policy no longer matches the candidate cost rules".into());
                }
            }
        }
        Ok(())
    }

    /// The durable epoch reserved for this unpublished candidate by its retained transaction.
    /// A boot has no transaction reservation and uses its separately confirmed initial identity.
    pub fn prepared_generation(&self) -> Option<u64> {
        self.publication_generation
            .as_ref()
            .filter(|held| held.pending())
            .map(|held| held.epoch())
    }

    /// Stage the native lifetime request budgets on this exact candidate. The handover must be
    /// infallible and idempotent because an in-place edit may clone a published App.
    pub fn stage_request_budgets(
        &mut self,
        publish: Arc<dyn Fn() + Send + Sync>,
    ) -> Result<(), String> {
        if self.prepared_generation().is_none() || self.staged_request_budgets.is_some() {
            return Err("request budgets do not belong to this reserved candidate".into());
        }
        self.staged_request_budgets = Some(publish);
        Ok(())
    }

    /// Hold this unpublished candidate's trust admissions until its publication (TRUST-RELOAD-STAGE): the
    /// swap that publishes it commits them after its last refusal, and a refused candidate drops them.
    pub fn stage_trust(
        &mut self,
        staged: Arc<crate::trust::plane_book::StagedTrust>,
    ) -> Result<(), String> {
        if self.prepared_generation().is_none() || self.staged_trust.is_some() {
            return Err("staged trust does not belong to this reserved candidate".into());
        }
        self.staged_trust = Some(staged);
        Ok(())
    }

    pub(crate) fn assemble(
        parts: AppParts,
        tslots: Arc<crate::telemetry::AppSlots>,
        export_projections: crate::export::projection::ProjectionUnion,
        mutation_limiter: Arc<crate::ratelimit::MutationLimiter>,
        login_methods: Arc<crate::auth::login::LoginMethods>,
        login_guard: Arc<crate::auth::login_limits::LoginGuard>,
    ) -> Self {
        let AppParts {
            fallback_runtime_key,
            port_seats,
            exports,
            root_rules,
            config_projection,
            config_tables,
            store,
            limits,
            session_store,
            incremental_scan,
            auth,
            plugin_registry,
            hook_registry,
            global_hooks,
            base_hook_names,
            groups_registry,
            base_group_names,
            identity_providers,
            export_defs,
            admin,
            admin_chain,
            admin_modules,
            public_url,
            issuer,
            demotion_record,
            amendments,
            planes,
            plane_slots,
            plane_sections,
            auth_scope_caps,
            role_bindings,
            config_path,
            providers_path,
            overlay_path,
            config_version,
            max_keys_per_principal,
            max_auto_provisioned_groups,
            governance,
            secret_resolver,
            cost,
            plugins_dir,
            plugins_cfg,
            plugin_admission,
            self_key_ttl_secs,
            mint_policy,
            request_id_counter,
            plugin_routes,
            boot_route_paths,
            planes_awaiting_restart,
        } = parts;
        let SnapshotFields {
            root_rules,
            amendments,
            request_id_counter,
            config_version,
            public_url,
            login_methods,
            export_projections,
        } = snapshot_fields(
            root_rules,
            amendments,
            request_id_counter,
            config_version,
            public_url,
            login_methods,
            export_projections,
        );
        Self {
            tslots,
            fallback_runtime_key,
            port_seats,
            breaker_readout: None,
            exports,
            root_rules,
            publication_generation: None,
            config_projection,
            configured_view: None,
            document_source_fingerprints: None,
            operator_file_defs: Arc::default(),
            grammar: crate::config::GrammarField::default(),
            providers_override: providers_path.clone(),
            retired_launch_env: Vec::new(),
            config_pending_restart: Vec::new(),
            plaintext_listeners: Vec::new(),
            boot_restart_root: None,
            boot_restart_source: None,
            plane_refresh: activation::PlaneRefreshReport::default(),
            config_tables,
            store,
            limits,
            session_store,
            incremental_scan,
            auth,
            plugin_registry,
            hook_registry,
            export_projections,
            global_hooks,
            base_hook_names,
            groups_registry,
            base_group_names,
            identity_providers,
            export_defs,
            mutation_limiter,
            login_guard,
            admin,
            admin_chain,
            admin_modules,
            native_admin: None,
            native_data: None,
            native_verdicts: None,
            login_methods,
            public_url,
            issuer,
            demotion_record,
            amendments,
            planes,
            plane_slots,
            plane_sections,
            auth_scope_caps,
            role_bindings,
            config_path,
            providers_path,
            overlay_path,
            config_version,
            bound_keys: Default::default(),
            config_generation: Arc::default(),
            require_if_match: false,
            max_keys_per_principal,
            max_auto_provisioned_groups,
            governance,
            secret_resolver,
            cost,
            selected_policy: None,
            selected_predecessor: None,
            pending_selected_policy: None,
            staged_trust: None,
            staged_request_budgets: None,
            plugins_dir,
            plugins_cfg,
            plugin_admission,
            self_key_ttl_secs,
            mint_policy,
            request_id_counter,
            plugin_routes,
            boot_route_paths,
            planes_awaiting_restart,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn from_test_parts(parts: AppParts) -> Self {
        Self::assemble(
            parts,
            Arc::new(crate::telemetry::AppSlots::default()),
            crate::export::projection::ProjectionUnion::default(),
            Arc::new(crate::ratelimit::MutationLimiter::new()),
            Arc::new(crate::auth::login::LoginMethods::empty()),
            Arc::default(),
        )
    }

    /// `POST /auth/cache/flush`: drop the verified identities cached for `module`'s instance (every
    /// instance when `None`) and answer how many. The native instances' verdict cache is flushed
    /// first and always, so a revocation is never held back by a door-era module that fails to
    /// refresh.
    pub fn flush_verified_credentials(&self, module: Option<&str>) -> Result<u64, String> {
        let native = self
            .native_verdicts
            .as_ref()
            .map_or(0, |verdicts| verdicts.flush(module));
        crate::auth::instances::flush_distinct(&self.admin_modules, &self.auth, module)
            .map(|door| door.saturating_add(native))
    }
}

pub(crate) fn credential_flush_results(
    results: impl IntoIterator<Item = Result<u64, String>>,
) -> Result<u64, String> {
    let mut flushed = 0;
    let mut failure = None;
    for result in results {
        match result {
            Ok(count) => flushed += count,
            Err(error) => {
                failure.get_or_insert(error);
            }
        }
    }
    failure.map_or(Ok(flushed), Err)
}

#[cfg(test)]
#[path = "tests/credential_flush_results.rs"]
mod credential_flush_result_tests;

impl App {
    /// LAW 7: a plane is configured only when the document writes its section (PM
    /// D-ENGINE-OWNER-Q-2); for a 1.5.5-shape document the first boot's upgrade writes it.
    pub fn plane_configured(&self, decl: &crate::plane_driver::registry::PlaneDeclaration) -> bool {
        self.plane_sections
            .as_ref()
            .is_none_or(|s| s.contains(decl.config_section))
    }

    pub fn engine_tables_view(
        &self,
    ) -> &dyn busbar_kernel::plane_driver::route_tables::EngineTablesView {
        let key = self.fallback_runtime_key;
        match (
            crate::plane_driver::registry::plane_decl_for(
                crate::plane_driver::dispatch::fallback_key(),
            )
            .and_then(|d| d.viewer),
            self.plane_slot(key),
        ) {
            (Some(viewer), Some(slot)) => viewer(slot.as_ref()),
            _ => &*self.config_tables,
        }
    }

    /// The handle of the issuer of core credentials, when this build links its owner.
    pub fn issuer(&self) -> Option<&crate::issuer::seam::IssuerHandle> {
        self.issuer.as_ref()
    }

    /// The governed key this generation's `role_bindings.<module>` binds for the principal `id`
    /// asserting `roles` (in the order asserted), exactly as
    /// [`crate::governance::synthesize_bound_key`] writes it (no display name: the key's name is
    /// `id`); `None` when the bindings grant that principal nothing. `roles` is called once per
    /// pass over the roles and must yield the same roles each time. Computed once per principal
    /// per generation and shared after (`state::bound_keys`).
    pub(crate) fn bound_key<'r, I>(
        &self,
        module: &str,
        id: &str,
        roles: impl Fn() -> I,
    ) -> Option<Arc<busbar_contract::records::VirtualKey>>
    where
        I: Iterator<Item = &'r str>,
    {
        self.bound_keys.get(module, id, &roles, &self.role_bindings)
    }

    /// `auth.role_bindings:` of this generation (module -> role -> operator policy).
    #[must_use]
    pub fn role_bindings(&self) -> &crate::config::RoleBindings {
        &self.role_bindings
    }

    /// Replace this App's role bindings. Every key bound under the bindings it replaces is
    /// dropped first, so the next admission is judged by `bindings`.
    pub fn rebind(&mut self, bindings: crate::config::RoleBindings) {
        self.bound_keys = bound_keys::BoundKeys::default();
        self.role_bindings = bindings;
    }

    /// Edit this App's role bindings in place. Every key bound so far is dropped first, and no
    /// key can be bound while the borrow lives (it is exclusive), so the next admission after
    /// the edit is judged by the edited bindings.
    pub fn role_bindings_mut(&mut self) -> &mut crate::config::RoleBindings {
        self.bound_keys = bound_keys::BoundKeys::default();
        &mut self.role_bindings
    }
}

impl App {
    pub fn upstream_creds(&self) -> crate::auth::UpstreamCreds {
        self.engine_tables_view().upstream_creds()
    }

    pub fn next_request_id(&self) -> u64 {
        request_id::next(&self.request_id_counter)
    }

    /// How much of its `class` budget `actor` has spent in the window `now` falls in (a read; it
    /// charges nothing).
    pub fn mutation_budget_used(
        &self,
        actor: &str,
        class: crate::ratelimit::MutationClass,
        now: u64,
    ) -> u32 {
        self.mutation_limiter.used(actor, class, now)
    }

    pub fn plane_slot(&self, key: &str) -> Option<&Arc<dyn std::any::Any + Send + Sync>> {
        self.plane_slots.get(key)
    }

    pub fn fallback_runtime_key(&self) -> &'static str {
        self.fallback_runtime_key
    }

    pub(crate) fn publish_limits(&self) {
        if let Some(limits) = &self.limits {
            busbar_kernel::config::limits::publish(limits);
        }
    }
}

impl busbar_kernel::plane_driver::slots::PlaneSlots for App {
    fn plane_slot(&self, key: &str) -> Option<&Arc<dyn std::any::Any + Send + Sync>> {
        App::plane_slot(self, key)
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

mod request_id;

pub fn seed_request_id_counter() -> u64 {
    request_id::seed()
}

/// The host's existing request identity, shared by selection and final admission. This is
/// correlation only: authority comes from a checked selection and the publication gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InvocationId(std::num::NonZeroU64);

impl InvocationId {
    pub fn from_request_id(request_id: std::num::NonZeroU64) -> Self {
        Self(request_id)
    }

    pub fn request_id(self) -> std::num::NonZeroU64 {
        self.0
    }
}

/// Final admission is either for the currently published generation or fails before replay.
#[derive(Debug, PartialEq, Eq)]
pub enum AdmissionRefusal<E> {
    StaleGeneration,
    Policy(E),
}

/// A single invocation's retained generation after final synchronous authorization. The
/// replay owner must retain this non-Clone value through replay and successful execution.
pub struct AdmissionLease {
    generation: Arc<App>,
    invocation: InvocationId,
}

impl AdmissionLease {
    pub fn generation(&self) -> &Arc<App> {
        &self.generation
    }

    pub fn invocation(&self) -> InvocationId {
        self.invocation
    }
}

#[cfg(test)]
thread_local! {
    /// Test only: the next publication on this thread panics after it has written the generation
    /// cell and its other process-wide effects, before it stores the App (a half publication).
    pub(crate) static PANIC_BEFORE_STORE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    /// Test only: the next admission on this thread is overlapped by a publication: right after
    /// its first `authorize` pass, before that pass is validated, the serving App is published
    /// again (a copy of it), so the pass is discarded and the admission, holding the replaced
    /// generation, is refused stale (`AppHandle::admit_current`).
    pub(crate) static OVERLAP_NEXT_ADMISSION: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    /// Test only: run once in the next admission on this thread, right after
    /// `AdmissionGate::begin` returned and before the generation check (a test opens a
    /// publication section there, after the admission's `begin`).
    pub(crate) static AFTER_NEXT_BEGIN: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    /// Test only: run once inside the next publication's exclusive section on this thread, after
    /// `torn` is raised and every process-wide effect is written, before the App is stored (a
    /// test holds the section open there).
    pub(crate) static INSIDE_NEXT_SECTION: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// The name of an admission's decision as a quiet section, as a breach of it is reported.
const ADMISSION_DECISION: &str = "an admission's decision (AppHandle::admit_current authorize)";

pub struct AppHandle {
    // 0: open, 1: shutdown refuses new admission, 2: admitted publication drained.
    config_publication: std::sync::atomic::AtomicU8,
    current: arc_swap::ArcSwap<App>,
    publication: std::sync::Mutex<()>,
    /// The admission gate: a publication sequence, not a lock (`state::admission_gate`). Every
    /// final admission reads it before and after its synchronous decision
    /// ([`Self::admit_current`]); the gate itself writes nothing shared for it (nor does a
    /// hit in the role-binding key table `authorize` reads, `state::bound_keys`); a
    /// publication opens its exclusive
    /// section while it writes the next generation's process-wide effects (selected policy, limits,
    /// generation cell, request budgets, trust admissions) and stores the App
    /// ([`Self::swap_with_commit`]). A decision that overlapped a section is judged again, so each
    /// decision is judged under exactly one generation, all of whose effects are in place.
    /// Admissions never wait on each other and a publication never waits for an admission; the
    /// section is synchronous and holds nothing across an await.
    admission: admission_gate::AdmissionGate,
    /// The address of the App `current` serves, written with it inside the exclusive
    /// section: what an admission compares its held generation with, by a plain read (no
    /// `ArcSwap` guard). The held `Arc` keeps its App alive, so an equal address is that App.
    serving: std::sync::atomic::AtomicPtr<App>,
    /// Raised by a publication from its first process-wide effect until it has stored the App,
    /// inside the exclusive section. Still raised after the section only if that publication panicked
    /// half way: then every admission is refused stale ([`Self::admit_current`]) until a later
    /// publication completes, so none is judged on a half-published generation.
    torn: std::sync::atomic::AtomicBool,
    application: tokio::sync::Mutex<()>,
    async_appliers: std::sync::Mutex<Vec<Arc<AsyncApplier>>>,

    #[cfg(debug_assertions)]
    swapping: std::sync::atomic::AtomicBool,

    snapshot_host: std::sync::Mutex<Option<Arc<dyn busbar_kernel::plane_driver::EngineHost>>>,

    attach: std::sync::OnceLock<fn(&Arc<dyn busbar_kernel::plane_driver::EngineHost>)>,

    appliers: std::sync::Mutex<Vec<SharedApplier>>,

    /// The read-only trust handle over the serving kernel (TRUST-ADMIN-PRODUCER-DESIGN r3 §2.1):
    /// what the `core/trust` reads borrow. Set once, by value, before the handle is shared.
    trust: Option<busbar_kernel::trust::TrustReadout>,
    /// The process's readiness inputs (stopping, durability admission). Every listener's
    /// `/readyz` reads them here, whichever generation's router answers it. Set once by the root
    /// before serving.
    probes: std::sync::OnceLock<Arc<crate::endpoints::ProbeState>>,
    /// Unix ms this handle was made: since when its readiness inputs are unbound, until the root
    /// binds them.
    created_ms: u64,
}

pub type ApplyFuture = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'static>>;
pub type AsyncApplier = dyn Fn(Arc<App>) -> ApplyFuture + Send + Sync;
pub type Applier = Box<dyn Fn(&Arc<App>) + Send + Sync>;
type SharedApplier = Arc<dyn Fn(&Arc<App>) + Send + Sync>;

impl AppHandle {
    pub fn new(app: Arc<App>) -> Self {
        Self {
            config_publication: std::sync::atomic::AtomicU8::new(0),
            serving: std::sync::atomic::AtomicPtr::new(Arc::as_ptr(&app).cast_mut()),
            current: arc_swap::ArcSwap::new(app),
            publication: std::sync::Mutex::new(()),
            admission: admission_gate::AdmissionGate::default(),
            torn: std::sync::atomic::AtomicBool::new(false),
            application: tokio::sync::Mutex::new(()),
            async_appliers: std::sync::Mutex::new(Vec::new()),
            #[cfg(debug_assertions)]
            swapping: std::sync::atomic::AtomicBool::new(false),
            snapshot_host: std::sync::Mutex::new(None),
            attach: std::sync::OnceLock::new(),
            appliers: std::sync::Mutex::new(Vec::new()),
            trust: None,
            probes: std::sync::OnceLock::new(),
            created_ms: crate::store::now_ms(),
        }
    }

    /// Bind the process's readiness inputs; the first binding stands (a later one is refused
    /// with the probes it carried).
    pub fn set_probes(
        &self,
        probes: Arc<crate::endpoints::ProbeState>,
    ) -> Result<(), Arc<crate::endpoints::ProbeState>> {
        self.probes.set(probes)
    }

    /// The process's readiness inputs; `None` until the root binds them (readiness then
    /// reports not ready).
    #[must_use]
    pub fn probes(&self) -> Option<&Arc<crate::endpoints::ProbeState>> {
        self.probes.get()
    }

    /// Every reason this process is not ready now, judged on `app` (the generation the caller
    /// loaded from this handle) from the inputs `/readyz` reads; empty exactly when `/readyz`
    /// answers 200 on that generation.
    #[must_use]
    pub fn readiness(&self, app: &App) -> Vec<crate::endpoints::NotReady> {
        match self.probes() {
            Some(probes) => probes.readiness(app),
            None => vec![crate::endpoints::NotReady {
                diagnostic: &crate::diagnostics::READINESS_UNBOUND,
                since_ms: self.created_ms,
            }],
        }
    }

    /// This handle with the serving kernel's read-only trust handle (r3 §2.2).
    #[must_use]
    pub fn with_trust(mut self, trust: Option<busbar_kernel::trust::TrustReadout>) -> Self {
        self.trust = trust;
        self
    }

    /// The serving kernel's read-only trust handle; `None` = no native trust custody.
    #[must_use]
    pub fn trust(&self) -> Option<&busbar_kernel::trust::TrustReadout> {
        self.trust.as_ref()
    }

    /// Stop new configuration effects, then drain the actual retained transaction guard
    /// and publication callbacks before a root may stop generation workers. A cancelled
    /// wait keeps admission closed; it does not certify that publication has drained.
    pub async fn close_config_publication(&self) {
        let _ = self.config_publication.compare_exchange(
            0,
            1,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        );
        let _effects = crate::config::transaction::effect_lock().await;
        let _application = self.application.lock().await;
        self.config_publication
            .store(2, std::sync::atomic::Ordering::Release);
    }

    pub(crate) fn config_admission_open(&self) -> bool {
        self.config_publication
            .load(std::sync::atomic::Ordering::Acquire)
            == 0
    }

    fn check_config_publication(&self) -> Result<(), String> {
        if self
            .config_publication
            .load(std::sync::atomic::Ordering::Acquire)
            == 2
        {
            return Err(crate::config::transaction::PUBLICATION_CLOSED.into());
        }
        Ok(())
    }

    pub fn on_apply(&self, applier: Applier) {
        self.appliers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Arc::from(applier));
    }

    pub fn on_apply_async(&self, applier: Box<AsyncApplier>) {
        self.async_appliers
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(Arc::from(applier));
    }

    /// Both callback phases of a publication, under the caller's application lock. A synchronous
    /// applier that panics cannot skip the others or the asynchronous phase (the native root joins
    /// the generation it retired there): every callback runs, and the first panic resumes after.
    async fn finish_apply(&self, next: &Arc<App>) {
        let appliers = self
            .appliers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut panicked = None;
        for applier in appliers {
            if let Err(payload) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| applier(next)))
            {
                panicked.get_or_insert(payload);
            }
        }
        let appliers = self
            .async_appliers
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        for applier in appliers {
            applier(next.clone()).await;
        }
        next.plane_refresh.finish();
        if let Some(payload) = panicked {
            std::panic::resume_unwind(payload);
        }
    }

    pub fn attach_on_swap(&self, attach: fn(&Arc<dyn busbar_kernel::plane_driver::EngineHost>)) {
        let _ = self.attach.set(attach);
    }

    pub fn set_snapshot_host(&self, host: Arc<dyn busbar_kernel::plane_driver::EngineHost>) {
        let previous = self
            .snapshot_host
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace(host);
        drop(previous);
    }

    pub fn load(&self) -> Arc<App> {
        self.current.load_full()
    }

    /// `authorize` checks the exact frozen request against this App. It must not perform I/O,
    /// call a plugin or consume replay. A successful replay owner retains the returned lease.
    ///
    /// The decision runs between two reads of the publication sequence; the gate takes no lock
    /// (nor does a hit in the role-binding key table, `state::bound_keys`). When no
    /// publication section opened in between, `authorize` read one generation and every
    /// process-wide effect its publication wrote, and its verdict stands. When one did, the
    /// verdict (an admission or a refusal) is discarded and the decision is made again, from the
    /// generation check; holding the generation that publication replaced, it is then refused
    /// stale. So `authorize` may run more than once for one invocation (only when a publication
    /// overlapped it), may run on several threads at once, and must only read shared state.
    pub fn admit_current<E>(
        &self,
        expected: &Arc<App>,
        invocation: InvocationId,
        mut authorize: impl FnMut(&App) -> Result<(), E>,
    ) -> Result<AdmissionLease, AdmissionRefusal<E>> {
        use std::sync::atomic::Ordering;
        loop {
            let at = self.admission.begin();
            #[cfg(test)]
            if let Some(hook) = AFTER_NEXT_BEGIN.with(|hook| hook.borrow_mut().take()) {
                hook();
            }
            if self.torn.load(Ordering::SeqCst)
                || !std::ptr::eq(Arc::as_ptr(expected), self.serving.load(Ordering::SeqCst))
            {
                // A stale refusal is a verdict too: it stands only if no publication section
                // opened since `begin`. A section that opened after it raises `torn` (and moves
                // `serving`) while `expected` may still be the App `current` serves; that read is
                // the section's, not a half publication's, so the decision is made again once the
                // section ends (`torn` still raised then means a publication panicked half way).
                if !self.admission.unchanged(at) {
                    continue;
                }
                return Err(AdmissionRefusal::StaleGeneration);
            }
            // The pass only reads (it may be discarded): a test build panics on a plugin call or a
            // store wait inside it, as inside the publication section; an empty guard otherwise.
            let verdict = {
                let _reads_only = busbar_contract::work_count::quiet(ADMISSION_DECISION);
                authorize(expected)
            };
            #[cfg(test)]
            if OVERLAP_NEXT_ADMISSION.with(|armed| armed.replace(false)) {
                let again = Arc::new((*self.load()).clone());
                self.swap_with_commit(again, None, None, || Ok(None), &mut false)
                    .unwrap_or_else(|why| panic!("the overlapping publication lands: {why}"));
            }
            if !self.admission.unchanged(at) {
                continue;
            }
            verdict.map_err(AdmissionRefusal::Policy)?;
            return Ok(AdmissionLease {
                generation: Arc::clone(expected),
                invocation,
            });
        }
    }

    pub fn snapshot(&self) -> arc_swap::Guard<Arc<App>> {
        self.current.load()
    }

    /// Reserve the durable generation without invalidating the still-published generation.
    /// Only successful publication updates the shared fence; failed activation may leave a gap
    /// in durable numbering, but cannot revoke the currently serving auth policy.
    pub(crate) async fn reserve_generation(&self) -> Result<u64, String> {
        let cell = self.load().config_generation.clone();
        let prior = cell.load(std::sync::atomic::Ordering::Acquire);
        match crate::persistence::boot_identity::live() {
            Some(live) => live.advance_generation(prior).await.map_err(|why| {
                format!("{}: {why}", crate::config::transaction::GENERATION_REFUSED)
            }),
            None => prior.checked_add(1).ok_or_else(|| {
                format!(
                    "{}: generation exhausted",
                    crate::config::transaction::GENERATION_REFUSED
                )
            }),
        }
    }

    pub async fn swap(&self, next: Arc<App>) {
        let _application = self.application.lock().await;
        let next = self
            .swap_with_commit(next, None, None, || Ok(None), &mut false)
            .expect("a swap with no price preparation cannot refuse publication");
        self.finish_apply(&next).await;
    }

    fn swap_with_commit(
        &self,
        next: Arc<App>,
        expected: Option<&Arc<App>>,
        generation: Option<u64>,
        confirm: impl FnOnce() -> Result<Option<crate::appbuild::ConfirmedLimits>, String>,
        published: &mut bool,
    ) -> Result<Arc<App>, String> {
        self.check_config_publication()?;
        let _publication = self
            .publication
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if expected.is_some_and(|prior| !Arc::ptr_eq(prior, &self.load())) {
            return Err(
                "App generation changed before confirmed publication; reload before retrying"
                    .into(),
            );
        }
        #[cfg(debug_assertions)]
        let _swap_guard = {
            struct Guard<'a>(&'a std::sync::atomic::AtomicBool);
            impl Drop for Guard<'_> {
                fn drop(&mut self) {
                    self.0.store(false, std::sync::atomic::Ordering::Release);
                }
            }
            assert!(
                !self
                    .swapping
                    .swap(true, std::sync::atomic::Ordering::AcqRel),
                "AppHandle::swap ran concurrently with another swap on the same handle — every \
                 mutation must funnel through the serialized persist-then-swap path"
            );
            Guard(&self.swapping)
        };

        let prior = self.load();
        next.check_selected_preparation(&prior)?;
        if let Some(held) = next
            .publication_generation
            .as_ref()
            .filter(|held| held.pending())
        {
            held.check(self, &prior)?;
            if generation != Some(held.epoch()) {
                return Err("candidate publication epoch differs from its prepared owners".into());
            }
        }
        for decl in crate::plane_driver::registry::plane_decls() {
            if let Some(on_swap) = decl.on_swap {
                on_swap(
                    &*prior as &dyn busbar_kernel::plane_driver::slots::PlaneSlots,
                    &*next as &dyn busbar_kernel::plane_driver::slots::PlaneSlots,
                );
            }
        }

        let confirmed = confirm()?;
        // Copy App fields before the admission gate. Root dispatchers own no App, so the
        // final Arc below retains the identical complete native owners without a history.
        // The copy publishes this same generation: it shares the caller's refresh report, so the
        // candidate the caller answers from reads what the published App observed.
        let selected_candidate = next.pending_selected_policy.as_ref().map(|_| {
            let mut candidate = (*next).clone();
            candidate.plane_refresh = next.plane_refresh.share();
            candidate
        });
        // Candidate work and callbacks above finish before the short admission boundary.
        // Final policy either observes the prior App and retains it, or observes this swap: the
        // section is open, so a decision overlapping the effects below is judged again, and none
        // begins until the App is stored.
        let admission = self.admission.publishing();
        let next = if let Some(mut candidate) = selected_candidate {
            let governance = prior
                .governance
                .as_ref()
                .ok_or("selected policy publication has no shared governor")?;
            let minute = governance
                .selected_rates()
                .activation_minute()
                .map_err(|_| "selected policy activation clock is unavailable")?;
            let previous = prior.selected_policy.as_deref();
            let revision = previous
                .map_or(Some(1), |policy| policy.revision().checked_add(1))
                .ok_or("selected policy revision exhausted")?;
            candidate.check_selected_preparation(&prior)?;
            let pending = candidate
                .pending_selected_policy
                .take()
                .ok_or("selected policy preparation is absent")?
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
                .ok_or("selected policy preparation was already consumed")?;
            candidate.selected_policy =
                Some(Arc::new(pending.activate(previous, revision, minute)?));
            candidate.selected_predecessor = None;
            Arc::new(candidate)
        } else {
            next
        };
        // From the first process-wide effect until the App is stored, the publication is half
        // done. A panic in between leaves `torn` raised, so no admission is judged on a generation
        // whose effects are partly written (the next completed publication lowers it).
        self.torn.store(true, std::sync::atomic::Ordering::SeqCst);
        let committed = match confirmed {
            Some(confirmed) => Some(confirmed.keep()),
            None => {
                next.publish_limits();
                None
            }
        };
        next.plane_refresh.begin();
        if let Some(generation) = generation {
            prior
                .config_generation
                .store(generation, std::sync::atomic::Ordering::Release);
            next.config_generation
                .store(generation, std::sync::atomic::Ordering::Release);
        }
        if let Some(held) = next
            .publication_generation
            .as_ref()
            .filter(|held| held.pending())
        {
            if let Some(publish) = &next.staged_request_budgets {
                publish();
            }
            held.publish();
        }
        // Past every refusal: the candidate's trust admissions enter the shared book as it is published, and
        // never for a candidate refused above (TRUST-RELOAD-STAGE).
        if let Some(staged) = &next.staged_trust {
            staged.commit();
        }
        // FC-r5: this node's fleet cap leases follow the published cap lists, as part of the
        // publication, before the App is stored (synchronous: no caller can drop it).
        if let Some(governance) = &next.governance {
            governance.apply_fleet_cap_lists(&next.cost);
        }
        #[cfg(test)]
        if let Some(hook) = INSIDE_NEXT_SECTION.with(|hook| hook.borrow_mut().take()) {
            hook();
        }
        #[cfg(test)]
        if PANIC_BEFORE_STORE.with(|armed| armed.replace(false)) {
            panic!("injected: a publication panics between the generation cell and the App store");
        }
        self.current.store(next.clone());
        self.serving.store(
            Arc::as_ptr(&next).cast_mut(),
            std::sync::atomic::Ordering::SeqCst,
        );
        // Published whole: admissions are judged again.
        self.torn.store(false, std::sync::atomic::Ordering::SeqCst);
        *published = true;
        drop(admission);
        crate::export::plugin::queue_refresh(
            &next.exports,
            &next.export_defs,
            next.config_version,
            crate::config::ExportRead(next.grammar.read_context()),
        );
        if let Some(committed) = committed {
            committed.notify();
        }

        let host = crate::plane_driver::engine_host(&next);
        if let Some(attach) = self.attach.get() {
            attach(&host);
        }
        self.set_snapshot_host(host);
        // The synchronous appliers run in `finish_apply`, which every caller awaits next.
        Ok(next)
    }

    pub(crate) fn check_candidate_generation(&self, next: &App) -> Result<(), String> {
        self.check_config_publication()?;
        next.root_rules.check_publication(next)?;
        next.check_selected_preparation(&self.load())?;
        if let Some(held) = next
            .publication_generation
            .as_ref()
            .filter(|held| held.pending())
        {
            held.check(self, &self.load())?;
        }
        Ok(())
    }

    async fn candidate_generation(&self, next: &App) -> Result<u64, String> {
        match next
            .publication_generation
            .as_ref()
            .filter(|held| held.pending())
        {
            Some(held) => {
                held.check(self, &self.load())?;
                Ok(held.epoch())
            }
            None => self.reserve_generation().await,
        }
    }

    pub async fn commit_and_swap(
        &self,
        next: Arc<App>,
        persist: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        let _application = self.application.lock().await;
        self.check_candidate_generation(&next)?;
        persist()?;
        let mut publication = UnpublishedOverlay::new(self.load().overlay_path.clone());
        let generation = self.candidate_generation(&next).await?;
        let next = self.swap_with_commit(
            next,
            None,
            Some(generation),
            || Ok(None),
            &mut publication.published,
        )?;
        self.finish_apply(&next).await;
        Ok(())
    }

    pub async fn commit_rates_and_swap(
        &self,
        next: Arc<App>,
        persist: impl FnOnce() -> Result<(), String>,
        limits: crate::appbuild::InstalledLimits,
        origin: &str,
    ) -> Result<(), String> {
        self.publish_rates_and_swap(next, persist, limits, origin, RatePreparation::Mutation)
            .await
    }

    pub async fn reload_rates_and_swap(
        &self,
        next: Arc<App>,
        persist: impl FnOnce() -> Result<(), String>,
        limits: crate::appbuild::InstalledLimits,
        origin: &str,
    ) -> Result<(), String> {
        self.publish_rates_and_swap(next, persist, limits, origin, RatePreparation::Reload)
            .await
    }

    async fn publish_rates_and_swap(
        &self,
        next: Arc<App>,
        persist: impl FnOnce() -> Result<(), String>,
        limits: crate::appbuild::InstalledLimits,
        origin: &str,
        preparation: RatePreparation,
    ) -> Result<(), String> {
        #[cfg(any(test, feature = "test-support"))]
        crate::test_hooks::diag_stall::mark("swap.lock");
        let _application = self.application.lock().await;
        let expected = self.load();
        self.check_candidate_generation(&next)?;
        persist()?;
        let mut publication = UnpublishedOverlay::new(expected.overlay_path.clone());
        #[cfg(any(test, feature = "test-support"))]
        crate::test_hooks::diag_stall::mark("swap.prepare_rates");
        let prepared = match preparation {
            RatePreparation::Mutation => limits.prepare_rates_with_origin(origin).await,
            RatePreparation::Reload => limits.prepare_rates_for_reload_with_origin(origin).await,
        }?;
        if !Arc::ptr_eq(&expected, &self.load()) {
            return Err(
                "App generation changed during rate preparation; reload before retrying".into(),
            );
        }
        #[cfg(any(test, feature = "test-support"))]
        crate::test_hooks::diag_stall::mark("swap.candidate_generation");
        let generation = self.candidate_generation(&next).await?;
        #[cfg(any(test, feature = "test-support"))]
        crate::test_hooks::diag_stall::mark("swap.confirm_activation");
        let confirmed = prepared.confirm_activation().await?;
        #[cfg(any(test, feature = "test-support"))]
        crate::test_hooks::diag_stall::mark("swap.swap_with_commit");
        let next = self.swap_with_commit(
            next,
            Some(&expected),
            Some(generation),
            || Ok(Some(confirmed)),
            &mut publication.published,
        )?;
        #[cfg(any(test, feature = "test-support"))]
        crate::test_hooks::diag_stall::mark("swap.finish_apply");
        self.finish_apply(&next).await;
        #[cfg(any(test, feature = "test-support"))]
        crate::test_hooks::diag_stall::mark("swap.done");
        Ok(())
    }
}

enum RatePreparation {
    Mutation,
    Reload,
}

struct UnpublishedOverlay {
    overlay: Option<Arc<crate::config::overlay::OverlayStore>>,
    published: bool,
}

impl UnpublishedOverlay {
    fn new(overlay: Option<Arc<crate::config::overlay::OverlayStore>>) -> Self {
        Self {
            overlay,
            published: false,
        }
    }
}

impl Drop for UnpublishedOverlay {
    fn drop(&mut self) {
        if !self.published {
            if let Some(overlay) = &self.overlay {
                overlay.require_reload();
            }
        }
    }
}

pub struct CurrentApp(pub Arc<App>);

impl<S> axum::extract::FromRequestParts<S> for CurrentApp
where
    Arc<AppHandle>: axum::extract::FromRef<S>,
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        if let Some(app) = parts.extensions.get::<Arc<App>>() {
            return Ok(CurrentApp(Arc::clone(app)));
        }

        let axum::extract::State(handle) =
            axum::extract::State::<Arc<AppHandle>>::from_request_parts(parts, state).await?;
        Ok(CurrentApp(handle.load()))
    }
}

#[cfg(test)]
#[path = "tests/state_tests.rs"]
mod state_tests;

#[cfg(test)]
#[path = "tests/app_parts_tests.rs"]
mod app_parts_tests;

#[cfg(test)]
#[path = "tests/wait_for_commit_flag.rs"]
mod wait_for_commit_flag;

#[cfg(test)]
#[path = "tests/bound_key_tests.rs"]
mod bound_key_tests;

#[cfg(test)]
#[path = "tests/admission_reload_race.rs"]
mod admission_reload_race;
