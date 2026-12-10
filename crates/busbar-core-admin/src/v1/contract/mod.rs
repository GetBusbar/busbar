// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use serde::Serialize;

// The schema of an opaque JSON member (`HookView.status`, `EffectiveConfigView.planes`): any value,
// inlined under the name `AnyValue`, the boolean schema `true`. The member is a
// `busbar_contract::json::Value`, which has no schema of its own; this stands in for it, so the
// document states exactly what it stated for an opaque member before.
#[cfg(feature = "openapi-schema")]
struct AnyJson;

#[cfg(feature = "openapi-schema")]
impl schemars::JsonSchema for AnyJson {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        "AnyValue".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::Schema::from(true)
    }
}

pub mod taxonomy;
pub use super::plugin_configuration::{PluginConfiguration, PluginConfigurationSection};

pub use busbar_kernel::admin::gate::{
    required_scope, ADMIN_PREFIX, API_ROOT, PATH_ADMIN_AUTH, PATH_CONFIG_VALIDATE,
    PATH_PLUGINS_INSPECT,
};

pub const PATH_HOOKS: &str = "/hooks";

pub const PATH_GROUPS: &str = "/groups";

pub const LIST_LIMIT_MAX: usize = 1000;
pub const LIST_LIMIT_DEFAULT: usize = 200;

pub const VERSIONS_LIMIT_DEFAULT: usize = 100;

pub use busbar_contract::authz::{Grants, Scope};

/// The stable v1 error taxonomy. Each variant maps to a fixed `code` (the machine-stable branch key
/// tooling switches on — NEVER `message`) and an HTTP status the JSON-REST adapter uses. A non-HTTP
/// transport reads `code` and ignores the status. Adding a variant is additive; an existing
/// `code` string is frozen.
///
/// Some variants are exercised only by endpoints in upcoming slices (conflict/forbidden land with the
/// mutation surface); the taxonomy is defined whole so the frozen contract + its test lock exist from
/// the start.
#[derive(Debug, Clone)]
pub enum AdminError {
    /// The named resource does not exist. `code = not_found`. `what` NAMES the missing thing (the
    /// message is `"<what> not found"`), and the optional `note` appends a parenthetical reason for
    /// the cases where "missing" has a cause worth stating — e.g. a single-key read on a server with
    /// governance disabled, where no key CAN exist. Build one with [`AdminError::not_found`] /
    /// [`AdminError::not_found_because`] rather than the variant, so the phrasing stays in one place.
    NotFound {
        what: String,
        note: Option<&'static str>,
    },
    /// No/invalid admin credential (the auth middleware could not authenticate the caller).
    /// `code = unauthorized`. Distinct from `forbidden` (authenticated but under-scoped).
    Unauthorized,
    /// The path exists on the surface but not with this HTTP method. `code = method_not_allowed`.
    MethodNotAllowed,
    /// The principal's scope is insufficient for the endpoint. `code = forbidden`. Carries the scope
    /// that WOULD have sufficed, for a precise client message (never leaks other principals' data).
    Forbidden { needed: Scope },
    /// The request is structurally invalid (bad field, unknown enum, failed validation). `code =
    /// invalid_request`.
    Validation(String),
    /// Optimistic-concurrency mismatch: the caller's `If-Match` is STALE — re-read the resource
    /// and retry. `code = version_conflict`. Split from `conflict`: a client must distinguish
    /// RETRYABLE (this) from TERMINAL state conflicts without string-matching the human message.
    VersionConflict(String),
    /// A TERMINAL state conflict: the request contradicts server state in a way a retry cannot fix
    /// (governance disabled, base-defined hook, immutable grant change, in-flight idempotency
    /// reservation). `code = conflict`.
    Conflict(String),
    /// The principal exhausted its per-minute mutation budget. `code = rate_limited`.
    RateLimited,
    /// An internal failure (store/plugin). `code = internal`. The human `message` is generic; details
    /// are logged server-side, never returned.
    Internal,
    /// A operation that is normally fast could not complete (or even START) within its bound and was
    /// abandoned rather than left to hang the request indefinitely. `code = unavailable`. Unlike
    /// [`AdminError::Internal`] the message is specific and caller-safe (e.g. "the plugin catalog
    /// scan is taking too long") — this is a timeout/backpressure signal the caller can retry, not an
    /// internal defect. First user: `GET /plugins?type=store`'s `CATALOG_SCAN_GATE` wait.
    Unavailable(String),
    /// Like [`AdminError::Unavailable`], with the delay the caller should wait before retrying: `code = unavailable`,
    /// 503, and a `Retry-After` header of `retry_after_s` (r5 envelope, `retryable: true`). First user: a plugin
    /// inspection that is busy, past its deadline, or at its cap (DES-443 r3).
    RetryLater { text: String, retry_after_s: u32 },
    /// A usage read over a class the rate card in force does not price (#42: a rate card is PRESENT, so
    /// an unpriced class refuses rather than reading 0). `code = unpriced_class`, 409: the state
    /// of the rate card, not the request, is what a retry cannot fix. `class` is `None` when the rate card
    /// names no entry for the lane at all (then no class of it is priced).
    UnpricedClass { lane: String, class: Option<String> },
    /// A plugin refused in its own words: a settings push the hook refused or did not acknowledge
    /// (`hook_no_ack`), or an op or instance open the plugin refused (`plugin_rejected`). `code =
    /// invalid_request`. The message is core's; the plugin's scrubbed text and code ride in
    /// `details` (`PluginTextDetails`, ADMIN-API-1.6 section 1.3), never in the message.
    PluginText {
        cond: taxonomy::Cond,
        text: Option<String>,
        plugin_diag: Option<String>,
        condition: Option<String>,
    },
    /// An error whose raiser names the declared condition it answers (ADMIN-API-1.6 section 1.2
    /// `reason`): the wrapped error's code, status and message, with `cond`'s reason. Built with
    /// [`AdminError::declared`], where the refusal is decided, so a condition survives the
    /// transaction or service layer it is raised in.
    Declared {
        cond: taxonomy::Cond,
        error: Box<AdminError>,
    },
    /// The configuration candidate a write builds was refused, never by the edited instance's own
    /// open (that is `hook_no_ack`): `cause` is `instance_open_failed` (another instance did not
    /// open; `detail` names it) or `candidate_invalid` (the candidate failed its build or
    /// validation). Nothing is committed (`config_candidate_refused`, DES-NATIVE-HOOKS-PARITY r3
    /// B.2(2)). `code = invalid_request`; core's own words, scrubbed, ride in `details.detail`.
    CandidateRefused { cause: &'static str, detail: String },
}

use busbar_kernel::admin::gate::ApiError;

impl AdminError {
    /// A plugin's refusal in its own words (see [`AdminError::PluginText`]).
    pub fn plugin_text(
        cond: taxonomy::Cond,
        text: Option<String>,
        plugin_diag: Option<String>,
        condition: Option<String>,
    ) -> Self {
        AdminError::PluginText {
            cond,
            text,
            plugin_diag,
            condition,
        }
    }

    /// This error, answering the declared condition `cond` (see [`AdminError::Declared`]). A
    /// condition named again replaces the earlier one: the nearer decision is the finer one.
    #[must_use]
    pub fn declared(self, cond: taxonomy::Cond) -> Self {
        let error = match self {
            AdminError::Declared { error, .. } => error,
            other => Box::new(other),
        };
        AdminError::Declared { cond, error }
    }

    /// The error under any declared condition: the variant its code, status and message are.
    pub fn bare(&self) -> &AdminError {
        match self {
            AdminError::Declared { error, .. } => error.bare(),
            other => other,
        }
    }

    pub fn not_found(what: impl Into<String>) -> Self {
        AdminError::NotFound {
            what: what.into(),
            note: None,
        }
    }

    pub fn not_found_because(what: impl Into<String>, why: &'static str) -> Self {
        AdminError::NotFound {
            what: what.into(),
            note: Some(why),
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            AdminError::NotFound { .. } => "not_found",
            AdminError::Unauthorized => ApiError::Unauthorized.code(),
            AdminError::MethodNotAllowed => ApiError::MethodNotAllowed.code(),
            AdminError::Forbidden { .. } => "forbidden",
            AdminError::Validation(_) => "invalid_request",
            AdminError::VersionConflict(_) => "version_conflict",
            AdminError::Conflict(_) => "conflict",
            AdminError::RateLimited => ApiError::RateLimited.code(),
            AdminError::Internal => ApiError::Internal.code(),
            AdminError::Unavailable(_) => ApiError::Unavailable(String::new()).code(),
            AdminError::RetryLater { .. } => ApiError::Unavailable(String::new()).code(),
            AdminError::UnpricedClass { .. } => "unpriced_class",
            AdminError::PluginText { .. } => "invalid_request",
            AdminError::Declared { error, .. } => error.code(),
            AdminError::CandidateRefused { .. } => "invalid_request",
        }
    }

    pub fn http_status(&self) -> u16 {
        match self {
            AdminError::NotFound { .. } => 404,
            AdminError::Unauthorized => ApiError::Unauthorized.http_status(),
            AdminError::MethodNotAllowed => ApiError::MethodNotAllowed.http_status(),
            AdminError::Forbidden { .. } => 403,
            AdminError::Validation(_) => 400,
            AdminError::VersionConflict(_) => 409,
            AdminError::Conflict(_) => 409,
            AdminError::RateLimited => ApiError::RateLimited.http_status(),
            AdminError::Internal => ApiError::Internal.http_status(),
            AdminError::Unavailable(_) => ApiError::Unavailable(String::new()).http_status(),
            AdminError::RetryLater { .. } => ApiError::Unavailable(String::new()).http_status(),
            AdminError::UnpricedClass { .. } => 409,
            AdminError::PluginText { .. } => 400,
            AdminError::Declared { error, .. } => error.http_status(),
            AdminError::CandidateRefused { .. } => 400,
        }
    }

    pub fn message(&self) -> String {
        match self {
            AdminError::NotFound {
                what,
                note: Some(why),
            } => format!("{what} not found ({why})"),
            AdminError::NotFound { what, note: None } => format!("{what} not found"),
            AdminError::Unauthorized => ApiError::Unauthorized.message(),
            AdminError::MethodNotAllowed => ApiError::MethodNotAllowed.message(),
            AdminError::Forbidden { needed } => {
                format!(
                    "insufficient scope: this endpoint requires `{}`",
                    needed.as_str()
                )
            }
            AdminError::Validation(msg) => msg.clone(),
            AdminError::VersionConflict(msg) => msg.clone(),
            AdminError::Conflict(msg) => msg.clone(),
            AdminError::RateLimited => ApiError::RateLimited.message(),
            AdminError::Internal => ApiError::Internal.message(),
            AdminError::Unavailable(msg) => msg.clone(),
            AdminError::RetryLater { text, .. } => text.clone(),
            AdminError::PluginText { cond, .. } => match cond {
                taxonomy::Cond::HookNoAck => {
                    "the hook did not acknowledge the settings push".into()
                }
                _ => "the plugin refused the request".into(),
            },
            // Core's own words only: an instance's open failure may carry plugin text, which
            // stays in `details.detail`.
            AdminError::CandidateRefused { cause, detail } => match *cause {
                "instance_open_failed" => {
                    "the configuration candidate was refused: another instance did not open; \
                     nothing committed"
                        .into()
                }
                _ => {
                    format!("the configuration candidate was refused; nothing committed: {detail}")
                }
            },
            AdminError::UnpricedClass { lane, class } => match class {
                Some(class) => format!(
                    "usage cannot be priced: the rate card in force names no price for class \
                     `{class}` of `{lane}`"
                ),
                None => format!(
                    "usage cannot be priced: the rate card in force names no price for `{lane}`"
                ),
            },
            AdminError::Declared { error, .. } => error.message(),
        }
    }
}

impl From<busbar_kernel::config::transaction::TxnError> for AdminError {
    fn from(e: busbar_kernel::config::transaction::TxnError) -> Self {
        match e {
            busbar_kernel::config::transaction::TxnError::Validation(msg) => {
                AdminError::Validation(msg)
            }
            busbar_kernel::config::transaction::TxnError::Conflict(msg) => {
                AdminError::Conflict(msg)
            }
            busbar_kernel::config::transaction::TxnError::Forbidden => AdminError::Forbidden {
                needed: Scope::Full,
            },
            busbar_kernel::config::transaction::TxnError::Internal => AdminError::Internal,
            busbar_kernel::config::transaction::TxnError::Unavailable(msg) => {
                AdminError::Unavailable(msg)
            }
        }
    }
}

/// The revision of the admin API document this engine serves (`GET /info` `api_revision`): one
/// number per release, the last release's plus one (1.5.5 served none, so 1.6.0 serves 1), never
/// moved between builds of one release. A client that needs a member or operation added at revision
/// N reads `api_revision >= N`, and an engine that reports no `api_revision` predates revision 1.
/// The test `the_unreleased_revision_is_the_last_release_plus_one_and_holds_the_current_shape`
/// holds the unreleased row's digest to the committed document's structure.
pub const ADMIN_API_REVISION: u32 = 1;

/// `GET /api/v1/admin/info`: this node's identity (ADMIN-API-1.6 §10.1), the admin API
/// revision it serves and the compiled-in build proof. Every admin credential reads it, so it names
/// no topology and no process-local counter: node lease rows are the `core/process` view `nodes`,
/// counts come from `/kinds`, and the `/kinds` ETag is the discovery revision.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct InfoView {
    /// busbar semantic version (`CARGO_PKG_VERSION`). Informational: clients negotiate on
    /// `/whoami.features` and discovery, never on this.
    pub version: &'static str,
    /// The revision of the admin API document this engine serves: a small integer, raised by one
    /// in a release whose document changes shape (an operation, parameter, header, schema member,
    /// type or enum value is added; the API is frozen against removals and renames) and never
    /// moved between builds of one release. A client that
    /// needs something added at revision N checks `api_revision >= N`; an engine that omits this
    /// member predates revision 1. Description-only changes do not move it.
    #[cfg_attr(feature = "openapi-schema", schemars(range(min = 1)))]
    pub api_revision: u32,
    /// What this binary was compiled with: the proof that the plugin surface is the binary's, not
    /// configuration's.
    pub build: BuildInfo,
    /// This deployment's identity (`dep_` + 32 hex, opaque): kept once in the Store, the same
    /// for every node and every restart. Absent only before the process has booted its Store.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "openapi-schema",
        schemars(regex(pattern = "^dep_[0-9a-f]{32}$"))
    )]
    pub deployment_id: Option<String>,
    /// This process's node (`node_` + 16 hex, opaque): changes whenever a new writer takes over.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "openapi-schema",
        schemars(regex(pattern = "^node_[0-9a-f]{16}$"))
    )]
    pub node_id: Option<String>,
    /// This process's incarnation, the join-id term (`{node_id}.{incarnation}.{unit_key}`): a
    /// random 128-bit process generation, shared with the `/metrics` build_info series. Stable
    /// across configuration reloads; a new process draws a new one. Null when OS randomness failed;
    /// clients must not fabricate a restart identity.
    #[cfg_attr(
        feature = "openapi-schema",
        schemars(regex(pattern = "^[0-9a-f]{32}$"))
    )]
    pub incarnation: Option<String>,
    /// Epoch milliseconds of process start, or null if the start instant was never stamped. A
    /// changed value means a new process.
    pub started_at_ms: Option<u64>,
    /// The durable config generation (ADMIN-API-1.6 6.1): advanced in the Store before every
    /// publication, so it never repeats across restarts. The ETag of every config resource is
    /// `"<deployment_id>.<config_generation>"`. This is not the per-process `config_version`
    /// counter that mutation responses carry; compare this one to learn whether the configuration
    /// changed.
    pub config_generation: u64,
    /// The digest of the effective configuration this generation runs: lowercase hex SHA-256 of
    /// the canonical (key-sorted) JSON of its sanitized configured view, where a secret is only
    /// its reference, never its value. The same on a reload of the same configuration, changed by
    /// a change to any section; equal to `GET /config` `config_digest` of the same generation.
    /// Null when the generation captured no configured view.
    #[cfg_attr(
        feature = "openapi-schema",
        schemars(regex(pattern = "^[0-9a-f]{64}$"))
    )]
    pub config_digest: Option<String>,
    /// Conditions an operator should know about this process, oldest first; empty normally.
    pub warnings: Vec<InfoWarning>,
    /// Whether this process admits new work, judged from the same inputs `GET /readyz` reads:
    /// `ready` is true exactly when `/readyz` answers 200, and `reasons` names every condition
    /// that holds it back. Clients read this in place of the probe's body text.
    pub readiness: InfoReadiness,
    /// Whether this binary runs a validated crypto module, and the linked backend's validation
    /// statement (E-17). The backend's name and module version are `core/process` `state.crypto`.
    pub crypto: InfoCrypto,
    /// Proof of the identity this engine holds across restarts (ENGINE-IDENTITY-PROOF), signed on
    /// this read. `deployment_id` is a Store row: a memory Store draws a new one on every restart
    /// and any engine may state any value, so a client pins `engine_identity.identity` and accepts
    /// a changed `deployment_id` as the same engine only under the same proven identity. Absent
    /// when no `auth.signing_key` is configured (the engine has no identity to prove) or when
    /// `incarnation` is null (nothing binds the proof to this process).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine_identity: Option<EngineIdentityProof>,
}

/// `InfoView.engine_identity`: an Ed25519 proof under the engine identity key, derived from the
/// configured `auth.signing_key` alone (seed = SHA-256 of `busbar/engine-identity/v1` followed by
/// the 32-byte secret), so it is the same for every restart, every node sharing the key and a
/// wiped Store, and rotating `auth.signing_key` changes it. A client verifies `signature` with
/// `public_key` over the statement, checks `identity` is the SHA-256 of `public_key`, and that the
/// statement's values are the ones this `/info` read carries.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct EngineIdentityProof {
    /// The identity a client pins: lowercase hex SHA-256 of the raw 32-byte `public_key`.
    #[cfg_attr(
        feature = "openapi-schema",
        schemars(regex(pattern = "^[0-9a-f]{64}$"))
    )]
    pub identity: String,
    /// The engine identity key's raw 32-byte Ed25519 public key, lowercase hex.
    #[cfg_attr(
        feature = "openapi-schema",
        schemars(regex(pattern = "^[0-9a-f]{64}$"))
    )]
    pub public_key: String,
    /// Epoch milliseconds at which this proof was signed: one clock reading for this `/info` read.
    /// A client refuses a proof not newer than the last one it accepted.
    pub observed_at_ms: u64,
    /// The 64-byte Ed25519 signature, lowercase hex, over the UTF-8 statement
    /// `busbar-engine-identity/v1\n{deployment_id}\n{node_id}\n{incarnation}\n{observed_at_ms}`:
    /// the values of this `/info` read, an absent `deployment_id` or `node_id` written empty,
    /// `observed_at_ms` in decimal, no trailing newline.
    #[cfg_attr(
        feature = "openapi-schema",
        schemars(regex(pattern = "^[0-9a-f]{128}$"))
    )]
    pub signature: String,
}

/// The first line of the statement an [`EngineIdentityProof`] signs.
const ENGINE_IDENTITY_STATEMENT_TAG: &str = "busbar-engine-identity/v1";

/// The statement an [`EngineIdentityProof`] signs (see [`EngineIdentityProof::signature`]).
#[must_use]
pub fn engine_identity_statement(
    deployment_id: Option<&str>,
    node_id: Option<&str>,
    incarnation: &str,
    observed_at_ms: u64,
) -> String {
    format!(
        "{ENGINE_IDENTITY_STATEMENT_TAG}\n{}\n{}\n{incarnation}\n{observed_at_ms}",
        deployment_id.unwrap_or_default(),
        node_id.unwrap_or_default(),
    )
}

/// The compiled-in feature proof (`InfoView.build`): what this binary links, read from the binary,
/// never from configuration, so a smaller build provably shows a smaller surface. No request content.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct BuildInfo {
    /// Auth modules baked into this binary: the built-in `keys` module, then every linked auth
    /// row that declares itself an inbound auth-chain module.
    pub auth_modules: Vec<&'static str>,
    /// Hook plugins baked into this binary: the name of every linked plugin row of kind `hook`.
    /// Hooks ship as native images loaded from the plugins directory, not linked rows, so a
    /// default build links none and this is empty.
    pub hook_plugins: Vec<String>,
    /// The inline smooth weighted round-robin floor: always `true` (compiled in unconditionally,
    /// not removable).
    pub weighted_floor: bool,
    /// Lowercase hex SHA-256 of the running executable image, read once at boot from
    /// `/proc/self/exe`. Absent when that read failed and on a platform without `/proc/self/exe`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "openapi-schema",
        schemars(regex(pattern = "^[0-9a-f]{64}$"))
    )]
    pub executable_sha256: Option<String>,
    /// The CPU architecture this binary was compiled for (`std::env::consts::ARCH`, such as
    /// `x86_64` or `aarch64`).
    pub arch: &'static str,
    /// Every plugin the plugins directory admitted, sorted by `file`. Linked rows are not listed.
    pub plugins_loaded: Vec<LoadedPlugin>,
}

/// One `BuildInfo.plugins_loaded` entry: a plugin the plugins directory admitted.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct LoadedPlugin {
    /// The archive's file name in the plugins directory.
    pub file: String,
    /// The plugin's canonical name.
    pub name: String,
    /// Its kind word.
    pub kind: String,
    /// Its version, as its manifest states it.
    pub version: String,
    /// Lowercase hex SHA-256 of the exact admitted archive. Absent when the loader kept none.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "openapi-schema",
        schemars(regex(pattern = "^[0-9a-f]{64}$"))
    )]
    pub archive_sha256: Option<String>,
}

/// `InfoView.crypto` (ADMIN-API-1.6 §10.1, E-17): the one validated-mode answer, the same
/// values `core/process` `state.crypto` serves.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct InfoCrypto {
    /// True only when the linked crypto backend states a validation; derived from that statement
    /// alone, never from the backend's name, a feature, an entitlement or configuration.
    pub validated_mode: bool,
    /// The linked backend's validation statement (a certificate reference), or null.
    pub validation: Option<&'static str>,
}

/// `InfoView.readiness`: this process's admission readiness from the source `GET /readyz` judges.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct InfoReadiness {
    /// True exactly when `reasons` is empty and `GET /readyz` answers 200.
    pub ready: bool,
    /// Every reason this process is not ready, empty when it is.
    pub reasons: Vec<InfoReadinessReason>,
}

/// One `InfoReadiness.reasons` entry.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct InfoReadinessReason {
    /// The catalogued diagnostic naming the condition (`BUSBAR-` and four digits), an extensible
    /// set: a client keeps a code it does not know and treats it as not ready.
    #[cfg_attr(
        feature = "openapi-schema",
        schemars(regex(pattern = "^BUSBAR-[0-9]{4}$"))
    )]
    pub code: String,
    /// Epoch milliseconds since the condition holds.
    pub since_ms: u64,
}

/// One `InfoView.warnings` entry.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct InfoWarning {
    /// What the warning is, an extensible set: `overlay_ignored` (booted with `--config-only`:
    /// the persisted config overlay was not merged; a later reload or apply re-merges it).
    pub code: &'static str,
    /// Core-written English for an operator; never parsed.
    pub message: String,
    /// Epoch milliseconds since the condition holds.
    pub since_ms: u64,
}

/// The LIVE per-member-set detail (the `core/routing` member-set view), the reliability/capacity dashboard
/// data: each member's breaker state, concurrency headroom, in-flight
/// count, latency EWMA, and success/error tallies, read from the SAME store signals the routing seam
/// ranks on. No request content, no credentials.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct MemberSetDetailView {
    pub name: String,
    pub members: Vec<MemberStatusView>,
}

/// One member's live status within a member set. The breaker signal is the release-exposed
/// `usable`/`cooldown_remaining_seconds` pair (a lane in breaker cooldown reports `usable: false` with the
/// seconds remaining), the same summary `/stats` surfaces.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct MemberStatusView {
    pub member: String,
    /// The provider the member's lane routes through, read from the same running lane as the
    /// member name. Empty only when the lane is absent from the running tables (as the member name
    /// is then).
    pub provider: String,
    pub weight: u32,
    /// Whether the lane can currently take dispatch (breaker closed / recovered). `false` while a
    /// tripped breaker cools down or the lane is dead.
    pub usable: bool,
    /// Seconds until a tripped breaker's cooldown elapses; `0` when not cooling down.
    pub cooldown_remaining_seconds: u64,
    /// Free concurrency slots on this lane right now (lane-global; permits are shared across member sets).
    pub available_concurrency: usize,
    /// In-flight requests on this lane right now.
    pub inflight: i64,
    /// Latency EWMA in milliseconds, or `None` if no sample yet.
    pub latency_ms: Option<f64>,
    /// Successful and errored request tallies for this lane.
    pub ok: u64,
    pub err: u64,
    /// Whether the lane is hard-down/dead (distinct from a transiently-tripped breaker).
    pub dead: bool,
    /// MONOTONIC count of Closed→Open breaker trips on this lane. Breaker episodes are transient
    /// and can open+close entirely between two polls, so a consumer alerting on trips diffs this
    /// count instead of trying to catch the live edge. Carried across config apply and
    /// restart with the rest of the learned health.
    pub trip_count: u64,
    /// Epoch seconds of the most recent trip; `None` = never tripped. The `core/routing`
    /// member-set view serves it multiplied by 1000, as epoch milliseconds.
    pub last_trip_at: Option<u64>,
}

/// A provider in the topology read (`GET /api/v1/admin/providers`): the provider name + how many member
/// lanes route through it.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct ProviderView {
    #[serde(rename = "provider")]
    pub upstream: String,
    pub member_count: usize,
}

/// One entry of the effective connection library (the `library` member of `GET /api/v1/admin/config`,
/// PV-12): how the operator reads a `providers:` entry, deployed or shipped only. The protocol is the
/// opaque word; which plane declares it is NOT repeated here (join it to the `provider_protocols` each
/// plane's describe states). Never a credential reference or a resolved secret, never a URL path or
/// query, no plane vocabulary.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct LibraryEntryView {
    pub name: String,
    /// The protocol-family word the entry speaks.
    pub protocol: String,
    /// Stated in the operator's document (`true`), or shipped in the catalog only (`false`).
    pub deployed: bool,
    /// How the entry's credential is bound: never the reference itself.
    pub credential: LibraryCredentialView,
    /// The operator's private-reach consent for this entry.
    pub allow_private: bool,
    /// The operator's acceptance of an insecure transport for this entry; null when none.
    pub insecure_transport: Option<InsecureTransportView>,
    /// `scheme://host` of the entry's destination: no userinfo, port, path or query. Null for a
    /// command entry.
    pub host: Option<String>,
    /// The registrations of the owning plane that name this entry.
    pub references: LibraryReferencesView,
}

/// The registrations naming a library entry: how many, and their paths under the owning plane's
/// config block.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct LibraryReferencesView {
    pub count: usize,
    pub paths: Vec<String>,
}

/// How a library entry's credential is bound (D25).
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
#[serde(tag = "binding", rename_all = "snake_case")]
pub enum LibraryCredentialView {
    /// No instance and no reference stated in the entry.
    None,
    /// The entry states its key as a secret reference (never printed).
    Inline,
    /// The entry's `auth` names this configured auth instance.
    Instance { instance: String },
}

/// An operator's insecure-transport acceptance: the accepted words and the stated reason.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct InsecureTransportView {
    /// `plaintext` and/or `unverified_tls`.
    pub accept: Vec<&'static str>,
    pub reason: String,
}

/// A hook definition in the registry read (`GET /api/v1/admin/hooks`, `GET /api/v1/admin/hooks/{name}`): the
/// plugin catalog read. Projects the DEFINITION (kind, transport, grants, ordering, stage), never a
/// secret, INCLUDING the `settings:` bag, which is projected as KEY NAMES only (see
/// [`HookView::settings_keys`]). `global` reports whether the hook fires on EVERY request. There is
/// no `global_hooks:` config key to write: 1.5.3 deleted it, and a hook is now DEFINED once in the
/// top-level `hooks:` named map (its `module:` naming the `kind: hook` plugin that backs it) and
/// ATTACHED by bare name, at the reserved all-member-sets key `<root term>.hooks:` of a plane's
/// declared root section, which is what makes it global, or at one member set's own `hooks:` list.
/// On THIS API the same hook is written with `global: true`; the wire and the config file are
/// deliberately different surfaces. Live connection status (`health`) is a separate endpoint.
/// Additive-only.
///
/// `groups:` and `phase:` are the config-file SELECTION axes (which callers, which pipeline stages),
/// and this view used to omit both. That was not a decision to keep them file-only: both are
/// WRITABLE over this API (`POST`/`PUT /hooks` deserialize `config::HookCfg` verbatim, which is the
/// documented "paste a `hooks:` entry" contract), so omitting them made a field an operator can set
/// through the API one they could not read back through it. `groups` and the stage pair
/// (`phase` + `fires_at`) close that.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct HookView {
    pub name: String,
    /// `"tap"` (fire-and-forget) or `"gate"` (fire-and-wait).
    pub kind: &'static str,
    pub transport: HookTransportView,
    /// Prompt access grant: `"no"` | `"ro"` | `"rw"`.
    pub prompt: &'static str,
    /// Caller-identity access grant: `"no"` | `"ro"`.
    pub user: &'static str,
    /// Rewrite/reject ordering key (transform-chain order + reject tie-break).
    pub priority: u16,
    /// Gate fallback on timeout/error, a CLOSED, unambiguous string union: one of the
    /// reserved terminals (`"weighted"` | `"reject"` | `"first"` | `"nothing"`) or the NAME of the
    /// fallback hook the chain continues through. Unambiguous by construction: the terminal words
    /// are ILLEGAL hook names on every write path (`config::RESERVED_HOOK_NAMES`), so a value in
    /// the terminal set is always a terminal and anything else is always a hook reference.
    pub on_error: String,
    /// Configured empty-intersection fallback: `"weighted"` | `"reject"` | `"first"`.
    /// `null` preserves an omitted override, whose runtime default is fail-closed.
    pub on_empty: Option<&'static str>,
    /// Requested signal catalog names, in configured order.
    pub signals: Vec<&'static str>,
    /// Gate decision deadline in milliseconds.
    pub timeout_ms: u64,
    /// The KEY NAMES of the hook's opaque settings bag, sorted, WITHOUT their values, the same
    /// redacted projection [`NamedDefView::settings_keys`] carries, produced by the same helper.
    ///
    /// This used to be the bag itself, under a doc comment claiming hook settings are "never a
    /// secret by contract". That claim was retracted for `NamedDefView` and it is no more true here:
    /// a hook's settings bag is a `SecretRef` carrier by design (resolved before the native hook opens),
    /// and `config::secret::resolve_settings` forwards a
    /// non-object bag verbatim, so a literal credential is fully supported too. `GET /hooks` and
    /// `GET /hooks/{name}` serve this at READ-ONLY admin scope. The values are readable only where
    /// they are writable: the config file and the config overlay.
    pub settings_keys: Vec<String>,
    /// Whether this hook fires on every request (globally wired).
    pub global: bool,
    /// Whether this hook replaces the default ordering hook for member sets with no named base.
    pub default: bool,
    /// The canonical configured stage list. Empty selects the fixed core stages.
    pub phase: Vec<&'static str>,
    /// The effective stage set in pipeline order, computed by the runtime firing predicate.
    pub fires_at: Vec<&'static str>,
    /// The `groups:` CALLER SCOPE exactly as configured: the caller groups this hook fires for,
    /// empty meaning ALL callers (unscoped). The other half of "when does this hook run", and the
    /// same writable-but-unreadable gap `phase` had.
    pub groups: Vec<String>,
    /// Hook attach points (§8): every list this hook is attached to, with its place in the list.
    /// `instance` is the plane instance for a plane-section attach point, else null.
    pub attachments: Vec<HookAttachment>,
    /// `GET /hooks?include=status`: this hook's `GET /hooks/{name}/status` body. Absent unless asked.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi-schema", schemars(with = "Option<AnyJson>"))]
    pub status: Option<busbar_contract::json::Value>,
    /// `GET /hooks?include=health`: this hook's `GET /hooks/{name}/health` body. Absent unless asked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health: Option<HookHealthView>,
}

/// One place a hook is attached (ADMIN-API-1.6 §8). `target` is `<root term>` (every member
/// set of a plane), `<root term>.<set>`, `<section>` (a plane section's own list) or
/// `<section>.<instance>` (one plane instance's list); the same string is the `{target}` of
/// `PUT|DELETE /hooks/{name}/attachments/{target}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct HookAttachment {
    pub target: String,
    /// The plane instance, for `<section>.<instance>`; null for `<root term>` and `<root term>.<set>`.
    pub instance: Option<String>,
    /// Zero-based place in the target's list; the list is the firing order.
    pub position: u32,
}

/// The `PUT /hooks/{name}/attachments/{target}` body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct HookAttachRequest {
    pub position: HookPosition,
}

/// Where in the target's list: the word `last`, or a zero-based place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum HookPosition {
    Word(HookPositionWord),
    Index(u32),
}

/// The one word a position may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum HookPositionWord {
    Last,
}

pub use busbar_kernel::api::NamedDefView;

/// A group definition in the registry read (`GET /api/v1/admin/groups`,
/// `GET /api/v1/admin/groups/{name}`): the limit-tree read surface. Projects the `groups:` config
/// entry faithfully (parent chain, enabled freeze flag, the ordered limits, the `child_default`
/// budget template for auto-provisioned children), never a secret. This is the READ shape; the
/// WRITE verbs accept a `GroupCfg` verbatim (paste a config.yaml group block). Additive-only.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct GroupView {
    pub name: String,
    /// The parent group whose limits this one is ANDed under (the enforcement chain). `None` = a
    /// root group. Skipped from the body when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// `false` FREEZES the group (every request charging through it is rejected; history kept).
    pub enabled: bool,
    /// The group's own limits, enforced together (AND). Order preserved from config.
    pub limits: Vec<LimitView>,
    /// The limit template stamped onto children auto-provisioned under this group (e.g. a
    /// `user:<sub>` leaf on first self-mint). Skipped from the body when the group sets none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub child_default: Option<Vec<LimitView>>,
    /// `GET /groups?include=usage`: this group's `GET /groups/{name}/usage` body. Absent unless asked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<GroupUsageView>,
}

/// One limit inside a `GroupView`: an explicit metric, amount, window and scope projection of a
/// config `LimitCfg`. The config file's compact `{ budget: 3000, per: month }` form is
/// deserialize-only sugar; the read API projects it explicitly so a consumer never has to know
/// the metric is the map key. `per` is `None` only for `concurrent` (an instantaneous gauge, no
/// window); the scope is present only on a member-set-scoped limit.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct LimitView {
    /// `requests`, the name of a unit of the one list of units, `budget` or `concurrent`.
    pub metric: &'static str,
    /// The unit a `budget` counts, as the one list of units names it: present only beside
    /// `budget`, on a budget of a unit. Absent on a money budget and on every other metric.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub of: Option<&'static str>,
    /// The cap amount (requests, the named unit's count, minor units of the cost unit for a money
    /// `budget`, whole units of `of` for a budget of a unit, or the in-flight gauge for
    /// `concurrent`).
    pub amount: u64,
    /// The accounting window: `minute` | `hour` | `day` | `month` | `total`. Absent for `concurrent`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub per: Option<&'static str>,
    /// The member-set scope: present when the limit is scoped to one member set (it accounts and
    /// enforces only that set's traffic, per `(group, set)`); absent for a group-wide limit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member_set: Option<String>,
    /// The budget-exhaustion behavior: `block` or `downgrade`. Absent = block (the default).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_exhaust: Option<&'static str>,
    /// Where `on_exhaust: downgrade` sends exhausted traffic. Present iff downgrading.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub downgrade_to: Option<String>,
    /// What this budget running dry does to a live session or stream unit: `finish` lets it
    /// finish. Absent = the unit is cut at the usage checkpoint (the default).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_exhaustion: Option<&'static str>,
}

impl LimitView {
    pub fn from_cfg(l: &busbar_kernel::config::LimitCfg) -> Self {
        LimitView {
            metric: l.metric.as_str(),
            of: l.of,
            amount: l.amount,
            per: l.per.map(|w| w.as_str()),
            member_set: l.scope.as_ref().map(|s| s.value.clone()),
            on_exhaust: l.on_exhaust.map(|e| match e {
                busbar_kernel::config::groups::OnExhaust::Block => "block",
                busbar_kernel::config::groups::OnExhaust::Downgrade => "downgrade",
            }),
            downgrade_to: l.downgrade_to.as_ref().map(|s| s.value.clone()),
            on_exhaustion: l.on_exhaustion.map(|e| e.as_str()),
        }
    }
}

impl GroupView {
    pub fn from_cfg(name: &str, cfg: &busbar_kernel::config::GroupCfg) -> Self {
        GroupView {
            name: name.to_string(),
            parent: cfg.parent.clone(),
            enabled: cfg.enabled,
            limits: cfg.limits.iter().map(LimitView::from_cfg).collect(),
            child_default: cfg
                .child_default
                .as_ref()
                .map(|cd| cd.limits.iter().map(LimitView::from_cfg).collect()),
            usage: None,
        }
    }
}

/// `GET /groups/{name}/usage`: one group's DERIVED current-window usage, one row per
/// enforcement bucket (each `(window, set?)` its limits materialise), against that bucket's
/// caps. The dashboard read: spend/tokens/requests per tier vs the budgets, straight off the
/// ledger x the CURRENT rate card (reprice-on-read, nothing stored). A self-service client
/// consumes this per group (`user:<sub>` leaf = one person's view) and re-scopes it.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct GroupUsageView {
    /// The group name (echoed from the path).
    pub group: String,
    /// `false` = the group is FROZEN (`enabled: false`): every request through it rejects.
    pub enabled: bool,
    /// One row per enforcement bucket, in the group's resolved bucket order. Empty for a group
    /// with only a `concurrent` limit (or none); there is no windowed ledger to read.
    pub buckets: Vec<GroupBucketUsageView>,
    /// Epoch seconds the read was taken at (the windows below are current AS OF this instant).
    pub as_of: u64,
}

/// One `(window, set?)` enforcement bucket's usage vs caps inside a [`GroupUsageView`].
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct GroupBucketUsageView {
    /// The accounting window: `minute` | `hour` | `day` | `month` | `total`.
    pub window: &'static str,
    /// The member-set scope for a set-qualified bucket; absent for a group-wide bucket.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member_set: Option<String>,
    /// Requests admitted this window (the requests-limit truth: failures are not refunded).
    pub requests: u64,
    /// The bucket's count this window of each sum a plane declares, in the unit list's order,
    /// under the name the plane declares it.
    pub units: Vec<UnitCountView>,
    /// Spend derived at read time from the ledger's counts, each priced at the rate card in force
    /// when it was earned, in minor units (hundredths of the cost unit), as a JSON integer
    /// truncated toward zero from the exact sum.
    pub spend_cents: i64,
    /// The bucket's caps, when configured (absent = uncapped on that metric).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requests_cap: Option<u64>,
    /// Every count cap the bucket enforces, by its unit's name (empty when it caps none).
    pub unit_caps: Vec<UnitCapView>,
    /// The budget cap, in minor units (hundredths of the cost unit), as configured; compared with
    /// `spend_cents`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_cap: Option<i64>,
    /// Minor units left under `budget_cap` (floored at 0); absent when no budget cap is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_remaining_cents: Option<i64>,
}

/// One unit's count in a usage view: the unit's name as its plane declares it and its exact
/// count.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct UnitCountView {
    /// The unit's name, as the plane that ledgers it declares it.
    pub unit: String,
    /// The unit's count, an exact scale-6 decimal quantity.
    #[cfg_attr(
        feature = "openapi-schema",
        schemars(with = "f64", extend("x-busbar-count-scale" = 6))
    )]
    pub count: busbar_contract::count::Count,
}

impl UnitCountView {
    /// The views of a usage read's per-unit counts, in their order.
    #[must_use]
    pub fn list(units: &[(&'static str, busbar_contract::count::Count)]) -> Vec<Self> {
        units
            .iter()
            .map(|&(unit, count)| Self {
                unit: unit.to_owned(),
                count,
            })
            .collect()
    }
}

/// One count cap of a bucket in a usage view: the unit it caps and the cap per window.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct UnitCapView {
    /// The capped unit's name, as the limit names it.
    pub unit: String,
    /// The cap per window, in whole units.
    pub cap: u64,
}

/// The transport half of a `HookView`. As of 1.5.0 a hook is EITHER a compiled-in kind (no
/// transport at all) or a signed `kind: hook` dlopen'd plugin (`target` = the plugin NAME, not a
/// socket path or URL); the retired 1.4.x socket/webhook sidecar transports are gone.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct HookTransportView {
    /// `"plugin"` for a signed dlopen'd hook plugin, or `"none"` for a hook with no plugin
    /// transport (compiled-in kinds, or a misconfigured entry).
    pub kind: &'static str,
    /// The plugin's NAME (not a path or URL). `None` when `kind` is `"none"`.
    pub target: Option<String>,
}

/// The live health of one hook's transport (`GET /api/v1/admin/hooks/{name}/health`). Checks
/// whether the hook resolves to a LOADED `kind: hook` plugin in the process's plugin registry;
/// this is a plugin-LOAD status check, not a network reachability probe: it never opens a
/// connection, and it cannot tell you whether a `kind: hook` plugin's own configured external
/// endpoint (a URL in the plugin's settings) is actually reachable, only that the
/// plugin itself is loaded. Never fires the hook. Additive-only.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct HookHealthView {
    pub name: String,
    pub transport: HookTransportView,
    /// `Some(true)` = resolves to a loaded `kind: hook` plugin; `Some(false)` = it does not
    /// (wrong kind, or not installed/loaded), always `Some`, never `None`, as of 1.5.0's
    /// in-process plugin loading.
    pub reachable: Option<bool>,
    /// A short human note on the resolution (why `false`, or the resolved plugin's kind). Never a
    /// secret.
    pub detail: Option<String>,
}

/// FIPS compliance classification of a plugin under a FIPS crypto backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct PluginFipsView {
    /// Compliance tier: `"fips_verified"`, `"known_non_fips"`, or `"unverified"`.
    pub status: &'static str,
    /// Whether the plugin is verified FIPS-compliant under the active FIPS module.
    pub compliant: bool,
    /// Compliance callout when non-compliant (`None` when `compliant` is true).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
}

/// Signed admin image trust evidence (ADMIN-API-1.6.r5 §16.3). Signature presence
/// is informational; only a satisfying verifier result supplies a fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct PluginTrustView {
    pub signature_present: bool,
    pub key_fingerprint: Option<String>,
    pub verdict: &'static str,
    pub keys_doc_version: Option<u64>,
}

impl PluginTrustView {
    pub fn from_verification(
        signature_present: bool,
        verdict: &'static str,
        proof: &busbar_contract::plugin_rows::Verification,
    ) -> Self {
        Self {
            signature_present,
            // The verifier supplies only satisfying signer ids. Retain all
            // signers and the vouching root internally; this signed singular image field names
            // the lexicographically first satisfying signer, never an unverified claimed key id.
            key_fingerprint: (verdict == "trusted")
                .then(|| proof.signers.iter().min().cloned())
                .flatten(),
            verdict,
            keys_doc_version: (verdict == "trusted")
                .then_some(proof.keys_version)
                .flatten(),
        }
    }
}

/// One plugin in the plugin catalog (`GET /api/v1/admin/plugins?type=`). A plugin is either
/// COMPILED-IN (baked into the binary, feature-gated, provably removable via `--no-default-features`)
/// or a signed DYNAMIC-LIBRARY plugin (a loadable `.so`/`.dll`/`.dylib`, dlopen'd over the signed
/// plugin ABI; this covers `auth`, `hooks`, and `store` plugin kinds alike as of 1.5.0; the
/// retired 1.4.x socket/webhook "external" transport is gone). `active` is `Some(true/false)`
/// where activation is tracked (auth modules: in the chain?; hook plugins: configured = true;
/// dynamic store: the configured `store.module`) and `None` where it is a per-member-group concern not
/// summarized here (compiled-in routing policies). Additive-only.
#[derive(Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct PluginView {
    pub name: String,
    /// Plugin kind: `auth`, `hooks`/`hook`, `store`, `secret`, `export`, `plane`, or `transport`.
    pub r#type: &'static str,
    /// `"compiled-in"` or `"plugin"` (a dlopen'd dynamic-library plugin: auth, hook, and store
    /// kinds alike as of 1.5.0's signed plugin ABI). The operator credential's auth row reads
    /// `"installed"`: it is an admitted plugin row, linked or dropped, never a built-in.
    pub loader: &'static str,
    /// Whether the plugin is currently active, where tracked; `None` when activation is not summarized
    /// at this level.
    pub active: Option<bool>,
    /// For a dynamic-library plugin, its NAME (not a socket path or URL, the retired 1.4.x
    /// transport target). `None` for compiled-in.
    pub target: Option<String>,
    /// The artifact FILENAME in `plugins.dir`: the `{file}` path segment `DELETE
    /// /plugins/{file}` and `GET /plugins/{file}/schema` key off (a list row previously
    /// carried no field a client could feed straight back into either sibling endpoint; `target`
    /// is documented as the manifest NAME, not necessarily the on-disk filename, and is not a
    /// reliable substitute). `None` for compiled-in/external rows, which have no backing artifact
    /// to name. Additive; existing consumers reading only the pre-1.5.1 fields are unaffected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// SHA-256 of the complete on-disk archive bytes, not the library inside it.
    /// Absent for rows without a readable backing archive. Use as an optional mutation preimage.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "openapi-schema",
        schemars(regex(pattern = "^[0-9a-f]{64}$"))
    )]
    pub archive_sha256: Option<String>,
    /// Whether the plugin publishes a schema at `schema_url`. The canonical Statement schema
    /// takes precedence over the legacy manifest field. Linked plugins can publish schemas too.
    /// Malformed legacy schema text reports `schema_error`; an unreadable installed archive
    /// instead reports unavailable and cannot publish a verifiable URL.
    pub has_schema: bool,
    /// FIPS compliance classification under a FIPS crypto backend (`None` on non-FIPS builds).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fips: Option<PluginFipsView>,
    /// The registered plugin version, or the signed manifest version for a dropped-in artifact.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The manifest's declared publisher (dynamic-library plugins with a manifest).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// The store C-ABI (`interface_version`) the manifest declares (dynamic-library plugins with a
    /// manifest). Operator-facing name for the "ABI" the engine speaks.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface_version: Option<u32>,
    /// Image trust evidence for the represented generation; declared publisher names are not proof.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust: Option<PluginTrustView>,
    /// For a dynamic-library plugin: whether the library validated as a busbar store plugin the engine
    /// can load (ABI handshake). `None` for compiled-in/external.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid: Option<bool>,
    /// Why a dynamic-library plugin did not validate (`valid: false`): a short, secret-free reason.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Relative schema URL under the admin origin. Artifact URLs include source=installed_archive
    /// and expected_archive_sha256 to inspect the exact disk bytes, not an older loaded generation.
    /// A malformed legacy schema keeps a URL and reports schema_error. Absent when no schema
    /// is published, or the archive cannot be read within the admission cap (an unavailable error).
    /// Linked rows use their registered name in the current registry and need no backing file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_url: Option<String>,
    /// Configuration ownership and declaration availability; no plugin settings values.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub configuration: Option<PluginConfiguration>,
    /// A malformed legacy schema, or an unavailable installed-archive schema. Distinct from
    /// an absent schema. Malformed legacy schema text keeps its URL; an unreadable archive
    /// omits the URL because the engine cannot bind a schema lookup to its bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_error: Option<String>,
}

impl PluginView {
    pub fn basic(
        name: String,
        r#type: &'static str,
        loader: &'static str,
        active: Option<bool>,
        target: Option<String>,
    ) -> Self {
        Self {
            name,
            r#type,
            loader,
            active,
            target,
            file: None,
            archive_sha256: None,
            has_schema: false,
            fips: None,
            version: None,
            publisher: None,
            interface_version: None,
            trust: None,
            valid: None,
            error: None,
            schema_url: None,
            configuration: None,
            schema_error: None,
        }
    }
}

/// The result of installing a dynamic-library store plugin (`POST /api/v1/admin/plugins`). The
/// engine RE-VERIFIED the uploaded bytes against the running trust posture (the client is never
/// trusted), validated the ABI handshake, and atomically wrote the library (+ its manifest sidecar)
/// into the plugins directory. `active` takes effect on the next store (re)load; a store change
/// applies on restart / `store.module` apply, not as a hot swap (design: store install is
/// boot-time/config-apply). Additive-only; never a secret.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct PluginInstallView {
    /// The library FILENAME written into the plugins directory (the handle `DELETE` takes).
    pub file: String,
    /// The plugin name from its manifest (or the filename when unsigned).
    pub name: String,
    /// The store C-ABI (`interface_version`) the engine validated the library against.
    pub interface_version: u32,
    /// The server-side trust verdict from the RE-VERIFY: `"trusted"` | `"unverified"`. (A `"rejected"`
    /// verdict is an error, never a success body.)
    pub trust: PluginTrustView,
    /// The manifest version, when the upload carried a signed manifest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The manifest-declared publisher; trust evidence determines verified attribution.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// A human note: this install is durable in the folder but takes effect on the next store (re)load.
    pub note: &'static str,
}

/// The result of removing a dynamic-library plugin (`DELETE /api/v1/admin/plugins/{file}`) — the
/// library and its manifest sidecar are deleted from the plugins directory. `204 No Content` is the
/// wire response; this view backs the OpenAPI schema for tooling that describes a body.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct PluginRemoveView {
    pub file: String,
    pub removed: bool,
}

/// The result of re-scanning the plugins directory (`POST /api/v1/admin/plugins/reload`): the
/// current dynamic-library inventory, each with its ABI-validity. Reconciles the reported set to the
/// folder (the folder is the source of truth), exactly as `config/reload` reconciles config to disk.
/// A store change still applies on the next store (re)load, not as a hot swap.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct PluginReloadView {
    /// The dynamic-library plugins now present in the directory, sorted by filename.
    pub plugins: Vec<PluginView>,
    /// A human note on when a store change actually takes effect.
    pub note: &'static str,
    /// The `Idempotency-Key` this reload was sent with: `GET /operations/{key}` reads its
    /// record. Omitted when the request carried none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_key: Option<String>,
}

/// The result of an EXPLICIT plugin ROLLBACK (`POST /api/v1/admin/plugins/rollback`, 1.5.0
/// rollback-friendly versioning): the operator deliberately pinned a plugin DOWN to a prior version and
/// the engine hot-swapped to that artifact. The pin is persisted (survives restart) and the trust
/// floor was lowered to EXACTLY the pinned version for THIS plugin; a lower artifact still cannot
/// load, and an automatic/silent replay of an old artifact is still refused (only this explicit,
/// audited action lowered the floor). Additive-only; never a secret.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct PluginRollbackView {
    /// The plugin's canonical manifest name that was pinned.
    pub name: String,
    /// The library FILENAME the rollback selected in the plugins directory.
    pub file: String,
    /// The version the plugin was pinned DOWN to (now serving), from the target artifact's manifest.
    pub version: String,
    /// The manifest publisher of the pinned artifact (`busbar` = first-party).
    pub publisher: String,
    /// The now-live config version after the hot swap (the ETag the response also carries).
    pub config_version: u64,
    /// A human note on the rollback's semantics + durability.
    pub note: &'static str,
}

/// The ingress auth chain read (`GET /api/v1/admin/auth`): the ordered module names that authenticate
/// callers + the upstream-credential mode. Never a secret: module names and the mode are config
/// identifiers, not credentials. An empty `chain` is the open front door (admits every request).
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct AuthView {
    /// Ordered auth-chain module names (`[]` = open front door).
    pub chain: Vec<String>,
    /// `"own"` (busbar signs egress with its configured key) or `"passthrough"` (forward the caller's
    /// credential upstream).
    pub upstream_credentials: &'static str,
    /// Whether the front door is open (empty chain admits unconditionally).
    pub open: bool,
}

/// A cursor-paginated list envelope. `items` is this page; `next_cursor` is `Some` when more remain.
/// Generic over the item view so every list endpoint shares one shape.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "openapi-schema", schemars(rename = "Page_{T}"))]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

impl<T> Page<T> {
    pub fn single(items: Vec<T>) -> Self {
        Self {
            items,
            next_cursor: None,
        }
    }
}

/// The EFFECTIVE config snapshot (`GET /api/v1/admin/config`): the running configuration as busbar
/// resolved it, for drift detection (compare against your desired config) and one-shot inspection.
/// Composed from the same REDACTED reads as the individual endpoints (auth chain names, provider
/// library, hook definitions, global-hook wiring, each plane's own section), so it carries NO
/// secret: no client tokens, no provider keys, no hook payloads. Core speaks the seven kinds only:
/// what a plane configures (a plane's own member sets and members, say) rides opaque under `planes`.
/// Additive-only; the source-layer annotation (base vs overlay) lands with the config overlay
/// substrate.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct EffectiveConfigView {
    /// The `config_version` at the time of this read: a per-process counter, `0` for the first
    /// configuration a process builds and raised by one for each configuration it publishes. It is
    /// lost on restart and not shared between engines; `GET /info` does not report it. To ask
    /// whether the configuration changed since an earlier read, compare `config_generation`.
    pub version: u64,
    /// The durable config generation at the time of this read (see `InfoView.config_generation`):
    /// the number inside the config-plane ETag, and the one to compare across reads and restarts.
    pub config_generation: u64,
    /// The digest of the effective configuration of this read's generation (see
    /// `InfoView.config_digest`): compare it with a desired configuration's digest to detect
    /// drift. Null when the generation captured no configured view.
    #[cfg_attr(
        feature = "openapi-schema",
        schemars(regex(pattern = "^[0-9a-f]{64}$"))
    )]
    pub config_digest: Option<String>,
    pub auth: AuthView,
    /// Each configured plane's own configuration, keyed by its instance id: exactly the `config`
    /// `GET /kinds/{kind}/instances/{id}` serves for that plane (its declared root section and the
    /// sections it owns, under the secret rule). Core does not read inside it.
    #[cfg_attr(
        feature = "openapi-schema",
        schemars(with = "std::collections::BTreeMap<String, AnyJson>")
    )]
    pub planes: std::collections::BTreeMap<String, busbar_contract::json::Value>,
    pub providers: Vec<ProviderView>,
    /// The effective connection library, one row per entry, by name: the deployed entries and the
    /// shipped-only catalog entries. Empty when the generation captured no configured view.
    pub library: Vec<LibraryEntryView>,
    pub hooks: Vec<HookView>,
    /// Names fired on EVERY request: the hooks attached at the reserved all-member-sets key
    /// `<root term>.hooks:` in `config.yaml` (the 1.5.3 replacement for the DELETED `global_hooks:` key; that key no
    /// longer parses), plus any hook this API declares with `global: true`. The response FIELD name
    /// stays `global_hooks`; only the config-file spelling changed.
    pub global_hooks: Vec<String>,
    /// The plane sections the running configuration writes whose plane the process did not open at
    /// boot: a plane is opened once, at process start, when its section is configured, so each is
    /// stored and validated but serves nothing until the next RESTART. Omitted when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reload_to_apply: Vec<String>,
}

pub const USAGE_CURRENCY: &str = "USD";

fn serialize_usage_currency<S: serde::Serializer>(_: &(), s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(USAGE_CURRENCY)
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct UsageView {
    /// The UTC-day metering bucket this response aggregates: `[start, end)` epoch seconds.
    pub window: UsageWindow,
    /// Freshness marker: the epoch this read was computed at (counters accumulate live).
    pub as_of: u64,
    /// The denomination of every `spend_micros` in this response (`USAGE_CURRENCY`, currently
    /// `"USD"`). A single-const source of truth so removal is one line. Emitted only here.
    #[serde(serialize_with = "serialize_usage_currency")]
    #[cfg_attr(feature = "openapi-schema", schemars(with = "String"))]
    pub currency: (),
    /// The highest history entry key used to price this read, as 40 lowercase hexadecimal digits.
    /// Supplying this key as `?as_of` selects the same inclusive history-key boundary when an earlier
    /// entry arrives later. Null when no row was priced through dated history.
    #[cfg_attr(
        feature = "openapi-schema",
        schemars(regex(pattern = r"^[0-9a-f]{40}$"))
    )]
    pub rate_card_version: Option<String>,
    pub total: UsageBreakdown,
    /// Per-(member, provider) aggregation: cost attribution by the member of the plane's walk
    /// kind that served (the FinOps unit). A row whose `member` is empty (`""`) is the plane's fee
    /// row (the fees kept per admission: `per_request`, `per_session`, ...), not a member.
    pub by_member: Vec<MemberUsageView>,
    /// Per-key aggregation (same class shape). CAPPED at the top 1000 rows by spend (the
    /// FinOps-relevant ordering); `by_key_truncated` says the cap fired, never a silent cut.
    pub by_key: Vec<KeyUsageView>,
    /// True when `by_key` was truncated to the cap (a deployment with more active keys than the
    /// cap). `by_member` is never capped (bounded by the configured members).
    pub by_key_truncated: bool,
    /// The summed remainder BEYOND the `by_key` cap, present exactly when `by_key_truncated`, so
    /// every unit of consumption is attributable at least to "others" (FinOps completeness:
    /// `total == sum(by_key) + others`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub others: Option<UsageBreakdown>,
    /// Immutable observation accounting, already included in the totals above. Omitted when
    /// empty. These rows preserve the original serving subject separately from the priced one;
    /// a rate-card snapshot query never reprices their committed charges.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observations: Vec<ObservationUsageView>,
}

/// An authoritative dated observation total. Decimal strings preserve exact numeric values
/// in clients whose JSON number representation cannot represent every integer or decimal.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct ObservationUsageView {
    pub key_id: String,
    pub group: String,
    pub instance: String,
    pub destination: String,
    pub serving_subject: String,
    pub rated_subject: String,
    /// Original accounting time, as an exact epoch-seconds integer string.
    pub accounting_time: String,
    /// Disjoint raw class counts, as canonical decimal strings. No derived parents are inserted.
    pub counts: std::collections::BTreeMap<String, String>,
    /// Committed spend in micro-units (1e-6 of the cost unit), as an exact decimal string (up to
    /// three fractional places: whole nano-units). Never repriced.
    pub spend_micros: String,
}

/// A metering window: `[start, end)` epoch seconds.
#[derive(Debug, Clone, Copy, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct UsageWindow {
    pub start: u64,
    pub end: u64,
}

/// One plane-declared class's consumption on a usage row: its raw count and its cost.
///
/// NEW IN 1.6.0 (1.5.5's usage rows carried the token split alone, and 1.5.5 served no plane that
/// declares a class of its own): carried on every row that ledgers one. `cost` is in the same MICRO-units
/// as [`UsageBreakdown::spend_micros`], priced by the same rate card in force at the row's instant, and is
/// part of that row's `spend_micros`, never added to it a second time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct ClassUsage {
    /// The raw count the plane's ledger lines recorded under the class.
    #[cfg_attr(
        feature = "openapi-schema",
        schemars(with = "f64", extend("x-busbar-count-scale" = 6))
    )]
    pub count: busbar_contract::count::Count,
    /// What the rate card in force priced that count at, in micro-units (1e-6 of the cost unit), as a
    /// JSON integer truncated toward zero from this class's own exact sum.
    pub cost: i64,
}

/// The raw consumption counts + the derived spend estimate: the one shape shared by `total`,
/// `by_member` rows, and `by_key` rows, so a consumer writes ONE aggregation reader.
///
/// Every counted class is served in `classes` under the name its plane declared (D3, D4b); the
/// breakdown names no class of its own.
#[derive(Debug, Clone, Default, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct UsageBreakdown {
    pub requests: u64,
    /// Busbar's derived cost estimate in MICRO-units of the ABSTRACT cost unit (1e-6 unit -
    /// integer math, sub-cent precise, no float drift), recomputed at read time from the counts x
    /// the dated rate-card history (each row priced at the rate card in force at its own instant, plus
    /// the flat per-request fee). A JSON integer, truncated toward zero from the exact sum of the
    /// rows this object covers (so the figures of `total`, `by_member[]` and `by_key[]` are each
    /// truncated apart). Busbar attaches no currency - the rate card's numbers are whatever unit
    /// the operator priced in; display/denomination is entirely the consumer's concern. A consumer
    /// with its own price catalog recomputes from the raw class counts instead.
    pub spend_micros: i64,
    /// Every ledgered raw class, keyed by the class name the plane declared ([`ClassUsage`]), with
    /// its count and its cost. Classes are disjoint; a plane's declared parent totals are not
    /// repeated here. Absent when the row carries none.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub classes: std::collections::BTreeMap<String, ClassUsage>,
}

/// One (member, provider) row of the per-member aggregation.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct MemberUsageView {
    /// The member of the plane's walk kind the row was ledgered under. A plugin's ledger row (no
    /// plane) is filed under its subject, `<kind>/<instance>` (for example `auth/corp`), with an
    /// empty `provider` and no `attributes`.
    pub member: String,

    #[serde(rename = "provider")]
    pub upstream: String,
    /// The facts the row's plane declared its records carry that are constant over the row (its
    /// `/kinds` row's `record_attributes` with `source: served`: the member that served the
    /// units), each under the plane's name: core names none of them. A per-unit fact (`source:
    /// named`) has no one value over the units a row sums and stays on `/records` (D394). Empty
    /// for a plane that declares none.
    pub attributes: std::collections::BTreeMap<String, String>,
    #[serde(flatten)]
    pub usage: UsageBreakdown,
}

/// One key's row of the per-key aggregation: the key id/name (never the secret) + its counts.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct KeyUsageView {
    pub id: String,
    /// The key's display name; `None` when the key was deleted after metering accumulated (history
    /// outlives the key; the id still attributes it).
    pub name: Option<String>,
    #[serde(flatten)]
    pub usage: UsageBreakdown,
}

/// `GET /usage` in range mode (`from`, `to`, `group_by`, filters): rows keyset-paged by `cursor`.
/// Every row carries only the dimensions named in `group_by`. `currency` is the denomination of
/// every `spend_micros`; a client derives per-row currency from `rate_card_version`.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct UsageSeries {
    #[serde(serialize_with = "serialize_usage_currency")]
    #[cfg_attr(feature = "openapi-schema", schemars(with = "String"))]
    pub currency: (),
    /// The epoch this read was computed at (counters accumulate live).
    pub as_of: u64,
    /// The highest history entry key used to price any row of the range, 40 lowercase hex digits.
    pub rate_card_version: Option<String>,
    pub items: Vec<UsageSeriesRow>,
    pub next_cursor: Option<String>,
}

/// One row of a usage series. A dimension field is present exactly when `group_by` names it.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct UsageSeriesRow {
    /// UTC-day bucket start, integer seconds (`group_by` has `bucket`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bucket_start: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// The engine kind id of the row's instance.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// The instance that served the row, derived at read from the row's plane-qualified provider.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    pub usage: SeriesUsage,
    /// The keyset position of this row; never serialised.
    #[serde(skip)]
    pub sort: String,
}

/// [`UsageBreakdown`] for a range read: `spend_micros` is null and `priced` false when a lane or
/// class in the row has no price (a range read never refuses on an unpriced class).
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct SeriesUsage {
    pub requests: u64,
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub classes: std::collections::BTreeMap<String, ClassUsage>,
    pub spend_micros: Option<i64>,
    pub priced: bool,
}

impl SeriesUsage {
    pub fn of(b: UsageBreakdown, priced: bool) -> Self {
        Self {
            requests: b.requests,
            classes: b.classes,
            spend_micros: priced.then_some(b.spend_micros),
            priced,
        }
    }
}

/// The admin-plane auth read (`GET /api/v1/admin/admin-auth`): which modules guard the ADMIN surface
/// (distinct from the ingress `auth` chain). `modules` is the live `admin_auth` chain (the SAME
/// resource `PUT /api/v1/admin/admin-auth` writes), so a read-after-write is coherent. An empty chain
/// admits no one (`configured: false`); boot refuses `admin_auth: []`. Never a secret.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct AdminAuthView {
    /// Whether an admin credential chain is configured. `false`: the empty chain (admits no one).
    pub configured: bool,
    /// The active admin-plane guard module names, the `admin_auth` chain verbatim, reported in order.
    /// Empty only for the empty chain, which admits no one.
    #[cfg_attr(feature = "openapi-schema", schemars(description = modules_description()))]
    pub modules: Vec<String>,
    /// Whether the chain is the default one (`auth.admin_auth` absent): the operator credential
    /// when one is admitted, then `keys`.
    pub default: bool,
}

/// Word-free (OPERATOR-FROM-ADMITTED-AUTH §3.9): the OpenAPI document is generated in a build with no
/// operator row, so it names no operator word.
#[cfg(feature = "openapi-schema")]
fn modules_description() -> String {
    String::from(
        "The active admin-plane guard module names, the `admin_auth` chain verbatim, reported in \
         order. Empty only for the empty chain, which admits no one.",
    )
}

/// The result of `POST /api/v1/admin/config/validate`, a DRY-RUN: does a proposed config resolve +
/// validate, WITHOUT applying anything. `ok` is the verdict; `errors` lists every structural/resolution
/// failure at once (empty when `ok`). A well-formed request always returns 200 with this view (a valid
/// request that describes an INVALID config is `ok: false`, not an HTTP error); only a MALFORMED request
/// body is an `invalid_request`. Env-var interpolation is out of scope; this checks structure and
/// cross-reference resolution, not runtime secret presence.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct ConfigValidateView {
    pub ok: bool,
    pub errors: Vec<String>,
}

#[cfg(test)]
#[path = "tests/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/api_revision.rs"]
mod api_revision;

impl std::fmt::Debug for PluginView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginView")
            .field("name", &self.name)
            .field("r#type", &self.r#type)
            .field("loader", &self.loader)
            .field("active", &self.active)
            .field("target", &self.target)
            .field("file", &self.file)
            .field("archive_sha256", &self.archive_sha256)
            .field("has_schema", &self.has_schema)
            .field("fips", &self.fips)
            .field("version", &self.version)
            .field("publisher", &self.publisher)
            .field("interface_version", &self.interface_version)
            .field("trust", &self.trust)
            .field("valid", &self.valid)
            .field("error", &self.error)
            .field("schema_url", &"<redacted>")
            .field("configuration", &self.configuration)
            .field("schema_error", &self.schema_error)
            .finish()
    }
}
