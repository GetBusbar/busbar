// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use schemars::JsonSchema;
use serde::Serialize;

use crate::v1::contract::HookView;

/// Virtual-key metadata: the `key_meta()` shape returned by `GET /keys/{id}`, `PATCH /keys/{id}`,
/// and as each item of `GET /keys`. Never the secret or its hash. 1.5.0: keys are PURE AUTH, no
/// inline limits; the grant field (`allowed_<root term>` of the declaring plane) is a list = those
/// member sets, `["*"]` = every member set, `[]` = none. Deny
/// by default: a key minted with no grant reaches nothing; `group` names the
/// bound `groups:` entry (`null` = unlimited).
#[derive(Serialize, JsonSchema)]
pub struct KeyView {
    pub id: String,
    pub name: String,
    /// The key's grants, one member per grant field a loaded plane names (`allowed_<root term>`, a
    /// plane's member sets among the kinds it grants): a list = those items, `["*"]` = every item,
    /// `[]` = none, `null` on a key that states no grant list at all.
    #[serde(flatten)]
    pub grants: std::collections::BTreeMap<String, Option<Vec<String>>>,
    pub group: Option<String>,
    pub enabled: bool,
    pub created_at: u64,
    pub labels: std::collections::BTreeMap<String, String>,
    /// `enabled` alone cannot distinguish a reversible pause from either of the two permanent
    /// dispositions. `PATCH {enabled:false}`, `POST /keys/{id}/revoke`, and `DELETE /keys/{id}` all
    /// used to leave `enabled: false` with nothing else to tell them apart. One of exactly five
    /// values, additive and derived (never independently settable):
    /// - `"active"`: enabled, not revoked, not deleted.
    /// - `"disabled"`: `PATCH {enabled:false}`. Reversible: `PATCH {enabled:true}` restores it.
    /// - `"revoked"`: `POST /keys/{id}/revoke`. Permanent: denylisted, but the binding row (and
    ///   `GET /keys/{id}`) stays live for audit/usage attribution.
    /// - `"expired"`: `expires_at` has passed.
    /// - `"tombstoned"`: `DELETE /keys/{id}`. Permanent: denylisted AND hard-deleted; the row is
    ///   kept only so id-attributed billing/audit history keeps resolving. Omitted from a plain
    ///   `GET /keys` by default; visible there with `?include=tombstoned`.
    pub state: String,
    /// Unix seconds the key expires; `null` = never. Once passed, `state` is `"expired"`.
    pub expires_at: Option<u64>,
    /// The key's ETag over its stored row (`If-Match` takes it). It never moves for a last-used
    /// flush or a denylist sync; a rename, a rotation or any other edit of the row moves it.
    pub etag: String,
    /// The principal that minted the key (an app-admin's id); `null` for a self-minted key.
    pub minted_by: Option<String>,
    /// The identity-provider instance that minted a self-serve key.
    pub minted_via: Option<String>,
    pub idp_subject: Option<String>,
    /// The audience (one protected resource) every token of this key is bound to; omitted on a key minted without one. Set at mint, never changed by `PATCH`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    pub binding_mode: Option<String>,
    /// The admin grant (ADMIN-API r5 section 2.1): `{scope, verbs, verbs_all}`; `null` on a data-plane key.
    pub admin: Option<KeyAdminView>,
    /// Why and when the key was revoked; `null` unless `state` is `revoked`.
    pub revocation: Option<KeyRevocationView>,
    pub deleted_at: Option<u64>,
    pub rotation: KeyRotationView,
    /// The request-signing credential index: public ids only, never a secret.
    pub credentials: Vec<KeyCredentialView>,
    /// `"created"`, or `{"migrated_from": "1.5.5"}` for a key the migration carried over.
    pub origin: serde_json::Value,
}

/// `KeyView.admin`: the grant that makes a key an admin credential.
#[derive(Serialize, JsonSchema)]
pub struct KeyAdminView {
    /// `read-only` or `full`: the ceiling of every verb the key holds.
    pub scope: String,
    /// The verbs held by name; empty when `verbs_all`.
    pub verbs: Vec<String>,
    /// Whether the key holds every verb within `scope`.
    pub verbs_all: bool,
}

/// `KeyView.revocation`.
#[derive(Serialize, JsonSchema)]
pub struct KeyRevocationView {
    pub reason: String,
    /// Unix seconds.
    pub at: u64,
}

/// `KeyView.rotation`: `generation` and `count` are decimal strings.
#[derive(Serialize, JsonSchema)]
pub struct KeyRotationView {
    pub generation: String,
    /// Unix seconds of the last rotation; `null` until the key is first rotated.
    pub rotated_at: Option<u64>,
    pub count: String,
}

/// One entry of `KeyView.credentials`.
#[derive(Serialize, JsonSchema)]
pub struct KeyCredentialView {
    pub public_id: String,
    pub kind: String,
    pub slot: u8,
    /// Unix seconds.
    pub created_at: u64,
}

/// `CreatedKeyView.issued`: each credential a mint issued beside the token, of an issued kind an
/// admitted auth plugin declares. Written as a schema, not a type: the secret is shown once, inside
/// the once-shown mint answer only, and no serialized admin type of its own may carry it.
fn issued_credentials_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "array",
        "items": {
            "type": "object",
            "required": ["kind", "public_id", "secret"],
            "properties": {
                "kind": {
                    "type": "string",
                    "description": "The issued kind (the declaring auth plugin's D_ISSUED_KIND)."
                },
                "public_id": {
                    "type": "string",
                    "description": "The credential's public id. Not secret."
                },
                "secret": {
                    "type": "string",
                    "description": "The credential's secret, shown exactly once."
                }
            }
        }
    })
}

/// `POST /keys` (mint): the key metadata plus the ONCE-shown signed token, and (when the mint named
/// `issue`) each issued credential. The issued fields are absent on a token-only mint.
#[derive(JsonSchema)]
pub struct CreatedKeyView {
    pub id: String,
    pub name: String,
    /// The key's grants, one member per grant field a loaded plane names (`allowed_<root term>`, a
    /// plane's member sets among the kinds it grants): a list = those items, `["*"]` = every item,
    /// `[]` = none, `null` on a key that states no grant list at all.
    #[serde(flatten)]
    pub grants: std::collections::BTreeMap<String, Option<Vec<String>>>,
    pub group: Option<String>,
    pub enabled: bool,
    pub created_at: u64,
    pub labels: std::collections::BTreeMap<String, String>,
    /// Same field as `KeyView.state`; a fresh mint is always `"active"` (enabled, not
    /// revoked, not deleted).
    pub state: String,
    /// The key's ETag over its stored row (`If-Match` takes it). It never moves for a last-used
    /// flush or a denylist sync; a rename, a rotation or any other edit of the row moves it.
    pub etag: String,
    /// The principal that minted the key (an app-admin's id); `null` for a self-minted key.
    pub minted_by: Option<String>,
    /// The identity-provider instance that minted a self-serve key.
    pub minted_via: Option<String>,
    pub idp_subject: Option<String>,
    /// The audience (one protected resource) every token of this key is bound to; omitted on a key minted without one. Set at mint, never changed by `PATCH`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    pub binding_mode: Option<String>,
    /// The admin grant (ADMIN-API r5 section 2.1): `{scope, verbs, verbs_all}`; `null` on a data-plane key.
    pub admin: Option<KeyAdminView>,
    /// Why and when the key was revoked; `null` unless `state` is `revoked`.
    pub revocation: Option<KeyRevocationView>,
    pub deleted_at: Option<u64>,
    pub rotation: KeyRotationView,
    /// The request-signing credential index: public ids only, never a secret.
    pub credentials: Vec<KeyCredentialView>,
    /// `"created"`, or `{"migrated_from": "1.5.5"}` for a key the migration carried over.
    pub origin: serde_json::Value,
    /// The busbar-SIGNED token: the key credential (1.5.0), shown EXACTLY once and never
    /// returned by any read. (This is the field a client must capture to authenticate.)
    #[schemars(with = "String")]
    pub token: busbar_contract::Secret<String>,
    /// Unix-seconds expiry of the signed token.
    pub expires_at: u64,
    /// Whether this mint AUTO-PROVISIONED its bound group leaf (self-service); lets a portal
    /// distinguish "bound to an existing bucket" from "created your personal bucket + bound".
    pub group_provisioned: bool,
    /// The credentials issued beside the token when the mint named `issue`: one entry per issued
    /// kind, its secret shown ONCE. Absent on a token-only mint.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "issued_credentials_schema")]
    pub issued: Option<Vec<busbar_contract::json::Value>>,
}

/// `POST /keys/{id}/rotate`: the key metadata plus the ONCE-shown fresh CREDENTIAL. Exactly one of
/// `token`+`expires_at` (a 1.5.0 signed-token key: a new token at a new binding generation, every
/// prior token now rejected) or `secret` (a legacy hashed-secret key) is present.
#[derive(JsonSchema)]
pub struct RotatedKeyView {
    pub id: String,
    pub name: String,
    /// The key's grants, one member per grant field a loaded plane names (`allowed_<root term>`, a
    /// plane's member sets among the kinds it grants): a list = those items, `["*"]` = every item,
    /// `[]` = none, `null` on a key that states no grant list at all.
    #[serde(flatten)]
    pub grants: std::collections::BTreeMap<String, Option<Vec<String>>>,
    pub group: Option<String>,
    pub enabled: bool,
    pub created_at: u64,
    pub labels: std::collections::BTreeMap<String, String>,
    /// Same field as `KeyView.state`; rotate does not change `enabled`/revoked/tombstoned
    /// status, so this reflects whatever the key's disposition already was (rotating a `disabled` or
    /// `revoked` key is legal and leaves it exactly that; only a `tombstoned` key refuses to rotate,
    /// which surfaces as 404 instead of this response).
    pub state: String,
    /// The key's ETag over its stored row (`If-Match` takes it). It never moves for a last-used
    /// flush or a denylist sync; a rename, a rotation or any other edit of the row moves it.
    pub etag: String,
    /// The principal that minted the key (an app-admin's id); `null` for a self-minted key.
    pub minted_by: Option<String>,
    /// The identity-provider instance that minted a self-serve key.
    pub minted_via: Option<String>,
    pub idp_subject: Option<String>,
    /// The audience (one protected resource) every token of this key is bound to; omitted on a key minted without one. Set at mint, never changed by `PATCH`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    pub binding_mode: Option<String>,
    /// The admin grant (ADMIN-API r5 section 2.1): `{scope, verbs, verbs_all}`; `null` on a data-plane key.
    pub admin: Option<KeyAdminView>,
    /// Why and when the key was revoked; `null` unless `state` is `revoked`.
    pub revocation: Option<KeyRevocationView>,
    pub deleted_at: Option<u64>,
    pub rotation: KeyRotationView,
    /// The request-signing credential index: public ids only, never a secret.
    pub credentials: Vec<KeyCredentialView>,
    /// `"created"`, or `{"migrated_from": "1.5.5"}` for a key the migration carried over.
    pub origin: serde_json::Value,
    /// The fresh busbar-SIGNED token, shown EXACTLY once (signed-token keys).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub token: Option<busbar_contract::Secret<String>>,
    /// Unix-seconds expiry of the re-minted signed token (present with `token`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// The fresh bearer secret, shown EXACTLY once (legacy hashed-secret keys only).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub secret: Option<busbar_contract::Secret<String>>,
}

/// `GET /keys/{id}/usage`: the key's all-time attribution counters (a 1.5.0 key bucket accrues in
/// the `total` window; limits live on the bound group's own windows) plus the fraction of the
/// tightest `requests`/`tokens` limit across the group chain remaining (`null` = no such limit).
#[derive(Serialize, JsonSchema)]
pub struct KeyMeteringView {
    pub id: String,
    /// Always `"total"` (the key attribution window).
    pub budget_period: String,
    /// Always `0` (the all-time window start).
    pub window_start: u64,
    pub as_of: u64,
    /// The bound `groups:` entry (`null` = unlimited key).
    pub group: Option<String>,
    /// The key's spend, derived at read time from its ledger counts (each priced at the rate card
    /// in force when it was earned, plus the flat per-request fee), in minor units (hundredths of
    /// the cost unit), as a JSON integer truncated toward zero from the exact sum.
    pub spend_cents: i64,
    /// Exact scale-6 decimal quantity, serialized as a JSON number.
    #[schemars(with = "f64", extend("x-busbar-count-scale" = 6))]
    pub tokens: busbar_contract::count::Count,
    pub requests: u64,
    pub rate_headroom: Option<f64>,
}

/// `GET /keys`: the cursor-paginated key list envelope (`{items, next_cursor}`, hand-rolled in the
/// keys handler rather than via `Page<T>`).
#[derive(Serialize, JsonSchema)]
pub struct KeyPageView {
    pub items: Vec<KeyView>,
    pub next_cursor: Option<String>,
}

/// `POST /config/apply`: apply-a-full-config result. The change is live but not written to disk.
#[derive(Serialize, JsonSchema)]
pub struct ConfigApplyView {
    pub applied: bool,
    pub config_version: u64,
    pub note: String,
    /// The plane sections this configuration writes whose plane the process did not open at boot:
    /// a plane is opened once, at process start, when its section is configured, so each is stored
    /// and validated but serves nothing until the next RESTART. Omitted when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reload_to_apply: Vec<String>,
}

/// `POST /config/reload`: reload-from-disk result.
#[derive(Serialize, JsonSchema)]
pub struct ConfigReloadView {
    pub reloaded: bool,
    pub config_version: u64,
    /// The plane sections this configuration writes whose plane the process did not open at boot:
    /// a plane is opened once, at process start, when its section is configured, so each is stored
    /// and validated but serves nothing until the next RESTART. Omitted when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reload_to_apply: Vec<String>,
    /// A human note naming the plane sections awaiting restart (omitted with them).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// `POST /restart`: accepted-and-draining result.
#[derive(Serialize, JsonSchema)]
pub struct RestartView {
    pub restarting: bool,
    pub note: String,
    /// The `Idempotency-Key` this restart was sent with: `GET /operations/{key}` gives its
    /// `result` (the new incarnation) once the restarted process serves. Omitted when the
    /// request carried none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_key: Option<String>,
    /// The incarnation that accepted this restart and is draining. `null` when the process has
    /// no incarnation to name.
    pub incarnation_before: Option<String>,
}

/// `POST /config/rollback`: restore-a-retained-version result (the restored version + the NEW
/// config version the rollback produced).
#[derive(Serialize, JsonSchema)]
pub struct ConfigRollbackView {
    pub restored_version: u64,
    pub config_version: u64,
}

/// `DELETE /overlay/{section}`, per-section overlay reset result: the section reverted, the
/// resulting config version, and whether anything changed (`false` = the section had no overlay state,
/// an idempotent no-op).
#[derive(Serialize, JsonSchema)]
pub struct OverlayResetView {
    /// The section that was reset. This endpoint's `section` path parameter enumerates the valid
    /// set; it is deliberately not restated here, because the hand-written copy that used to sit on
    /// this line went stale the moment a section was added.
    pub reset: String,
    pub config_version: u64,
    /// `true` when the reset discarded overlay mutations; `false` for an already-empty section.
    pub changed: bool,
}

/// `POST /auth/cache/flush`: number of cached credential-decision entries dropped.
#[derive(Serialize, JsonSchema)]
pub struct CacheFlushView {
    pub flushed: usize,
}

/// `POST /keys/{id}/revoke`: the revoked key's id (denylisted without deleting the binding). 1.5.0.
#[derive(Serialize, JsonSchema)]
pub struct RevokeView {
    /// The id that was revoked (durably denylisted; the binding record remains).
    pub revoked: String,
}

/// `GET`/`PUT /config/settings` (1.5.0 full-config coverage): the API-settable single-value config
/// overlay (`root` section) and, on a PUT, the apply metadata. `settings` is the CURRENT effective
/// root override (the merge of prior overlay + this request). It is overlay-persisted so it survives
/// a restart. 1.5.3: a MUTABLE config always has a writable `config.overlay` backend (the boot
/// invariant), so a successful PUT is ALWAYS durable; a LOCKED config (`config.locked: true`) refuses
/// the PUT (`400`) instead of applying it in memory only; the silent-loss outcome is gone.
/// `reload_to_apply` names the fields whose new value is DURABLY STORED but not yet LIVE: the
/// process-level binds (`listen`/`admin_listen` socket, `tls`/`admin_tls` bind, and the
/// `admin_require_mtls` boot-guard) are read once at process start, and the durable `store` backend
/// is reused across a hot reload; none can hot-swap, so they take effect on the next RESTART (or a
/// supervisor restart), NEVER on a
/// `POST /config/reload`: a reload re-reads disk and rebuilds the `App` but does not rebind sockets,
/// rebuild the TLS acceptor, or re-open the store. It is always EMPTY when nothing was durably stored
/// (no overlay); `note` names the affected fields instead. Everything else
/// (`security`/`health`/`routing`) is LIVE on the swap;
/// `limits` is live EXCEPT four boot-scoped fields (see `reload_to_apply_fields`):
/// `upstream_request_timeout_secs` and the two upstream connection-reuse idle fields, which the
/// reused `UpstreamClients` only reads once at boot, and `max_inbound_concurrent`, which is baked
/// once into the data router's `GlobalConcurrencyLimitLayer` at process start (a config apply swaps
/// only `Arc<App>`, never the router): two independent freezing mechanisms.
/// There is NO
/// `observability` section here, and no `metrics` one either: 1.5.3 DELETED both from the config
/// grammar, and `RootSettings` (what this endpoint projects) carries neither field: a PUT naming
/// `observability` is a loud `400` (`deny_unknown_fields`), never a silent no-op. All telemetry
/// egress uses the named `export:` map. Export definitions and explicit supported field projections
/// are authored through the named exporter routes or source-fenced configuration document edits.
/// Module-carried streams, produced fields and required pinned fields are published in the export
/// form schema; lifecycle and restart requirements remain explicit in mutation responses.
/// The settings endpoint exposes only the patchable advanced fields. The document-only
/// `shutdown.deregister_delay` is captured at boot and requires restart.
/// Within these settings, `advanced` is live EXCEPT `response_headers` (an old key whose home is
/// `telemetry.response_headers`; a PUT naming it is carried there): `response_headers.server_timing` is
/// baked into router middleware state at boot (same "config apply swaps `Arc<App>`, never the
/// router" freezing as `max_inbound_concurrent`) and is not rebuilt by an apply.
#[derive(Serialize, JsonSchema)]
pub struct ConfigSettingsView {
    /// `true` on a PUT that stored + swapped; `false` on a GET (a pure read).
    pub applied: bool,
    pub config_version: u64,

    /// The current effective root-section overlay (only the fields the operator has set; base
    /// `config.yaml` stands for the rest). An arbitrary JSON object (the `RootSettings` projection),
    /// PROJECTED by `service::redact_settings_bags` through the secret rule (`v1/secret_rule.rs`): every
    /// secret position (a secret-named field, an undeclared key of a `settings:` bag) is
    /// `{set, secret_ref}`, never a value or a hash. Same on the GET and on the PUT echo.
    ///
    /// This field NAME is frozen wire and is the response ENVELOPE member, not a plugin settings
    /// bag; the redaction applies to the bags nested INSIDE it.
    #[schemars(with = "serde_json::Value")]
    pub settings: crate::v1::service::RedactedRootSettings,
    /// Fields that were stored durably but are RESTART-TO-APPLY: a socket rebind, a TLS acceptor
    /// build and a store open all happen once at process start, so a `POST /config/reload` does NOT
    /// make them live; `POST /restart` (or a supervisor restart) does. Empty when the PUT touched
    /// only live-swappable fields (or on a GET). The field NAME is frozen wire; only this description
    /// changed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reload_to_apply: Vec<String>,
    /// A human note describing the live-vs-reload split (absent on a GET).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// `PUT /admin-auth`: the resource post-state (`{configured, modules}`, the same shape
/// `GET /admin-auth` returns) plus apply metadata, so a client uses the PUT response as post-state.
#[derive(Serialize, JsonSchema)]
pub struct AdminAuthPutView {
    pub configured: bool,
    pub modules: Vec<String>,
    pub applied: bool,
    pub config_version: u64,
    pub note: String,
}

/// `GET /hooks/{name}/schema`: the hook's self-described settings JSON Schema (proxied over the
/// `describe` wire message), or `null` when the hook/transport does not answer.
#[derive(Serialize, JsonSchema)]
pub struct HookSchemaView {
    pub name: String,
    /// The hook's settings JSON Schema verbatim (an arbitrary JSON object), or `null`.
    pub schema: Option<serde_json::Value>,
}

/// `GET /plugins/{name}/schema`: the generalized, all-kinds sibling of [`HookSchemaView`].
/// Carries `trust`/`source`/`schema_error` on top of
/// `{name, schema}` so busbar-ui never has to infer trust state or the describe/manifest
/// precedence rule from context; the server always picks exactly one source and reports which.
#[derive(Serialize, JsonSchema)]
pub struct PluginSchemaView {
    /// Ownership metadata; lifecycle settings schemas do not replace authored input grammar.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configuration: Option<crate::v1::contract::PluginConfiguration>,
    pub name: String,
    /// The plugin's semantic version from its manifest. Present on `POST /plugins/inspect` (which
    /// previews an on-disk candidate's manifest) and installed_archive schema reads; absent on
    /// legacy loaded-registry schema reads. Declared here so a codegen'd client keeps the field the inspect
    /// handler always sends, rather than silently dropping it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The plugin settings JSON Schema. The canonical Statement takes precedence over the
    /// legacy manifest field. Null means neither was supplied, or a legacy schema failed parsing
    /// (with `schema_error`); malformed Statement schemas are refused at admission.
    pub schema: Option<serde_json::Value>,
    /// Set only when the manifest's `settings_schema` was present but failed to parse as JSON;
    /// `null` for a manifest that genuinely never set the field. Never collapsed into a bare
    /// `schema: null`: a present-but-corrupt schema is a real
    /// authoring/packaging bug, not "this plugin simply has none."
    pub schema_error: Option<String>,
    /// The signed image trust object; presence is distinct from verified signer evidence.
    pub trust: crate::v1::contract::PluginTrustView,
    /// `"describe"` when a currently-loaded `kind: hook` answered its live `describe` wire
    /// message; `"statement"` for a linked plugin; `"manifest"` for a dropped-in plugin
    /// (its signed Statement schema, or the legacy manifest fallback); "installed_archive" for
    /// an explicit archive lookup bound to the returned archive_sha256. source=linked_statement
    /// requests read the startup cache and return "statement" here. Lets
    /// busbar-ui explain "why does this form look different from what I expected" without
    /// implementing the describe/manifest precedence rule itself.
    pub source: String,
    /// Present for explicit installed_archive lookup; a bare archive filename.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// Digest of the same complete archive bytes inspected for this schema.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = "^[0-9a-f]{64}$"))]
    pub archive_sha256: Option<String>,
    /// installed_archive lookup: present, absent, or invalid legacy schema.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_state: Option<String>,
    /// The plugin's `kind` (`hook` | `secret` | …) from its manifest. Both `GET /plugins/{file}/schema`
    /// and `POST /plugins/inspect` emit it (`null` only when the plugin cannot be resolved to a
    /// manifest). Declared so codegen'd clients keep it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// The kind-derived restart-scoping default (`busbar_plugin_sign::kind_restart_default`), so
    /// busbar-ui need not hardcode the kind→default table. Emitted by both schema endpoints (`null`
    /// only when the plugin has no resolvable manifest/kind). Declared so codegen'd clients keep it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_required_default: Option<bool>,
}

/// The DESIRED settings side of `hooks/{name}/status`: busbar's registry copy of the hook's settings
/// (KEY NAMES only, see [`super::HookView::settings_keys`]) and their version.
#[derive(Serialize, JsonSchema)]
pub struct HookDesiredStatus {
    /// Sorted KEY NAMES of the desired settings bag, never its values.
    pub settings_keys: Vec<String>,
    pub settings_version: u64,
}

/// The REPORTED settings side of `hooks/{name}/status`: what the hook says it is actually running
/// (present only when the hook answered `status`).
///
/// KEY NAMES only, and for a sharper reason than the desired side: the reported bag is the hook's
/// ECHO of the SECRET-RESOLVED settings busbar pushed it, i.e. the PLAINTEXT of every `SecretRef`,
/// and this read is reachable at READ-ONLY admin scope. `null` when the hook answered `status` but
/// reported no settings.
#[derive(Serialize, JsonSchema)]
pub struct HookReportedStatus {
    /// Sorted KEY NAMES of the observed settings bag, never its values.
    pub settings_keys: Option<Vec<String>>,
    pub settings_version: Option<u64>,
}

/// `GET /hooks/{name}/status`, the hook's OBSERVED state: desired vs reported settings with a
/// `drift` verdict, plus the hook's self-reported metrics. `reported`/`drift` are `null` and `note`
/// is present when the hook did not answer (fail-open); `metrics` is invariantly an array.
#[derive(Serialize, JsonSchema)]
pub struct HookStatusView {
    pub name: String,
    pub desired: HookDesiredStatus,
    pub reported: Option<HookReportedStatus>,
    pub drift: Option<bool>,
    /// The DESIRED settings KEY NAMES the hook is not actually running: the actionable half of
    /// `drift`, carrying names this body already serves and no value from either bag. Invariantly an
    /// array (empty on the no-answer branch, where no drift is known).
    pub drift_keys: Vec<String>,
    /// Validated + bounded self-reported metrics; each entry carries `{name, type, value}` and, when
    /// the hook sent them, optional `labels`/`quantiles`/`estimated`/`ci_low`/`ci_high`/`help`/
    /// `label`/`unit`/`viz`/`max` members.
    ///
    /// schemars' blanket `JsonSchema` impl for
    /// `serde_json::Value` renders as the JSON-Schema-2020-12 boolean `true` (`schemars-1.2.1`'s
    /// `json_schema_impls/serdejson.rs`), which is legal 2020-12 but, nested here as this array's
    /// `items`, is a boolean SUB-schema, and `kin-openapi` (the parser under `oapi-codegen`, which
    /// every published SDK generates through) cannot represent one at all: the parse aborts, taking
    /// out Python/TS/Go SDK regeneration simultaneously. `#[schemars(schema_with)]` overrides just
    /// this field's schema to `{"type": "array", "items": {}}`; `{}` is the equivalent "accepts
    /// anything" schema every generator DOES understand, and is what busbar-ui's own
    /// `openapi-prep.py` already rewrites `items: true` into client-side. This is the only
    /// `items: true` in the document; every other `additionalProperties: true` schemars emits
    /// elsewhere is a boolean in a position `kin-openapi` handles fine and is deliberately untouched.
    #[schemars(schema_with = "hook_status_metrics_schema")]
    pub metrics: Vec<serde_json::Value>,
    pub as_of: u64,
    /// Always `"live"` (the read is a live transport query).
    pub source: String,
    /// A short human note present only on the fail-open (no-answer) branch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

fn hook_status_metrics_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "array",
        "items": {}
    })
}

/// `GET /config/versions/{v}`: one retained config version WITH its full hook-surface snapshot
/// (projected through the wire `HookView`, keyed by hook name) and the global wiring at that version.
#[derive(Serialize, JsonSchema)]
pub struct ConfigVersionDetailView {
    pub version: u64,
    pub ts: u64,
    pub principal: String,
    pub summary: String,
    pub hooks: std::collections::BTreeMap<String, HookView>,
    pub global_hooks: Vec<String>,
}

/// The `hooks` object of a `GET /config/diff`: hook names added / removed / changed between the two
/// versions.
#[derive(Serialize, JsonSchema)]
pub struct ConfigDiffHooks {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
}

/// The `global_hooks` delta of a `GET /config/diff`, present only when the global wiring changed.
#[derive(Serialize, JsonSchema)]
pub struct ConfigDiffGlobalHooks {
    pub from: Vec<String>,
    pub to: Vec<String>,
}

/// `GET /config/diff`: structured hook-surface diff between two retained versions. `global_hooks` is
/// present only when the global wiring differed between the two sides.
#[derive(Serialize, JsonSchema)]
pub struct ConfigDiffView {
    pub from: u64,
    pub to: u64,
    pub hooks: ConfigDiffHooks,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub global_hooks: Option<ConfigDiffGlobalHooks>,
}

/// `GET /audit`: the cursor-paginated audit-log envelope (`{items, next_cursor}`, hand-rolled in the
/// audit handler).
#[derive(Serialize, JsonSchema)]
pub struct AuditPageView {
    #[serde(flatten)]
    pub page: busbar_kernel::audit_ring::AuditPage,
    pub next_cursor: Option<String>,
}

/// `GET /config/versions`: the cursor-paginated version-history envelope (`{items, next_cursor}`).
#[derive(Serialize, JsonSchema)]
pub struct ConfigVersionPageView {
    pub items: Vec<crate::versions::ConfigVersion>,
    pub next_cursor: Option<String>,
}
