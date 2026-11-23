// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Additive document-edit mode for the existing root settings endpoint. The document layer is
//! below every established typed overlay, and a shadowed edit is refused before persistence.

use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::Response;
use busbar_kernel::config::document_patch::DocumentPatch;
use busbar_kernel::config::overlay::OverlayDoc;
use busbar_kernel::state::{App, AppHandle};
use serde_json::json;

use super::{config_transaction, err_json, if_match_version, ok_json, stale_if_match, Outcome};
use crate::admin_state::AppAdmin as _;
use crate::v1::contract::AdminError;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DocumentRequest {
    #[serde(deserialize_with = "DocumentPatch::deserialize_request")]
    document_patch: DocumentPatch,
    /// Independent edits of the provider catalog, committed atomically with config.yaml edits.
    #[serde(
        default,
        deserialize_with = "DocumentPatch::deserialize_optional_request"
    )]
    providers_patch: Option<DocumentPatch>,
    /// Forget these exact prior document edits before applying the new edit; other overlays stay.
    #[serde(default)]
    reset_document_paths: Vec<String>,
    #[serde(default)]
    reset_providers_paths: Vec<String>,
}

/// Inspect just the mode key. IgnoredAny skips values without retaining a second raw secret tree.
pub(super) fn is_document_request(body: &[u8]) -> bool {
    fn present<'de, D: serde::Deserializer<'de>>(de: D) -> Result<bool, D::Error> {
        <serde::de::IgnoredAny as serde::Deserialize>::deserialize(de).map(|_| true)
    }
    #[derive(serde::Deserialize)]
    struct Mode {
        #[serde(default, deserialize_with = "present")]
        document_patch: bool,
    }
    serde_json::from_slice::<Mode>(body).is_ok_and(|mode| mode.document_patch)
}

/// A parent replacement, null, removal, or reset can change an authored list without any
/// numeric pointer segment. Bind every nonempty document edit to its consumed source instead
/// of maintaining a fragile enumeration of sequence-bearing kernel/plane fields.
fn requires_source_binding(patch: Option<&DocumentPatch>, resets: &[String]) -> bool {
    patch.is_some_and(|patch| patch.paths().next().is_some()) || !resets.is_empty()
}

/// Only sanitized values captured by the builder (plus mutable registries from this same Arc).
/// Never reconstruct an applied view by reading config.yaml or the desired Store overlay.
pub(super) fn configuration(app: &App) -> serde_json::Value {
    configuration_and_restart(app).0
}

/// Take one observation snapshot for every field in one response, including the outer envelope.
pub(super) fn configuration_and_restart(app: &App) -> (serde_json::Value, Vec<String>) {
    let observation = app.plane_refresh.snapshot();
    let mut restart: Vec<String> = app
        .config_pending_restart
        .iter()
        .chain(&app.planes_awaiting_restart)
        .cloned()
        .chain(observation.restart_sections().map(str::to_owned))
        .collect();
    restart.sort();
    restart.dedup();
    let Some(view) = app.configured_view.as_ref() else {
        return (
            json!({"config_version": app.config_version, "config_generation": app.config_generation.load(std::sync::atomic::Ordering::Acquire), "state": "unavailable",
            "plane_refresh": observation, "reload_to_apply": restart}),
            restart,
        );
    };
    let mut view = (**view).clone();
    view.refresh_mutable_registries(app);
    (
        json!({
            "config_version": app.config_version,
            "config_generation": app.config_generation.load(std::sync::atomic::Ordering::Acquire),
            "state": if restart.is_empty() { "configured" } else { "restart_pending" },
            "source": "installed_generation",
            "config_locked": app.overlay_path.is_none(),
            "values": view,
            "plane_refresh": observation,
            "reload_to_apply": restart,
        }),
        restart,
    )
}

impl DocumentRequest {
    /// A request that only sets or removes document paths (no catalog edit, no resets).
    pub(super) fn patch(document_patch: DocumentPatch) -> Self {
        Self {
            document_patch,
            providers_patch: None,
            reset_document_paths: Vec::new(),
            reset_providers_paths: Vec::new(),
        }
    }
}

/// How one document edit is reported: its audit row, the version note and the rate origin.
pub(super) struct EditAudit {
    pub(super) action: &'static str,
    pub(super) resource: String,
    pub(super) origin: String,
    pub(super) note: String,
}

/// Builds the edit from the generation the transaction holds; `None` means nothing to change.
pub(super) type Planner =
    Box<dyn FnOnce(&App) -> Result<Option<DocumentRequest>, AdminError> + Send>;

/// Frozen while the config transaction still owns the writer lock. The App's generation
/// counter is shared, so reading it after returning would let a later publication rewrite
/// this operation's receipt identity and readback.
pub(super) struct DocumentCommit {
    pub(super) installed: Arc<App>,
    pub(super) etag: super::generation::ConfigResponseEtag,
    configuration: serde_json::Value,
    reload_to_apply: Vec<String>,
}

impl DocumentCommit {
    fn capture(installed: Arc<App>) -> Self {
        let etag = super::generation::ConfigResponseEtag::capture(&installed);
        let (mut configuration, reload_to_apply) = configuration_and_restart(&installed);
        configuration["config_generation"] = json!(etag.generation());
        Self {
            installed,
            etag,
            configuration,
            reload_to_apply,
        }
    }

    pub(super) fn response(self) -> Response {
        self.etag.attach(ok_json(
            StatusCode::OK,
            &json!({
                "applied": true,
                "persisted": true,
                "config_version": self.installed.config_version,
                "configuration": self.configuration,
                "reload_to_apply": self.reload_to_apply,
                "note": format!("stored and installed as configuration; reload_to_apply paths require a process restart. plane_refresh observes only synchronous ordinary door callbacks; it does not acknowledge listener, {}, credential, fallback, transport, or asynchronous plugin activation", super::handlers::fallback_words().member),
            }),
        ))
    }
}

pub(super) async fn put(
    handle: Arc<AppHandle>,
    principal: busbar_kernel::auth::AuthPrincipal,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
    body: axum::body::Bytes,
) -> Response {
    let expected = match if_match_version(&headers) {
        Ok(expected) => expected,
        Err(response) => return response,
    };
    let request: DocumentRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        // A malformed value may itself contain a credential. Do not echo serde's input excerpts.
        Err(_) => {
            return err_json(&AdminError::Validation(
                "invalid document_patch body; use document_patch, optional providers_patch, reset_document_paths and reset_providers_paths".into(),
            ))
        }
    };
    let actor = principal.actor_id().to_owned();
    let audit = EditAudit {
        action: "config.document",
        resource: "config:document".into(),
        origin: format!("config/settings document patch by {actor}"),
        note: "config.document (Store document overlay)".into(),
    };
    let committed = match apply(
        &handle,
        &actor,
        expected,
        audit,
        Box::new(move |_| Ok(Some(request))),
    )
    .await
    {
        Ok(committed) => committed,
        Err(response) => return *response,
    };
    committed.response()
}

/// One durable document edit through the config transaction. A plan that finds nothing to
/// change does not publish or audit. Every refusal is already audited and rendered.
pub(super) async fn apply(
    handle: &Arc<AppHandle>,
    actor: &str,
    expected: Option<u64>,
    audit: EditAudit,
    plan: Planner,
) -> Result<DocumentCommit, Box<Response>> {
    let EditAudit {
        action,
        resource,
        origin,
        note,
    } = audit;
    let ceiling_actor = actor.to_owned();
    let out = config_transaction(handle, move |txn| {
        let snapshot = txn.app().clone();
        if let Some(error) = stale_if_match(expected, snapshot.config_version) {
            return Err(error);
        }
        let Some(request) = plan(snapshot.as_ref())? else {
            return Ok(Outcome::Value(Ok((DocumentCommit::capture(snapshot), false))));
        };
        let changed: Vec<String> = request
            .document_patch
            .paths()
            .map(str::to_owned)
            .chain(request.reset_document_paths.iter().cloned())
            .collect();
        let pending = restart_paths(&changed);
        let store = snapshot.overlay_path.clone().ok_or_else(|| AdminError::Validation(
            busbar_kernel::config::overlay::NO_WRITABLE_OVERLAY_MSG.into(),
        ))?;
        busbar_kernel::config::overlay::admit_restart_scoped(&store, &pending)
            .map_err(|msg| restart_unreachable("config.document", &pending, msg))?;
        let config_path = snapshot.config_path.clone().ok_or_else(|| AdminError::Validation(
            "document_patch requires an operator config file as its base".into(),
        ))?;
        let providers_override = snapshot.providers_override.clone();
        Ok(txn.store_write_async(async move {
            let mut doc = store.read_required_async().await.map_err(AdminError::Validation)?.unwrap_or_default();
            if providers_override.is_some() && request.document_patch.overlaps_path("/providers_file")
                .map_err(|error| AdminError::Validation(error.to_string()))? {
                return Err(AdminError::Conflict(format!(
                    "providers_file is overridden by the process CLI at config version {}; remove that explicit override and restart before editing providers_file",
                    snapshot.config_version,
                )));
            }
            if let Some(path) = shadowed_path(&doc, &request.document_patch)? {
                return Err(AdminError::Conflict(format!(
                    "document edit conflicts with higher-priority override {path} at config version {}; use that section's existing admin route or explicitly reset its overlay first",
                    snapshot.config_version,
                )));
            }
            let prior = doc.document_patch.take().map(Ok)
                .unwrap_or_else(|| DocumentPatch::from_value(json!({})))
                .map_err(|error| AdminError::Validation(error.to_string()))?;
            doc.document_patch = Some(prior.without_paths(&request.reset_document_paths)
                .and_then(|prior| prior.updated(&request.document_patch))
                .map_err(|error| AdminError::Validation(error.to_string()))?);
            if let Some(rejection) = doc.document_patch.as_ref().and_then(|patch| document_patch_rejection(patch, None)) {
                return Ok(Outcome::Value(Err(rejection)));
            }
            if request.providers_patch.is_some() || !request.reset_providers_paths.is_empty() {
                let prior = doc.providers_patch.take().map(Ok)
                    .unwrap_or_else(|| DocumentPatch::from_value(json!({})))
                    .map_err(|error| AdminError::Validation(error.to_string()))?;
                let prior = prior.without_paths(&request.reset_providers_paths)
                    .map_err(|error| AdminError::Validation(error.to_string()))?;
                doc.providers_patch = Some(match request.providers_patch.as_ref() {
                    Some(patch) => prior.updated(patch)
                        .map_err(|error| AdminError::Validation(error.to_string()))?,
                    None => prior,
                });
            }
            let check_config_source = requires_source_binding(doc.document_patch.as_ref(), &request.reset_document_paths)
                || requires_source_binding(Some(&request.document_patch), &[]);
            let check_catalog_source = requires_source_binding(doc.providers_patch.as_ref(), &request.reset_providers_paths)
                || requires_source_binding(request.providers_patch.as_ref(), &[]);
            let mut source_admission = if check_config_source || check_catalog_source {
                let fingerprints = snapshot.document_source_fingerprints.ok_or_else(|| AdminError::Conflict(
                    "installed generation has no operator-source binding; reload and refresh before document edits".into(),
                ))?;
                Some(busbar_kernel::config::document_patch::SourceAdmission::new(fingerprints, check_config_source, check_catalog_source))
            } else { None };
            let mut loaded = busbar_kernel::appbuild::load_config_from_disk_compacting_document_patches(
                &config_path,
                providers_override.as_deref(),
                false,
                busbar_kernel::config::EnvSubst::Strict,
                &*snapshot.root_rules,
                busbar_kernel::appbuild::DocumentPatchLoad {
                    patch: doc.document_patch.as_mut(), providers_patch: doc.providers_patch.as_mut(),
                    admission: source_admission.as_mut(),
                },
            ).map_err(|_| if source_admission.as_ref().is_some_and(|admission| admission.drifted()) {
                AdminError::Conflict("operator source changed since the installed generation; reload and refresh before document edits".into())
            } else {
                // Loader errors may quote malformed private settings. This public boundary
                // reports validation, never the original source excerpt.
                AdminError::Validation("patched configuration failed document validation".into())
            })?;
            if let Some(rejection) = doc.document_patch.as_ref().and_then(|patch| document_patch_rejection(patch, Some(&loaded))) {
                return Ok(Outcome::Value(Err(rejection)));
            }
            loaded.resource_ownership.validate_named_maps(&doc)
                .map_err(AdminError::Validation)?;
            busbar_kernel::config::overlay::apply_root_to_deploy(&mut loaded.deploy, &doc)
                .map_err(AdminError::Validation)?;
            if let Some(patch) = request.providers_patch.as_ref() {
                if let Some(path) = patch.shadowed_catalog_path(&loaded.deploy.providers)
                    .map_err(|error| AdminError::Validation(error.to_string()))? {
                    return Err(AdminError::Conflict(format!(
                        "catalog edit conflicts with deployment override /providers{path} at config version {}; edit the deployment setting through document_patch or reset that explicit override first",
                        snapshot.config_version,
                    )));
                }
            }
            let mut cfg = busbar_kernel::config::resolve(&loaded.deploy, &loaded.defs)
                .map_err(|_| AdminError::Validation("patched configuration failed resolution".into()))?;
            let base_hook_names = loaded.resource_ownership.hook_names().clone();
            let base_group_names = loaded.resource_ownership.group_names().clone();
            busbar_kernel::config::overlay::merge_into(&mut cfg, doc.clone());
            if let Some(rejection) =
                trust_ceiling_rejection(&snapshot.identity_providers, &cfg.identity_providers, &ceiling_actor)
            {
                return Ok(Outcome::Value(Err(rejection)));
            }
            let overlay = (!loaded.config_locked).then(|| store.clone());
            let (mut next, rotate, limits) = Box::pin(busbar_kernel::build_app_from_config(
                cfg,
                loaded.deploy.plugins.clone(),
                overlay,
                base_hook_names,
                base_group_names,
                (Some(config_path), Some(loaded.providers_path)),
                Some(&snapshot),
                &snapshot.root_rules,
            )).await.map_err(|error| {
                // The operator's log names why, as a boot refusal does; the public answer stays generic.
                tracing::warn!(%error, "a configuration edit failed runtime validation; the running generation is unchanged");
                AdminError::Validation("patched configuration failed runtime validation".into())
            })?;
            busbar_kernel::config::readback::ConfiguredView::capture_documents(
                &mut next, &loaded.deploy, &loaded.defs,
            );
            {
                let mut own = busbar_kernel::plugin_routes::paths_awaiting_restart(
                    &next.plugin_routes, &snapshot.plugin_routes, &next.boot_route_paths,
                );
                own.extend(busbar_kernel::state::planes_awaiting_restart_added(&next, &snapshot));
                let exports: std::collections::BTreeSet<_> = next.export_defs.keys()
                    .chain(snapshot.export_defs.keys()).cloned().collect();
                for name in exports {
                    let def = next.export_defs.get(&name);
                    if def != snapshot.export_defs.get(&name)
                        && busbar_kernel::export::plugin::requires_restart(
                            &next.exports,
                            &name,
                            def,
                            next.grammar.read_context().as_deref(),
                        )
                    {
                        own.push(format!("export.{name}"));
                    }
                }
                busbar_kernel::config::overlay::admit_restart_scoped(&store, &own)
                    .map_err(|msg| restart_unreachable("config.document", &own, msg))?;
            }
            next.config_pending_restart.extend(pending);
            next.config_pending_restart.extend(busbar_kernel::plugin_routes::paths_awaiting_restart(
                &next.plugin_routes, &snapshot.plugin_routes, &next.boot_route_paths,
            ));
            let exports: std::collections::BTreeSet<_> = next.export_defs.keys()
                .chain(snapshot.export_defs.keys()).cloned().collect();
            for name in exports {
                if busbar_kernel::export::plugin::requires_restart(
                    &next.exports,
                    &name,
                    next.export_defs.get(&name),
                    next.grammar.read_context().as_deref(),
                ) {
                    next.config_pending_restart.push(format!("export.{name}"));
                }
            }
            next.config_pending_restart.sort();
            next.config_pending_restart.dedup();
            let installed = Arc::new(next);
            Ok(Outcome::commit_rates_async_then(
                installed.clone(),
                async move { busbar_kernel::config::overlay::write_async(&store, &doc).await },
                limits,
                origin,
                async move {
                    if let Some(rotate) = rotate { rotate.await; }
                    Ok(Outcome::Value(Ok((DocumentCommit::capture(installed), true))))
                },
            ))
        }))
    }).await;
    match out {
        Ok(Ok((committed, changed))) => {
            if changed {
                super::audit::AUDIT.record_by(
                    action,
                    &resource,
                    super::audit::OUTCOME_APPLIED,
                    actor,
                );
                committed.installed.record_version(actor, &note);
            }
            Ok(committed)
        }
        Ok(Err((error, cond))) => {
            super::audit::AUDIT.record_by(action, &resource, super::audit::OUTCOME_REJECTED, actor);
            Err(Box::new(super::err_json_cond(&error, cond)))
        }
        Err(error) => {
            super::audit::AUDIT.record_by(action, &resource, super::audit::OUTCOME_REJECTED, actor);
            Err(Box::new(err_json(&error)))
        }
    }
}

/// THE TRUST-CEILING RULE at the document door (S2-ADM-05): a provider's `max_admin_scope` is
/// immutable upward through every admin write. `live` is the installed generation's providers,
/// `candidate` the patched document's. A raise (a new provider counts from the default `read-only`)
/// is refused 409 `trust_ceiling_raise` before anything is written, with a `rejected` audit row
/// naming the provider.
pub(super) fn trust_ceiling_rejection(
    live: &busbar_kernel::config::IdentityProviders,
    candidate: &busbar_kernel::config::IdentityProviders,
    actor: &str,
) -> Option<(AdminError, crate::v1::contract::taxonomy::Cond)> {
    use crate::v1::contract::Scope;
    let ceiling = |token: Option<&str>| token.and_then(Scope::parse).unwrap_or(Scope::ReadOnly);
    for (name, provider) in candidate {
        let old = ceiling(live.get(name).and_then(|p| p.max_admin_scope.as_deref()));
        let requested_token = provider.max_admin_scope.as_deref();
        let requested = ceiling(requested_token);
        if old.allows(requested) {
            continue;
        }
        super::audit::AUDIT.record_by(
            "config.document",
            &format!("identity-providers:{name}"),
            super::audit::OUTCOME_REJECTED,
            actor,
        );
        return Some((
            AdminError::Conflict(format!(
                "refusing to RAISE `identity-providers.{name}.max_admin_scope` to `{}` through the admin API: the trust ceiling caps the admin authority obtainable through this identity provider, so raising it is a privilege escalation this API does not perform. Lower it here, or raise it in config.yaml (current ceiling: `{}`)",
                requested_token.unwrap_or(busbar_kernel::config::DEFAULT_MAX_ADMIN_SCOPE),
                old.as_str()
            )),
            crate::v1::contract::taxonomy::Cond::TrustCeilingRaise,
        ));
    }
    None
}

/// THE `document_patch` DOOR (OPERATOR-FROM-ADMITTED-AUTH §000.1): the composed patch may not touch
/// the plugin admission set (rule (b), judged with `loaded` absent, before the document is read), nor
/// add, change or remove an operator-backed definition of config.yaml as read from disk (rule (a),
/// judged over `loaded`). Refused 409 `OperatorFilePolicy` before anything is written, with the
/// `auth.operator.refused / file_policy` row, door `config.settings`.
pub(super) fn document_patch_rejection(
    patch: &DocumentPatch,
    loaded: Option<&busbar_kernel::appbuild::LoadedConfig>,
) -> Option<(AdminError, crate::v1::contract::taxonomy::Cond)> {
    use busbar_kernel::config::operator_file;
    let refusal = match loaded {
        None => operator_file::admission_refusal(patch),
        Some(loaded) => operator_file::document_patch_refusal(
            patch,
            &loaded.deploy.identity_providers,
            &loaded.operator_reference,
        ),
    }?;
    busbar_kernel::audit::auditlog::record_operator(
        busbar_kernel::audit::auditlog::OperatorAudit::RefusedFilePolicy,
        &refusal.subject,
        "config.settings",
    );
    Some((
        AdminError::Conflict(refusal.text),
        crate::v1::contract::taxonomy::Cond::OperatorFilePolicy,
    ))
}

fn pointer(key: &str) -> String {
    format!("/{}", key.replace('~', "~0").replace('/', "~1"))
}

#[cfg(feature = "openapi-schema")]
pub(super) fn request_schema() -> serde_json::Value {
    json!({
        "title": "ConfigDocumentModification",
        "type": "object", "required": ["document_patch"], "additionalProperties": false,
        "properties": {
            "document_patch": {
                "type": "object", "additionalProperties": false,
                "properties": {
                    "set": {"type": "object", "additionalProperties": true},
                    "remove": {"type": "array", "items": {"type": "string"}}
                },
                "description": "Lowest-priority Store overlay over config.yaml, parsed with boot's schema. RFC6901 paths; strict sequence indices replace existing entries, terminal - appends. Within one request, indices name the input snapshot; sets precede descending removals. Each subsequent request addresses the current authored document. Null is a value, removal is explicit. Omitted values including secrets survive. Overlapping paths and edits shadowed by existing typed overlays are refused. Restart-only fields are reported. Patch history is bounded to 4096 total operations and 1 MiB; pointer depth is at most 128. Limit violations reject the transaction."
            },
            "providers_patch": {"type": "object", "additionalProperties": false,
                "properties": {"set": {"type": "object", "additionalProperties": true}, "remove": {"type": "array", "items": {"type": "string"}}},
                "description": "Edits providers.yaml through its boot grammar in the same Store transaction. Paths start with catalog entry names. Deployment overrides that shadow an edit are refused."},
            "reset_providers_paths": {"type": "array", "items": {"type": "string"}, "description": "Forget only these exact prior catalog edits before merging providers_patch."},
            "reset_document_paths": {"type": "array", "items": {"type": "string"}, "description": "Forget only these exact prior document edits before merging the new edit; typed overlays are never removed."}
        }
    })
}

#[cfg(feature = "openapi-schema")]
pub(super) fn response_schema() -> serde_json::Value {
    json!({
        "type": "object", "required": ["applied", "persisted", "config_version", "configuration"],
        "properties": {
            "applied": {"type": "boolean"}, "persisted": {"type": "boolean"},
            "config_version": {"type": "integer", "format": "uint64", "minimum": 0},
            "configuration": {"type": "object", "description": "Sanitized installed configuration, bound to config_version/ETag. Configured values are not an acknowledgement of physical listener, Store, or asynchronous plugin activation."},
            "reload_to_apply": {"type": "array", "items": {"type": "string"}},
            "note": {"type": "string"}
        }
    })
}

fn shadowed_path(doc: &OverlayDoc, patch: &DocumentPatch) -> Result<Option<String>, AdminError> {
    let mut paths = Vec::new();
    if let Some(root) = &doc.root {
        macro_rules! roots { ($($field:ident),+ $(,)?) => { $(
            if root.$field.is_some() { paths.push(pointer(stringify!($field))); }
        )+ }; }
        roots!(
            listen,
            tls,
            admin_listen,
            admin_tls,
            admin_require_mtls,
            store
        );
        macro_rules! fields { ($($field:ident),+ $(,)?) => { $(
            if let Some(section) = &root.$field {
                paths.extend(DocumentPatch::object_field_paths(&pointer(stringify!($field)), section)
                    .map_err(|error| AdminError::Validation(error.to_string()))?);
            }
        )+ }; }
        fields!(security, limits, advanced, health, routing);
    }
    for name in doc.hooks.keys().chain(doc.deleted.iter()) {
        paths.push(format!("/hooks{}", pointer(name)));
    }
    if !doc.global_hooks.is_empty() {
        // Core's one every-walk list is written under the fallback plane's root term (where the
        // 1.5.5 all-sets `hooks` list sat), the same place its attach target edits.
        if let Some(root) = super::hook_attachments::global_root() {
            paths.push(format!("{}/hooks", pointer(root)));
        }
    }
    for name in doc.groups.keys().chain(doc.deleted_groups.iter()) {
        paths.push(format!("/groups{}", pointer(name)));
    }
    if !doc.plugin_versions.is_empty() {
        paths.push("/plugins".into());
    }
    for (section, entries) in &doc.named_maps {
        for name in entries.keys() {
            paths.push(format!("{}{}", pointer(section), pointer(name)));
        }
    }
    for path in paths {
        if patch
            .overlaps_path(&path)
            .map_err(|error| AdminError::Validation(error.to_string()))?
        {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

/// A restart-only admin edit refused on an in-memory Store: log the refusal under BUSBAR-8016, so
/// the operator log carries the same explanation as the 409, and answer `conflict`.
pub(super) fn restart_unreachable(endpoint: &str, restart: &[String], msg: String) -> AdminError {
    busbar_kernel::diagnostics::diag_warn!(
        busbar_kernel::diagnostics::GOVERNANCE_STORE_EPHEMERAL,
        endpoint,
        paths = %restart.join(", "),
        "admin config change refused: restart-only entries on an in-memory Store would be lost on the restart that applies them"
    );
    AdminError::Conflict(msg)
}

fn restart_paths(paths: &[String]) -> Vec<String> {
    const BOOT: &[&str] = &[
        "/records",
        "/listen",
        "/tls",
        "/admin_listen",
        "/admin_tls",
        "/admin_require_mtls",
        "/store",
        "/secrets",
        "/plugins",
        "/limits/upstream_request_timeout_secs",
        "/limits/pool_max_idle_per_host",
        "/limits/pool_idle_timeout_secs",
        "/limits/max_inbound_concurrent",
        "/telemetry/response_headers",
        "/shutdown/deregister_delay",
        "/outbound",
        "/client_address",
        // The old homes of the keys above: an edit there is carried to the new home when the
        // document is read, so it needs the same restart.
        "/advanced/response_headers",
        "/advanced/shutdown/deregister_delay",
        "/advanced/upstream_http1_only",
        "/advanced/upstream_h2_prior_knowledge",
        "/advanced/trusted_proxies",
        "/advanced/forwarded_header",
        "/advanced/block_private_addresses",
        "/advanced/proxy_resolution",
        "/advanced/tls",
    ];
    paths
        .iter()
        .filter(|path| {
            BOOT.iter().any(|boot| {
                path == boot
                    || path
                        .strip_prefix(boot)
                        .is_some_and(|suffix| suffix.starts_with('/'))
                    || boot
                        .strip_prefix(path.as_str())
                        .is_some_and(|suffix| suffix.starts_with('/'))
            })
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn providers(body: &str) -> busbar_kernel::config::IdentityProviders {
        busbar_kernel::config::deploy_from_yaml_str(
            &format!("identity-providers:\n{body}"),
            &busbar_kernel::config::Grammar::empty(),
        )
        .expect("the identity-providers block parses")
        .identity_providers
    }

    fn corp(scope: &str) -> busbar_kernel::config::IdentityProviders {
        providers(&format!(
            "  corp:\n    module: corp-idp\n    max_admin_scope: {scope}\n"
        ))
    }

    /// S2-ADM-05: the refusal to raise `max_admin_scope` lived only on the removed named-map
    /// PUT/PATCH. `PUT /config/settings` must refuse the same raise (409 `trust_ceiling_raise`) and
    /// leave a `rejected` audit row naming the provider.
    #[tokio::test]
    async fn raising_a_provider_ceiling_through_the_document_door_is_refused_and_audited() {
        use crate::v1::contract::taxonomy::Cond;
        busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
        busbar_kernel::audit::auditlog::ensure_global_audit_stream_registered().await;
        let live = corp("read-only");
        assert!(trust_ceiling_rejection(&live, &corp("read-only"), "ceiling-admin").is_none());
        assert!(trust_ceiling_rejection(&corp("full"), &live, "ceiling-admin").is_none());
        let (error, cond) = trust_ceiling_rejection(&live, &corp("full"), "ceiling-admin")
            .expect("raising read-only to full is refused");
        assert_eq!(cond, Cond::TrustCeilingRaise);
        assert!(
            matches!(&error, AdminError::Conflict(text)
                if text.contains("identity-providers.corp.max_admin_scope")),
            "the refusal names the provider: {error:?}"
        );
        let (_, new_cond) = trust_ceiling_rejection(
            &live,
            &providers("  fresh:\n    module: corp-idp\n    max_admin_scope: full\n"),
            "ceiling-admin",
        )
        .expect("a new provider cannot start above the default read-only ceiling");
        assert_eq!(new_cond, Cond::TrustCeilingRaise);
        busbar_kernel::audit::auditlog::flush_pending()
            .await
            .expect("the rejected rows reach the audit ring");
        let rows = busbar_kernel::audit::auditlog::AUDIT_LOG.list_filtered(
            0,
            busbar_kernel::audit_ring::MAX_AUDIT_ENTRIES,
            Some("config.document"),
            None,
        );
        for resource in ["identity-providers:corp", "identity-providers:fresh"] {
            assert!(
                rows.iter().any(|row| row.resource == resource
                    && row.outcome == "rejected"
                    && row.principal == "ceiling-admin"),
                "a rejected audit row names {resource}"
            );
        }
    }

    #[test]
    fn document_request_refuses_retired_persist_in_every_form() {
        for value in [json!(true), json!(false), json!(null), json!("yes")] {
            assert!(serde_json::from_value::<DocumentRequest>(json!({
                "document_patch": {}, "persist": value,
            }))
            .is_err());
        }
        assert!(serde_json::from_value::<DocumentRequest>(json!({"document_patch": {}})).is_ok());
    }

    /// Core's one every-walk list shadows a document edit only under the fallback plane's root
    /// term (where the llm plane's image keeps it, `pools`), never under another plane's.
    #[test]
    fn the_every_walk_list_shadows_only_the_fallback_plane_s_hooks() {
        use busbar_kernel::test_hooks::member_sets::{bind, Described};
        let plane = |key, fallback, root_term| Described {
            key,
            fallback,
            root_term,
            words: busbar_contract::member_set::MemberSetWords::CORE,
            scope_kinds: &[],
            member_paths: &[],
            member_set_paths: &["/*"],
        };
        bind(&[
            plane("shadow-pools", true, "pools"),
            plane("shadow-fleet", false, "fleet"),
        ]);
        let doc = OverlayDoc {
            global_hooks: vec!["h".to_owned()],
            ..OverlayDoc::default()
        };
        let set = |path: &str| DocumentPatch::from_value(json!({"set": {path: ["x"]}})).unwrap();
        assert_eq!(
            shadowed_path(&doc, &set("/pools/hooks"))
                .unwrap()
                .as_deref(),
            Some("/pools/hooks")
        );
        assert_eq!(shadowed_path(&doc, &set("/fleet/hooks")).unwrap(), None);
        assert_eq!(
            shadowed_path(&OverlayDoc::default(), &set("/pools/hooks")).unwrap(),
            None,
            "an empty every-walk list shadows nothing"
        );
    }

    #[test]
    fn source_binding_covers_sequence_roots_ancestors_null_and_resets() {
        for path in [
            "/pools",
            "/pools/work",
            "/pools/work/members",
            "/pools/work/hooks",
            "/pools/hooks",
            "/future-plane/list",
            "/listen",
        ] {
            for value in [json!([]), serde_json::Value::Null, json!({})] {
                let patch = DocumentPatch::from_value(json!({"set": {path: value}})).unwrap();
                assert!(
                    requires_source_binding(Some(&patch), &[]),
                    "source binding omitted set {path}"
                );
            }
            let patch = DocumentPatch::from_value(json!({"remove": [path]})).unwrap();
            assert!(
                requires_source_binding(Some(&patch), &[]),
                "source binding omitted remove {path}"
            );
            assert!(
                requires_source_binding(None, &[path.to_owned()]),
                "source binding omitted reset {path}"
            );
        }
        let empty = DocumentPatch::from_value(json!({})).unwrap();
        assert!(!requires_source_binding(Some(&empty), &[]));
        assert!(!requires_source_binding(None, &[]));
    }

    #[test]
    fn requests_cannot_supply_internal_ordered_store_stages() {
        for body in [
            json!({"document_patch": {"$stages": []}}),
            json!({"document_patch": {}, "providers_patch": {"$stages": []}}),
        ] {
            assert!(serde_json::from_value::<DocumentRequest>(body).is_err());
        }
        assert!(serde_json::from_value::<DocumentRequest>(
            json!({"document_patch": {"set": {"/pools/example/members/-": "example/model"}}})
        )
        .is_ok());
    }

    #[test]
    fn document_mode_is_explicit_and_cannot_mix_with_legacy_settings() {
        assert!(!is_document_request(
            br#"{"limits":{"request_body_max_bytes":12}}"#
        ));
        assert!(is_document_request(br#"{"document_patch":null}"#));
        assert!(is_document_request(
            br#"{"document_patch":{"set":{"/secret":"hidden"}}}"#
        ));
        assert!(serde_json::from_value::<DocumentRequest>(json!({
            "document_patch": {}, "limits": {"request_body_max_bytes": 12}
        }))
        .is_err());
        assert!(serde_json::from_value::<DocumentRequest>(json!({
            "document_patch": {}, "reset_document_paths": ["/listen"]
        }))
        .is_ok());
    }

    #[test]
    fn document_edits_refuse_shadowed_values_without_removing_typed_overrides() {
        let mut doc = OverlayDoc {
            root: Some(
                serde_json::from_value(json!({"limits": {"request_body_max_bytes": 12}})).unwrap(),
            ),
            ..Default::default()
        };
        let edit = |path: &str| DocumentPatch::from_value(json!({"set": {path: 19}})).unwrap();
        assert_eq!(
            shadowed_path(&doc, &edit("/limits/request_body_max_bytes"))
                .unwrap()
                .as_deref(),
            Some("/limits/request_body_max_bytes")
        );
        assert!(
            shadowed_path(&doc, &edit("/limits/upstream_request_timeout_secs"))
                .unwrap()
                .is_none()
        );
        assert!(shadowed_path(&doc, &edit("/providers/new/timeout"))
            .unwrap()
            .is_none());
        doc.named_maps
            .entry("export".into())
            .or_default()
            .insert("a/b".into(), json!({"module": "sink"}));
        assert_eq!(
            shadowed_path(&doc, &edit("/export/a~1b/settings/timeout"))
                .unwrap()
                .as_deref(),
            Some("/export/a~1b")
        );
        assert!(doc.root.is_some());
        assert_eq!(doc.named_maps["export"].len(), 1);
    }

    #[test]
    fn record_capture_edits_require_restart_without_matching_unrelated_keys() {
        let paths = [
            "/records",
            "/records/user",
            "/records/labels/0",
            "/records_extra",
            "/limits/request_body_max_bytes",
        ]
        .map(str::to_owned);
        assert_eq!(
            restart_paths(&paths),
            ["/records", "/records/user", "/records/labels/0"]
        );
    }

    #[test]
    fn boot_changes_remain_explicitly_pending_and_live_limits_do_not() {
        let paths = [
            "/advanced/response_headers",
            "/store/settings",
            "/limits/request_body_max_bytes",
            "/listen",
        ]
        .map(str::to_owned);
        assert_eq!(
            restart_paths(&paths),
            ["/advanced/response_headers", "/store/settings", "/listen"]
        );
    }

    #[test]
    fn boot_bound_security_settings_are_pending_restart_when_edited() {
        let homes = [
            "/client_address/trusted_proxies",
            "/client_address/header",
            "/outbound/block_private_addresses",
            "/outbound/proxy_resolution",
            "/outbound/tls/roots",
            "/outbound/http1_only",
            "/shutdown/deregister_delay",
            "/telemetry/response_headers/server_timing",
        ]
        .map(str::to_owned);
        assert_eq!(restart_paths(&homes), homes);
        assert!(restart_paths(&["/telemetry/enabled".to_owned()]).is_empty());
        let paths = [
            "/advanced/trusted_proxies",
            "/advanced/forwarded_header",
            "/advanced/block_private_addresses",
            "/advanced/proxy_resolution",
            "/advanced/tls",
            "/advanced/tls/roots",
            "/advanced/usage_flush_interval_ms",
        ]
        .map(str::to_owned);
        assert_eq!(
            restart_paths(&paths),
            [
                "/advanced/trusted_proxies",
                "/advanced/forwarded_header",
                "/advanced/block_private_addresses",
                "/advanced/proxy_resolution",
                "/advanced/tls",
                "/advanced/tls/roots",
            ]
        );
    }

    #[test]
    fn retired_shutdown_and_admission_caps_never_enter_restart_state() {
        for path in [
            "/advanced/shutdown/drain_timeout",
            "/advanced/governance/max_pending_checkpoints",
            "/advanced/governance",
        ] {
            assert!(
                restart_paths(&[path.to_owned()]).is_empty(),
                "retired configuration cannot become restart state: {path}"
            );
        }
        // #323: `advanced.shutdown.deregister_delay` is boot-scoped and restart-only, so the
        // shutdown block that holds it is restart state; its retired drain cap stays out.
        for path in ["/advanced/shutdown/deregister_delay", "/advanced/shutdown"] {
            assert_eq!(restart_paths(&[path.to_owned()]), [path]);
        }
        // Removed keys change nothing at runtime, so they are never restart state.
        for path in ["/advanced/worker_threads", "/advanced/rate_sweep_interval"] {
            assert!(restart_paths(&[path.to_owned()]).is_empty(), "{path}");
        }
        assert!(restart_paths(&["/providers/example/timeout".to_owned()]).is_empty());
    }

    #[cfg(feature = "openapi-schema")]
    #[test]
    fn document_mode_schema_and_generic_route_are_published() {
        let schema = super::super::openapi_doc();
        let path = &schema["paths"]["/api/v1/admin/config/settings"];
        let body = &path["put"]["requestBody"]["content"]
            [busbar_contract::protocol::APPLICATION_JSON]["schema"];
        assert!(body.to_string().contains("document_patch"));
        assert!(body.to_string().contains("reset_document_paths"));
        assert!(request_schema()["properties"].get("persist").is_none());
        assert_eq!(body["oneOf"][0]["type"], "object");
        assert_eq!(body["oneOf"][0]["additionalProperties"], false);
        assert!(body["oneOf"][0].get("allOf").is_none());
        let validator = jsonschema::validator_for(body).unwrap();
        let parses = |value: &serde_json::Value| {
            if value.get("document_patch").is_some() {
                serde_json::from_value::<DocumentRequest>(value.clone()).is_ok()
            } else {
                serde_json::from_value::<busbar_kernel::config::overlay::RootSettings>(
                    value.clone(),
                )
                .is_ok()
            }
        };
        for good in [
            json!({}),
            json!({"admin_require_mtls": true, "limits": {"request_body_max_bytes": 4096}}),
            json!({"listen": null}),
            json!({"document_patch": {"set": {"/limits/request_body_max_bytes": 4096}}}),
        ] {
            assert!(validator.is_valid(&good), "{good}");
            assert!(parses(&good), "{good}");
        }
        for bad in [
            json!({"persist": true}),
            json!({"retired_section": {}}),
            json!({"document_patch": null}),
            json!({"document_patch": {}, "listen": "127.0.0.1:8080"}),
            json!({"document_patch": {}, "persist": false}),
            json!({"admin_require_mtls": "true"}),
        ] {
            assert!(!validator.is_valid(&bad), "{bad}");
            assert!(!parses(&bad), "{bad}");
        }
        // The rate card and fee are the plane block's (ROOT-TERM-CUT): the wire schema names
        // neither (a stored overlay's are still read, and `put_config_settings` refuses a request
        // naming one).
        for retired in [json!({"per_request_fee": 42}), json!({"rate_card": {}})] {
            assert!(!validator.is_valid(&retired), "{retired}");
        }
        assert!(
            schema["components"]["schemas"]["ConfigSettingsView"]["properties"]
                .get("configuration")
                .is_some()
        );
    }
}

#[cfg(test)]
mod shutdown_restart_tests {
    use super::restart_paths;

    #[test]
    fn document_deregister_delay_and_ancestor_edits_require_restart() {
        for path in [
            "/advanced/shutdown/deregister_delay",
            "/advanced/shutdown",
            "/advanced",
            "",
        ] {
            let paths = vec![path.to_owned()];
            assert_eq!(restart_paths(&paths), paths, "add/change/remove at {path}");
        }
        assert!(restart_paths(&["/advanced/rate_sweep_interval".to_owned()]).is_empty());
    }
}
