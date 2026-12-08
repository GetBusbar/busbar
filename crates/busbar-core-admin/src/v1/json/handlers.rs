// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::admin_state::AppAdmin as _;
use crate::v1::service::manifest_schema;
use axum::body::Bytes;
use busbar_kernel::plane_driver::port::PortSeat;
use std::sync::{Mutex, Weak};

use busbar_kernel::diagnostics::{
    diag_error, PLUGIN_ROLLBACK_PIN_PERSIST_FAILED, PLUGIN_ROLLBACK_REVERT_FAILED,
};
use tracing::instrument::WithSubscriber as _;

/// Unwrap a `Result<_, Response>` (or, with `boxed`, a `Result<_, Box<Response>>`) or return the
/// ready-made response from the handler.
macro_rules! ok_or_respond {
    (boxed $e:expr) => {
        match $e {
            Ok(v) => v,
            Err(resp) => return *resp,
        }
    };
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(resp) => return resp,
        }
    };
}

fn reject(action: &str, resource: &str, actor: &str, e: &AdminError) -> Response {
    audit::AUDIT.record_by(action, resource, audit::OUTCOME_REJECTED, actor);
    err_json(e)
}

pub(crate) async fn info(State(handle): State<Arc<AppHandle>>) -> Response {
    let app = handle.load();
    let not_ready = handle.readiness(&app);
    respond(
        StatusCode::OK,
        AdminService::new(app).info(&not_ready).await,
    )
}

/// The `?include=` decorations a list read asks for: a comma list whose every name is one of
/// `allowed`. An unknown name is a `400`, never a silently dropped decoration.
fn list_includes(
    q: &std::collections::HashMap<String, String>,
    allowed: &[&'static str],
) -> Result<Vec<&'static str>, Box<Response>> {
    let Some(list) = q.get("include") else {
        return Ok(Vec::new());
    };
    let mut names = Vec::new();
    for name in list.split(',').filter(|n| !n.is_empty()) {
        match allowed.iter().find(|a| **a == name) {
            Some(a) => names.push(*a),
            None => {
                return Err(Box::new(err_json_cond(
                    &AdminError::Validation(format!(
                        "invalid `include`: `{name}` is not one of {}",
                        allowed.join(", ")
                    )),
                    Cond::InvalidQueryValue,
                )))
            }
        }
    }
    Ok(names)
}

pub(crate) async fn list_hooks(
    State(handle): State<Arc<AppHandle>>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let w = ok_or_respond!(boxed cursor::window(&q, "hooks", "", crate::v1::contract::LIST_LIMIT_DEFAULT));
    let include = ok_or_respond!(boxed list_includes(&q, &["status", "health"]));
    let current = response_snapshot(handle.load()).await;
    let version = current.config_version;
    let service = AdminService::new(current.clone());
    let mut listed = cursor::paged(service.list_hooks().await, &w, "hooks", |h| h.name.clone());
    let status = include.contains(&"status");
    if let Ok(page) = listed.as_mut() {
        let health = include.contains(&"health");
        let families = if status {
            busbar_kernel::export::hook_families(&current)
        } else {
            Vec::new()
        };
        let as_of = busbar_kernel::store::now();
        for row in &mut page.items {
            if let Some(hook) = current.hook_registry.get(&row.name).filter(|_| status) {
                let body = hook_status_body(&row.name, hook, version, &families, as_of);
                row.status = match status_member(&body) {
                    Ok(tree) => Some(tree),
                    Err(e) => return err_json(&e),
                };
            }
            if health {
                row.health = match service.hook_health(&row.name).await {
                    Ok(view) => Some(view),
                    Err(e) => return err_json(&e),
                };
            }
        }
    }
    let response = respond_exact(StatusCode::OK, listed);
    if status {
        response
    } else {
        with_config_etag(response, version)
    }
}

/// A `GET /hooks/{name}/status` body as the `status` member of a `GET /hooks?include=status` row:
/// the same text, read back with every number kept as its lexeme, so the row writes it byte for byte.
fn status_member(body: &serde_json::Value) -> Result<busbar_contract::json::Value, AdminError> {
    let text = serde_json::to_vec(body).map_err(|_| AdminError::Internal)?;
    busbar_contract::json::parse_value(&text).map_err(|_| AdminError::Internal)
}

pub(crate) async fn get_hook(
    State(handle): State<Arc<AppHandle>>,
    Path(name): Path<String>,
) -> Response {
    let current = response_snapshot(handle.load()).await;
    let version = current.config_version;
    with_config_etag(
        respond(
            StatusCode::OK,
            AdminService::new(current).get_hook(&name).await,
        ),
        version,
    )
}

pub(crate) async fn list_groups(
    State(handle): State<Arc<AppHandle>>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let w = ok_or_respond!(boxed cursor::window(
        &q,
        "groups",
        "",
        crate::v1::contract::LIST_LIMIT_DEFAULT
    ));
    let include = ok_or_respond!(boxed list_includes(&q, &["usage"]));
    let current = response_snapshot(handle.load()).await;
    let version = current.config_version;
    let service = AdminService::new(current);
    let mut listed = cursor::paged(service.list_groups().await, &w, "groups", |g| {
        g.name.clone()
    });
    let usage = include.contains(&"usage");
    if let (Ok(page), true) = (listed.as_mut(), usage) {
        for row in &mut page.items {
            row.usage = match service.get_group_usage(&row.name).await {
                Ok(view) => Some(view),
                Err(e) => return err_json(&e),
            };
        }
    }
    let response = respond(StatusCode::OK, listed);
    if usage {
        response
    } else {
        with_config_etag(response, version)
    }
}

pub(crate) async fn get_group(
    State(handle): State<Arc<AppHandle>>,
    Path(name): Path<String>,
) -> Response {
    let current = response_snapshot(handle.load()).await;
    let version = current.config_version;
    with_config_etag(
        respond(
            StatusCode::OK,
            AdminService::new(current).get_group(&name).await,
        ),
        version,
    )
}

pub(crate) async fn get_group_usage(
    State(handle): State<Arc<AppHandle>>,
    Path(name): Path<String>,
) -> Response {
    respond(
        StatusCode::OK,
        service(&handle).get_group_usage(&name).await,
    )
}

pub(crate) async fn hook_health(
    State(handle): State<Arc<AppHandle>>,
    Path(name): Path<String>,
) -> Response {
    respond(StatusCode::OK, service(&handle).hook_health(&name).await)
}

pub(crate) async fn list_plugins(
    State(handle): State<Arc<AppHandle>>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let ptype = q.get("type").cloned().unwrap_or_default();
    let filter = cursor::filter_digest(&q, &["type"]);
    let w = ok_or_respond!(boxed cursor::window(
        &q,
        "plugins",
        &filter,
        crate::v1::contract::LIST_LIMIT_DEFAULT
    ));
    // DES-359 r3 L9: a catalog read never enters the mutation fence. It pins one generation and
    // scans under the shared scan gate (bounded wait, off the reactor); the directory fingerprint
    // read before and after the scan keeps the answer one consistent view.
    let out = AdminService::new(handle.load())
        .list_plugins_current_async(&ptype)
        .await;
    respond(
        StatusCode::OK,
        out.map(|page| {
            cursor::keyset(
                page.items,
                &w,
                "plugins",
                &filter,
                |p| format!("{}:{}", p.r#type, p.name),
                false,
            )
        }),
    )
}

/// The `POST /api/v1/admin/plugins` request body: install a SIGNED plugin tarball. The tarball
/// bytes ride as base64 (`tarball_b64`): a plugin artifact is opaque binary, so base64 keeps it a
/// clean JSON field. The engine RE-VERIFIES the contained signed manifest server-side against the
/// running `plugins.*` trust posture (the client is never trusted). `file` is the bare `.tar.gz`
/// filename to store it under (storage only; identity comes from the signed manifest inside).
#[derive(serde::Deserialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct InstallPluginReq {
    file: String,
    tarball_b64: String,
}

pub(crate) async fn install_plugin(
    State(handle): State<Arc<AppHandle>>,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    body: axum::body::Bytes,
) -> Response {
    use base64::Engine as _;
    let actor = principal.actor_id().to_string();
    let req: InstallPluginReq = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            audit::AUDIT.record_by(
                "plugin.install",
                "plugin:?",
                audit::OUTCOME_REJECTED,
                &actor,
            );
            return err_json(&AdminError::Validation(format!(
                "malformed plugin body: {}",
                describe_body_error(&e)
            )));
        }
    };
    let resource = format!("plugin:{}", req.file);
    let tarball = match base64::engine::general_purpose::STANDARD.decode(req.tarball_b64.as_bytes())
    {
        Ok(b) => b,
        Err(e) => {
            audit::AUDIT.record_by("plugin.install", &resource, audit::OUTCOME_REJECTED, &actor);
            return err_json(&AdminError::Validation(format!(
                "tarball_b64 is not valid base64: {e}"
            )));
        }
    };

    let file = req.file.clone();
    let out = config_transaction(&handle, move |txn| {
        let snapshot = txn.app().clone();
        Ok(txn.store_write_async(async move {
            // The catalog reads scan under this gate, not the effect lock (DES-359 r3 L9): an
            // install holds it so a read never sees a half-written directory change.
            let _gate = crate::v1::service::scan_gate("plugins.install").await?;
            let view = AdminService::new(snapshot).install_store_plugin(&file, &tarball)?;

            Ok(Outcome::Value(view))
        }))
    })
    .await;
    match out {
        Ok(view) => {
            audit::AUDIT.record_by("plugin.install", &resource, audit::OUTCOME_APPLIED, &actor);
            ok_json(StatusCode::CREATED, &view)
        }
        Err(e) => reject("plugin.install", &resource, &actor, &e),
    }
}

/// `POST /api/v1/admin/plugins/inspect` request body. SAME shape as [`InstallPluginReq`]; `file`
/// is accepted for shape parity with the install flow a UI composes around the same upload, but is
/// otherwise UNUSED here: inspect never writes anything to disk, so there is no filename to bind
/// an install would need.
#[derive(serde::Deserialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct InspectPluginReq {
    #[serde(rename = "file")]
    _file: String,
    tarball_b64: String,
}

pub(crate) async fn inspect_plugin(
    State(handle): State<Arc<AppHandle>>,
    principal: Option<axum::Extension<busbar_kernel::auth::AuthPrincipal>>,
    body: axum::body::Bytes,
) -> Response {
    let actor = principal.map_or_else(
        || "anonymous".to_string(),
        |axum::Extension(p)| p.actor_id().to_string(),
    );
    use base64::Engine as _;
    let req: InspectPluginReq = ok_or_respond!(boxed json_body(&body, "plugin"));
    let tarball = match base64::engine::general_purpose::STANDARD.decode(req.tarball_b64.as_bytes())
    {
        Ok(b) => b,
        Err(e) => {
            return err_json(&AdminError::Validation(format!(
                "tarball_b64 is not valid base64: {e}"
            )));
        }
    };

    let service = service(&handle);
    inspect_candidate(move || service.inspect_plugin(&tarball, &actor)).await
}

pub(super) async fn inspect_candidate(
    inspect: impl FnOnce() -> Result<serde_json::Value, AdminError> + Send + 'static,
) -> Response {
    // The inspection's `plugin.inspect` row is the request's one row: it is written inside the
    // request's scope (its id and key), so the write is not audited a second time.
    let scope = busbar_kernel::audit::auditlog::RowScope::current();
    match tokio::task::spawn_blocking(move || scope.enter(inspect)).await {
        Ok(view) => respond(StatusCode::OK, view),
        Err(join_err) => {
            diag_error!(
                busbar_kernel::diagnostics::ADMIN_STORE_TASK_JOIN_FAILED,
                operation = "plugins.inspect",
                error = %join_err,
                "admin blocking task failed"
            );
            err_json(&AdminError::Internal)
        }
    }
}

pub(crate) async fn remove_plugin(
    State(handle): State<Arc<AppHandle>>,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    Path(file): Path<String>,
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let actor = principal.actor_id().to_string();
    let resource = format!("plugin:{file}");
    let expected = query.get("expected_archive_sha256").cloned();
    if let Some(value) = &expected {
        if !valid_archive_sha256(value) {
            return err_json_cond(
                &AdminError::Validation(
                    "expected_archive_sha256 must be 64 lowercase hexadecimal characters".into(),
                ),
                Cond::InvalidQueryValue,
            );
        }
    }

    let out = config_transaction(&handle, move |txn| {
        let snapshot = txn.app().clone();
        Ok(txn.store_write_async(async move {
            // Same scan gate as the catalog reads (DES-359 r3 L9).
            let _gate = crate::v1::service::scan_gate("plugins.remove").await?;
            AdminService::new(snapshot)
                .remove_store_plugin_if_archive(&file, expected.as_deref())?;
            Ok(Outcome::Value(()))
        }))
    })
    .await;
    match out {
        Ok(()) => {
            audit::AUDIT.record_by("plugin.remove", &resource, audit::OUTCOME_APPLIED, &actor);
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => reject("plugin.remove", &resource, &actor, &e),
    }
}

pub(crate) async fn reload_plugins(
    State(handle): State<Arc<AppHandle>>,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
) -> Response {
    let actor = principal.actor_id().to_string();
    let operation_key = super::generation::operation_key(&headers);
    let rate_card_origin = format!("plugins/reload by {actor}");

    let out = busbar_kernel::config::transaction::config_reload_transaction(&handle, |txn| {
        let snapshot = txn.app().clone();
        Ok(txn.store_write_async(async move {
            if snapshot.config_path.is_none() || snapshot.providers_path.is_none() {
                let view = AdminService::new(snapshot).reload_store_plugins()?;
                return Ok(Outcome::Value((None, Ok(view))));
            }
            // Configuration files that do not read are the host's own judgment: invalid config,
            // nothing changed. A build refused after a clean read can be a plugin's own words (an
            // instance open it refused): it rides in `details`, never in the message
            // (ADMIN-API-1.6 section 1.3).
            let (next, gov_rotate, limits) =
                Box::pin(rebuild_app_from_disk_staged(&snapshot, "plugins.reload"))
                    .await
                    .map_err(|failure| match failure {
                        RebuildFailure::Read(error) => error,
                        RebuildFailure::Build(text) => {
                            AdminError::plugin_text(Cond::PluginRejected, Some(text), None, None)
                        }
                    })?;
            let installed = Arc::new(next);

            let projected = AdminService::new(installed.clone()).reload_store_plugins();

            Ok(Outcome::commit_rates_async_then(
                installed.clone(),
                async { Ok(()) },
                limits,
                rate_card_origin,
                async move {
                    if let Some(rotate) = gov_rotate {
                        rotate.await;
                    }
                    Ok(Outcome::Value((Some(installed), projected)))
                },
            ))
        }))
    })
    .await;
    match out {
        Ok((Some(_), projected)) => {
            audit::AUDIT.record_by(
                "plugin.reload",
                "plugin:dir",
                audit::OUTCOME_APPLIED,
                &actor,
            );
            match projected {
                Ok(mut view) => {
                    view.operation_key = operation_key;
                    ok_json(StatusCode::OK, &view)
                }
                Err(e) => err_json(&e),
            }
        }

        Ok((None, projected)) => match projected {
            Ok(mut view) => {
                view.operation_key = operation_key;
                audit::AUDIT.record_by(
                    "plugin.reload",
                    "plugin:dir",
                    audit::OUTCOME_APPLIED,
                    &actor,
                );
                ok_json(StatusCode::OK, &view)
            }
            Err(e) => reject_reload(&actor, &e),
        },
        Err(e) => reject_reload(&actor, &e),
    }
}

/// A refused plugin reload, audited. A validation refusal of the host's own (configuration files
/// that do not read, a plugins: block that cannot be judged) is the declared `invalid_config`:
/// nothing changed (whatever condition the read named for another operation). A plugin's own
/// words keep their `plugin_rejected` condition.
fn reject_reload(actor: &str, e: &AdminError) -> Response {
    let bare = e.bare();
    match bare {
        AdminError::Validation(_) => {
            audit::AUDIT.record_by(
                "plugin.reload",
                "plugin:dir",
                audit::OUTCOME_REJECTED,
                actor,
            );
            err_json_cond(bare, Cond::InvalidConfig)
        }
        _ => reject("plugin.reload", "plugin:dir", actor, e),
    }
}

/// The `POST /api/v1/admin/plugins/rollback` body: the target library FILENAME to roll DOWN to.
#[derive(serde::Deserialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct PluginRollbackReq {
    /// The plugin tarball FILENAME (in the plugins directory) carrying the prior version to pin to.
    file: String,
    /// Optional exact SHA-256 of the complete archive reviewed by the caller. Stale/missing = 409.
    #[serde(default, deserialize_with = "deserialize_archive_sha256")]
    #[cfg_attr(
        feature = "openapi-schema",
        schemars(with = "String", regex(pattern = "^[0-9a-f]{64}$"))
    )]
    expected_archive_sha256: Option<String>,
}

use busbar_kernel::governance::principal_transition::hash as valid_archive_sha256;

fn deserialize_archive_sha256<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<String>, D::Error> {
    let value = <String as serde::Deserialize>::deserialize(d)?;
    if !valid_archive_sha256(&value) {
        return Err(serde::de::Error::custom(
            "expected_archive_sha256 must be 64 lowercase hexadecimal characters",
        ));
    }
    Ok(Some(value))
}

/// A rollback's `expected_archive_sha256` held through the rebuild: the generation it loaded must
/// carry exactly the archive the caller reviewed, else the stale-archive 409 and nothing swaps.
/// With no pin the caller made no claim about the bytes.
fn reviewed_archive_loaded(loaded: Option<&str>, expected: Option<&str>) -> Result<(), AdminError> {
    match expected {
        Some(expected) if loaded != Some(expected) => Err(AdminError::Conflict(
            "plugin archive changed while the rollback loaded it: the rebuilt generation does \
             not carry the reviewed archive; nothing was swapped"
                .into(),
        )
        .declared(Cond::ArchiveChanged)),
        _ => Ok(()),
    }
}

struct UnpublishedPluginPin(Option<Arc<busbar_kernel::config::overlay::OverlayStore>>);

impl UnpublishedPluginPin {
    fn release(mut self) {
        drop(self.0.take());
    }
}

impl Drop for UnpublishedPluginPin {
    fn drop(&mut self) {
        if let Some(overlay) = &self.0 {
            overlay.require_reload();
        }
    }
}

pub(crate) async fn rollback_plugin(
    State(handle): State<Arc<AppHandle>>,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
    body: axum::body::Bytes,
) -> Response {
    let actor = principal.actor_id().to_string();
    let rate_card_origin = format!("plugins/rollback by {actor}");
    let expected = ok_or_respond!(if_match_version(&headers));
    let req: PluginRollbackReq = ok_or_respond!(boxed json_body(&body, "rollback"));
    let resource = format!("plugin:{}", req.file);
    let file = req.file.clone();
    let audit_resource = resource.clone();

    let out = config_transaction(&handle, move |txn| {
        let current = txn.app();
        if let Some(e) = stale_if_match(expected, current.config_version) {
            return Err(e);
        }


        let Some(overlay_path) = current.overlay_path.clone() else {
            return Err(AdminError::Validation(
                busbar_kernel::config::overlay::NO_WRITABLE_OVERLAY_MSG.to_string(),
            )
            .declared(Cond::NoDiskBase));
        };
        let snapshot = current.clone();
        Ok(txn.store_write_async(async move {

            let prior_pins = match overlay_path.read_required_async().await.map_err(AdminError::Validation)? {
                Some(doc) => doc.plugin_versions,
                None => std::collections::BTreeMap::new(),
            };


            let (manifest, pins) = AdminService::new(snapshot.clone())
                .resolve_plugin_rollback_if_archive(&file, &prior_pins, req.expected_archive_sha256.as_deref())?;

            // A pin the next restart would refuse is refused now, before it is persisted
            // (SECRET-SHORTHAND-BOOT §3.7): the next start reads config.yaml's block alone first.
            if let (Some(config_path), Ok(used)) =
                (snapshot.config_path.as_deref(), snapshot.grammar.used())
            {
                busbar_kernel::appbuild::pin_write_refusal(config_path, &pins, used, snapshot.root_rules.as_ref())
                    .map_err(AdminError::Validation)?;
            }









            if let Err(e) =
                busbar_kernel::config::overlay::try_persist_plugin_versions_async(Some(&overlay_path), &pins).await
            {
                diag_error!(PLUGIN_ROLLBACK_PIN_PERSIST_FAILED, plugin = %audit_resource, error = %e, "plugin rollback: persisting the version pin failed; nothing swapped");
                return Err(AdminError::Validation(format!(
                    "plugin rollback could not confirm the version pin in the overlay: {e}; \
                     the running engine still serves the current plugin"
                )));
            }
            let pin_publication = UnpublishedPluginPin(Some(overlay_path.clone()));
            // The rebuild's reload fetch can replace `file` (an unpinned `plugins.fetch` target
            // of the same name) after the pin check above: hold the pin through the scan.
            let rebuilt = Box::pin(rebuild_app_from_disk(&snapshot, "plugin.rollback"))
                .await
                .and_then(|triple| {
                    reviewed_archive_loaded(
                        triple.0.plugin_registry.archive_sha256(&manifest.name).as_deref(),
                        req.expected_archive_sha256.as_deref(),
                    )
                    .map(|()| triple)
                });
            let (next, gov_rotate, limits) = match rebuilt {
                Ok(triple) => triple,
                Err(e) => {








                    if let Err(revert_err) = busbar_kernel::config::overlay::try_persist_plugin_versions_async(
                        Some(&overlay_path),
                        &prior_pins,
                    ).await {
                        diag_error!(
                            PLUGIN_ROLLBACK_REVERT_FAILED,
                            plugin = %audit_resource, rebuild_error = %e.message(), revert_error = %revert_err,
                            "plugin rollback rebuild failed AND reverting the persisted version pin \
                             failed; the running engine still serves the prior plugin, but the Store now \
                             carries the rolled-forward pin — fix the overlay before restarting"
                        );
                        return Err(AdminError::Internal);
                    }

                    pin_publication.release();
                    return Err(e);
                }
            };
            let installed = Arc::new(next);


            Ok(Outcome::commit_rates_async_then(installed.clone(), async move {
                pin_publication.release();
                Ok(())
            }, limits, rate_card_origin, async move {
                if let Some(rotate) = gov_rotate {
                    rotate.await;
                }
                Ok(Outcome::Value((installed, manifest)))
            }))
        }))
    })
    .await;
    match out {
        Ok((installed, manifest)) => {
            audit::AUDIT.record_by("plugin.rollback", &resource, audit::OUTCOME_APPLIED, &actor);
            installed.record_version(
                &actor,
                &format!("plugin.rollback {resource} -> {}", manifest.version),
            );
            with_config_etag(
                ok_json(
                    StatusCode::OK,
                    &crate::v1::contract::PluginRollbackView {
                        name: manifest.name,
                        file: req.file,
                        version: manifest.version,
                        publisher: manifest.publisher,
                        config_version: installed.config_version,
                        note: "rolled the plugin DOWN to the prior version and hot-swapped to it; the \
                               version pin is persisted (survives restart) and the anti-downgrade \
                               floor was lowered ONLY for this explicit, audited action — a silent \
                               replay of an old artifact is still refused.",
                    },
                ),
                installed.config_version,
            )
        }
        Err(e) => reject("plugin.rollback", &resource, &actor, &e),
    }
}

pub(crate) async fn get_auth(State(handle): State<Arc<AppHandle>>) -> Response {
    respond(StatusCode::OK, service(&handle).get_auth().await)
}

pub(crate) async fn get_admin_auth(State(handle): State<Arc<AppHandle>>) -> Response {
    let current = response_snapshot(handle.load()).await;
    let version = current.config_version;
    with_config_etag(
        respond(
            StatusCode::OK,
            AdminService::new(current).get_admin_auth().await,
        ),
        version,
    )
}

/// The query parameters that select a usage SERIES (range mode). With none of them, `/usage` is the
/// single-day read.
const USAGE_SERIES_PARAMS: [&str; 11] = [
    "from", "to", "group_by", "key", "group", "member", "provider", "kind", "instance", "cursor",
    "limit",
];

/// The most UTC-day buckets one series read may span.
const USAGE_MAX_BUCKETS: u64 = 366;

/// `GET /usage` in range mode (ADMIN-API-1.6 section 11).
async fn get_usage_series(
    handle: &Arc<AppHandle>,
    q: &std::collections::HashMap<String, String>,
    window: Option<u64>,
    as_of: Option<busbar_kernel::cost::EntryKey>,
) -> Response {
    use crate::v1::service::{parse_utc_day, SeriesSpec, UsageDim};
    let bad =
        |message: String| err_json_cond(&AdminError::Validation(message), Cond::InvalidQueryValue);
    let day = |name: &str| -> Result<Option<u64>, Box<Response>> {
        q.get(name).map_or(Ok(None), |v| {
            parse_utc_day(v).map(Some).ok_or_else(|| {
                Box::new(bad(format!(
                    "invalid `{name}`: expected a UTC day, YYYY-MM-DD"
                )))
            })
        })
    };
    let step = busbar_kernel::governance::METERING_BUCKET_SECS;
    let current = busbar_kernel::governance::metering_bucket(busbar_kernel::store::now());
    let (from, to) = match (
        ok_or_respond!(boxed day("from")),
        ok_or_respond!(boxed day("to")),
        window,
    ) {
        (None, None, Some(w)) if w.is_multiple_of(step) => (w, w),
        (None, None, Some(w)) => {
            return bad(format!(
                "window must be a UTC-day bucket start (a multiple of {step}); got {w}"
            ))
        }
        (from, to, _) => {
            let to = to.unwrap_or(current);
            (from.unwrap_or(to), to)
        }
    };
    if from > to {
        return bad("`from` is after `to`".into());
    }
    if to > current {
        return bad("the range is in the future".into());
    }
    if (to - from) / step + 1 > USAGE_MAX_BUCKETS {
        return busbar_kernel::admin::gate::admin_error_envelope_with(
            400,
            "invalid_request",
            Some("range_too_large"),
            "the range spans more UTC-day buckets than one read may",
            &busbar_contract::json::json!({ "max_buckets": USAGE_MAX_BUCKETS }),
        );
    }
    let mut group_by = Vec::new();
    if let Some(list) = q.get("group_by") {
        for name in list.split(',').filter(|n| !n.is_empty()) {
            match UsageDim::parse(name) {
                Some(dim) => group_by.push(dim),
                None => {
                    return bad(format!(
                        "invalid `group_by`: `{name}` is not one of key, group, member, provider, kind, instance, bucket"
                    ))
                }
            }
        }
    }
    group_by.sort();
    group_by.dedup();
    let filters = [
        ("key", UsageDim::Key),
        ("group", UsageDim::Group),
        ("member", UsageDim::Member),
        ("provider", UsageDim::Provider),
        ("kind", UsageDim::Kind),
        ("instance", UsageDim::Instance),
    ]
    .into_iter()
    .filter_map(|(name, dim)| q.get(name).map(|v| (dim, v.clone())))
    .collect();
    let digest = cursor::filter_digest(
        q,
        &[
            "from", "to", "window", "group_by", "key", "group", "member", "provider", "kind",
            "instance", "as_of",
        ],
    );
    let w = ok_or_respond!(boxed cursor::window(q, "usage", &digest, crate::v1::contract::LIST_LIMIT_DEFAULT));
    let spec = SeriesSpec {
        from,
        to,
        group_by,
        filters,
        as_of,
    };
    match service(handle).get_usage_series(&spec).await {
        Ok(mut series) => {
            let page = cursor::keyset(
                std::mem::take(&mut series.items),
                &w,
                "usage",
                &digest,
                |row| row.sort.clone(),
                false,
            );
            series.items = page.items;
            series.next_cursor = page.next_cursor;
            respond(StatusCode::OK, Ok(series))
        }
        Err(e) => err_json(&e),
    }
}

pub(crate) async fn get_usage(
    State(handle): State<Arc<AppHandle>>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let window = match q.get("window") {
        None => None,
        Some(v) => match v.parse::<u64>() {
            Ok(w) => Some(w),
            Err(_) => {
                return err_json_cond(
                    &AdminError::Validation(
                        "invalid `window`: expected a UTC-day bucket start epoch".into(),
                    ),
                    Cond::InvalidQueryValue,
                )
            }
        },
    };

    let as_of = match q.get("as_of") {
        None => None,
        Some(v) => match busbar_kernel::cost::EntryKey::parse_hex(v) {
            Some(key) => Some(key),
            None => {
                return err_json_cond(
                    &AdminError::Validation(
                        "invalid `as_of`: expected a 40-hex-digit rate-card history entry key"
                            .into(),
                    ),
                    Cond::InvalidQueryValue,
                )
            }
        },
    };
    if USAGE_SERIES_PARAMS.iter().any(|p| q.contains_key(*p)) {
        return get_usage_series(&handle, &q, window, as_of).await;
    }
    respond(
        StatusCode::OK,
        service(&handle).get_usage(window, as_of).await,
    )
}

pub(crate) async fn get_config(State(handle): State<Arc<AppHandle>>) -> Response {
    let current = response_snapshot(handle.load()).await;
    let version = current.config_version;
    with_config_etag(
        respond_exact(
            StatusCode::OK,
            AdminService::new(current).get_config().await,
        ),
        version,
    )
}

/// The `POST /api/v1/admin/hooks` request body: the hook name + its definition. Optimistic concurrency
/// rides the `If-Match` header — never a body field.
#[derive(serde::Deserialize)]
pub(crate) struct RegisterHookReq {
    name: String,
    config: busbar_kernel::config::HookCfg,
}

/// The `PUT /api/v1/admin/hooks/{name}` body: the replacement definition (the name rides the path;
/// optimistic concurrency rides `If-Match`).
#[derive(serde::Deserialize)]
pub(crate) struct PutHookReq {
    config: busbar_kernel::config::HookCfg,
}

/// The `POST /api/v1/admin/groups` request body: the group name + its definition (a `GroupCfg`
/// accepted VERBATIM — paste a `groups:` block from config.yaml). Optimistic concurrency rides the
/// `If-Match` header, never a body field.
#[derive(serde::Deserialize)]
pub(crate) struct RegisterGroupReq {
    name: String,
    config: busbar_kernel::config::GroupCfg,
}

/// The `PUT /api/v1/admin/groups/{name}` body: the replacement definition (name rides the path;
/// optimistic concurrency rides `If-Match`).
#[derive(serde::Deserialize)]
pub(crate) struct PutGroupReq {
    config: busbar_kernel::config::GroupCfg,
}

/// The `PATCH /api/v1/admin/groups/{name}` body: a PARTIAL update — only the fields present are
/// changed, the rest preserved from the current definition. The ergonomic "raise Alice's budget"
/// (send just `limits`) and "freeze a group" (send `enabled: false`) verb. `limits`/`child_default`
/// REPLACE their whole list when present (a list can't be field-merged). To CLEAR `parent` or
/// `child_default` (make a group a root / drop its template), name it in `clear`. Legacy null is a no-op.
/// `deny_unknown_fields` so a typo'd field is a 400, never a silent no-op.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GroupPatchReq {
    #[serde(default)]
    parent: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    limits: Option<Vec<busbar_kernel::config::LimitCfg>>,
    #[serde(default)]
    child_default: Option<busbar_kernel::config::groups::ChildDefault>,
    /// Explicit removal; omitted/null legacy fields remain no-ops.
    #[serde(default)]
    clear: Vec<GroupClearField>,
}

#[derive(serde::Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum GroupClearField {
    Parent,
    ChildDefault,
}

impl GroupPatchReq {
    fn apply(
        self,
        base: busbar_kernel::config::GroupCfg,
    ) -> Result<busbar_kernel::config::GroupCfg, AdminError> {
        if (self.parent.is_some() && self.clear.contains(&GroupClearField::Parent))
            || (self.child_default.is_some() && self.clear.contains(&GroupClearField::ChildDefault))
        {
            return Err(AdminError::Validation(
                "a group patch cannot both set and clear the same field".into(),
            ));
        }
        let mut merged = merge_group_patch(
            base,
            self.parent,
            self.enabled,
            self.limits,
            self.child_default,
        );
        for field in self.clear {
            match field {
                GroupClearField::Parent => merged.parent = None,
                GroupClearField::ChildDefault => merged.child_default = None,
            }
        }
        Ok(merged)
    }
}

pub(crate) async fn register_hook(
    State(handle): State<Arc<AppHandle>>,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
    body: axum::body::Bytes,
) -> Response {
    let actor = principal.actor_id().to_string();
    let expected = ok_or_respond!(if_match_version(&headers));
    let req: RegisterHookReq = ok_or_respond!(boxed json_body(&body, "hook"));
    let name = req.name.clone();
    let resource = format!("hook:{name}");
    let cfg = req.config;

    let txn_name = name.clone();
    let origin = format!("hook.register by {actor}");
    let out = config_transaction(&handle, move |txn| {
        let current = txn.app();
        refuse_locked_hook_write(current)?;

        if current.base_hook_names.contains(&txn_name) {
            return Err(base_owned("hook", &txn_name));
        }
        if let Some(e) = stale_if_match(expected, current.config_version) {
            return Err(e);
        }

        let existed = current.hook_registry.contains_key(&txn_name);
        let surface = build_with_hook(current, &txn_name, cfg)?;
        Ok(hook_generation(
            current.clone(),
            surface,
            Some(txn_name.clone()),
            "hook.register",
            origin,
            move |p| async move {
                busbar_kernel::config::overlay::persist_async(
                    p.overlay_path.as_deref(),
                    &p.hook_registry,
                    &p.global_hooks,
                    None,
                    Some(&txn_name),
                    &p.base_hook_names,
                )
                .await
                .map_err(|e| {
                    format!(
                        "hook persistence to the overlay was not confirmed: {e}; \
                         the running engine is unaffected"
                    )
                })
            },
            move |installed| (installed, existed),
        ))
    })
    .await;
    match out {
        Ok((installed, existed)) => {
            audit::AUDIT.record_by("hook.register", &resource, audit::OUTCOME_APPLIED, &actor);
            installed.record_version(&actor, &format!("hook.register {resource}"));

            with_config_etag(
                respond(
                    if existed {
                        StatusCode::OK
                    } else {
                        StatusCode::CREATED
                    },
                    AdminService::new(response_snapshot(installed.clone()).await)
                        .get_hook(&name)
                        .await,
                ),
                installed.config_version,
            )
        }
        Err(e) => reject("hook.register", &resource, &actor, &e),
    }
}

pub(crate) async fn put_hook(
    State(handle): State<Arc<AppHandle>>,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    Path(name): Path<String>,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
    body: axum::body::Bytes,
) -> Response {
    let actor = principal.actor_id().to_string();
    let expected = ok_or_respond!(if_match_version(&headers));
    let req: PutHookReq = ok_or_respond!(boxed json_body(&body, "hook"));
    let resource = format!("hook:{name}");
    let cfg = req.config;
    let txn_name = name.clone();
    let origin = format!("hook.replace by {actor}");
    let out = config_transaction(&handle, move |txn| {
        let current = txn.app();
        refuse_locked_hook_write(current)?;
        if !current.hook_registry.contains_key(&txn_name) {
            return Err(AdminError::not_found(format!("hook `{txn_name}`")));
        }
        if current.base_hook_names.contains(&txn_name) {
            return Err(base_owned("hook", &txn_name));
        }
        if let Some(e) = stale_if_match(expected, current.config_version) {
            return Err(e);
        }

        let surface = build_with_hook(current, &txn_name, cfg)?;
        Ok(hook_generation(
            current.clone(),
            surface,
            Some(txn_name.clone()),
            "hook.replace",
            origin,
            move |p| async move {
                busbar_kernel::config::overlay::persist_async(
                    p.overlay_path.as_deref(),
                    &p.hook_registry,
                    &p.global_hooks,
                    None,
                    Some(&txn_name),
                    &p.base_hook_names,
                )
                .await
                .map_err(|e| {
                    format!(
                        "hook persistence to the overlay was not confirmed: {e}; \
                         the running engine is unaffected"
                    )
                })
            },
            |installed| installed,
        ))
    })
    .await;
    match out {
        Ok(installed) => {
            audit::AUDIT.record_by("hook.replace", &resource, audit::OUTCOME_APPLIED, &actor);
            installed.record_version(&actor, &format!("hook.replace {resource}"));
            with_config_etag(
                respond(
                    StatusCode::OK,
                    AdminService::new(response_snapshot(installed.clone()).await)
                        .get_hook(&name)
                        .await,
                ),
                installed.config_version,
            )
        }
        Err(e) => reject("hook.replace", &resource, &actor, &e),
    }
}

pub(crate) async fn delete_hook(
    State(handle): State<Arc<AppHandle>>,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    Path(name): Path<String>,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
) -> Response {
    let actor = principal.actor_id().to_string();
    let expected = ok_or_respond!(if_match_version(&headers));
    let resource = format!("hook:{name}");
    let txn_name = name.clone();
    let origin = format!("hook.delete by {actor}");
    let out = config_transaction(&handle, move |txn| {
        let current = txn.app();
        refuse_locked_hook_write(current)?;

        if !current.hook_registry.contains_key(&txn_name) {
            return Err(AdminError::not_found(format!("hook `{txn_name}`")));
        }

        if current.base_hook_names.contains(&txn_name) {
            return Err(base_owned("hook", &txn_name));
        }

        if let Some(e) = stale_if_match(expected, current.config_version) {
            return Err(e);
        }

        let surface = build_without_hook(current, &txn_name)?;
        Ok(hook_generation(
            current.clone(),
            surface,
            None,
            "hook.delete",
            origin,
            move |p| async move {
                busbar_kernel::config::overlay::persist_async(
                    p.overlay_path.as_deref(),
                    &p.hook_registry,
                    &p.global_hooks,
                    Some(&txn_name),
                    None,
                    &p.base_hook_names,
                )
                .await
                .map_err(|e| {
                    format!(
                        "hook deletion persistence to the overlay was not confirmed: {e}; \
                         the running engine is unaffected"
                    )
                })
            },
            |installed| installed,
        ))
    })
    .await;
    match out {
        Ok(installed) => {
            audit::AUDIT.record_by("hook.delete", &resource, audit::OUTCOME_APPLIED, &actor);
            installed.record_version(&actor, &format!("hook.delete {resource}"));

            with_config_etag(
                StatusCode::NO_CONTENT.into_response(),
                installed.config_version,
            )
        }
        Err(e) => reject("hook.delete", &resource, &actor, &e),
    }
}

/// A locked config.yaml (`config.locked: true`) has no writable Store overlay: every hook write
/// answers the locked refusal before anything is judged, built or persisted, so it changes nothing.
fn refuse_locked_hook_write(current: &busbar_kernel::state::App) -> Result<(), AdminError> {
    if current.overlay_path.is_none() {
        return Err(AdminError::Validation(
            busbar_kernel::config::overlay::NO_WRITABLE_OVERLAY_MSG.to_string(),
        ));
    }
    Ok(())
}

/// Publish a hook change: `surface` is the whole hook registry and global wiring the change leaves
/// (already judged against the serving App), built as a fresh configuration generation over disk
/// and the Store overlay ([`build_with_registry`]), persisted by `persist`, then published with its
/// rate card. A busbar started without config files has no disk base: its candidate is
/// [`crate::v1::service::ephemeral_hook_candidate`]. A refused build or persist answers its coded
/// error and publishes nothing.
fn hook_generation<T, P, Fut, V>(
    snapshot: Arc<busbar_kernel::state::App>,
    surface: crate::v1::service::HookSurface,
    edited: Option<String>,
    operation: &'static str,
    origin: String,
    persist: P,
    value: V,
) -> Outcome<T, AdminError>
where
    T: Send + 'static,
    P: FnOnce(Arc<busbar_kernel::state::App>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<(), String>> + Send + 'static,
    V: FnOnce(Arc<busbar_kernel::state::App>) -> T + Send + 'static,
{
    Outcome::asynchronous(async move {
        if snapshot.config_path.is_none() || snapshot.providers_path.is_none() {
            let installed = Arc::new(crate::v1::service::ephemeral_hook_candidate(
                &snapshot, surface,
            )?);
            let persisted = persist(installed.clone());
            let value = value(installed.clone());
            return Ok(Outcome::commit_async(installed, persisted, value));
        }
        let (registry, global_hooks) = surface;
        let (next, rotate, limits) = Box::pin(build_with_registry(
            &snapshot,
            registry,
            global_hooks,
            operation,
        ))
        .await
        .map_err(|refused| {
            crate::v1::service::hook_candidate_refusal(edited.as_deref(), refused)
        })?;
        let installed = Arc::new(next);
        let persisted = persist(installed.clone());
        let value = value(installed.clone());
        Ok(Outcome::commit_rates_async_then(
            installed,
            persisted,
            limits,
            origin,
            async move {
                if let Some(rotate) = rotate {
                    rotate.await;
                }
                Ok(Outcome::Value(value))
            },
        ))
    })
}

pub(crate) use busbar_kernel::governance::group_provision::plan_mint_group;

/// Publish a group change: `groups` is the whole tree the change leaves (already judged on a copy
/// of the serving App), built as a fresh configuration generation over disk and the Store overlay
/// ([`crate::v1::service::build_with_groups`]), persisted by `persist`, then published with its
/// rate card. A refused build or persist answers its coded error and publishes nothing.
fn group_generation<T, P, Fut, V>(
    snapshot: Arc<busbar_kernel::state::App>,
    groups: std::collections::BTreeMap<String, busbar_kernel::config::GroupCfg>,
    operation: &'static str,
    origin: String,
    persist: P,
    value: V,
) -> Outcome<T, AdminError>
where
    T: Send + 'static,
    P: FnOnce(Arc<busbar_kernel::state::App>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<(), String>> + Send + 'static,
    V: FnOnce(Arc<busbar_kernel::state::App>) -> T + Send + 'static,
{
    Outcome::asynchronous(async move {
        let (next, rotate, limits) = Box::pin(crate::v1::service::build_with_groups(
            &snapshot, groups, operation,
        ))
        .await?;
        let installed = Arc::new(next);
        let persisted = persist(installed.clone());
        let value = value(installed.clone());
        Ok(Outcome::commit_rates_async_then(
            installed,
            persisted,
            limits,
            origin,
            async move {
                if let Some(rotate) = rotate {
                    rotate.await;
                }
                Ok(Outcome::Value(value))
            },
        ))
    })
}

/// Whether `name`, with `parent` as its parent, hangs off a broken chain in `groups`: a parent that
/// does not exist, or a chain that loops back.
fn broken_tree(
    groups: &std::collections::BTreeMap<String, busbar_kernel::config::GroupCfg>,
    name: &str,
    parent: Option<&str>,
) -> bool {
    let mut seen = vec![name];
    let mut cursor = parent;
    while let Some(current) = cursor {
        if seen.contains(&current) {
            return true;
        }
        let Some(group) = groups.get(current) else {
            return true;
        };
        seen.push(current);
        cursor = group.parent.as_deref();
    }
    false
}

/// A group candidate the tree judgment refused. A dangling or cyclic parent is the declared
/// `invalid_tree`; any other refusal of the candidate (its name, its limits) keeps its own reason.
fn group_candidate_refusal(
    current: &busbar_kernel::state::App,
    name: &str,
    parent: Option<&str>,
    error: busbar_kernel::config::transaction::TxnError,
) -> AdminError {
    let error = AdminError::from(error);
    if matches!(error, AdminError::Validation(_))
        && broken_tree(&current.groups_registry, name, parent)
    {
        error.declared(Cond::InvalidTree)
    } else {
        error
    }
}

pub(crate) async fn register_group(
    State(handle): State<Arc<AppHandle>>,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
    body: axum::body::Bytes,
) -> Response {
    let actor = principal.actor_id().to_string();
    let expected = ok_or_respond!(if_match_version(&headers));
    let req: RegisterGroupReq = ok_or_respond!(boxed json_body(&body, "group"));
    let name = req.name.clone();
    let resource = format!("group:{name}");
    let cfg = req.config;
    let txn_name = name.clone();
    let origin = format!("group.create by {actor}");
    let out = config_transaction(&handle, move |txn| {
        let current = txn.app();

        if current.base_group_names.contains(&txn_name) {
            return Err(base_owned("group", &txn_name));
        }
        if let Some(e) = stale_if_match(expected, current.config_version) {
            return Err(e);
        }
        let existed = current.groups_registry.contains_key(&txn_name);
        let parent = cfg.parent.clone();
        let groups = build_with_group(current, &txn_name, cfg)
            .map_err(|e| group_candidate_refusal(current, &txn_name, parent.as_deref(), e))?
            .groups_registry;
        Ok(group_generation(
            current.clone(),
            groups,
            "group.create",
            origin,
            move |p| async move { persist_group(&p, &txn_name).await },
            move |installed| (installed, existed),
        ))
    })
    .await;
    match out {
        Ok((installed, existed)) => {
            audit::AUDIT.record_by("group.create", &resource, audit::OUTCOME_APPLIED, &actor);
            record_group_version(&installed, &actor, &format!("group.create {resource}"));
            with_config_etag(
                respond(
                    if existed {
                        StatusCode::OK
                    } else {
                        StatusCode::CREATED
                    },
                    AdminService::new(response_snapshot(installed.clone()).await)
                        .get_group(&name)
                        .await,
                ),
                installed.config_version,
            )
        }
        Err(e) => reject("group.create", &resource, &actor, &e),
    }
}

pub(crate) async fn put_group(
    State(handle): State<Arc<AppHandle>>,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    Path(name): Path<String>,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
    body: axum::body::Bytes,
) -> Response {
    let actor = principal.actor_id().to_string();
    let expected = ok_or_respond!(if_match_version(&headers));
    let req: PutGroupReq = ok_or_respond!(boxed json_body(&body, "group"));
    let resource = format!("group:{name}");
    let cfg = req.config;
    let txn_name = name.clone();
    let origin = format!("group.replace by {actor}");
    let out = config_transaction(&handle, move |txn| {
        let current = txn.app();
        if !current.groups_registry.contains_key(&txn_name) {
            return Err(AdminError::not_found(format!("group `{txn_name}`")));
        }
        if current.base_group_names.contains(&txn_name) {
            return Err(base_owned("group", &txn_name));
        }
        if let Some(e) = stale_if_match(expected, current.config_version) {
            return Err(e);
        }
        let parent = cfg.parent.clone();
        let groups = build_with_group(current, &txn_name, cfg)
            .map_err(|e| group_candidate_refusal(current, &txn_name, parent.as_deref(), e))?
            .groups_registry;
        Ok(group_generation(
            current.clone(),
            groups,
            "group.replace",
            origin,
            move |p| async move { persist_group(&p, &txn_name).await },
            |installed| installed,
        ))
    })
    .await;
    match out {
        Ok(installed) => {
            audit::AUDIT.record_by("group.replace", &resource, audit::OUTCOME_APPLIED, &actor);
            record_group_version(&installed, &actor, &format!("group.replace {resource}"));
            with_config_etag(
                respond(
                    StatusCode::OK,
                    AdminService::new(response_snapshot(installed.clone()).await)
                        .get_group(&name)
                        .await,
                ),
                installed.config_version,
            )
        }
        Err(e) => reject("group.replace", &resource, &actor, &e),
    }
}

pub(crate) async fn patch_group(
    State(handle): State<Arc<AppHandle>>,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    Path(name): Path<String>,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
    body: axum::body::Bytes,
) -> Response {
    let actor = principal.actor_id().to_string();
    let expected = ok_or_respond!(if_match_version(&headers));
    let req: GroupPatchReq = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return err_json(&AdminError::Validation(format!(
                "malformed group patch: {}",
                describe_body_error(&e)
            )))
        }
    };
    let resource = format!("group:{name}");
    let txn_name = name.clone();
    let origin = format!("group.patch by {actor}");
    let out = config_transaction(&handle, move |txn| {
        let current = txn.app();
        let Some(existing) = current.groups_registry.get(&txn_name) else {
            return Err(AdminError::not_found(format!("group `{txn_name}`")));
        };
        if current.base_group_names.contains(&txn_name) {
            return Err(base_owned("group", &txn_name));
        }
        if let Some(e) = stale_if_match(expected, current.config_version) {
            return Err(e);
        }

        let merged = req.apply(existing.clone())?;
        let parent = merged.parent.clone();
        let groups = build_with_group(current, &txn_name, merged)
            .map_err(|e| group_candidate_refusal(current, &txn_name, parent.as_deref(), e))?
            .groups_registry;
        Ok(group_generation(
            current.clone(),
            groups,
            "group.patch",
            origin,
            move |p| async move { persist_group(&p, &txn_name).await },
            |installed| installed,
        ))
    })
    .await;
    match out {
        Ok(installed) => {
            audit::AUDIT.record_by("group.patch", &resource, audit::OUTCOME_APPLIED, &actor);
            record_group_version(&installed, &actor, &format!("group.patch {resource}"));
            with_config_etag(
                respond(
                    StatusCode::OK,
                    AdminService::new(response_snapshot(installed.clone()).await)
                        .get_group(&name)
                        .await,
                ),
                installed.config_version,
            )
        }
        Err(e) => reject("group.patch", &resource, &actor, &e),
    }
}

pub(crate) async fn delete_group(
    State(handle): State<Arc<AppHandle>>,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    Path(name): Path<String>,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
) -> Response {
    let actor = principal.actor_id().to_string();
    let expected = ok_or_respond!(if_match_version(&headers));
    let resource = format!("group:{name}");
    let txn_name = name.clone();
    let origin = format!("group.delete by {actor}");
    let out = config_transaction(&handle, move |txn| {
        let current = txn.app();
        if !current.groups_registry.contains_key(&txn_name) {
            return Err(AdminError::not_found(format!("group `{txn_name}`")));
        }

        if current.base_group_names.contains(&txn_name) {
            return Err(base_owned("group", &txn_name));
        }
        if let Some(e) = stale_if_match(expected, current.config_version) {
            return Err(e);
        }

        let snapshot = current.clone();
        Ok(txn.store_write_async(async move {
            let bound = crate::v1::service::count_keys_bound_to(&snapshot, &txn_name).await?;
            let groups = build_without_group(&snapshot, &txn_name, bound)?.groups_registry;
            Ok(group_generation(
                snapshot,
                groups,
                "group.delete",
                origin,
                move |p| async move {
                    busbar_kernel::config::overlay::persist_groups_async(
                        p.overlay_path.as_deref(),
                        &p.groups_registry,
                        Some(&txn_name),
                        None,
                        &p.base_group_names,
                    )
                    .await
                    .map_err(|e| {
                        format!(
                            "group deletion persistence to the overlay was not confirmed: {e}; \
                             the running engine is unaffected"
                        )
                    })
                },
                |installed| installed,
            ))
        }))
    })
    .await;
    match out {
        Ok(installed) => {
            audit::AUDIT.record_by("group.delete", &resource, audit::OUTCOME_APPLIED, &actor);
            record_group_version(&installed, &actor, &format!("group.delete {resource}"));

            if let Some(gov) = installed.governance.as_ref() {
                let dropped = gov.reclaim_group_cells(&name);
                if dropped > 0 {
                    tracing::debug!(
                        group = %name,
                        cells = dropped,
                        "reclaimed the deleted group's in-memory budget cells"
                    );
                }
            }
            with_config_etag(
                StatusCode::NO_CONTENT.into_response(),
                installed.config_version,
            )
        }
        Err(e) => reject("group.delete", &resource, &actor, &e),
    }
}

fn overlay_names_sentence(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [one] => one.clone(),
        [a, b] => format!("{a} or {b}"),
        [head @ .., last] => format!("{}, or {last}", head.join(", ")),
    }
}

pub(crate) async fn reset_overlay_section(
    State(handle): State<Arc<AppHandle>>,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    Path(section): Path<String>,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
) -> Response {
    use busbar_kernel::config::overlay::OverlaySection;
    let actor = principal.actor_id().to_string();
    let rate_card_origin = format!("overlay reset by {actor}");

    let served = |s: &OverlaySection| match s {
        OverlaySection::NamedMap(m) => super::named_map::plane_gate(&handle, *m).is_none(),
        _ => true,
    };
    let Some(section) = OverlaySection::parse(&section).filter(served) else {
        let names: Vec<String> = OverlaySection::all()
            .iter()
            .filter(|s| served(s))
            .map(|s| format!("`{}`", s.as_str()))
            .collect();
        return err_json_cond(
            &AdminError::Validation(format!(
                "unknown overlay section `{section}`: expected {}",
                overlay_names_sentence(&names)
            )),
            Cond::UnknownSection,
        );
    };
    let resource = format!("overlay:{}", section.as_str());
    let expected = ok_or_respond!(if_match_version(&headers));

    let out = config_transaction(&handle, move |txn| {
        let current = txn.app();
        if let Some(e) = stale_if_match(expected, current.config_version) {
            return Err(e);
        }
        let snapshot = current.clone();
        Ok(txn.store_write_async(async move {




            let name = section.as_str();
            let overlay_empty = match snapshot.overlay_path.as_deref() {
                None => true,
                Some(p) => match busbar_kernel::config::overlay::read_state_async(p).await {
                    busbar_kernel::config::overlay::OverlayReadState::Absent => true,
                    busbar_kernel::config::overlay::OverlayReadState::Loaded(doc) => {
                        doc.section_is_empty(section)
                    }





                    busbar_kernel::config::overlay::OverlayReadState::Unreadable => {
                        return Err(AdminError::Validation(busbar_kernel::diagnostics::coded(
                            &busbar_kernel::diagnostics::CONFIG_OVERLAY_CORRUPT_REFUSE_WRITE,
                            format_args!(
                                "the Store config overlay is unreadable/corrupt; refusing to reset section `{name}` \
                                 (a probe over corrupt state cannot tell if it holds live overrides): repair or restore it first"
                            ),
                        )));
                    }
                    busbar_kernel::config::overlay::OverlayReadState::VersionTooNew(v) => {
                        return Err(AdminError::Validation(busbar_kernel::diagnostics::coded(
                            &busbar_kernel::diagnostics::CONFIG_OVERLAY_VERSION_TOO_NEW_RMW,
                            format_args!(
                                "the Store config overlay version {v} was written by a newer busbar; refusing to reset \
                                 section `{name}` rather than ignore overrides this process cannot understand"
                            ),
                        )));
                    }
                },
            };
            if overlay_empty {
                return Ok(Outcome::Value((snapshot.config_version, None)));
            }



            let (Some(config_path), Some(_)) = (
                snapshot.config_path.clone(),
                snapshot.providers_path.clone(),
            ) else {
                return Err(AdminError::Validation(
                    "this busbar was started without config files (ephemeral mode); a per-section \
                     reset has no disk truth to revert to"
                        .into(),
                )
                .declared(Cond::NoDiskBase));
            };
            let loaded_base = crate::v1::service::read_disk_generation(
                &snapshot,
                &config_path,
                crate::v1::service::overlay_anchor(&snapshot),
                "config.clear_section",
            )
            .await
            .map_err(disk_refusal)?;













            if let OverlaySection::NamedMap(nm) = section {
                let dangling: Vec<String> = loaded_base
                    .overlay_doc
                    .as_ref()
                    .and_then(|doc| doc.named_maps.get(nm.key()))
                    .map(|entries| {
                        entries
                            .keys()
                            .filter(|name| !nm.contains(&loaded_base.deploy, name))
                            .filter_map(|name| {
                                let referents = nm.referents(&loaded_base.deploy, name);
                                (!referents.is_empty())
                                    .then(|| format!("`{name}` (still referenced by {})", referents.join(", ")))
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if !dangling.is_empty() {
                    return Err(AdminError::Conflict(format!(
                        "cannot reset the `{}` overlay section: base config.yaml would be left \
                         naming {} that the reset removes — {}. Remove the reference(s) from \
                         config.yaml first, or delete the definitions individually.",
                        nm.key(),
                        nm.singular(),
                        dangling.join("; ")
                    )));
                }
            }
            let built = Box::pin(async {
                let mut loaded = loaded_base;




                let cleared_doc = loaded.overlay_doc.take().map(|mut doc| {
                    doc.clear_section(section);
                    doc
                });


                if let Some(doc) = cleared_doc.as_ref() {
                    loaded.resource_ownership.validate_named_maps(doc)?;
                    busbar_kernel::config::overlay::apply_root_to_deploy(&mut loaded.deploy, doc)?;
                }
                let mut cfg = busbar_kernel::config::resolve(&loaded.deploy, &loaded.defs)
                    .map_err(|errs| format!("config errors:\n  - {}", errs.join("\n  - ")))?;
                let base_hook_names = loaded.resource_ownership.hook_names().clone();
                let base_group_names = loaded.resource_ownership.group_names().clone();


                if let Some(doc) = cleared_doc {
                    busbar_kernel::config::overlay::merge_into(&mut cfg, doc);
                }
                Box::pin(busbar_kernel::build_app_from_config(
                    cfg,
                    loaded.deploy.plugins.clone(),

                    loaded.overlay_path,
                    base_hook_names,
                    base_group_names,
                    (Some(config_path), Some(loaded.providers_path)),
                    Some(&snapshot),
                    &snapshot.root_rules,
                )).await.map(|(mut app, rotate, limits)| {
                    busbar_kernel::config::readback::ConfiguredView::capture_documents(
                        &mut app, &loaded.deploy, &loaded.defs,
                    );
                    (app, rotate, limits)
                })
            }).await
            .map_err(|text| AdminError::Validation(text).declared(Cond::InvalidConfig))?;
            let (built, gov_rotate, limits) = built;
            let installed = Arc::new(built);









            let persist_overlay = snapshot.overlay_path.clone();
            let version = installed.config_version;


            Ok(Outcome::commit_rates_async_then(
                installed.clone(),
                async move {
                    busbar_kernel::config::overlay::clear_section_async(persist_overlay.as_deref(), section).await.map_err(
                        |e| {
                            format!(
                                "overlay section reset persistence was not confirmed: {e}; \
                                 the running engine is unaffected"
                            )
                        },
                    )
                },
                limits,
                rate_card_origin,
                async move {
                    if let Some(rotate) = gov_rotate {
                        rotate.await;
                    }
                    Ok(Outcome::Value((version, Some(installed))))
                },
            ))
        }))
    })
    .await;
    match out {
        Ok((version, None)) => {
            audit::AUDIT.record_by("overlay.reset", &resource, audit::OUTCOME_APPLIED, &actor);
            with_config_etag(
                ok_json(
                    StatusCode::OK,
                    &json!({
                        "reset": section.as_str(),
                        "config_version": version,
                        "changed": false
                    }),
                ),
                version,
            )
        }
        Ok((version, Some(installed))) => {
            audit::AUDIT.record_by("overlay.reset", &resource, audit::OUTCOME_APPLIED, &actor);
            record_group_version(
                &installed,
                &actor,
                &format!("overlay.reset {} (revert to config.yaml)", section.as_str()),
            );
            with_config_etag(
                ok_json(
                    StatusCode::OK,
                    &json!({
                        "reset": section.as_str(),
                        "config_version": version,
                        "changed": true
                    }),
                ),
                version,
            )
        }
        Err(e) => {
            audit::AUDIT.record_by("overlay.reset", &resource, audit::OUTCOME_REJECTED, &actor);

            match &e {
                AdminError::Conflict(m) if m.contains("would be left naming") => {
                    err_json_cond(&e, Cond::StillReferenced)
                }
                _ => err_json(&e),
            }
        }
    }
}

fn merge_group_patch(
    mut base: busbar_kernel::config::GroupCfg,
    parent: Option<String>,
    enabled: Option<bool>,
    limits: Option<Vec<busbar_kernel::config::LimitCfg>>,
    child_default: Option<busbar_kernel::config::groups::ChildDefault>,
) -> busbar_kernel::config::GroupCfg {
    if let Some(p) = parent {
        base.parent = Some(p);
    }
    if let Some(en) = enabled {
        base.enabled = en;
    }
    if let Some(l) = limits {
        base.limits = l;
    }
    if let Some(cd) = child_default {
        base.child_default = Some(cd);
    }
    base
}

async fn persist_group(installed: &busbar_kernel::state::App, name: &str) -> Result<(), String> {
    busbar_kernel::config::overlay::persist_groups_async(
        installed.overlay_path.as_deref(),
        &installed.groups_registry,
        None,
        Some(name),
        &installed.base_group_names,
    )
    .await
    .map_err(|e| {
        format!(
            "group persistence to the overlay was not confirmed: {e}; \
             the running engine is unaffected"
        )
    })
}

fn record_group_version(installed: &Arc<busbar_kernel::state::App>, actor: &str, summary: &str) {
    installed.record_version(actor, summary);
}

/// `GET /audit`: the presenting principal is the subject of a refused cursor's audit row.
pub(crate) async fn get_audit_for(
    principal: Option<axum::Extension<busbar_kernel::auth::AuthPrincipal>>,
    headers: axum::http::HeaderMap,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let principal = principal.map_or_else(String::new, |p| p.0.actor_id().to_string());
    audit_feed(&principal, headers, q).await
}

#[cfg(test)]
pub(crate) async fn get_audit(
    headers: axum::http::HeaderMap,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    audit_feed("", headers, q).await
}

async fn audit_feed(
    principal: &str,
    headers: axum::http::HeaderMap,
    q: std::collections::HashMap<String, String>,
) -> Response {
    // A cursor too long for a URL (more than 2 KB: a fleet of many chains) comes in this header.
    let header = match headers.get(cursor::CURSOR_HEADER).map(|v| v.to_str()) {
        None => None,
        Some(Ok(value)) => Some(value.to_owned()),
        Some(Err(_)) => {
            return err_json_cond(
                &AdminError::Validation("invalid pagination cursor".into()),
                Cond::MalformedCursor,
            )
        }
    };
    get_audit_as(
        principal,
        q,
        header.as_deref(),
        &busbar_kernel::audit::auditlog::AUDIT_LOG,
    )
    .await
}

#[cfg(test)]
pub(super) async fn get_audit_on(
    q: std::collections::HashMap<String, String>,
    log: &busbar_kernel::audit::auditlog::PlaneAuditLog,
) -> Response {
    get_audit_on_with(q, None, log).await
}

#[cfg(test)]
pub(super) async fn get_audit_on_with(
    q: std::collections::HashMap<String, String>,
    header_cursor: Option<&str>,
    log: &busbar_kernel::audit::auditlog::PlaneAuditLog,
) -> Response {
    get_audit_as("", q, header_cursor, log).await
}

async fn get_audit_as(
    principal: &str,
    q: std::collections::HashMap<String, String>,
    header_cursor: Option<&str>,
    log: &busbar_kernel::audit::auditlog::PlaneAuditLog,
) -> Response {
    use busbar_kernel::audit::auditlog::{flush_pending, AuditQuery, AuditReadError};
    use busbar_kernel::audit_ring::AuditPosition;
    let filter = cursor::filter_digest(
        &q,
        &[
            "action", "resource", "order", "severity", "kind", "instance", "chain",
        ],
    );
    // The reader scope a feed cursor is tagged for: this read and its filters.
    let scope = format!("audit.{filter}");
    // Every cursor this read hands out is a tagged `k2`; where the evidence a position carries
    // does not fit one, none is minted and the read is refused with its published answer.
    let mint = |at: &AuditPosition| {
        at.mint(&scope)
            .map(|key| cursor::encode_key("audit", &filter, &key))
            .ok_or(())
    };
    let restart_at = |at: &AuditPosition| match mint(at) {
        Ok(restart) => cursor::expired(restart),
        Err(()) => cursor::capacity(),
    };
    let w = ok_or_respond!(boxed cursor::window_with(
        &q,
        header_cursor,
        "audit",
        &filter,
        crate::v1::contract::LIST_LIMIT_DEFAULT
    ));
    let invalid = |what: &str| {
        err_json_cond(
            &AdminError::Validation(format!("invalid `{what}`")),
            Cond::InvalidQueryValue,
        )
    };
    if q.contains_key("kinds") {
        return invalid("kinds: no such parameter; filter with `action=` and `kind=`");
    }
    let severity = match q.get("severity").map(String::as_str) {
        None => None,
        Some(s) if busbar_kernel::audit_ring::SEVERITIES.contains(&s) => Some(s),
        Some(_) => return invalid("severity: expected info|warning|error"),
    };
    let descending = match q.get("order").map(String::as_str) {
        None | Some("desc") => true,
        Some("asc") => false,
        Some(_) => return invalid("order: expected asc|desc"),
    };
    let chain = match q.get("chain").map(String::as_str) {
        Some("") => return invalid("chain: expected a node id or `admin`"),
        chain => chain,
    };
    let wait = match q.get("wait") {
        None => 0,
        Some(v) => match v.parse::<u64>() {
            Ok(n) if n <= 30 => n,
            _ => return invalid("wait: expected 0..30 seconds"),
        },
    };
    // One cursor format: a `k1` cursor (from before every `/audit` cursor was a tagged `k2`) is
    // never read. An ascending walk restarts from the published restart answer; a descending one
    // restarts without `cursor`.
    if w.legacy {
        if descending {
            return err_json_cond(
                &AdminError::Validation(
                    "this `cursor` is from before revision 24; restart the walk without `cursor`"
                        .into(),
                ),
                Cond::MalformedCursor,
            );
        }
        // A restart is a cursor too: none is minted where it would not verify on every node that
        // serves (Designer 2A 15:10 row 4).
        match log.cursor_key_shared().await {
            Ok(()) => {}
            Err(AuditReadError::Unshared) => return cursor::unshared(),
            Err(_) => {
                return err_json(&AdminError::Unavailable(
                    "the audit Store is unavailable".into(),
                ))
            }
        }
        return restart_at(&AuditPosition::walk_start());
    }
    let after = match &w.after {
        None => None,
        Some(key) => match AuditPosition::parse_in(key, &scope) {
            Some(at) => Some(at),
            None => {
                AuditPosition::note_refused(key, &scope, principal);
                return err_json_cond(
                    &AdminError::Validation("invalid pagination cursor".into()),
                    Cond::MalformedCursor,
                );
            }
        },
    };
    let actions: Vec<&str> = q
        .get("action")
        .map(|csv| {
            csv.split(',')
                .map(str::trim)
                .filter(|a| !a.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let read = AuditQuery {
        after,
        descending,
        limit: w.limit,
        actions: &actions,
        resource: q.get("resource").map(String::as_str),
        severity,
        kind: q.get("kind").map(String::as_str),
        instance: q.get("instance").map(String::as_str),
        chain,
    };
    // READ YOUR EVIDENCE (PERF-1-AUDIT C.2): the rows the node accepted before this read reach the
    // log first, by the drain an admin write's publication runs, so a unit whose record can be
    // read has every row it left (its rows precede its record). Bounded: a busy or absent Store
    // serves what is written, as before.
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), flush_pending()).await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(wait);
    let page = loop {
        // Armed before the read, so an append between the read and the await still wakes it.
        let notified = log.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        match log.list_after_store(&read).await {
            Err(AuditReadError::Unavailable) => {
                return err_json(&AdminError::Unavailable(
                    "the audit Store is unavailable".into(),
                ))
            }
            Err(AuditReadError::Expired(restart)) => return restart_at(&restart),
            Err(AuditReadError::Unshared) => return cursor::unshared(),
            Ok(page) if !page.items.is_empty() || descending || wait == 0 => break page,
            Ok(page) => {
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    break page;
                }
                // Re-read at least once a second: a row another node appended pulses no `Notify` here.
                let slice = left.min(std::time::Duration::from_secs(1));
                let _ = tokio::time::timeout(slice, notified).await;
            }
        }
    };
    // A list ends with a null cursor. A feed always carries one: past the last row served, or, when
    // nothing matched, past everything scanned, so the next read never repeats a row.
    let minted = if descending {
        page.truncated
            .then_some(page.last_position.as_ref())
            .flatten()
            .map(&mint)
            .transpose()
    } else {
        let past = page
            .last_position
            .clone()
            .or_else(|| page.scanned_to.clone())
            .or_else(|| read.after.clone())
            .unwrap_or_else(AuditPosition::walk_start);
        mint(&past).map(Some)
    };
    let next_cursor = match minted {
        Ok(next_cursor) => next_cursor,
        Err(()) => return cursor::capacity(),
    };
    let mut body = json!(page);
    body["next_cursor"] = json!(next_cursor);
    ok_json(StatusCode::OK, &body)
}

pub(crate) async fn list_config_versions(
    State(handle): State<Arc<AppHandle>>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let w = ok_or_respond!(boxed cursor::window(
        &q,
        "config_versions",
        "",
        crate::v1::contract::VERSIONS_LIMIT_DEFAULT
    ));
    let versions = handle.load().versions().list_metadata();
    let page = cursor::keyset(
        versions,
        &w,
        "config_versions",
        "",
        |v| cursor::numeric_key(v.version),
        true,
    );
    ok_json(
        StatusCode::OK,
        &json!({ "items": page.items, "next_cursor": page.next_cursor }),
    )
}

pub(crate) async fn get_config_version(
    State(handle): State<Arc<AppHandle>>,
    Path(v): Path<String>,
) -> Response {
    let Ok(v) = v.parse::<u64>() else {
        return err_json_cond(
            &AdminError::Validation(format!(
                "config version must be a non-negative integer; got `{v}`"
            )),
            Cond::NonNumericPath,
        );
    };
    match handle.load().versions().get(v) {
        Some(cv) => {
            let registry = match decode_hook_registry(cv.hook_registry) {
                Ok(r) => r,
                Err(e) => return err_json(&e),
            };
            let hooks: std::collections::BTreeMap<&String, _> = registry
                .iter()
                .map(|(name, cfg)| {
                    (
                        name,
                        crate::v1::service::project_hook_view(name, cfg, &cv.global_hooks),
                    )
                })
                .collect();
            ok_json(
                StatusCode::OK,
                &json!({
                    "version": cv.version,
                    "ts": cv.ts,
                    "principal": cv.principal,
                    "summary": cv.summary,
                    "hooks": hooks,
                    "global_hooks": cv.global_hooks,
                }),
            )
        }
        None => err_json(&AdminError::not_found(format!(
            "config version {v} (pruned or never recorded)"
        ))),
    }
}

fn decode_hook_registry(
    snapshot: serde_json::Value,
) -> Result<std::collections::HashMap<String, busbar_kernel::config::HookCfg>, AdminError> {
    serde_json::from_value(snapshot).map_err(|_| AdminError::Internal)
}

pub(crate) async fn config_diff(
    State(handle): State<Arc<AppHandle>>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let (Some(from), Some(to)) = (
        q.get("from").and_then(|s| s.parse::<u64>().ok()),
        q.get("to").and_then(|s| s.parse::<u64>().ok()),
    ) else {
        return err_json_cond(
            &AdminError::Validation(
                "`from` and `to` query params (version numbers) are required".into(),
            ),
            Cond::MissingRequiredQuery,
        );
    };
    let app = handle.load();

    let a = match app.versions().get(from) {
        Some(v) => v,
        None => {
            return err_json(&AdminError::not_found(format!(
                "config version {from} (pruned or never recorded)"
            )))
        }
    };
    let b = match app.versions().get(to) {
        Some(v) => v,
        None => {
            return err_json(&AdminError::not_found(format!(
                "config version {to} (pruned or never recorded)"
            )))
        }
    };
    let empty = serde_json::Map::new();
    let (ra, rb) = (
        a.hook_registry.as_object().unwrap_or(&empty),
        b.hook_registry.as_object().unwrap_or(&empty),
    );
    let mut added: Vec<&String> = rb.keys().filter(|k| !ra.contains_key(*k)).collect();
    let mut removed: Vec<&String> = ra.keys().filter(|k| !rb.contains_key(*k)).collect();

    let mut changed: Vec<&String> = ra
        .iter()
        .filter(|(k, va)| rb.get(*k).is_some_and(|vb| *va != vb))
        .map(|(k, _)| k)
        .collect();
    added.sort();
    removed.sort();
    changed.sort();
    let mut body = json!({
        "from": from,
        "to": to,
        "hooks": { "added": added, "removed": removed, "changed": changed },
    });
    if a.global_hooks != b.global_hooks {
        body["global_hooks"] = json!({ "from": a.global_hooks, "to": b.global_hooks });
    }
    ok_json(StatusCode::OK, &body)
}

/// The `PUT /api/v1/admin/admin-auth` body: the replacement admin auth chain.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct PutAuthBody {
    /// The ordered admin auth module chain. An empty chain is refused.
    admin_auth: Vec<String>,
}

/// The `POST /api/v1/admin/auth/cache/flush` body. An absent body (or an absent `module`) flushes
/// every partition. Deliberately NOT `deny_unknown_fields`: the endpoint has always ignored extra
/// members, and tightening that would reject a call that works today.
#[derive(serde::Deserialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct FlushCacheReq {
    /// The auth module whose cache partition to flush. Omitted = flush all.
    #[serde(default)]
    module: Option<String>,
}

/// The `POST /api/v1/admin/config/rollback` request body. Optimistic concurrency rides `If-Match`.
#[derive(serde::Deserialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct RollbackReq {
    /// The retained version to restore.
    version: u64,
}

pub(crate) async fn rollback_config(
    State(handle): State<Arc<AppHandle>>,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
    body: axum::body::Bytes,
) -> Response {
    let actor = principal.actor_id().to_string();
    let expected = ok_or_respond!(if_match_version(&headers));
    let req: RollbackReq = ok_or_respond!(boxed json_body(&body, "rollback"));
    let resource = format!("config:v{}", req.version);
    let want = req.version;
    let rate_card_origin = format!("config/rollback by {actor}");
    let out = config_transaction(&handle, move |txn| {
        let current = txn.app();
        if let Some(e) = stale_if_match(expected, current.config_version) {
            return Err(e);
        }
        let Some(target) = current.versions().get(want) else {
            return Err(AdminError::not_found(format!(
                "config version {want} (pruned or never recorded)"
            )));
        };

        let snapshot = current.clone();
        let registry = decode_hook_registry(target.hook_registry)?;
        Ok(txn.store_write_async(async move {
            let (next, gov_rotate, limits) = Box::pin(build_with_registry(
                &snapshot,
                registry,
                target.global_hooks,
                "config.rollback",
            ))
            .await
            .map_err(disk_refusal)?;
            let installed = Arc::new(next);

            let p = installed.clone();
            Ok(Outcome::commit_rates_async_then(
                installed.clone(),
                async move {
                    busbar_kernel::config::overlay::persist_async(
                        p.overlay_path.as_deref(),
                        &p.hook_registry,
                        &p.global_hooks,
                        None,
                        None,
                        &p.base_hook_names,
                    )
                    .await
                    .map_err(|e| {
                        format!(
                            "config rollback persistence to the overlay was not confirmed: {e}; \
                             the running engine is unaffected"
                        )
                    })
                },
                limits,
                rate_card_origin,
                async move {
                    if let Some(rotate) = gov_rotate {
                        rotate.await;
                    }
                    Ok(Outcome::Value(installed))
                },
            ))
        }))
    })
    .await;
    match out {
        Ok(installed) => {
            audit::AUDIT.record_by("config.rollback", &resource, audit::OUTCOME_APPLIED, &actor);
            installed.record_version(&actor, &format!("config.rollback to v{}", req.version));
            with_config_etag(
                ok_json(
                    StatusCode::OK,
                    &json!({
                        "restored_version": req.version,
                        // The post-rollback version under the SAME name every other mutation uses.
                        "config_version": installed.config_version,
                    }),
                ),
                installed.config_version,
            )
        }
        Err(e) => reject("config.rollback", &resource, &actor, &e),
    }
}

pub(crate) async fn put_auth(
    State(handle): State<Arc<AppHandle>>,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    execution: Option<axum::Extension<Arc<busbar_kernel::auth::native_admin::ExecutionAdmission>>>,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
    body: axum::body::Bytes,
) -> Response {
    let expected = ok_or_respond!(if_match_version(&headers));
    let req: PutAuthBody = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(e) => {
            return err_json(&AdminError::Validation(format!(
                "invalid body: {}",
                describe_body_error(&e)
            )))
        }
    };
    let chain = req.admin_auth.clone();
    // THE LOCK-OUT GUARD, judged before the transaction (a native caller's own verifiers are
    // asked, which a configuration transaction does not wait on): the candidate is the selected
    // configuration with the new chain, and the transaction below commits only on that same
    // version, so the guard's verdict is about the configuration it changes.
    // An empty chain identifies no one (1.6.0 has no open admin posture), so it never survives: the
    // caller would be locked out with everyone else.
    let judged = handle.load();
    let survives = !req.admin_auth.is_empty() && {
        let mut candidate = busbar_kernel::state::App::clone(&judged);
        candidate.admin_chain.clone_from(&req.admin_auth);
        busbar_kernel::auth::dry_run_admin_scope_for(
            &candidate,
            &headers,
            execution.as_ref().map(|e| e.0.as_ref()),
        )
        .await
        .contains(crate::v1::contract::Scope::Full)
    };
    let judged = judged.config_version;
    let origin = format!("auth.admin_chain_put by {}", principal.actor_id());
    let out = config_transaction(&handle, move |txn| {
        let current = txn.app();
        if let Some(e) = stale_if_match(expected, current.config_version) {
            return Err(e);
        }
        if let Some(e) = stale_if_match(Some(judged), current.config_version) {
            return Err(e);
        }
        // The admin-API 1.6 single-schema design §8.1: an empty chain is the removed open admin posture. It is
        // the lock-out guard's terminal 409 whatever else the deployment allows, and changes
        // nothing.
        if req.admin_auth.is_empty() {
            return Err(AdminError::Conflict(busbar_kernel::diagnostics::coded(
                &busbar_kernel::diagnostics::ADMIN_AUTH_CHAIN_EMPTY,
                "an empty admin_auth chain identifies no one: 1.6.0 has no open admin posture, so \
                 it would lock every caller out of the admin API. Name at least one admin \
                 provider; nothing was changed",
            )));
        }
        if current.overlay_path.is_none() {
            return Err(AdminError::Validation(
                busbar_kernel::config::overlay::NO_WRITABLE_OVERLAY_MSG.to_string(),
            ));
        }
        let in_process = busbar_kernel::preflight::root_rows().in_process_auth;
        // A defined `identity-providers.<name>` an admitted `kind: auth` plugin answers: the
        // operator row (by its key or canonical name: a provider under another name backed by the
        // operator module is the operator credential) or a native auth image. The candidate built
        // below opens it exactly as a boot does, and refuses it if it cannot.
        let defined = |name: &str| {
            current.identity_providers.get(name).is_some_and(|def| {
                let module = def.module.trim();
                !module.is_empty()
                    && (busbar_kernel::config::names_operator(module)
                        || busbar_kernel::preflight::native_auth_answers(module))
            })
        };
        for name in &req.admin_auth {
            let known = name == busbar_kernel::config::KEYS_MODULE
                || current.admin_modules.operator.is(name)
                || current.admin_modules.modules.contains_key(name)
                || in_process.is_some_and(|answers| answers(name))
                || defined(name);
            if !known {
                return Err(AdminError::Validation(format!(
                    "admin_auth names '{name}', which no admitted `kind: auth` plugin answers to"
                ))
                .declared(Cond::UnknownModule));
            }
        }
        if !survives {
            return Err(AdminError::Conflict(
                "the new admin_auth chain would not grant THIS caller full scope — refusing to lock \
                 you out. Authenticate with a credential the new chain accepts (at full scope) and \
                 retry, or change the chain in config.yaml and restart"
                    .into(),
            )
            .declared(Cond::LockoutSelf));
        }

        // A fresh configuration generation, never a clone of the serving App (its native admin
        // chains are the serving generation's). The chain is stored in the overlay's root section
        // before it is published: every later read of the configuration (a group write, a mint
        // that provisions its group, a reload, a restart) builds this chain, never the file's
        // (audit P2-C4: a live-only chain was silently restored by the next rebuild).
        let snapshot = current.clone();
        let admin_auth = req.admin_auth;
        Ok(Outcome::asynchronous(async move {
            let stored = admin_auth.clone();
            let (next, rotate, limits) = Box::pin(crate::v1::service::build_with_admin_auth(
                &snapshot, admin_auth,
            ))
            .await?;
            let installed = Arc::new(next);
            let store = installed.clone();
            Ok(Outcome::commit_rates_async_then(
                installed.clone(),
                async move {
                    busbar_kernel::config::overlay::persist_admin_auth_async(
                        store.overlay_path.as_deref(),
                        &stored,
                    )
                    .await
                },
                limits,
                origin,
                async move {
                    if let Some(rotate) = rotate {
                        rotate.await;
                    }
                    Ok(Outcome::Value(installed))
                },
            ))
        }))
    })
    .await;
    let installed = match out {
        Ok(installed) => installed,
        Err(e) => {
            audit::AUDIT.record_by(
                "auth.admin_chain_put",
                "auth:admin_auth",
                audit::OUTCOME_REJECTED,
                principal.actor_id(),
            );
            return err_json(&e);
        }
    };
    audit::AUDIT.record_by(
        "auth.admin_chain_put",
        "auth:admin_auth",
        audit::OUTCOME_APPLIED,
        principal.actor_id(),
    );
    installed.record_version(principal.actor_id(), "auth.admin_chain_put");

    with_config_etag(
        ok_json(
            StatusCode::OK,
            &json!({
                "configured": !chain.is_empty(),
                "modules": chain,
                "applied": true,
                "config_version": installed.config_version,
                "note": "stored in the config overlay: kept across every config change, reload and restart; DELETE /api/v1/admin/overlay/root returns to config.yaml's auth.admin_auth"
            }),
        ),
        installed.config_version,
    )
}

pub(crate) async fn flush_credential_cache(
    State(handle): State<Arc<AppHandle>>,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    body: axum::body::Bytes,
) -> Response {
    let app = handle.load();
    let module: Option<String> =
        if body.is_empty() {
            None
        } else {
            match serde_json::from_slice::<FlushCacheReq>(&body) {
                Ok(v) => v.module,
                Err(_) => return err_json(&AdminError::Validation(
                    "body must be JSON with an optional string `module` (the auth module whose \
                     partition to flush)"
                        .into(),
                )),
            }
        };
    credential_flush_response(
        app.flush_verified_credentials(module.as_deref()),
        module.as_deref(),
        principal.actor_id(),
    )
}

fn credential_flush_response(
    result: Result<u64, String>,
    module: Option<&str>,
    actor: &str,
) -> Response {
    let flushed = match result {
        Ok(count) => count,
        Err(_) => {
            tracing::warn!("credential cache flush incomplete: an auth module failed to refresh; other modules may already have refreshed");
            return reject(
                "auth.cache_flush",
                module.unwrap_or("*"),
                actor,
                &AdminError::Internal,
            );
        }
    };
    audit::AUDIT.record_by(
        "auth.cache_flush",
        module.unwrap_or("*"),
        audit::OUTCOME_APPLIED,
        actor,
    );
    ok_json(StatusCode::OK, &json!({ "flushed": flushed }))
}

/// What a disk rebuild yields: the next App, its credential rotation and its limits.
type Rebuilt = (
    busbar_kernel::state::App,
    Option<busbar_kernel::GovCredentialRotation>,
    busbar_kernel::InstalledLimits,
);

/// Where a disk rebuild stopped: reading the configuration files (the host's own judgment of
/// them), or building the App from a document that read clean (where an instance a plugin opens
/// can refuse in its own words).
pub(crate) enum RebuildFailure {
    Read(AdminError),
    Build(String),
}

#[cold]
#[inline(never)]
pub(crate) async fn rebuild_app_from_disk(
    current: &Arc<busbar_kernel::state::App>,
    operation: &'static str,
) -> Result<Rebuilt, AdminError> {
    Box::pin(rebuild_app_from_disk_staged(current, operation))
        .await
        .map_err(|failure| match failure {
            RebuildFailure::Read(error) => error,
            RebuildFailure::Build(text) => AdminError::Validation(text),
        })
}

/// [`rebuild_app_from_disk`], telling a configuration that does not read from one whose build
/// was refused.
#[cold]
#[inline(never)]
pub(crate) async fn rebuild_app_from_disk_staged(
    current: &Arc<busbar_kernel::state::App>,
    operation: &'static str,
) -> Result<Rebuilt, RebuildFailure> {
    let (Some(config_path), Some(_)) =
        (current.config_path.clone(), current.providers_path.clone())
    else {
        return Err(RebuildFailure::Read(
            AdminError::Validation(
                "this busbar was started without config files (ephemeral mode); reload has no \
                    disk truth to read"
                    .into(),
            )
            .declared(Cond::NoDiskBase),
        ));
    };

    // The Store this read reopens: the serving generation's, else the one governance opened. A
    // locked config.yaml reopens none, so a missing Store refuses only an unlocked one.
    let overlay = match current.overlay_path.clone() {
        Some(store) => Ok(store),
        None => current
            .governance
            .as_ref()
            .map(|gov| gov.core_store_handle())
            .transpose()
            .map_err(|error| error.to_string())
            .and_then(|calls| {
                calls.ok_or_else(|| {
                    "running config has no opened Store for config persistence".to_string()
                })
            })
            .and_then(busbar_kernel::config::overlay::OverlayStore::from_core),
    };
    let mut loaded =
        crate::v1::service::read_disk_generation(current, &config_path, overlay, operation)
            .await
            .map_err(RebuildFailure::Read)?;

    let mut cfg = loaded
        .disk_candidate()
        .map_err(|text| RebuildFailure::Read(AdminError::Validation(text)))?;

    let base_hook_names = loaded.resource_ownership.hook_names().clone();
    let base_group_names = loaded.resource_ownership.group_names().clone();
    if let Some(doc) = loaded.overlay_doc {
        busbar_kernel::config::overlay::merge_into(&mut cfg, doc);
    }

    Box::pin(busbar_kernel::build_app_from_config(
        cfg,
        loaded.deploy.plugins.clone(),
        loaded.overlay_path,
        base_hook_names,
        base_group_names,
        (Some(config_path), Some(loaded.providers_path)),
        Some(current.as_ref()),
        &current.root_rules,
    ))
    .await
    .map_err(RebuildFailure::Build)
    .map(|(mut app, rotate, limits)| {
        busbar_kernel::config::readback::ConfiguredView::capture_documents(
            &mut app,
            &loaded.deploy,
            &loaded.defs,
        );
        (app, rotate, limits)
    })
}

/// The configuration files of a write's base that do not read: the declared `invalid_config`
/// (nothing changed). A refusal that names its own condition keeps it.
fn disk_refusal(error: AdminError) -> AdminError {
    match error {
        AdminError::Validation(_) => error.declared(Cond::InvalidConfig),
        other => other,
    }
}

/// A configuration reload's refusal. Files that do not read, and a build they do not pass, are the
/// declared `invalid_config` (nothing changed); a refusal that names its own condition (the
/// ephemeral mode's `no_disk_base`) keeps it.
fn reload_refusal(failure: RebuildFailure) -> AdminError {
    match failure {
        RebuildFailure::Read(error @ AdminError::Validation(_)) => {
            error.declared(Cond::InvalidConfig)
        }
        RebuildFailure::Read(error) => error,
        RebuildFailure::Build(text) => AdminError::Validation(text).declared(Cond::InvalidConfig),
    }
}

pub(crate) async fn reload_config(
    State(handle): State<Arc<AppHandle>>,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
) -> Response {
    let actor = principal.actor_id().to_string();
    let rate_card_origin = format!("config/reload by {actor}");

    let out = busbar_kernel::config::transaction::config_reload_transaction(&handle, |txn| {
        let snapshot = txn.app().clone();
        Ok(txn.store_write_async(async move {
            let (next, gov_rotate, limits) =
                Box::pin(rebuild_app_from_disk_staged(&snapshot, "config.reload"))
                    .await
                    .map_err(reload_refusal)?;

            let installed = Arc::new(next);

            Ok(Outcome::commit_rates_async_then(
                installed.clone(),
                async { Ok(()) },
                limits,
                rate_card_origin,
                async move {
                    if let Some(rotate) = gov_rotate {
                        rotate.await;
                    }
                    Ok(Outcome::Value(installed))
                },
            ))
        }))
    })
    .await;
    match out {
        Ok(installed) => {
            audit::AUDIT.record_by(
                "config.reload",
                "config:disk",
                audit::OUTCOME_APPLIED,
                &actor,
            );
            installed.record_version(&actor, "config.reload (from disk)");
            let mut body = json!({ "reloaded": true, "config_version": installed.config_version });

            let pending = super::config_document::configuration_and_restart(&installed).1;
            if !pending.is_empty() {
                body["reload_to_apply"] = json!(pending);
                body["note"] = json!("configuration installed; reload_to_apply entries require a process restart before they take effect");
            }
            with_config_etag(ok_json(StatusCode::OK, &body), installed.config_version)
        }
        Err(e) => reject("config.reload", "config:disk", &actor, &e),
    }
}

/// The `POST /api/v1/admin/restart` body. Absent is the same as `{}`.
#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub struct RestartReq {
    /// Proceed even though no supervisor was detected. Exiting only restarts busbar if something
    /// restarts it; without this an undetected supervisor is refused rather than risking the
    /// gateway staying down.
    #[serde(default)]
    confirm: bool,
}

pub(crate) async fn restart(
    State(handle): State<Arc<AppHandle>>,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    body: axum::body::Bytes,
) -> Response {
    let actor = principal.actor_id().to_string();
    let expected = ok_or_respond!(boxed RestartIfMatch::read(&headers));
    let operation_key = super::generation::operation_key(&headers);
    let req: RestartReq = if body.is_empty() {
        RestartReq::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => {
                audit::AUDIT.record_by("admin.restart", "process", audit::OUTCOME_REJECTED, &actor);
                return err_json_cond(
                    &AdminError::Validation(format!("invalid body: {}", describe_body_error(&e))),
                    Cond::MalformedBody,
                );
            }
        }
    };

    let out = busbar_kernel::config::transaction::config_reload_transaction(&handle, |txn| {
        if let Some(error) = expected.as_ref().and_then(|guard| guard.stale(txn.app())) {
            return Err(error);
        }
        let supervised = crate::restart::supervisor_detected();
        if !supervised && !req.confirm {
            return Ok(Outcome::Value(Err(Cond::NoSupervisor)));
        }
        if !crate::restart::can_restart() {
            return Ok(Outcome::Value(Err(Cond::NotRestartable)));
        }
        // This admission closure executes on the asking task while the config lock is held.
        // Keep the task-local UnitDrain identity: moving this into store_write loses it.
        audit::AUDIT.record_by("admin.restart", "process", audit::OUTCOME_APPLIED, &actor);
        crate::restart::begin_drain();
        Ok(Outcome::Value(Ok(())))
    })
    .await;
    match out {
        Ok(Ok(())) => {}
        Ok(Err(condition)) => {
            audit::AUDIT.record_by("admin.restart", "process", audit::OUTCOME_REJECTED, &actor);
            let message = match condition {
                Cond::NoSupervisor => "no process supervisor was detected, so exiting would leave busbar down; re-send                  with `confirm: true` if a supervisor will restart it",
                _ => "this process cannot restart itself",
            };
            return err_json_cond(&AdminError::Conflict(message.into()), condition);
        }
        Err(error) => return reject("admin.restart", "process", &actor, &error),
    }

    let mut view = json!({
        "restarting": true,
        "note": "draining now; in-flight requests finish first. The process exits when the \
                 drain completes and the supervisor restarts it.",
        "incarnation_before": super::generation::live_incarnation(),
    });
    if let Some(key) = operation_key {
        view["operation_key"] = json!(key);
    }
    ok_json(StatusCode::ACCEPTED, &view)
}

/// The `POST /api/v1/admin/config/apply` body: a full proposed config (validate's exact shape).
/// Optimistic concurrency rides `If-Match`.
///
/// `config` is carried raw and read by the SAME pre-pass boot runs
/// (`busbar_kernel::config::deploy_from_deserializer`), under the grammar the body's OWN
/// `plugins:` block admits (SECRET-SHORTHAND-BOOT §3.12), after the authority pre-check: the plane
/// sections (each linked plane's declared section key) are lifted before the frozen
/// `deny_unknown_fields` `DeployCfg` parses the remainder. Apply accepts the same config shape as
/// boot, including plane sections, and passes them to each plane's refresh without restarting.
#[derive(serde::Deserialize)]
pub(crate) struct ApplyConfigReq {
    /// The deploy config (operator-owned `config.yaml` shape), pre-lift.
    config: serde_json::Value,
    /// The provider definitions (`providers.yaml` shape). Optional — empty validates/fails loudly
    /// on dangling references.
    #[serde(
        default,
        deserialize_with = "busbar_kernel::config::providers::catalog_canonical"
    )]
    providers: std::collections::HashMap<String, busbar_kernel::config::ProviderDef>,
}

/// The boot pre-pass an admin verb reads its body with (`deploy_from_deserializer`): the verb names
/// it, and the body is typed by it once the body's own grammar exists.
pub(crate) type BodyParser = fn(
    serde_json::Value,
    &busbar_kernel::config::Grammar,
) -> Result<busbar_kernel::config::DeployCfg, serde_json::Error>;

/// An admin body's deployment typed under `grammar` (its own phase 1) by the verb's boot pre-pass.
/// A refused word carries the grammar's report, trimmed for an admin response.
pub(crate) fn typed_body(
    config: serde_json::Value,
    grammar: &busbar_kernel::config::Grammar,
    parse: BodyParser,
) -> Result<busbar_kernel::config::DeployCfg, AdminError> {
    parse(config, grammar).map_err(|e| {
        AdminError::Validation(grammar.with_report(format!(
            "malformed config body: {}",
            describe_body_error(&e)
        )))
    })
}

/// An apply's body read under its own phase 1 (SECRET-SHORTHAND-BOOT §3.12), inside the
/// transaction: the authority pre-check over the body's security fields (with the Store's pins),
/// before any fetch or scan; then phase 1 over the body's `plugins:` block (its fetch outside the
/// scan gate, its scan inside); then the typed parse under that grammar; then the operator file
/// policy. `Ok(Err(_))` is the operator-file-policy refusal.
async fn read_apply_body(
    snapshot: &busbar_kernel::state::App,
    config: serde_json::Value,
    parse: BodyParser,
    overlay: Option<&busbar_kernel::config::overlay::OverlayDoc>,
) -> Result<Result<busbar_kernel::config::DeployCfg, AdminError>, AdminError> {
    let candidate = busbar_kernel::config::security_policy::Candidate::of_json(
        &config,
        &crate::v1::service::running_grammar(snapshot),
        overlay,
    )
    .map_err(AdminError::Validation)?;
    busbar_kernel::config::security_policy::precheck(snapshot, &candidate)?;
    let grammar = crate::v1::service::read_grammar(
        snapshot.root_rules.clone(),
        candidate.plugins,
        candidate.blocked_metadata_hosts,
        busbar_kernel::config::grammar::Fetch::Reload,
        "config.apply",
    )
    .await?;
    let mut deploy = typed_body(config, grammar.grammar(), parse)?;
    grammar
        .attach(&mut deploy)
        .map_err(AdminError::Validation)?;
    if let Some(refusal) =
        config_body_refusal(&deploy, &snapshot.operator_file_defs, "config.apply")
    {
        return Ok(Err(refusal));
    }
    Ok(Ok(deploy))
}

/// What one apply transaction ends with: the published generation, or the operator-file-policy
/// refusal of its body (answered with its own condition, nothing built).
enum Applied {
    Installed(Arc<busbar_kernel::state::App>),
    FilePolicy(AdminError),
}

pub(crate) async fn apply_config(
    State(handle): State<Arc<AppHandle>>,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
    body: axum::body::Bytes,
) -> Response {
    let actor = principal.actor_id().to_string();
    let rate_card_origin = format!("config/apply by {actor}");
    let expected = ok_or_respond!(if_match_version(&headers));
    // A body refused before the transaction is a refused apply like any other: audited.
    let req: ApplyConfigReq = match json_body(&body, "config") {
        Ok(req) => req,
        Err(refused) => {
            audit::AUDIT.record_by(
                "config.apply",
                "config:body",
                audit::OUTCOME_REJECTED,
                &actor,
            );
            return *refused;
        }
    };

    if let Some(refusal) = unloaded_plane_refusal(&handle, &req.config) {
        return reject(
            "config.apply",
            "config:body",
            &actor,
            &AdminError::Validation(refusal),
        );
    }

    let ApplyConfigReq { config, providers } = req;
    let parse: BodyParser = busbar_kernel::config::deploy_from_deserializer;
    let out = config_transaction(&handle, move |txn| {
        let current = txn.app();
        if let Some(e) = stale_if_match(expected, current.config_version) {
            return Err(e);
        }

        if current.overlay_path.is_none() {
            return Err(AdminError::Validation(
                busbar_kernel::config::overlay::NO_WRITABLE_OVERLAY_MSG.to_string(),
            ));
        }

        let snapshot = current.clone();
        Ok(txn.store_write_async(async move {
            let overlay_doc = match snapshot.overlay_path.as_deref() {
                Some(store) => store
                    .read_required_async()
                    .await
                    .map_err(AdminError::Validation)?,
                None => None,
            };
            let mut deploy =
                match read_apply_body(&snapshot, config, parse, overlay_doc.as_ref()).await? {
                    Ok(deploy) => deploy,
                    Err(refusal) => return Ok(Outcome::Value(Applied::FilePolicy(refusal))),
                };
            let resource_ownership = busbar_kernel::config::ResourceOwnership::capture(&deploy);
            if let Some(doc) = overlay_doc.as_ref() {
                resource_ownership
                    .validate_named_maps(doc)
                    .map_err(AdminError::Validation)?;
                busbar_kernel::config::overlay::apply_root_to_deploy(&mut deploy, doc)
                    .map_err(AdminError::Validation)?;

                busbar_kernel::config::overlay::apply_plugin_versions_to_deploy(&mut deploy, doc);
            }
            let next = Box::pin(async {
                let mut cfg = busbar_kernel::config::resolve(&deploy, &providers)
                    .map_err(|errs| format!("config errors:\n  - {}", errs.join("\n  - ")))?;
                // The body is held to the running generation's disk reference (§3.6.1).
                cfg.operator_file_defs = Some(Arc::clone(&snapshot.operator_file_defs));
                let base_hook_names = resource_ownership.hook_names().clone();
                let base_group_names = resource_ownership.group_names().clone();
                if let Some(doc) = overlay_doc {
                    busbar_kernel::config::overlay::merge_into(&mut cfg, doc);
                }
                Box::pin(busbar_kernel::build_app_from_config(
                    cfg,
                    deploy.plugins.clone(),
                    snapshot.overlay_path.clone(),
                    base_hook_names,
                    base_group_names,
                    (
                        snapshot.config_path.clone(),
                        snapshot.providers_path.clone(),
                    ),
                    Some(&snapshot),
                    &snapshot.root_rules,
                ))
                .await
                .map(|(mut app, rotate, limits)| {
                    busbar_kernel::config::readback::ConfiguredView::capture_documents(
                        &mut app, &deploy, &providers,
                    );
                    (app, rotate, limits)
                })
            })
            .await
            .map_err(AdminError::Validation)?;
            let (next, gov_rotate, limits) = next;
            let installed = Arc::new(next);

            Ok(Outcome::commit_rates_async_then(
                installed.clone(),
                async { Ok(()) },
                limits,
                rate_card_origin,
                async move {
                    if let Some(rotate) = gov_rotate {
                        rotate.await;
                    }
                    Ok(Outcome::Value(Applied::Installed(installed)))
                },
            ))
        }))
    })
    .await;
    match out {
        Ok(Applied::Installed(installed)) => {
            audit::AUDIT.record_by(
                "config.apply",
                "config:body",
                audit::OUTCOME_APPLIED,
                &actor,
            );
            installed.record_version(&actor, "config.apply (request body)");
            let mut body = json!({
                "applied": true,
                "config_version": installed.config_version,
                "note": "live until the next reload/restart returns to disk truth; persist \
                         by updating config.yaml",
            });

            let pending = super::config_document::configuration_and_restart(&installed).1;
            if !pending.is_empty() {
                body["reload_to_apply"] = json!(pending);
                body["note"] = json!("configuration installed; reload_to_apply entries require a process restart before they take effect. Persist by updating config.yaml before restarting; reload/restart returns to disk truth");
            }
            with_config_etag(ok_json(StatusCode::OK, &body), installed.config_version)
        }
        Ok(Applied::FilePolicy(refusal)) => {
            audit::AUDIT.record_by(
                "config.apply",
                "config:body",
                audit::OUTCOME_REJECTED,
                &actor,
            );
            err_json_cond(&refusal, Cond::OperatorFilePolicy)
        }
        // A document the transaction could not read, resolve or build is the declared
        // `invalid_config`: nothing changed.
        Err(e @ AdminError::Validation(_)) => reject(
            "config.apply",
            "config:body",
            &actor,
            &e.declared(Cond::InvalidConfig),
        ),
        Err(e) => reject("config.apply", "config:body", &actor, &e),
    }
}

fn unloaded_plane_refusal(handle: &AppHandle, config: &serde_json::Value) -> Option<String> {
    let keys: Vec<&str> = config
        .as_object()
        .into_iter()
        .flat_map(|o| o.keys().map(String::as_str))
        .collect();
    let app = handle.load();
    busbar_kernel::appbuild::RootRules::unloaded_plane_refusal(&*app.root_rules, &keys)
}

fn merge_root_settings(
    mut base: busbar_kernel::config::overlay::RootSettings,
    req: busbar_kernel::config::overlay::RootSettings,
) -> busbar_kernel::config::overlay::RootSettings {
    let busbar_kernel::config::overlay::RootSettings {
        listen,
        tls,
        admin_listen,
        admin_tls,
        admin_require_mtls,
        store,
        security,
        limits,
        advanced,
        health,
        routing,
        // Read from a stored overlay only: a wire request naming either is refused before it is
        // parsed (`put_config_settings`), so a request never carries one to merge.
        rate_card: _,
        per_request_fee: _,
        // Written only by `PUT /admin-auth`; a settings request naming it is refused before it is
        // parsed, so the stored chain in `base` is kept.
        admin_auth: _,
    } = req;

    if listen.is_some() {
        base.listen = listen;
    }
    if tls.is_some() {
        base.tls = tls;
    }
    if admin_listen.is_some() {
        base.admin_listen = admin_listen;
    }
    if admin_tls.is_some() {
        base.admin_tls = admin_tls;
    }
    if admin_require_mtls.is_some() {
        base.admin_require_mtls = admin_require_mtls;
    }
    if store.is_some() {
        base.store = store;
    }

    macro_rules! merge_section {
        ($($field:ident),+ $(,)?) => {$(
            base.$field = match ($field, base.$field) {
                (Some(new), Some(old)) => Some(new.merge(old)),
                (Some(new), None) => Some(new),
                (None, old) => old,
            };
        )+};
    }
    merge_section!(security, limits, advanced, health, routing);
    base
}

fn reload_to_apply_fields(req: &busbar_kernel::config::overlay::RootSettings) -> Vec<String> {
    let busbar_kernel::config::overlay::RootSettings {
        listen,
        tls,
        admin_listen,
        admin_tls,
        admin_require_mtls,
        store,

        security: _,
        health: _,
        routing: _,
        rate_card: _,
        per_request_fee: _,
        admin_auth: _,

        limits,
        advanced,
    } = req;
    let mut out = Vec::new();
    let mut push = |set: bool, name: &str| {
        if set {
            out.push(name.to_string());
        }
    };
    push(listen.is_some(), "listen");
    push(tls.is_some(), "tls");
    push(admin_listen.is_some(), "admin_listen");
    push(admin_tls.is_some(), "admin_tls");
    push(admin_require_mtls.is_some(), "admin_require_mtls");
    push(store.is_some(), "store");

    if let Some(limits) = limits.as_ref() {
        // A limit the running listener and router re-read on a PUT; every other limit a patch sets
        // (the upstream timeout, the connector's idle-connection reuse, the inbound concurrency
        // gate) is fixed when the listener and connector are built and applies at restart. A limit
        // added to the patch later is reported restart-to-apply until it is named live here. The
        // reported names are the patch's own serialized keys.
        const LIVE_LIMITS: &[&str] = &[
            "request_body_max_bytes",
            "max_keys_per_principal",
            "max_auto_provisioned_groups",
            "hard_down_cooldown_secs",
            "upstream_error_body_max_bytes",
            "tls_handshake_timeout_secs",
            "request_body_read_timeout_secs",
            "max_honored_retry_after_secs",
        ];
        if let Ok(serde_json::Value::Object(set)) = serde_json::to_value(limits) {
            for key in set
                .keys()
                .filter(|key| !LIVE_LIMITS.contains(&key.as_str()))
            {
                push(true, &format!("limits.{key}"));
            }
        }
    }

    if let Some(advanced) = advanced.as_ref() {
        let busbar_kernel::config::patch::AdvancedPatch {
            response_headers,

            rate_sweep_interval: _,
            usage_flush_interval_ms: _,
            wait_for_commit: _,
        } = advanced;
        push(response_headers.is_some(), "advanced.response_headers");
    }
    out
}

async fn current_root_settings(
    overlay_path: Option<&busbar_kernel::config::overlay::OverlayStore>,
    endpoint: &str,
) -> (
    busbar_kernel::config::overlay::RootSettings,
    Option<String>,
    &'static str,
) {
    let Some(p) = overlay_path else {
        return (
            busbar_kernel::config::overlay::RootSettings::default(),
            None,
            "disabled",
        );
    };
    let (revision, state) = busbar_kernel::config::overlay::read_state_with_revision_async(p).await;
    let (root, status) = match state {
        busbar_kernel::config::overlay::OverlayReadState::Absent => (
            busbar_kernel::config::overlay::RootSettings::default(),
            "absent",
        ),
        busbar_kernel::config::overlay::OverlayReadState::Loaded(doc) => {
            (doc.root.unwrap_or_default(), "loaded")
        }
        busbar_kernel::config::overlay::OverlayReadState::Unreadable => {
            busbar_kernel::diagnostics::diag_warn!(
                busbar_kernel::diagnostics::CONFIG_SETTINGS_OVERLAY_UNREADABLE,
                endpoint,
                path = %p.display(),
                "{endpoint} read the config overlay while it was unreadable/corrupt; reporting NO \
                 root overrides, which may not reflect what is actually stored in the Store"
            );
            (
                busbar_kernel::config::overlay::RootSettings::default(),
                "unreadable",
            )
        }
        busbar_kernel::config::overlay::OverlayReadState::VersionTooNew(v) => {
            busbar_kernel::diagnostics::diag_warn!(
                busbar_kernel::diagnostics::CONFIG_SETTINGS_OVERLAY_VERSION_TOO_NEW,
                endpoint,
                path = %p.display(),
                overlay_version = v,
                "{endpoint} read the config overlay while it was from a NEWER busbar; reporting NO \
                 root overrides, which may not reflect what is actually stored in the Store"
            );
            (
                busbar_kernel::config::overlay::RootSettings::default(),
                "newer_version",
            )
        }
    };
    (root, revision, status)
}

/// The shorthand the running generation admits, which the secret rule reads `{word: value}`
/// references against.
fn settings_sugars(app: &busbar_kernel::state::App) -> busbar_contract::secret_ref::Sugars {
    app.grammar
        .get()
        .map(|grammar| grammar.sugars.clone())
        .unwrap_or_default()
}

pub(crate) async fn get_config_settings(State(handle): State<Arc<AppHandle>>) -> Response {
    let dispatch = tracing::dispatcher::get_default(|d| d.clone());
    let read = config_transaction(&handle, move |txn| {
        let current = txn.app().clone();
        Ok::<_, AdminError>(txn.store_write_async(async move {
            let root = async {
                current_root_settings(current.overlay_path.as_deref(), "GET /config/settings").await
            }
            .with_subscriber(dispatch)
            .await;
            Ok(Outcome::Value((current, root)))
        }))
    })
    .await;
    let (current, (root, desired_revision, desired_status)) = match read {
        Ok(read) => read,
        Err(error) => return err_json(&error),
    };

    let settings = crate::v1::service::redact_settings_bags(
        serde_json::to_value(root.authoring(&busbar_kernel::seal::acquire()))
            .unwrap_or_else(|_| json!({})),
        &settings_sugars(&current),
    );
    with_config_etag(
        ok_json(
            StatusCode::OK,
            &json!({
                "applied": false,
                "config_version": current.config_version,
                // already projected every secret position inside `settings` to {set, secret_ref}.
                "settings": settings,
                "settings_source": "desired_root_overlay",
                "desired_revision": desired_revision,
                "desired_status": desired_status,
                "configuration": super::config_document::configuration(&current),
            }),
        ),
        current.config_version,
    )
}

pub(crate) async fn put_config_settings(
    State(handle): State<Arc<AppHandle>>,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    original: Option<axum::Extension<super::generation::OriginalConfigPrecondition>>,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
    body: axum::body::Bytes,
) -> Response {
    if super::instance_settings::is_request(&body) {
        return super::instance_settings::put(handle, principal, original, headers, body).await;
    }
    if super::config_document::is_document_request(&body) {
        return super::config_document::put(handle, principal, headers, body).await;
    }
    let actor = principal.actor_id().to_string();
    let rate_card_origin = format!("config/settings by {actor}");
    let expected = ok_or_respond!(if_match_version(&headers));
    let raw: serde_json::Value = ok_or_respond!(boxed json_body(&body, "config settings"));
    // ROOT-TERM-CUT: the rate card and the request fee are the owning plane's own. A stored
    // overlay may still hold the 1.5.x root keys (read, and applied to that plane), but none is
    // written again.
    if let Some(key) = ["rate_card", "per_request_fee"]
        .into_iter()
        .find(|key| raw.get(key).is_some())
    {
        return err_json(&AdminError::Validation(match fallback_plane() {
            Some(plane) => format!(
                "`{key}` is no root setting: the rate card and the request fee are the {name} \
                 plane's own (`{root}.rate_card`, `{root}.fees.per_request`); edit them through \
                 the configuration document (`document_patch` on `/{root}/rate_card` or \
                 `/{root}/fees`)",
                name = plane.key,
                root = plane.config_section,
            ),
            None => format!(
                "`{key}` is no root setting: the rate card and the request fee are a plane's \
                 own; edit them through the configuration document (`document_patch` on that \
                 plane's block)"
            ),
        }));
    }
    // The admin chain has one writer, `PUT /admin-auth`: its module check and its lock-out guard
    // judge every chain the overlay stores.
    if raw.get("admin_auth").is_some() {
        return err_json(&AdminError::Validation(
            "`admin_auth` is set through PUT /api/v1/admin/admin-auth (its lock-out guard judges \
             the new chain), not through /config/settings"
                .into(),
        ));
    }
    let req: busbar_kernel::config::overlay::RootSettings =
        match busbar_kernel::config::overlay::RootSettings::deserialize_under(
            raw,
            &settings_sugars(&handle.load()),
        ) {
            Ok(r) => r,
            Err(e) => {
                return err_json(&AdminError::Validation(format!(
                    "malformed config settings body: {}",
                    describe_body_error(&e)
                )))
            }
        };
    let reload_to_apply = reload_to_apply_fields(&req);
    let want = req.clone();
    let pending = reload_to_apply.clone();
    let out = config_transaction(&handle, move |txn| {
        let current = txn.app();
        if let Some(e) = stale_if_match(expected, current.config_version) {
            return Err(e);
        }

        if current.overlay_path.is_none() {
            return Err(AdminError::Validation(
                busbar_kernel::config::overlay::NO_WRITABLE_OVERLAY_MSG.to_string(),
            ));
        }
        if let Some(store) = current.overlay_path.as_deref() {
            busbar_kernel::config::overlay::admit_restart_scoped(store, &pending).map_err(
                |msg| super::config_document::restart_unreachable("config.settings", &pending, msg),
            )?;
        }

        let snapshot = current.clone();
        Ok(txn.store_write_async(async move {
            let (Some(config_path), Some(_)) = (
                snapshot.config_path.clone(),
                snapshot.providers_path.clone(),
            ) else {
                return Err(AdminError::Validation(
                    "this busbar was started without config files (ephemeral mode); \
                     /config/settings has no disk base to merge onto"
                        .into(),
                )
                .declared(Cond::NoDiskBase));
            };

            let current_doc = match snapshot.overlay_path.as_deref() {
                Some(store) => store
                    .read_required_async()
                    .await
                    .map_err(AdminError::Validation)?,
                None => None,
            };
            let merged = merge_root_settings(
                current_doc.and_then(|doc| doc.root).unwrap_or_default(),
                want,
            );
            let merged_for_build = merged.clone();

            let mut loaded = crate::v1::service::read_disk_generation(
                &snapshot,
                &config_path,
                crate::v1::service::overlay_anchor(&snapshot),
                "config.settings",
            )
            .await
            .map_err(disk_refusal)?;
            let next = Box::pin(async {
                if let Some(doc) = loaded.overlay_doc.as_ref() {
                    loaded.resource_ownership.validate_named_maps(doc)?;
                }
                merged_for_build.apply_to_deploy(&mut loaded.deploy);

                if let Some(doc) = loaded.overlay_doc.as_ref() {
                    busbar_kernel::config::overlay::apply_pre_resolve_sections(
                        &mut loaded.deploy,
                        doc,
                    )?;
                }
                let mut cfg = busbar_kernel::config::resolve(&loaded.deploy, &loaded.defs)
                    .map_err(|errs| format!("config errors:\n  - {}", errs.join("\n  - ")))?;
                let base_hook_names = loaded.resource_ownership.hook_names().clone();
                let base_group_names = loaded.resource_ownership.group_names().clone();
                if let Some(doc) = loaded.overlay_doc {
                    busbar_kernel::config::overlay::merge_into(&mut cfg, doc);
                }
                Box::pin(busbar_kernel::build_app_from_config(
                    cfg,
                    loaded.deploy.plugins.clone(),
                    loaded.overlay_path,
                    base_hook_names,
                    base_group_names,
                    (Some(config_path), Some(loaded.providers_path)),
                    Some(&snapshot),
                    &snapshot.root_rules,
                ))
                .await
                .map(|(mut app, rotate, limits)| {
                    busbar_kernel::config::readback::ConfiguredView::capture_documents(
                        &mut app,
                        &loaded.deploy,
                        &loaded.defs,
                    );
                    (app, rotate, limits)
                })
            })
            .await
            .map_err(|text| AdminError::Validation(text).declared(Cond::InvalidConfig))?;
            let (mut next, gov_rotate, limits) = next;
            if let Some(store) = snapshot.overlay_path.as_deref() {
                let mut own = busbar_kernel::plugin_routes::paths_awaiting_restart(
                    &next.plugin_routes,
                    &snapshot.plugin_routes,
                    &next.boot_route_paths,
                );
                own.extend(busbar_kernel::state::planes_awaiting_restart_added(
                    &next, &snapshot,
                ));
                busbar_kernel::config::overlay::admit_restart_scoped(store, &own).map_err(
                    |msg| super::config_document::restart_unreachable("config.settings", &own, msg),
                )?;
            }
            next.include_typed_restart_names(&pending);
            next.config_pending_restart.sort();
            next.config_pending_restart.dedup();
            let installed = Arc::new(next);

            let persist_overlay = snapshot.overlay_path.clone();
            let to_persist = merged.clone();

            Ok(Outcome::commit_rates_async_then(
                installed.clone(),
                async move {
                    busbar_kernel::config::overlay::persist_root_async(
                        persist_overlay.as_deref(),
                        &to_persist,
                    )
                    .await
                    .map_err(|e| {
                        format!(
                            "config settings persistence to the overlay was not confirmed: {e}; \
                             the running engine is unaffected"
                        )
                    })
                },
                limits,
                rate_card_origin,
                async move {
                    if let Some(rotate) = gov_rotate {
                        rotate.await;
                    }
                    Ok(Outcome::Value((installed, merged)))
                },
            ))
        }))
    })
    .await;
    match out {
        Ok((installed, merged)) => {
            audit::AUDIT.record_by(
                "config.settings",
                "config:settings",
                audit::OUTCOME_APPLIED,
                &actor,
            );
            record_group_version(&installed, &actor, "config.settings (root section applied)");

            let (configuration, reload_to_apply) =
                super::config_document::configuration_and_restart(&installed);
            let note = if reload_to_apply.is_empty() {
                format!("stored and installed as configuration; plane_refresh observes only synchronous ordinary door callbacks, not listener, {member}, credential, fallback, transport, or asynchronous plugin activation", member = fallback_words().member)
            } else {
                format!("stored and installed as configuration; reload_to_apply paths {} require a process restart. plane_refresh observes only synchronous ordinary door callbacks, not listener, {}, credential, fallback, transport, or asynchronous plugin activation", reload_to_apply.join(", "), fallback_words().member)
            };

            let settings = crate::v1::service::redact_settings_bags(
                serde_json::to_value(merged.authoring(&busbar_kernel::seal::acquire()))
                    .unwrap_or_else(|_| json!({})),
                &settings_sugars(&installed),
            );
            with_config_etag(
                ok_json(
                    StatusCode::OK,
                    &json!({
                        "applied": true,
                        "config_version": installed.config_version,
                        // above has already projected every secret position inside `settings` to {set, secret_ref}.
                        "settings": settings,
                        "configuration": configuration,
                        "reload_to_apply": reload_to_apply,
                        "note": note,
                    }),
                ),
                installed.config_version,
            )
        }
        Err(e) => reject("config.settings", "config:settings", &actor, &e),
    }
}

/// The `PATCH /api/v1/admin/hooks/{name}/settings` body. Optimistic concurrency rides `If-Match`.
#[derive(serde::Deserialize)]
#[cfg_attr(feature = "openapi-schema", derive(schemars::JsonSchema))]
pub(crate) struct PatchSettingsReq {
    #[serde(default, deserialize_with = "present_settings_mode")]
    #[cfg_attr(
        feature = "openapi-schema",
        schemars(with = "Option<serde_json::Map<String, serde_json::Value>>")
    )]
    settings: Option<busbar_contract::plugin_settings::Settings>,
    /// Explicit top-level edits preserve all unmentioned settings, including private values.
    #[serde(default, deserialize_with = "present_settings_mode")]
    edit: Option<super::settings_edit::SettingsEdit>,
}

fn present_settings_mode<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

impl PatchSettingsReq {
    fn apply(
        self,
        existing: busbar_contract::plugin_settings::Settings,
    ) -> Result<busbar_contract::plugin_settings::Settings, AdminError> {
        match (self.settings, self.edit) {
            (Some(settings), None) => {
                crate::v1::service::validate_hook_settings_size(&settings)?;
                Ok(settings)
            }
            (None, Some(edit)) => edit.apply(existing),
            _ => Err(AdminError::Validation(
                "select exactly one settings replacement or explicit edit".into(),
            )),
        }
    }
}

pub(crate) async fn patch_hook_settings(
    State(handle): State<Arc<AppHandle>>,
    axum::Extension(principal): axum::Extension<busbar_kernel::auth::AuthPrincipal>,
    Path(name): Path<String>,
    headers: busbar_kernel::inbound::http_projection::AdminHeaders,
    body: axum::body::Bytes,
) -> Response {
    let actor = principal.actor_id().to_string();
    let expected = ok_or_respond!(if_match_version(&headers));
    let req: PatchSettingsReq = ok_or_respond!(boxed json_body(&body, "settings"));

    let current = handle.load();
    let resource = format!("hook:{name}");
    if let Err(locked) = refuse_locked_hook_write(&current) {
        return reject("hook.settings", &resource, &actor, &locked);
    }
    let Some(existing) = current.hook_registry.get(&name) else {
        audit::AUDIT.record_by("hook.settings", &resource, audit::OUTCOME_REJECTED, &actor);
        return err_json(&AdminError::not_found(format!("hook `{name}`")));
    };
    if current.base_hook_names.contains(&name) {
        audit::AUDIT.record_by("hook.settings", &resource, audit::OUTCOME_REJECTED, &actor);
        return err_json_cond(
            &AdminError::Conflict(format!(
                "hook `{name}` is defined in the base config file; edit config.yaml"
            )),
            Cond::BaseDefined,
        );
    }
    if let Some(e) = stale_if_match(expected, current.config_version) {
        audit::AUDIT.record_by("hook.settings", &resource, audit::OUTCOME_REJECTED, &actor);
        return err_json(&e);
    }
    let mut updated = existing.clone();
    updated.settings = match req.apply(existing.settings.clone()) {
        Ok(settings) => settings,
        Err(error) => return reject("hook.settings", &resource, &actor, &error),
    };
    let expected_version = current.config_version;

    let txn_name = name.clone();
    let origin = format!("hook.settings by {actor}");
    let out = config_transaction(&handle, move |txn| {
        let current = txn.app();
        refuse_locked_hook_write(current)?;
        if current.config_version != expected_version {
            return Err(AdminError::Conflict(
                "config changed during the settings change; retry".to_string(),
            )
            .declared(Cond::SettingsPush));
        }

        let surface = build_with_hook(current, &txn_name, updated)?;
        Ok(hook_generation(
            current.clone(),
            surface,
            Some(txn_name.clone()),
            "hook.settings",
            origin,
            move |p| async move {
                busbar_kernel::config::overlay::persist_async(
                    p.overlay_path.as_deref(),
                    &p.hook_registry,
                    &p.global_hooks,
                    None,
                    Some(&txn_name),
                    &p.base_hook_names,
                )
                .await
                .map_err(|e| {
                    format!(
                        "hook settings persistence to the overlay was not confirmed: {e}; \
                         the running engine is unaffected"
                    )
                })
            },
            |installed| installed,
        ))
    })
    .await;
    match out {
        Ok(installed) => {
            audit::AUDIT.record_by("hook.settings", &resource, audit::OUTCOME_APPLIED, &actor);
            installed.record_version(&actor, &format!("hook.settings {resource}"));
            with_config_etag(
                respond(
                    StatusCode::OK,
                    AdminService::new(response_snapshot(installed.clone()).await)
                        .get_hook(&name)
                        .await,
                ),
                installed.config_version,
            )
        }
        Err(e) => {
            audit::AUDIT.record_by("hook.settings", &resource, audit::OUTCOME_REJECTED, &actor);
            err_json(&e)
        }
    }
}

/// The installed-archive schema read (DES-359 r3 L9): `app` is the pinned generation; the read holds
/// the shared scan gate for its whole run on a blocking worker, so a dropped waiter cannot release
/// the gate while the archive is still being read.
async fn installed_schema_read(
    app: Arc<busbar_kernel::state::App>,
    name: String,
    expected: Option<String>,
    actor: String,
) -> Result<serde_json::Value, AdminError> {
    let gate = crate::v1::service::scan_gate("plugins.schema").await?;
    match tokio::task::spawn_blocking(move || {
        let _gate = gate;
        AdminService::new(app).installed_plugin_schema(&name, expected.as_deref(), &actor)
    })
    .await
    {
        Ok(read) => read,
        Err(join_err) => {
            diag_error!(
                busbar_kernel::diagnostics::ADMIN_STORE_TASK_JOIN_FAILED,
                operation = "plugins.schema",
                error = %join_err,
                "admin plugin schema worker failed"
            );
            Err(AdminError::Internal)
        }
    }
}

pub(crate) async fn plugin_schema(
    State(handle): State<Arc<AppHandle>>,
    principal: Option<axum::Extension<busbar_kernel::auth::AuthPrincipal>>,
    Path(name): Path<String>,
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> Response {
    if let Some(source) = query.get("source") {
        // The selector naming a bundled image's statement: the provenance vocabulary's one word for it.
        if *source == busbar_contract::plugin_rows::Provenance::Bundled.configuration_source() {
            if query.contains_key("expected_archive_sha256") {
                return err_json_cond(
                    &AdminError::Validation(
                        "expected_archive_sha256 requires source=installed_archive".into(),
                    ),
                    Cond::InvalidQueryValue,
                );
            }
            // No admitted image is held in a startup statement cache: every image, however it
            // arrived, is read from the registry below. This explicit lookup finds nothing.
            return err_json(&AdminError::not_found(format!("linked plugin `{name}`")));
        }
        if source != "installed_archive" {
            return err_json_cond(
                &AdminError::Validation(
                    "unknown schema source; expected installed_archive or linked_statement".into(),
                ),
                Cond::InvalidQueryValue,
            );
        }
        let expected = query.get("expected_archive_sha256").cloned();
        if expected
            .as_deref()
            .is_some_and(|value| !valid_archive_sha256(value))
        {
            return err_json_cond(
                &AdminError::Validation(
                    "expected_archive_sha256 must be 64 lowercase hexadecimal characters".into(),
                ),
                Cond::InvalidQueryValue,
            );
        }
        let actor = principal.map_or_else(
            || "anonymous".to_string(),
            |axum::Extension(p)| p.actor_id().to_string(),
        );
        // DES-359 r3 L9: off the mutation fence, on a pinned generation, under the shared scan gate
        // (which install and remove also take) and off the reactor.
        let out = installed_schema_read(handle.load(), name, expected, actor).await;
        return respond(StatusCode::OK, out);
    }
    if query.contains_key("expected_archive_sha256") {
        return err_json_cond(
            &AdminError::Validation(
                "expected_archive_sha256 requires source=installed_archive".into(),
            ),
            Cond::InvalidQueryValue,
        );
    }
    let current = handle.load();

    if let Some(hook) = current.hook_registry.get(&name) {
        let loadable = current.plugin_registry.resolve(&hook.plugin);
        let trust = loadable
            .as_ref()
            .map(|p| verdict_trust(&p.trust))
            .unwrap_or("unverified");

        let kind = loadable.as_ref().map(|p| p.kind.clone());
        let restart_required_default = kind.as_deref().map(|k| kind_restart_default(&current, k));
        let mut selection = hook_schema_selection(
            &name,
            loadable.as_ref().and_then(|p| p.settings_schema.as_deref()),
            loadable
                .as_ref()
                .map_or(busbar_contract::plugin_rows::Provenance::Directory, |p| {
                    p.provenance
                }),
            trust,
            kind.as_deref(),
            restart_required_default,
        );
        if let Some(row) = loadable.as_ref() {
            selection["configuration"] = loaded_plugin_configuration(&current, row);
            selection["trust"] = json!(loaded_image_trust(&current, row));
        }
        return ok_json(StatusCode::OK, &selection);
    }
    let Some(loadable) = current.plugin_registry.resolve(&name) else {
        return err_json(&AdminError::not_found(format!("plugin `{name}`")));
    };
    let trust = loaded_image_trust(&current, &loadable);
    let (schema, schema_error) = manifest_schema(loadable.settings_schema.as_deref());
    ok_json(
        StatusCode::OK,
        &json!({
            "name": name,
            "configuration": loaded_plugin_configuration(&current, &loadable),
            "schema": schema,
            "schema_error": schema_error,
            "trust": trust,
            "source": loadable.provenance.schema_source(),
            "kind": loadable.kind,
            "restart_required_default": kind_restart_default(&current, &loadable.kind),
        }),
    )
}

fn loaded_plugin_configuration(
    app: &busbar_kernel::state::App,
    row: &busbar_contract::plugin_rows::Row,
) -> serde_json::Value {
    let declaration = app.plugin_admission.and_then(|admission| {
        admission.loaded_configuration(app.plugin_registry.as_ref(), &row.name)
    });
    serde_json::to_value(crate::v1::plugin_configuration::configuration(
        &row.kind,
        declaration.as_ref(),
        row.provenance.configuration_source(),
        app.plugin_admission.is_some(),
    ))
    .expect("configuration metadata serializes")
}

fn hook_schema_selection(
    name: &str,
    settings_schema: Option<&str>,
    provenance: busbar_contract::plugin_rows::Provenance,
    trust: &str,
    kind: Option<&str>,
    restart_required_default: Option<bool>,
) -> serde_json::Value {
    let (schema, schema_error) = manifest_schema(settings_schema);
    let source = provenance.schema_source();
    json!({ "name": name, "schema": schema, "schema_error": schema_error, "trust": crate::v1::contract::PluginTrustView::from_verification(false, if trust == "trusted" {"trusted"} else if trust == "rejected" {"rejected"} else {"unverified"}, &Default::default()), "source": source, "kind": kind, "restart_required_default": restart_required_default })
}

#[cfg(test)]
#[path = "tests/schema_fallback.rs"]
mod schema_fallback;

fn verdict_trust(v: &busbar_contract::plugin_rows::Trust) -> &'static str {
    match v {
        busbar_contract::plugin_rows::Trust::Trusted { .. } => "trusted",
        busbar_contract::plugin_rows::Trust::Allowed { .. } => "unverified",
    }
}

fn kind_restart_default(app: &busbar_kernel::state::App, kind: &str) -> bool {
    app.plugin_admission.is_none_or(|a| a.restart_default(kind))
}

pub(crate) async fn hook_schema(
    State(handle): State<Arc<AppHandle>>,
    Path(name): Path<String>,
) -> Response {
    let current = handle.load();
    let Some(hook) = current.hook_registry.get(&name) else {
        return err_json(&AdminError::not_found(format!("hook `{name}`")));
    };
    let row = current.plugin_registry.resolve(&hook.plugin);
    let (schema, _) = manifest_schema(row.as_ref().and_then(|row| row.settings_schema.as_deref()));
    ok_json(StatusCode::OK, &json!({ "name": name, "schema": schema }))
}

pub(crate) async fn hook_status(
    State(handle): State<Arc<AppHandle>>,
    Path(name): Path<String>,
) -> Response {
    let current = handle.load();
    let Some(hook) = current.hook_registry.get(&name) else {
        return err_json(&AdminError::not_found(format!("hook `{name}`")));
    };
    let body = hook_status_body(
        &name,
        hook,
        current.config_version,
        &busbar_kernel::export::hook_families(&current),
        busbar_kernel::store::now(),
    );
    ok_json(StatusCode::OK, &body)
}

/// The `GET /hooks/{name}/status` body, also served per row by `GET /hooks?include=status`.
fn hook_status_body(
    name: &str,
    hook: &busbar_kernel::config::HookCfg,
    desired_version: u64,
    families: &[busbar_contract::export_calls::Family],
    as_of: u64,
) -> serde_json::Value {
    let metrics = hook_status_metrics(families, name);
    json!({
            "name": name,
            "desired": {
                "settings_keys": crate::v1::service::settings_keys(&hook.settings),
                "settings_version": desired_version,
            },
            "reported": serde_json::Value::Null,
            "drift": serde_json::Value::Null,
            // Invariantly an array: no drift is KNOWN here, so the list is empty rather than absent.
            "drift_keys": [],
            // `metrics` is INVARIANTLY an array: what the hook reported through its declared METRIC
            // records (D_METRIC), as core's recorder holds them for this instance; `[]` when it
            // declared or reported none.
            "metrics": metrics,
            "as_of": as_of,
            "source": "live",
            "note": "the native hook echoes no running settings; metrics are core's record of what it reported",
    })
}

/// The `metrics` of `GET /hooks/{name}/status`: every sample the hooks scope serves for the instance `name`, as
/// `{name, type, value, labels}` (labels without core's `kind` and `instance`, which the path already states).
fn hook_status_metrics(
    families: &[busbar_contract::export_calls::Family],
    name: &str,
) -> Vec<serde_json::Value> {
    families
        .iter()
        .flat_map(|family| family.samples.iter().map(move |sample| (family, sample)))
        .filter(|(_, sample)| {
            sample
                .labels
                .iter()
                .any(|(key, value)| key == "instance" && value == name)
        })
        .map(|(family, sample)| {
            let labels: serde_json::Map<String, serde_json::Value> = sample
                .labels
                .iter()
                .filter(|(key, _)| key != "kind" && key != "instance")
                .map(|(key, value)| (key.clone(), json!(value)))
                .collect();
            let value = sample
                .value
                .parse::<f64>()
                .map_or_else(|_| json!(sample.value), |v| json!(v));
            json!({
                "name": sample.name,
                "type": busbar_contract::export_calls::type_word(family.kind),
                "value": value,
                "labels": labels,
            })
        })
        .collect()
}

#[cfg(test)]
mod hook_status_metrics_tests {
    use busbar_contract::export_calls::codes::SCRAPE_KIND_COUNTER;
    use busbar_contract::export_calls::{Family, Sample};

    /// HOOK-NATIVE-STATUS (#456): the status of a hook carries exactly its own reported samples.
    #[test]
    fn a_hooks_status_metrics_are_its_own_reported_samples() {
        let sample = |instance: &str, value: &str| Sample {
            name: "ranked_total".into(),
            labels: vec![
                ("kind".into(), "hook".into()),
                ("instance".into(), instance.into()),
                ("tier".into(), "gold".into()),
            ],
            value: value.into(),
        };
        let families = [Family {
            name: "ranked_total".into(),
            help: None,
            unit: None,
            kind: SCRAPE_KIND_COUNTER,
            samples: vec![sample("ranker", "2"), sample("other", "9")],
        }];
        assert_eq!(
            super::hook_status_metrics(&families, "ranker"),
            vec![serde_json::json!({
                "name": "ranked_total",
                "type": "counter",
                "value": 2.0,
                "labels": {"tier": "gold"},
            })]
        );
        assert!(super::hook_status_metrics(&families, "absent").is_empty());
    }
}

/// The gzip-compressed bytes of the document `GET /openapi.json` serves, installed once by the
/// composition that owns the document ([`install_openapi_document_gz`]).
static INSTALLED_OPENAPI_GZ: std::sync::OnceLock<&'static [u8]> = std::sync::OnceLock::new();

/// Installs `gz` (the gzip-compressed bytes of one OpenAPI document) as the document this process
/// serves. Set once: `true` when `gz` is now the served document (this call installed it, or the
/// same bytes were installed before), `false` when `gz` is empty or a different document is already
/// installed (that one stays).
pub(crate) fn install_openapi_document_gz(gz: &'static [u8]) -> bool {
    if gz.is_empty() {
        return false;
    }
    let installed = INSTALLED_OPENAPI_GZ.get_or_init(|| gz);
    std::ptr::eq(installed.as_ptr(), gz.as_ptr()) || *installed == gz
}

/// Whether a composition installed the served document.
pub(crate) fn openapi_installed() -> bool {
    INSTALLED_OPENAPI_GZ.get().is_some()
}

/// The document `GET /openapi.json` serves before any seated fragment is folded in: the installed
/// one, inflated byte for byte; with none installed, the kind-level document
/// ([`kind_level_openapi_json`]).
pub(crate) fn openapi_json() -> String {
    use std::io::Read;
    let Some(gz) = INSTALLED_OPENAPI_GZ.get() else {
        return kind_level_openapi_json();
    };
    let mut out = String::new();
    flate2::read::GzDecoder::new(*gz)
        .read_to_string(&mut out)
        .expect("the installed openapi.json.gz inflates (embedded by the build that installs it)");
    out
}

/// The document core-admin answers by itself, when no composition installed one: a valid OpenAPI
/// 3.1 document stating only core's own `info` block, with no operation and no schema of its own. A
/// seated fragment's paths and schemas are still folded into it ([`openapi_json_for`]). It needs no
/// generated golden: it names nothing a composition adds.
fn kind_level_openapi_json() -> String {
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Busbar Admin API",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "paths": {},
        "components": {"schemas": {}},
    })
    .to_string()
}

/// The OpenAPI extension on each operation a seated plane's D_ADMIN_OPENAPI fragment adds to the
/// served document: the plane instance that answers it.
const PLANE_EXTENSION: &str = "x-busbar-plane";

/// The served document: the embedded core document, then each seated plane's ROUTE_ADMIN fragment
/// (its paths under the admin mount, each operation marked [`PLANE_EXTENSION`], and its
/// `components.schemas`). A path or schema the core document already names stays core's. With no
/// fragment seated it is the core document byte for byte.
pub(crate) fn openapi_json_for(seats: &[busbar_kernel::plane_driver::port::PortSeat]) -> String {
    let core = openapi_json();
    let mut fragments = seats
        .iter()
        .filter_map(|seat| {
            seat.driver
                .routes()
                .admin_openapi
                .as_deref()
                .map(|fragment| (seat.instance.as_str(), fragment))
        })
        .peekable();
    if fragments.peek().is_none() {
        return core;
    }
    let Ok(mut doc) = serde_json::from_str::<serde_json::Value>(&core) else {
        return core;
    };
    for (plane, fragment) in fragments {
        merge_plane_fragment(&mut doc, plane, fragment);
    }
    serde_json::to_string(&doc).unwrap_or(core)
}

/// Folds one plane's D_ADMIN_OPENAPI fragment (paths relative to the admin mount, plus
/// `components`) into the served document.
fn merge_plane_fragment(doc: &mut serde_json::Value, plane: &str, fragment: &str) {
    let Ok(serde_json::Value::Object(blob)) = serde_json::from_str::<serde_json::Value>(fragment)
    else {
        return;
    };
    for (rel, mut item) in blob {
        if rel == "components" {
            if let (Some(serde_json::Value::Object(schemas)), Some(into)) = (
                item.get_mut("schemas").map(serde_json::Value::take),
                doc["components"]["schemas"].as_object_mut(),
            ) {
                for (name, schema) in schemas {
                    into.entry(name).or_insert(schema);
                }
            }
            continue;
        }
        if let Some(operations) = item.as_object_mut() {
            for operation in operations.values_mut() {
                if let Some(operation) = operation.as_object_mut() {
                    operation.insert(PLANE_EXTENSION.to_owned(), json!(plane));
                }
            }
        }
        if let Some(paths) = doc
            .get_mut("paths")
            .and_then(serde_json::Value::as_object_mut)
        {
            paths.entry(ap(&rel)).or_insert(item);
        }
    }
}

struct OpenapiCacheEntry {
    seats: Weak<[PortSeat]>,
    installed: bool,
    body: Bytes,
}

static OPENAPI_RESPONSE_CACHE: Mutex<Option<OpenapiCacheEntry>> = Mutex::new(None);

fn cached_openapi(cache: &Mutex<Option<OpenapiCacheEntry>>, seats: &Arc<[PortSeat]>) -> Bytes {
    let mut entry = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let installed = openapi_installed();
    if let Some(kept) = entry.as_ref() {
        if kept.installed == installed
            && kept
                .seats
                .upgrade()
                .is_some_and(|previous| Arc::ptr_eq(&previous, seats))
        {
            return kept.body.clone();
        }
    }

    // The driver's route declarations are immutable within this seat snapshot. Keep only one
    // response body and no strong reference to the seats. Installation can change only once:
    // a render racing that change is keyed on its earlier observation and will be rebuilt.
    let body = Bytes::from(openapi_json_for(seats));
    *entry = Some(OpenapiCacheEntry {
        seats: Arc::downgrade(seats),
        installed,
        body: body.clone(),
    });
    body
}

/// `GET /openapi.json`: the one generated document, unfiltered (ADMIN-API-1.6 r5, #304), with the
/// seated planes' admin routes ([`openapi_json_for`]). It is built off the async worker.
pub(crate) async fn openapi(State(handle): State<Arc<AppHandle>>) -> Response {
    let app = handle.load();
    render_openapi_with(move || cached_openapi(&OPENAPI_RESPONSE_CACHE, &app.port_seats)).await
}

/// The core document alone (no seat), built the way the handler builds its document.
#[cfg(test)]
pub(super) async fn render_openapi() -> Response {
    render_openapi_with(openapi_json).await
}

async fn render_openapi_with<B>(build: impl FnOnce() -> B + Send + 'static) -> Response
where
    B: Into<Bytes> + Send + 'static,
{
    match tokio::task::spawn_blocking(build).await {
        Ok(body) => committed_openapi_response(body),
        Err(join_err) => {
            diag_error!(
                busbar_kernel::diagnostics::ADMIN_STORE_TASK_JOIN_FAILED,
                operation = "openapi.json",
                error = %join_err,
                "admin blocking task failed"
            );
            err_json(&AdminError::Internal)
        }
    }
}

pub(super) fn committed_openapi_response(body: impl Into<Bytes>) -> Response {
    (
        StatusCode::OK,
        [(CONTENT_TYPE, busbar_contract::protocol::APPLICATION_JSON)],
        body.into(),
    )
        .into_response()
}

/// The `POST /api/v1/admin/config/validate` request body: a full proposed config — the `config.yaml`
/// deploy block + the `providers.yaml` definitions — mirroring the two files busbar loads at boot.
///
/// The config is carried raw, NOT as a plain-derived `DeployCfg`: the 1.6.0 pre-pass
/// (`busbar_kernel::config::deploy_from_deserializer`) has to run on the config first to lift the
/// 1.6.0-additive top-level keys (the planes' own sections, the core issuer's section, plus
/// `auth.policy`) out BEFORE the frozen `deny_unknown_fields` `DeployCfg` parses the remainder — deriving
/// `Deserialize` straight onto `DeployCfg` here would refuse any of those keys as unknown, even
/// though the exact same document loads clean from disk at boot (design ruling #52: admin API and the
/// config file are ONE schema). The config is read under the grammar the body's own `plugins:`
/// block admits (SECRET-SHORTHAND-BOOT §3.12), inside the validate unit; the catalog holds no
/// secret reference position and reads the same under every grammar.
#[derive(serde::Deserialize)]
pub(crate) struct ValidateConfigReq {
    /// The deploy config (operator-owned `config.yaml` shape), pre-lift.
    config: serde_json::Value,
    /// The provider definitions (`providers.yaml` shape), keyed by provider name. Optional: a config
    /// that references no providers.yaml entries validates against an empty def set (and reports the
    /// dangling references as errors).
    #[serde(
        default,
        deserialize_with = "busbar_kernel::config::providers::catalog_canonical"
    )]
    providers: std::collections::HashMap<String, busbar_kernel::config::ProviderDef>,
}

pub(crate) async fn validate_config(
    State(handle): State<Arc<AppHandle>>,
    body: axum::body::Bytes,
) -> Response {
    let req: ValidateConfigReq = ok_or_respond!(boxed json_body(&body, "config"));

    if let Some(refusal) = unloaded_plane_refusal(&handle, &req.config) {
        return err_json(&AdminError::Validation(refusal));
    }

    let parse: BodyParser = busbar_kernel::config::deploy_from_deserializer;
    match service(&handle)
        .validate_config(req.config, req.providers, parse)
        .await
    {
        Ok(Ok(view)) => ok_json(StatusCode::OK, &view),
        // A dry run never says yes to what apply refuses: the same pre-check, status and text.
        Ok(Err(refusal)) => err_json_cond(&refusal, Cond::OperatorFilePolicy),
        Err(error) => err_json(&error),
    }
}

/// What `POST /config/apply` and `POST /config/validate` append to the operator file-policy
/// refusal of a body: the two answer the same status, condition and text.
pub(crate) const CONFIG_BODY_REMEDY: &str = " (config/apply takes the operator credential from \
    config.yaml; edit the file and POST /config/reload)";

/// THE BODY PRE-CHECK (OPERATOR-FROM-ADMITTED-AUTH §3.6.1): a config body read as the base file
/// may not introduce, change or remove a definition backed by the operator credential. It is held
/// to the running generation's disk reference, before any transaction or build, and the refusal
/// raises the `auth.operator.refused / file_policy` row naming `door`. Apply and validate share it.
pub(crate) fn config_body_refusal(
    deploy: &busbar_kernel::config::DeployCfg,
    reference: &busbar_kernel::config::OperatorFileDefs,
    door: &str,
) -> Option<AdminError> {
    use busbar_kernel::config::operator_file;
    let name = operator_file::operator_file_difference(&deploy.identity_providers, reference)?;
    busbar_kernel::audit::auditlog::record_operator(
        busbar_kernel::audit::auditlog::OperatorAudit::RefusedFilePolicy,
        name,
        door,
    );
    Some(AdminError::Conflict(
        operator_file::refusal_text(name) + CONFIG_BODY_REMEDY,
    ))
}

#[cfg(test)]
#[path = "tests/patch_tests.rs"]
mod patch_tests;

#[cfg(test)]
#[path = "tests/group_limit_removed_keys.rs"]
mod group_limit_removed_keys;

#[cfg(test)]
mod archive_precondition_contract_tests {
    use super::*;

    #[test]
    fn archive_preconditions_and_restart_fence_are_additive_and_typed() {
        let digest = "a".repeat(64);
        let parsed: PluginRollbackReq =
            serde_json::from_value(json!({"file":"old.tar.gz","expected_archive_sha256":digest}))
                .unwrap();
        assert_eq!(
            parsed.expected_archive_sha256.as_deref(),
            Some(digest.as_str())
        );
        let absent: PluginRollbackReq =
            serde_json::from_value(json!({"file":"old.tar.gz"})).unwrap();
        assert_eq!(absent.expected_archive_sha256, None);
        for invalid in [
            json!(null),
            json!(""),
            json!("A".repeat(64)),
            json!("a".repeat(63)),
            json!(5),
        ] {
            assert!(serde_json::from_value::<PluginRollbackReq>(
                json!({"file":"old.tar.gz","expected_archive_sha256":invalid})
            )
            .is_err());
        }
    }

    /// A reload download (an unpinned `plugins.fetch` target of the same filename) can replace the
    /// reviewed archive between the rollback's pin check and the rebuild's scan.
    #[test]
    fn a_rollback_refuses_a_generation_that_loaded_other_bytes_than_the_reviewed_archive() {
        let reviewed = "a".repeat(64);
        let swapped = "b".repeat(64);
        assert!(reviewed_archive_loaded(Some(&reviewed), Some(&reviewed)).is_ok());
        assert!(
            reviewed_archive_loaded(Some(&swapped), None).is_ok(),
            "no pin, no claim about the bytes"
        );
        for loaded in [Some(swapped.as_str()), None] {
            let refused = reviewed_archive_loaded(loaded, Some(&reviewed))
                .expect_err("a generation that loaded other bytes than the reviewed archive");
            assert_eq!(err_json(&refused).status(), StatusCode::CONFLICT);
        }
    }
}

fn loaded_image_trust(
    app: &busbar_kernel::state::App,
    row: &busbar_contract::plugin_rows::Row,
) -> crate::v1::contract::PluginTrustView {
    crate::v1::contract::PluginTrustView::from_verification(
        app.plugin_registry.signature_present(&row.name),
        verdict_trust(&row.trust),
        &app.plugin_registry
            .verification(&row.name)
            .unwrap_or_default(),
    )
}

/// The admitted plane that declares itself the fallback (the one an unqualified 1.5.5 lane and
/// the 1.5.x root rate card belong to), if any.
fn fallback_plane() -> Option<&'static busbar_kernel::plane_driver::registry::PlaneDecl> {
    busbar_kernel::plane_driver::registry::plane_decls()
        .iter()
        .copied()
        .find(|decl| decl.fallback)
}

/// The words (member set, member) an operator reads on the fallback plane, as that plane declares
/// them; core's own when no admitted plane is the fallback.
pub(super) fn fallback_words() -> busbar_contract::member_set::MemberSetWords {
    fallback_plane().map_or(busbar_contract::member_set::MemberSetWords::CORE, |decl| {
        decl.words
    })
}

#[cfg(test)]
#[test]
fn openapi_cache_reuses_only_the_same_seat_snapshot() {
    let cache = Mutex::new(None);
    let seats: Arc<[PortSeat]> = Arc::from([]);
    let first = cached_openapi(&cache, &seats);
    let same = cached_openapi(&cache, &Arc::clone(&seats));
    assert_eq!(first.as_ptr(), same.as_ptr());
    assert_eq!(Arc::strong_count(&seats), 1);

    let replacement: Arc<[PortSeat]> = Arc::from([]);
    let next = cached_openapi(&cache, &replacement);
    assert_eq!(first, next);
    assert_ne!(first.as_ptr(), next.as_ptr());
    assert_eq!(Arc::strong_count(&replacement), 1);
}
