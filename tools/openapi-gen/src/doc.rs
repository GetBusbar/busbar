// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admin API document generator: `openapi_doc` walks the admin surface's route tables and
//! derives every request and response schema from the product types' own `schemars` derives
//! (busbar-core-admin's `openapi-schema` feature). Moved out of busbar-core-admin's `handlers.rs`
//! (CS-C3): the product serves the committed `dist/default/openapi.json`, installed at boot, and
//! carries no generator.

use busbar_core_admin::v1::contract::{
    PATH_ADMIN_AUTH, PATH_CONFIG_VALIDATE, PATH_GROUPS, PATH_HOOKS, PATH_PLUGINS_INSPECT,
};
use busbar_core_admin::v1::json::{
    FlushCacheReq, InspectPluginReq, InstallPluginReq, PluginRollbackReq, PutAuthBody, RestartReq,
    RollbackReq,
};
use busbar_kernel::api::ap;
use serde_json::json;

use crate::RESPONSES_KEY;

pub(crate) const V1_GET_PATHS: &[(&str, &str)] = &[
    (
        "/info",
        "Node identity: version, API revision, build, deployment, node, incarnation, warnings",
    ),
    (PATH_HOOKS, "Hook registry (definitions)"),
    (
        PATH_GROUPS,
        "Group registry: the limit tree (parent chain, limits, child_default budget template)",
    ),
    (
        "/plugins",
        "Plugin catalog by type (compiled-in + external + dynamic-library)",
    ),
    (
        "/auth",
        "Ingress auth chain + upstream-credential mode",
    ),
    (
        PATH_ADMIN_AUTH,
        "Admin-plane auth config (the admin surface guard)",
    ),
    (
        "/usage",
        "Metering: current UTC-day bucket ({window, as_of, currency, total, by_member, by_key}), raw class counts + derived spend_micros",
    ),
    (
        "/config",
        "Effective running config snapshot (redacted)",
    ),
    (
        "/audit",
        "Admin audit log: every mutation with its outcome (newest first). Page: ?limit=, ?cursor=; returns {items, next_cursor}",
    ),
    (
        "/config/versions",
        "Config version history (newest first; id/ts/principal/summary). Page: ?limit=, ?cursor=; returns {items, next_cursor}",
    ),
    ("/openapi.json", "This OpenAPI 3.1 document"),
];

pub fn openapi_doc() -> serde_json::Value {
    let mut paths = serde_json::Map::new();
    for (path, summary) in V1_GET_PATHS {
        paths.insert(
            ap(path),
            json!({
                "get": {
                    "summary": summary,
                    "security": [{"bearerAuth": []}],
                    RESPONSES_KEY: {
                        "200": {"description": "OK"},
                    }
                }
            }),
        );
    }

    for (path, item) in crate::named_map_doc::openapi_paths() {
        paths.insert(path, item);
    }

    if let Some(obj) = paths
        .get_mut(&ap(PATH_HOOKS))
        .and_then(|p| p.as_object_mut())
    {
        obj.insert(
            "post".to_string(),
            json!({
                "summary": "Register (or replace) a hook at runtime, live immediately",
                "security": [{"bearerAuth": []}],
                RESPONSES_KEY: {
                    "201": {"description": "Registered: the name is NEW (body is the hook definition)"},
                    "200": {"description": "Replaced: the name existed (same-grant re-register; body is the hook definition)"},
                }
            }),
        );
    }

    if let Some(obj) = paths
        .get_mut(&ap(PATH_GROUPS))
        .and_then(|p| p.as_object_mut())
    {
        obj.insert(
            "post".to_string(),
            json!({
                "summary": "Create (or replace) a group at runtime, live immediately (upsert)",
                "security": [{"bearerAuth": []}],
                RESPONSES_KEY: {
                    "201": {"description": "Created: the name is NEW (body is the group definition)"},
                    "200": {"description": "Replaced: the name existed (body is the group definition)"},
                }
            }),
        );
    }

    if let Some(obj) = paths
        .get_mut(&ap("/plugins"))
        .and_then(|p| p.as_object_mut())
    {
        obj.insert(
            "post".to_string(),
            json!({
                "summary": "Install a dynamic-library store plugin: upload the library (base64) + optional signed manifest; the engine RE-VERIFIES against the running trust posture, validates the store ABI, and writes it atomically into the plugins directory. Takes effect on the next store (re)load",
                "security": [{"bearerAuth": []}],
                RESPONSES_KEY: {
                    "201": {"description": "Installed: `{file, name, interface_version, trust, version?, publisher?, note}`"},
                }
            }),
        );
    }

    paths.insert(
        ap("/plugins/reload"),
        json!({
            "post": {
                "summary": "Re-scan the plugins directory and report the reconciled dynamic-library inventory (the sibling of config/reload). A store change takes effect on the next store (re)load",
                "security": [{"bearerAuth": []}],
                RESPONSES_KEY: {
                    "200": {"description": "`{plugins, note}`: the current dynamic-library inventory"}
                }
            }
        }),
    );
    paths.insert(
        ap("/plugins/rollback"),
        json!({
            "post": {
                "summary": "EXPLICIT, authenticated, audited rollback of a plugin to a PRIOR version (1.5.0). Validates the target artifact (structure + trust) with the anti-downgrade floor lowered to EXACTLY the target's own version; a lower or untrusted artifact still fails (a rollback authenticates the OPERATOR, never the bytes). Persists the version pin to the overlay (survives restart) and hot-swaps via the same rebuild-and-swap path as plugins/reload",
                "security": [{"bearerAuth": []}],
                RESPONSES_KEY: {
                    "200": {"description": "`{plugin, version, config_version, plugins}`: rolled back and hot-swapped"},
                }
            }
        }),
    );
    paths.insert(
        ap("/plugins/{file}"),
        json!({
            "delete": {
                "summary": "Remove a dynamic-library plugin (library + manifest sidecar) from the plugins directory. A loaded store keeps running until the next store (re)load",
                "security": [{"bearerAuth": []}],
                "parameters": [{
                    "name": "file", "in": "path", "required": true,
                    "schema": {"type": "string"}
                }, {
                    "name": "expected_archive_sha256", "in": "query", "required": false,
                    "schema": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                    "description": "Exact complete archive SHA-256 from PluginView; stale or missing artifact is 409 with no deletion. Absent is unconditional."
                }],
                RESPONSES_KEY: {
                    "204": {"description": "Removed"},
                }
            }
        }),
    );
    paths.insert(
        ap("/plugins/{file}/schema"),
        json!({
            "get": {
                "summary": "Read the settings JSON Schema for a module or configured hook from the current registry. An installed_archive lookup reads the named disk artifact and accepts an optional expected_archive_sha256 fence. The linked_statement selector returns 404.",
                "security": [{"bearerAuth": []}],
                "parameters": [{
                    "name": "file", "in": "path", "required": true,
                    "schema": {"type": "string"}
                }, {
                    "name": "source", "in": "query", "required": false,
                    "schema": {"type": "string", "enum": ["installed_archive", "linked_statement"]},
                    "description": "Use installed_archive to read a named disk archive. Omit source for a current-registry lookup. The linked_statement selector returns 404."
                }, {
                    "name": "expected_archive_sha256", "in": "query", "required": false,
                    "schema": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                    "description": "Optional complete archive digest fence. Requires source=installed_archive. Changed or missing guarded archives return 409."
                }],
                RESPONSES_KEY: {
                    "200": {"description": "Plugin settings schema and source metadata. trust is a PluginTrustView object. schema and schema_error are null when no schema is declared. Malformed legacy schema text sets schema_error."},
                }
            }
        }),
    );

    paths.insert(
        ap("/hooks/{name}"),
        json!({
            "get": {
                "summary": "One hook definition",
                "security": [{"bearerAuth": []}],
                "parameters": [{
                    "name": "name", "in": "path", "required": true,
                    "schema": {"type": "string"}
                }],
                RESPONSES_KEY: {
                    "200": {"description": "OK"},
                }
            },
            "put": {
                "summary": "Replace an overlay hook definition, live immediately (grants immutable)",
                "security": [{"bearerAuth": []}],
                "parameters": [{
                    "name": "name", "in": "path", "required": true,
                    "schema": {"type": "string"}
                }],
                RESPONSES_KEY: {
                    "200": {"description": "The replaced hook"},
                }
            },
            "delete": {
                "summary": "Remove a hook at runtime, live immediately",
                "security": [{"bearerAuth": []}],
                "parameters": [{
                    "name": "name", "in": "path", "required": true,
                    "schema": {"type": "string"}
                }],
                RESPONSES_KEY: {
                    "204": {"description": "Removed"},
                }
            }
        }),
    );
    paths.insert(
        ap("/groups/{name}"),
        json!({
            "get": {
                "summary": "One group definition (parent, enabled, limits, child_default)",
                "security": [{"bearerAuth": []}],
                "parameters": [{
                    "name": "name", "in": "path", "required": true,
                    "schema": {"type": "string"}
                }],
                RESPONSES_KEY: {
                    "200": {"description": "OK"},
                }
            },
            "put": {
                "summary": "Replace an overlay group definition, live immediately (limits rebuilt)",
                "security": [{"bearerAuth": []}],
                "parameters": [{
                    "name": "name", "in": "path", "required": true,
                    "schema": {"type": "string"}
                }],
                RESPONSES_KEY: {
                    "200": {"description": "The replaced group"},
                }
            },
            "patch": {
                "summary": "Partial update: change only the fields present (e.g. raise a budget, freeze a group)",
                "security": [{"bearerAuth": []}],
                "parameters": [{
                    "name": "name", "in": "path", "required": true,
                    "schema": {"type": "string"}
                }],
                RESPONSES_KEY: {
                    "200": {"description": "The updated group"},
                }
            },
            "delete": {
                "summary": "Remove an overlay group at runtime, live immediately",
                "security": [{"bearerAuth": []}],
                "parameters": [{
                    "name": "name", "in": "path", "required": true,
                    "schema": {"type": "string"}
                }],
                RESPONSES_KEY: {
                    "204": {"description": "Removed"},
                }
            }
        }),
    );
    paths.insert(
        ap("/groups/{name}/usage"),
        json!({
            "get": {
                "summary": "The group's derived current-window usage per (window, member set) enforcement bucket vs its caps: the self-service dashboard read (spend derives from the token ledger x the CURRENT rate card at read time)",
                "security": [{"bearerAuth": []}],
                "parameters": [{
                    "name": "name", "in": "path", "required": true,
                    "schema": {"type": "string"}
                }],
                RESPONSES_KEY: {
                    "200": {"description": "OK"},
                }
            }
        }),
    );

    for decl in busbar_kernel::plane_driver::registry::plane_decls() {
        if let Some(openapi) = decl.openapi {
            if let Some(obj) = openapi(decl).as_object() {
                for (path, item) in obj {
                    paths.insert(path.clone(), item.clone());
                }
            }
        }
    }
    paths.insert(
        ap("/hooks/{name}/health"),
        json!({
            "get": {
                "summary": "Best-effort hook transport reachability",
                "security": [{"bearerAuth": []}],
                "parameters": [{
                    "name": "name", "in": "path", "required": true,
                    "schema": {"type": "string"}
                }],
                RESPONSES_KEY: {
                    "200": {"description": "OK (`reachable` may be null for webhook/non-unix)"},
                }
            }
        }),
    );
    paths.insert(
        ap("/config/diff"),
        json!({
            "get": {
                "summary": "Structured hook-surface diff between two retained versions",
                "security": [{"bearerAuth": []}],
                "parameters": [
                    {"name": "from", "in": "query", "required": true, "schema": {"type": "integer"}},
                    {"name": "to", "in": "query", "required": true, "schema": {"type": "integer"}}
                ],
                RESPONSES_KEY: {
                    "200": {"description": "The diff (hooks added/removed/changed + global-wiring delta)"},
                }
            }
        }),
    );
    paths.insert(
        ap("/config/versions/{v}"),
        json!({
            "get": {
                "summary": "One retained config version, with its hook-surface snapshot",
                "security": [{"bearerAuth": []}],
                "parameters": [{
                    "name": "v", "in": "path", "required": true,
                    "schema": {"type": "integer"}
                }],
                RESPONSES_KEY: {
                    "200": {"description": "The version (metadata + hooks + global_hooks)"},
                }
            }
        }),
    );
    paths.insert(
        ap("/hooks/{name}/settings"),
        json!({
            "patch": {
                "summary": "Push an opaque settings map to the running hook; COMMIT ON ACK",
                "security": [{"bearerAuth": []}],
                "parameters": [{
                    "name": "name", "in": "path", "required": true,
                    "schema": {"type": "string"}
                }],
                RESPONSES_KEY: {
                    "200": {"description": "Acked + committed (the updated hook)"},
                }
            }
        }),
    );
    paths.insert(
        ap("/hooks/{name}/schema"),
        json!({
            "get": {
                "summary": "Settings JSON Schema from the configured hook's plugin registry entry",
                "security": [{"bearerAuth": []}],
                "parameters": [{
                    "name": "name", "in": "path", "required": true,
                    "schema": {"type": "string"}
                }],
                RESPONSES_KEY: {
                    "200": {"description": "`{name, schema}` with a null schema when the registry has no usable declaration."},
                }
            }
        }),
    );
    paths.insert(
        ap("/hooks/{name}/status"),
        json!({
            "get": {
                "summary": "The hook's desired settings metadata and recorded metrics. Running settings and drift are unavailable.",
                "security": [{"bearerAuth": []}],
                "parameters": [{
                    "name": "name", "in": "path", "required": true,
                    "schema": {"type": "string"}
                }],
                RESPONSES_KEY: {
                    "200": {"description": "`{name, desired, reported, drift, drift_keys, metrics, as_of, source, note}`. reported and drift are null. drift_keys is empty."},
                }
            }
        }),
    );
    paths.insert(
        ap("/config/apply"),
        json!({
            "post": {
                "summary": "Apply a full config from the request body, atomically (live until next reload/restart; health preserved by lane identity)",
                "security": [{"bearerAuth": []}],
                RESPONSES_KEY: {
                    "200": {"description": "`{applied, config_version, note}`"},
                }
            }
        }),
    );
    paths.insert(
        ap("/config/reload"),
        json!({
            "post": {
                "summary": "Re-read config.yaml/providers.yaml from disk and apply atomically (health state preserved by lane identity)",
                "security": [{"bearerAuth": []}],
                RESPONSES_KEY: {
                    "200": {"description": "`{reloaded, config_version}`"},
                }
            }
        }),
    );
    paths.insert(
        ap("/restart"),
        json!({
            "post": {
                "summary": "Restart busbar to apply the restart-scoped settings (listen, admin_listen, tls, admin_tls, admin_require_mtls, store). Drains first; the supervisor brings it back",
                "security": [{"bearerAuth": []}],
                RESPONSES_KEY: {
                    "202": {"description": "`{restarting, note}`: draining; in-flight requests finish first"},
                }
            }
        }),
    );
    paths.insert(
        ap("/config/settings"),
        json!({
            "get": {
                "summary": "Read the API-set single-value config overlay (root section: listen/tls/store/security/limits/…), only the operator's overrides; base config.yaml stands for the rest",
                "security": [{"bearerAuth": []}],
                RESPONSES_KEY: {
                    "200": {"description": "`{applied:false, config_version, settings}` (settings = the current root overrides)"},
                }
            },
            "put": {
                "summary": "SET any single-value config section durably (1.5.0 full-config coverage): partial RootSettings merged onto the overlay, re-resolved + validated, swapped in. security/limits/… go live; listen/tls/admin_listen/admin_tls/admin_require_mtls/store are stored + flagged restart-to-apply (bound once at start / store reused across a hot reload). NEVER writes config.yaml",
                "security": [{"bearerAuth": []}],
                RESPONSES_KEY: {
                    "200": {"description": "`{applied:true, config_version, settings, reload_to_apply, note}`"},
                }
            }
        }),
    );
    if let Some(auth_path) = paths.get_mut(&ap(PATH_ADMIN_AUTH)) {
        auth_path["put"] = json!({
            "summary": "Replace the admin_auth chain at runtime, dry-run guarded (the calling credentials must still pass under the NEW chain, else 409). Live until the next reload/restart",
            "security": [{"bearerAuth": []}],
            RESPONSES_KEY: {
                "200": {"description": "The resource + apply metadata: `{configured, modules, applied, config_version, note}`"},
            }
        });
    }
    paths.insert(
        ap("/auth/cache/flush"),
        json!({
            "post": {
                "summary": "Flush the credential cache: one module's partition (`{module}`) or everything (empty body). Instant revocation of the cached-allow window",
                "security": [{"bearerAuth": []}],
                RESPONSES_KEY: {
                    "200": {"description": "`{flushed}`: entries dropped"},
                }
            }
        }),
    );
    paths.insert(
        ap("/config/rollback"),
        json!({
            "post": {
                "summary": "Restore a retained version's hook surface (re-validated; a NEW version)",
                "security": [{"bearerAuth": []}],
                RESPONSES_KEY: {
                    "200": {"description": "`{restored_version, config_version}`"},
                }
            }
        }),
    );

    let overlay_section_names: Vec<&'static str> =
        busbar_kernel::config::overlay::OverlaySection::all()
            .iter()
            .map(|s| s.as_str())
            .collect();
    paths.insert(
        ap("/overlay/{section}"),
        json!({
            "delete": {
                "summary": format!("DISCARD a section's overlay mutations and revert it to base config.yaml (section ∈ {}). Per-section reset: the OTHER sections' overlay survives. A NEW config version; an already-empty section is an idempotent no-op (changed:false)", overlay_section_names.join("|")),
                "security": [{"bearerAuth": []}],
                "parameters": [{"name": "section", "in": "path", "required": true, "schema": {"type": "string", "enum": overlay_section_names}}],
                RESPONSES_KEY: {
                    "200": {"description": "`{reset, config_version, changed}`: changed:false when the section had no overlay state"},
                }
            }
        }),
    );
    paths.insert(
        ap(PATH_CONFIG_VALIDATE),
        json!({
            "post": {
                "summary": "Dry-run validate a proposed config",
                "security": [{"bearerAuth": []}],
                RESPONSES_KEY: {
                    "200": {"description": "Verdict `{ok, errors}` (even for an invalid config)"},
                }
            }
        }),
    );
    paths.insert(
        ap(PATH_PLUGINS_INSPECT),
        json!({
            "post": {
                "summary": "Stateless read-only preview of a candidate plugin tarball: verify its signature, parse its manifest, and report its settings schema WITHOUT installing anything",
                "security": [{"bearerAuth": []}],
                RESPONSES_KEY: {
                    "200": {"description": "`{name, version, kind, schema, schema_error, trust, source, restart_required_default}`: the same shape `GET /plugins/{file}/schema` carries, plus `name`/`version`/`kind`; an untrusted/rejected candidate is reported (`trust`), never refused"},
                }
            }
        }),
    );

    paths.insert(
        ap("/keys"),
        json!({
            "get": {
                "summary": "List virtual keys (metadata only; never secrets). Filters: ?enabled=, ?prefix=, ?group= (keys bound to a group; a `user:<sub>` leaf's keys are one person's). Paginate: ?limit=, ?cursor= (opaque)",
                "security": [{"bearerAuth": []}],
                RESPONSES_KEY: {
                    "200": {"description": "`{items, next_cursor}`: the cursor page envelope (next_cursor null at end)"},
                }
            },
            "post": {
                "summary": "Mint a virtual key. The secret is returned EXACTLY once. Honors an `Idempotency-Key` header (per-principal ~10min replay of a settled answer; a retry whose first attempt never settled is refused in flight, never minted again; a malformed header is refused, never ignored)",
                "security": [{"bearerAuth": []}],
                RESPONSES_KEY: {
                    "201": {"description": "Created (body includes the once-shown secret)"},
                }
            }
        }),
    );
    paths.insert(
        ap("/keys/{id}"),
        json!({
            "get": {
                "summary": "One key's metadata + `ETag` (never the secret/hash)",
                "security": [{"bearerAuth": []}],
                "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
                RESPONSES_KEY: {
                    "200": {"description": "Key metadata (+ `ETag` header)"},
                }
            },
            "patch": {
                "summary": "Enable/disable a key or rebind its group. Optional `If-Match` for optimistic concurrency",
                "security": [{"bearerAuth": []}],
                "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
                RESPONSES_KEY: {
                    "200": {"description": "Updated metadata"},
                }
            },
            "delete": {
                "summary": "Revoke a key: it stops resolving immediately. Optional `If-Match` (the key's ETag)",
                "security": [{"bearerAuth": []}],
                "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
                RESPONSES_KEY: {
                    "204": {"description": "Revoked: No Content"},
                }
            }
        }),
    );
    paths.insert(
        ap("/keys/{id}/usage"),
        json!({
            "get": {
                "summary": "Current-window usage for one key (spend / tokens / requests)",
                "security": [{"bearerAuth": []}],
                "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
                RESPONSES_KEY: {
                    "200": {"description": "Budget-window counters + `rate_headroom` (fraction of the tightest rate cap left; null = uncapped)"},
                }
            }
        }),
    );
    paths.insert(
        ap("/keys/{id}/rotate"),
        json!({
            "post": {
                "summary": "Mint a fresh secret in place (same id, budgets, usage). The new secret is shown once; the old stops resolving. Honors an `Idempotency-Key` header (per-principal, op+id-scoped, ~10min replay of a settled answer; a retry whose first attempt never settled is refused in flight, never rotated again; a malformed header is refused, never ignored)",
                "security": [{"bearerAuth": []}],
                "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
                RESPONSES_KEY: {
                    "200": {"description": "Rotated (body includes the once-shown new secret; an Idempotency-Key retry replays it verbatim)"},
                }
            }
        }),
    );
    paths.insert(
        ap("/keys/{id}/revoke"),
        json!({
            "post": {
                "summary": "REVOKE a signed-token key: denylist it durably WITHOUT deleting the binding (GET /keys/{id} still shows the record; verify now fails). Idempotent: revoking an already-revoked key is 200. DELETE /keys/{id} tombstones the binding while retaining usage and audit attribution",
                "security": [{"bearerAuth": []}],
                "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
                RESPONSES_KEY: {
                    "200": {"description": "`{revoked}`: the id, now denylisted"},
                }
            }
        }),
    );

    for (path, item) in live_stream_operations() {
        paths.insert(path, item);
    }

    use busbar_core_admin::v1::contract::taxonomy;

    for (path, methods) in paths.iter_mut() {
        let Some(obj) = methods.as_object_mut() else {
            continue;
        };
        let rel = path
            .strip_prefix(busbar_core_admin::v1::contract::ADMIN_PREFIX)
            .unwrap_or(path)
            .to_string();
        for (method, op) in obj.iter_mut() {
            let Some(tag) = taxonomy::MethodTag::from_op_key(method) else {
                continue;
            };
            let Some(resps) = op.get_mut(RESPONSES_KEY).and_then(|r| r.as_object_mut()) else {
                continue;
            };
            for (status, description) in crate::taxonomy_doc::declared_responses(tag, &rel) {
                resps.insert(status, json!({ "description": description }));
            }
        }
    }

    for (path, methods) in paths.iter_mut() {
        if let Some(obj) = methods.as_object_mut() {
            for (method, op) in obj.iter_mut() {
                let m = match method.as_str() {
                    "get" => axum::http::Method::GET,
                    "post" => axum::http::Method::POST,
                    "put" => axum::http::Method::PUT,
                    "patch" => axum::http::Method::PATCH,
                    "delete" => axum::http::Method::DELETE,
                    _ => continue,
                };
                if let Some(op) = op.as_object_mut() {
                    let scope = busbar_core_admin::v1::contract::required_scope(&m, path);
                    op.insert("x-busbar-required-scope".to_string(), json!(scope.as_str()));
                    if let Some(verb) =
                        busbar_core_admin::admin_codec::verbs::name_at(m.as_str(), path)
                    {
                        op.insert("x-busbar-verb".to_string(), json!(verb));
                    }
                    if let Some(action) =
                        busbar_core_admin::admin_codec::verbs::audit_action_at(m.as_str(), path)
                    {
                        op.insert("x-busbar-audit-action".to_string(), json!(action));
                    }

                    op.insert("security".to_string(), json!([{"bearerAuth": []}]));

                    if let Some(resps) = op.get_mut(RESPONSES_KEY).and_then(|r| r.as_object_mut()) {
                        resps.entry("401").or_insert(json!(
                            {"description": "Missing/invalid admin credential (error code `unauthorized`)"}
                        ));
                        resps.entry("403").or_insert(json!({"description": format!(
                            "Authenticated but under-scoped: requires `{}` (error code `forbidden`, reason `insufficient_scope`, with `details.required_scope` and a `WWW-Authenticate` Bearer challenge naming the scope)",
                            scope.as_str()
                        )}));
                        if m != axum::http::Method::GET && m != axum::http::Method::HEAD {
                            resps.entry("429").or_insert(json!(
                                {"description": "Per-principal mutation budget exhausted (error code `rate_limited`; `Retry-After` header)"}
                            ));
                        }
                        resps.entry("500").or_insert(json!(
                            {"description": "Internal failure (error code `internal`); the detail is logged server-side, never returned"}
                        ));

                        if busbar_core_admin::admin_codec::verbs::resolve(m.as_str(), path)
                            .is_some()
                        {
                            resps.entry("503").or_insert(json!(
                                {"description": "The node could not take the request into its administrative loop, or could not record what the operation would do (error code `unavailable`)"}
                            ));
                        }
                    }
                }
            }
        }
    }

    type QueryParam = (&'static str, &'static str, bool);
    const PAGE_PARAMS: &[QueryParam] = &[
        (
            "limit",
            "Page size (default 200, max 1000). A larger integer is clamped to 1000 and 0 to 1; \
             a value that is not a decimal integer is 400 `invalid_query_value`",
            false,
        ),
        (
            "cursor",
            "Opaque continuation cursor from `next_cursor`, bound to this list and its filters: \
             sent to another list or with other filters it is 400 `cursor_mismatch`",
            false,
        ),
    ];
    const QUERY_PARAMS: &[(&str, &[QueryParam])] = &[
        (
            "/keys",
            &[
                ("enabled", "Filter by enabled state (`true`|`false`)", false),
                ("prefix", "Filter by key-id prefix", false),
                (
                    "group",
                    "Filter by bound group (a `user:<sub>` leaf's keys are one person's)",
                    false,
                ),
                ("limit", "Page size (default 200, max 1000)", false),
                (
                    "cursor",
                    "Opaque continuation cursor from `next_cursor`",
                    false,
                ),
                (
                    "include",
                    "Set to `tombstoned` to include hard-deleted keys, which are otherwise \
                     omitted (each row's `state` reads `\"tombstoned\"`)",
                    false,
                ),
            ],
        ),
        (
            "/audit",
            &[
                (
                    "action",
                    "Filter by action, a comma-separated list. Each entry is an exact action (`hook.register`) or a bare noun (`hook`), which matches every `hook.*`",
                    false,
                ),
                (
                    "resource",
                    "Filter by exact resource (e.g. `hook:x`)",
                    false,
                ),
                (
                    "severity",
                    "Filter by severity: `info`, `warning` or `error`",
                    false,
                ),
                (
                    "kind",
                    "Filter by the engine kind of the instance a row is about",
                    false,
                ),
                (
                    "instance",
                    "Filter by the instance a row is about",
                    false,
                ),
                ("limit", "Page size (default 200, max 1000)", false),
                (
                    "cursor",
                    "Opaque continuation cursor from `next_cursor`",
                    false,
                ),
                (
                    "order",
                    "`desc` (default, a finite list) or `asc` (a feed: `next_cursor` is always set and `complete` means caught up)",
                    false,
                ),
                (
                    "wait",
                    "Seconds (0..30) to hold an `order=asc` read open for the next row when none is ready",
                    false,
                ),
                (
                    "chain",
                    "Read one chain only (a node id, or `admin` for the single chain from before per-node chains), in `seq` order. Without it the read is the fleet view: every node's chain merged by time",
                    false,
                ),
            ],
        ),
        (
            "/config/versions",
            &[
                ("limit", "Page size (default 100, max 1000)", false),
                (
                    "cursor",
                    "Opaque continuation cursor from `next_cursor`",
                    false,
                ),
            ],
        ),
        (
            "/plugins",
            &[
                (
                    "type",
                "Plugin type: `auth` | `hooks` | `secret` | `store` | `export` | `plane` | `transport` (required)",
                    true,
                ),
                ("limit", "Page size (default 200, max 1000)", false),
                (
                    "cursor",
                    "Opaque continuation cursor from `next_cursor`",
                    false,
                ),
            ],
        ),
        (
            "/usage",
            &[
                (
                    "window",
                    "A PAST UTC-day bucket start epoch (default: current bucket). The response is always ONE bucket; spend_micros is a read-time estimate; bill from the raw token split, never store spend_micros as a ledger charge",
                    false,
                ),
                (
                    "as_of",
                    "A known rate-card history entry key as 40 hexadecimal digits (default: the \
                     history as it stands). Each row is priced at its own instant through the \
                     inclusive key boundary, which remains stable when earlier entries arrive. \
                     Unknown keys and numeric list positions are refused. Distinct from the numeric \
                     `as_of` FIELD in the response, which is the instant the read was taken",
                    false,
                ),
            ],
        ),
        (
            "/groups",
            PAGE_PARAMS,
        ),
        (
            "/hooks",
            PAGE_PARAMS,
        ),
    ];
    for (path, params) in QUERY_PARAMS {
        if let Some(op) = paths
            .get_mut(&ap(path))
            .and_then(|p| p.get_mut("get"))
            .and_then(|op| op.as_object_mut())
        {
            let list: Vec<serde_json::Value> = params
                .iter()
                .map(|(name, desc, required)| {
                    let schema = if *path == "/usage" && *name == "as_of" {
                        json!({"type": "string", "pattern": "^[0-9a-fA-F]{40}$"})
                    } else if *name == "limit" {
                        // One rule (v1/json/cursor.rs `limit`): a decimal integer, clamped to
                        // 1..=LIST_LIMIT_MAX; anything else is 400 `invalid_query_value`. The
                        // default is the one the list's handler passes to `cursor::window`.
                        use busbar_core_admin::v1::contract::{
                            LIST_LIMIT_DEFAULT, LIST_LIMIT_MAX, VERSIONS_LIMIT_DEFAULT,
                        };
                        let default = if *path == "/config/versions" {
                            VERSIONS_LIMIT_DEFAULT
                        } else {
                            LIST_LIMIT_DEFAULT
                        };
                        json!({"type": "integer", "default": default, "minimum": 1,
                               "maximum": LIST_LIMIT_MAX})
                    } else {
                        json!({"type": "string"})
                    };
                    json!({"name": name, "in": "query", "required": required,
                           "schema": schema, "description": desc})
                })
                .collect();
            match op.get_mut("parameters").and_then(|p| p.as_array_mut()) {
                Some(existing) => existing.extend(list),
                None => {
                    op.insert("parameters".to_string(), json!(list));
                }
            }
        }
    }

    const IF_MATCH_GUARDED: &[(&str, &str)] = &[
        (PATH_HOOKS, "post"),
        (PATH_GROUPS, "post"),
        ("/hooks/{name}", "put"),
        ("/hooks/{name}", "delete"),
        ("/hooks/{name}/settings", "patch"),
        ("/groups/{name}", "put"),
        ("/groups/{name}", "patch"),
        ("/groups/{name}", "delete"),
        (PATH_ADMIN_AUTH, "put"),
        ("/config/apply", "post"),
        ("/config/settings", "put"),
        ("/config/rollback", "post"),
        ("/plugins/rollback", "post"),
        ("/restart", "post"),
        ("/overlay/{section}", "delete"),
        ("/keys/{id}", "patch"),
        ("/keys/{id}", "delete"),
    ];

    let mut if_match_guarded: Vec<(String, &'static str)> = IF_MATCH_GUARDED
        .iter()
        .map(|(p, m)| ((*p).to_string(), *m))
        .collect();
    for section in busbar_core_admin::v1::json::named_map::routed_sections() {
        let root = section.path_root();
        if_match_guarded.push((format!("{root}/{{name}}"), "put"));
        if_match_guarded.push((format!("{root}/{{name}}"), "delete"));
        if_match_guarded.push((format!("{root}/{{name}}/settings"), "patch"));
    }
    for (path, method) in &if_match_guarded {
        if let Some(op) = paths
            .get_mut(&ap(path))
            .and_then(|p| p.get_mut(*method))
            .and_then(|op| op.as_object_mut())
        {
            let param = json!({
                "name": "If-Match", "in": "header", "required": false,
                "schema": {"type": "string"},
                "description": "Optimistic concurrency: the resource's ETag from a prior read \
                                (or the ETag returned by the previous mutation). Stale = 409 \
                                `version_conflict` (re-read and retry), nothing changes; absent \
                                or `*` = unconditional."
            });
            match op.get_mut("parameters").and_then(|p| p.as_array_mut()) {
                Some(params) => params.push(param),
                None => {
                    op.insert("parameters".to_string(), json!([param]));
                }
            }
        }
    }

    use crate::schema as sview;
    let mut gen = schemars::generate::SchemaSettings::draft2020_12()
        .with(|s| {
            s.definitions_path = "/components/schemas".into();
            s.meta_schema = None;
        })
        .for_serialize()
        .into_generator();

    let mut req_gen = schemars::generate::SchemaSettings::draft2020_12()
        .with(|s| {
            s.definitions_path = "/components/schemas".into();
            s.meta_schema = None;
        })
        .for_deserialize()
        .into_generator();

    fn set_content(op: &mut serde_json::Value, status: &str, schema: serde_json::Value) {
        let Some(resps) = op.get_mut(RESPONSES_KEY).and_then(|r| r.as_object_mut()) else {
            return;
        };
        let entry = resps
            .entry(status.to_string())
            .or_insert_with(|| json!({"description": "OK"}));
        if let Some(obj) = entry.as_object_mut() {
            obj.insert(
                "content".to_string(),
                json!({"application/json": {"schema": schema}}),
            );
        }
    }

    macro_rules! op {
        ($rel:expr, $method:literal) => {
            paths.get_mut(&ap($rel)).and_then(|p| p.get_mut($method))
        };
    }
    /// Attach a REQUEST BODY schema to `<rel>.<method>`. `body!` derives it from a type; `body_raw!`
    /// takes a hand-written one, for the bodies that are opaque config documents (see below).
    macro_rules! body {
        ($rel:expr, $method:literal, $t:ty) => {{
            let schema = req_gen.subschema_for::<$t>();
            let schema = serde_json::to_value(schema).unwrap_or_else(|_| json!({}));
            body_raw!($rel, $method, schema);
        }};
    }
    macro_rules! body_raw {
        ($rel:expr, $method:literal, $schema:expr) => {{
            if let Some(op) = op!($rel, $method) {
                if let Some(obj) = op.as_object_mut() {
                    obj.insert(
                        "requestBody".to_string(),
                        json!({
                            "required": true,
                            "content": {"application/json": {"schema": $schema}}
                        }),
                    );
                }
            }
        }};
    }
    /// Sibling of `body!` for handlers that accept an absent body: `POST /restart` treats it as
    /// `{}`, and `POST /auth/cache/flush` flushes every partition. Other body-taking endpoints
    /// retain `"required": true` through `body!`/`body_raw!`.
    macro_rules! body_optional {
        ($rel:expr, $method:literal, $t:ty) => {{
            let schema = req_gen.subschema_for::<$t>();
            let schema = serde_json::to_value(schema).unwrap_or_else(|_| json!({}));
            if let Some(op) = op!($rel, $method) {
                if let Some(obj) = op.as_object_mut() {
                    obj.insert(
                        "requestBody".to_string(),
                        json!({
                            "required": false,
                            "content": {"application/json": {"schema": schema}}
                        }),
                    );
                }
            }
        }};
    }

    macro_rules! typed {
        ($rel:expr, $method:literal, $status:literal, $t:ty) => {{
            let schema = gen.subschema_for::<$t>();
            let schema = serde_json::to_value(schema).unwrap_or_else(|_| json!({}));
            if let Some(op) = op!($rel, $method) {
                set_content(op, $status, schema);
            }
        }};
    }

    use busbar_core_admin::v1::contract::{
        AdminAuthView, AuthView, ConfigValidateView, EffectiveConfigView, GroupView,
        HookHealthView, HookView, InfoView, NamedDefView, Page, PluginInstallView,
        PluginReloadView, PluginView, UsageView,
    };

    typed!("/info", "get", "200", InfoView);

    typed!(PATH_HOOKS, "get", "200", Page<HookView>);
    typed!(PATH_HOOKS, "post", "201", HookView);
    typed!(PATH_HOOKS, "post", "200", HookView);
    typed!("/hooks/{name}", "get", "200", HookView);
    typed!("/hooks/{name}", "put", "200", HookView);
    typed!("/hooks/{name}/settings", "patch", "200", HookView);
    typed!("/hooks/{name}/health", "get", "200", HookHealthView);

    for decl in busbar_kernel::plane_driver::registry::plane_decls() {
        if let Some(schemas) = decl.openapi_schemas {
            schemas(decl, &mut gen, &mut req_gen, &mut paths);
        }
    }
    typed!("/hooks/{name}/schema", "get", "200", sview::HookSchemaView);
    typed!("/hooks/{name}/status", "get", "200", sview::HookStatusView);

    typed!(PATH_GROUPS, "get", "200", Page<GroupView>);
    typed!(PATH_GROUPS, "post", "201", GroupView);
    typed!(PATH_GROUPS, "post", "200", GroupView);
    typed!("/groups/{name}", "get", "200", GroupView);
    typed!("/groups/{name}", "put", "200", GroupView);
    typed!("/groups/{name}", "patch", "200", GroupView);
    typed!(
        "/groups/{name}/usage",
        "get",
        "200",
        busbar_core_admin::v1::contract::GroupUsageView
    );

    typed!("/auth", "get", "200", AuthView);
    typed!(PATH_ADMIN_AUTH, "get", "200", AdminAuthView);
    typed!(PATH_ADMIN_AUTH, "put", "200", sview::AdminAuthPutView);
    typed!("/auth/cache/flush", "post", "200", sview::CacheFlushView);

    typed!("/plugins", "get", "200", Page<PluginView>);
    typed!("/plugins", "post", "201", PluginInstallView);
    typed!("/plugins/reload", "post", "200", PluginReloadView);
    typed!(
        "/plugins/{file}/schema",
        "get",
        "200",
        sview::PluginSchemaView
    );

    typed!(PATH_PLUGINS_INSPECT, "post", "200", sview::PluginSchemaView);
    typed!(
        "/plugins/rollback",
        "post",
        "200",
        busbar_core_admin::v1::contract::PluginRollbackView
    );
    typed!("/usage", "get", "200", UsageView);
    typed!("/config", "get", "200", EffectiveConfigView);
    typed!(PATH_CONFIG_VALIDATE, "post", "200", ConfigValidateView);
    typed!("/config/apply", "post", "200", sview::ConfigApplyView);
    typed!("/config/settings", "get", "200", sview::ConfigSettingsView);
    typed!("/config/settings", "put", "200", sview::ConfigSettingsView);
    if let Some(op) = op!("/config/settings", "put") {
        let content =
            &mut op[RESPONSES_KEY]["200"]["content"][busbar_contract::protocol::APPLICATION_JSON];
        content["schema"] = json!({"$ref": "#/components/schemas/ConfigSettingsMutationView"});
    }

    typed!("/config/reload", "post", "200", sview::ConfigReloadView);
    typed!("/restart", "post", "202", sview::RestartView);
    typed!("/config/rollback", "post", "200", sview::ConfigRollbackView);
    typed!(
        "/overlay/{section}",
        "delete",
        "200",
        sview::OverlayResetView
    );
    typed!("/config/diff", "get", "200", sview::ConfigDiffView);
    typed!(
        "/config/versions",
        "get",
        "200",
        sview::ConfigVersionPageView
    );
    typed!(
        "/config/versions/{v}",
        "get",
        "200",
        sview::ConfigVersionDetailView
    );
    typed!("/audit", "get", "200", sview::AuditPageView);

    typed!("/keys", "get", "200", sview::KeyPageView);
    typed!("/keys", "post", "201", sview::CreatedKeyView);
    typed!("/keys/{id}", "get", "200", sview::KeyView);
    typed!("/keys/{id}", "patch", "200", sview::KeyView);
    typed!("/keys/{id}/usage", "get", "200", sview::KeyMeteringView);
    typed!("/keys/{id}/rotate", "post", "200", sview::RotatedKeyView);
    typed!("/keys/{id}/revoke", "post", "200", sview::RevokeView);

    for (path, method, op) in crate::kernel_verbs::operations(&mut gen, &mut req_gen) {
        let item = paths.entry(path).or_insert_with(|| json!({}));
        if let Some(obj) = item.as_object_mut() {
            obj.insert(method, op);
        }
    }

    if let Some(op) = op!("/openapi.json", "get") {
        set_content(
            op,
            "200",
            json!({"type": "object", "description": "An OpenAPI 3.1 document (this document's shape)"}),
        );
    }

    let error_ref = json!({"$ref": "#/components/schemas/Error"});
    for methods in paths.values_mut() {
        let Some(methods) = methods.as_object_mut() else {
            continue;
        };
        for (method, op) in methods.iter_mut() {
            if method.starts_with("x-") {
                continue;
            }
            let Some(resps) = op.get_mut(RESPONSES_KEY).and_then(|r| r.as_object_mut()) else {
                continue;
            };
            for (status, resp) in resps.iter_mut() {
                let is_error = status.starts_with('4') || status.starts_with('5');
                if !is_error {
                    continue;
                }
                if let Some(obj) = resp.as_object_mut() {
                    obj.entry("content".to_string()).or_insert_with(
                        || json!({"application/json": {"schema": error_ref.clone()}}),
                    );
                }
            }
        }
    }

    body!(PATH_ADMIN_AUTH, "put", PutAuthBody);
    body_optional!("/auth/cache/flush", "post", FlushCacheReq);
    body!("/plugins", "post", InstallPluginReq);
    body!(PATH_PLUGINS_INSPECT, "post", InspectPluginReq);
    body!("/plugins/rollback", "post", PluginRollbackReq);
    body!("/config/rollback", "post", RollbackReq);
    body_optional!("/restart", "post", RestartReq);
    body_raw!(
        "/hooks/{name}/settings",
        "patch",
        crate::contract_metadata::hook_settings_schema()
    );
    body!("/keys", "post", busbar_core_admin::keys::CreateKeyReq);
    body!("/keys/{id}", "patch", busbar_core_admin::keys::UpdateKeyReq);

    let config_doc = |what: &str| {
        json!({
            "type": "object",
            "description": format!(
                "{what} The accepted shape is the config file's own, documented in the \
                 configuration reference; it is not restated here because several of its types \
                 parse a wire shape that does not match their field layout."
            ),
            "additionalProperties": true
        })
    };
    let config_body = |what: &str| {
        json!({
            "type": "object",
            "properties": {
                "config": config_doc("A `config.yaml` deploy block, as JSON."),
                "providers": config_doc("A `providers.yaml` document, as JSON."),
            },
            "required": ["config"],
            "description": what,
            "additionalProperties": false
        })
    };
    body_raw!(
        "/config/apply",
        "post",
        config_body("Replace the running configuration.")
    );
    body_raw!(
        PATH_CONFIG_VALIDATE,
        "post",
        config_body("Validate a configuration without applying it.")
    );
    body_raw!(
        "/config/settings",
        "put",
        json!({"oneOf": [crate::contract_metadata::root_settings_schema(), crate::product_docs::config_document_request_schema(), busbar_core_admin::v1::json::instance_settings::request_schema()]})
    );
    if let Some(operation) = op!("/config/settings", "put") {
        operation["x-busbar-instance-edit"] = json!({
            "request_mode":"instance_edit",
            "precondition":"one_strong_config_etag_on_new_dispatch",
            "idempotency":"required_exact_method_path_query_body",
            "discovery":"/kinds/{kind}/instances/{id}",
            "effect":"configuration_publication_not_physical_activation"
        });
        let idempotency = json!({
            "name":"Idempotency-Key",
            "in":"header",
            "required":false,
            "schema":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9._:-]+$"},
            "description":"Required exactly once for instance_edit; optional for other settings request modes. Use 1..128 ASCII letters, digits, dot, underscore, colon or hyphen. The authenticated principal and key retain the exact separately framed method, path, query and body identity. Identical authenticated replay returns the original outcome and ETag before checking the original now-stale precondition; changed request bytes conflict. A failed response or canceled HTTP request does not prove no effect. Preserve this key for operation lookup and uncertain-outcome recovery; never automatically retry under a new key."
        });
        if let Some(parameters) = operation
            .get_mut("parameters")
            .and_then(|p| p.as_array_mut())
        {
            parameters.push(idempotency);
        } else {
            operation["parameters"] = json!([idempotency]);
        }
        if let Some(parameters) = operation
            .get_mut("parameters")
            .and_then(|p| p.as_array_mut())
        {
            for parameter in parameters {
                if parameter["name"] == "If-Match" {
                    parameter["description"] = json!("The current config-generation ETag. New instance_edit dispatch requires exactly one strong ETag even when global require_if_match is false; missing is 428, weak/wildcard/malformed is 400, stale is 409. Exact authenticated idempotent replay returns its retained outcome without a new effect. Other request modes retain their existing conditional-write policy.");
                }
            }
        }
    }
    body_raw!(
        PATH_GROUPS,
        "post",
        json!({
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "The group name."},
                "config": crate::config_forms::core_reference("Group"),
            },
            "required": ["name", "config"],
            "additionalProperties": true
        })
    );
    body_raw!(
        "/groups/{name}",
        "put",
        json!({
            "type": "object",
            "properties": {"config": crate::config_forms::core_reference("Group")},
            "required": ["config"],
            "additionalProperties": true
        })
    );
    body_raw!(
        "/groups/{name}",
        "patch",
        crate::contract_metadata::group_patch_schema()
    );
    body_raw!(
        PATH_HOOKS,
        "post",
        json!({
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "The hook name."},
                "config": crate::config_forms::core_reference("Hook"),
            },
            "required": ["name", "config"],
            "additionalProperties": true
        })
    );
    body_raw!(
        "/hooks/{name}",
        "put",
        json!({
            "type": "object",
            "properties": {"config": crate::config_forms::core_reference("Hook")},
            "required": ["config"],
            "additionalProperties": true
        })
    );

    for section in busbar_core_admin::v1::json::named_map::routed_sections() {
        let root = section.path_root();
        let item = format!("{root}/{{name}}");
        let settings = format!("{root}/{{name}}/settings");
        typed!(root.as_ref(), "get", "200", Page<NamedDefView>);
        typed!(
            &item,
            "get",
            "200",
            busbar_core_admin::v1::json::named_map::MutatedDefView
        );
        typed!(
            &item,
            "put",
            "200",
            busbar_core_admin::v1::json::named_map::MutatedDefView
        );
        typed!(
            &settings,
            "patch",
            "200",
            busbar_core_admin::v1::json::named_map::MutatedDefView
        );
        body_raw!(
            &item,
            "put",
            config_doc(&format!(
                "One `{}:` DEFINITION, exactly as config.yaml spells it (`{{module, settings, \
                 ...}}`). Parsed into the section's `deny_unknown_fields` config struct, so an \
                 unknown key is the same loud reject the file would give.",
                section.key()
            ))
        );
        body_raw!(
            &settings,
            "patch",
            crate::named_map_doc::settings_request_schema()
        );
    }

    crate::kinds_doc::trust_components(&mut gen);
    let mut schemas = gen.definitions().clone();
    live_stream_components(&mut schemas);
    schemas.insert(
        busbar_core_admin::v1::json::kinds::CORE_STATE_DURABILITY.to_string(),
        json!({
            "type": "object",
            "description": "The core/durability instance's state.",
            "required": ["store"],
            "properties": {
                "store": {
                    "type": "object",
                    "required": ["persistence"],
                    "properties": {
                        "persistence": {
                            "type": "boolean",
                            "description": "Whether configuration changes made through the admin API are kept in the Store and survive a restart; false when the configuration is locked and those changes are refused."
                        }
                    }
                }
            }
        }),
    );
    schemas.insert(
        busbar_core_admin::v1::json::kinds::CORE_STATE_PROCESS.to_string(),
        json!({
            "type": "object",
            "description": "The core/process instance's state.",
            "required": ["crypto"],
            "properties": {
                "crypto": {
                    "type": "object",
                    "description": "The linked crypto backend.",
                    "required": ["backend", "module", "api", "validated_mode", "validation"],
                    "properties": {
                        "backend": {
                            "type": "string",
                            "description": "The linked crypto backend's name (`software` in core; a private build's backend states its own)."
                        },
                        "module": {
                            "type": "string",
                            "description": "The linked crypto module's version."
                        },
                        "api": {
                            "type": "integer",
                            "description": "The crypto backend contract version (3 in 1.6.0)."
                        },
                        "validated_mode": {
                            "type": "boolean",
                            "description": "True only when the linked backend states a validation; the same value as /info crypto.validated_mode."
                        },
                        "validation": {
                            "type": ["string", "null"],
                            "description": "The linked backend's validation statement (a certificate reference), or null; the same value as /info crypto.validation."
                        }
                    }
                }
            }
        }),
    );
    schemas.insert(
        "ConfigSettingsMutationView".to_string(),
        json!({"oneOf": [
            {"$ref": "#/components/schemas/ConfigSettingsView"},
            {"$ref": "#/components/schemas/ConfigDocumentMutationView"}
        ]}),
    );
    schemas.insert(
        "ConfigDocumentMutationView".to_string(),
        crate::product_docs::config_document_response_schema(),
    );
    if let Some(schema) = schemas.get_mut("ConfigSettingsView") {
        schema["properties"]["configuration"] = json!({"type": "object", "description": "Sanitized values captured from the installed config generation, bound to the response ETag; configured does not mean physically active."});
        schema["properties"]["settings_source"] = json!({"type": "string", "description": "desired_root_overlay on GET; settings never represents the full applied configuration."});
        schema["properties"]["desired_revision"] = json!({"type": ["string", "null"], "description": "SHA256 content revision of the exact verified desired Store document; independent of the process-local config_version."});
        schema["properties"]["desired_status"] = json!({"type": "string", "enum": ["disabled", "absent", "loaded", "unreadable", "newer_version"]});
    }

    for (name, schema) in req_gen.definitions() {
        schemas.insert(name.clone(), schema.clone());
    }
    schemas.insert(
        "Error".to_string(),
        json!({
            "type": "object",
            "properties": {
                "code": {"type": "string", "pattern": "^BUSBAR-[0-9]{4}$",
                    "description": "The catalog code of this refusal; its page is \
                                    https://getbusbar.com/docs/<major.minor>/errors/<code>."},
                "error": {
                    "type": "object",
                    "properties": {
                        "code": {"type": "string",
                            "enum": ["not_found", "unauthorized", "method_not_allowed", "forbidden",
                                     "invalid_request", "version_conflict", "conflict",
                                     "rate_limited", "internal", "unpriced_class",
                                     "unavailable", "precondition_required"]},
                        "reason": {"type": ["string", "null"],
                            "description": "A member of `components.x-busbar-reasons`; null only for `internal`."},
                        "message": {"type": "string",
                            "description": "Core-written English; never parsed, never plugin text."},
                        "request_id": {"type": "string", "description": "Equals the `X-Request-Id` header."},
                        "retryable": {"type": "boolean"},
                        "details": {"type": "object",
                            "description": "Typed per reason (`x-busbar-reasons.<reason>.details_schema`); never a secret."}
                    },
                    "required": ["code", "reason", "message", "request_id", "retryable", "details"]
                }
            },
            "required": ["code", "error"]
        }),
    );

    crate::config_forms::insert_core_components(&mut schemas);
    crate::contract_metadata::metrics_operations(&mut paths);
    crate::contract_metadata::complete(&mut paths, &mut schemas);
    crate::contract_metadata::plane_grants(&mut schemas);
    crate::contract_metadata::listener_surfaces(&mut paths, &mut schemas);
    layer_idempotency_keys(&mut paths);

    for (path, item) in paths.iter_mut() {
        let Some(item) = item.as_object_mut() else {
            continue;
        };
        for method in ["get", "put", "post", "delete", "patch"] {
            if let Some(op) = item.get_mut(method).and_then(|v| v.as_object_mut()) {
                op.insert(
                    "operationId".to_string(),
                    json!(openapi_operation_id(method, path)),
                );
            }
        }
    }

    let mut doc = json!({
        "openapi": "3.1.0",
        "x-busbar-config-schemas": crate::config_forms::extension(),
        "x-busbar-exact-numbers": crate::contract_metadata::number_profile(),
        "x-busbar-settings-profile": "integer-token-v1",
        "info": {
            "title": "Busbar Admin API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "The frozen, additive-only /api/v1/admin surface. Errors use the stable \
                            envelope {\"error\":{\"code\",\"message\"}}; tooling branches on `code`.",
            // ADDITIVE, beside the 1.5.5 description rather than in it (that string is a byte a 1.5.5
            // client already has): how to read the marks the one document carries.
            "x-busbar-marks": {
                "scope": "ONE generated document, describing every administrative operation this \
                          build can serve, served unfiltered.",
                "x-busbar-since": "Added in that release, and answered by the node's \
                                   administrative loop.",
                "money": "Money fields use the representation declared by their schema: ledger \
                          Amount values are decimal-integer JSON strings; spend_cents and \
                          spend_micros are JSON integers. Counts are JSON numbers."
            }
        },
        "components": {
            "x-busbar-reasons": reasons_component(),
            "x-busbar-plugin-refusals": busbar_kernel::admin::reasons::PLUGIN_REFUSALS,
            "x-busbar-unit-reasons": unit_reasons_component(),
            "x-busbar-audit-actions": audit_actions_component(),
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer",
                               "description": "The admin credential via Authorization: Bearer, the only scheme"}
            },
            "schemas": schemas
        },
        "paths": paths
    });
    crate::evolution::mark_response_enums(&mut doc);
    crate::evolution::open_extensible_enums(&mut doc);
    crate::evolution::mark_time_units(&mut doc);
    doc
}

/// `components.x-busbar-reasons`: every reason of the closed table with the code and status it
/// rides on, whether it is retryable, and the schema of its `details` (ADMIN-API-1.6 section 1.2).
/// The `Idempotency-Key` of every write the admin router's preconditions layer (busbar-core-admin
/// src/v1/json/generation.rs `preconditions` -> `idempotent`) retains and replays, read from the
/// router's own rule (`VerbRow::layer_idempotent`), never from a list kept here. Runs once every
/// operation is in place; an operation that already declares the header with more to say about
/// its own request modes (`PUT /config/settings`) keeps its declaration.
fn layer_idempotency_keys(paths: &mut serde_json::Map<String, serde_json::Value>) {
    for row in busbar_core_admin::verb::admin_rows().filter(|row| row.layer_idempotent()) {
        let method = row.method.to_ascii_lowercase();
        let Some(op) = paths
            .get_mut(row.path)
            .and_then(|item| item.get_mut(method.as_str()))
            .and_then(|op| op.as_object_mut())
        else {
            continue;
        };
        let declared = op
            .get("parameters")
            .and_then(|p| p.as_array())
            .is_some_and(|params| {
                params
                    .iter()
                    .any(|p| p["in"] == "header" && p["name"] == "Idempotency-Key")
            });
        if declared {
            continue;
        }
        let param = json!({
            "name": "Idempotency-Key", "in": "header", "required": false,
            "schema": {"type": "string", "minLength": 1, "maxLength": 128,
                       "pattern": "^[A-Za-z0-9._:-]+$"},
            "description": "Optional replay identity: 1..128 ASCII letters, digits, dot, \
                            underscore, colon or hyphen; a malformed value is 400 \
                            `invalid_request`, never ignored. The authenticated principal and \
                            key bind the exact method, path, query and body bytes in the \
                            Store before the write runs. An identical retry answers the \
                            original outcome with `idempotent-replayed` and changes nothing, \
                            even when its If-Match is stale by then; other bytes are 409 \
                            `idempotency_mismatch`; a request still running is 409 \
                            `idempotency_in_flight` with Retry-After. No Store: 503, nothing \
                            done. A failed response does not prove no effect: retry with the \
                            same key and bytes, never a new key."
        });
        match op.get_mut("parameters").and_then(|p| p.as_array_mut()) {
            Some(params) => params.push(param),
            None => {
                op.insert("parameters".to_string(), json!([param]));
            }
        }
    }
}

fn reasons_component() -> serde_json::Value {
    use busbar_kernel::admin::reasons::{retryable, REASONS};
    let mut table = serde_json::Map::new();
    for row in REASONS {
        let schema: serde_json::Value =
            serde_json::from_str(row.details_schema).unwrap_or_else(|_| json!({"type": "object"}));
        let mut entry = json!({
            "code": row.code,
            "http": row.http,
            "retryable": retryable(row.code, Some(row.reason)),
            "details_schema": schema,
        });
        if !row.also.is_empty() {
            entry["also"] = row
                .also
                .iter()
                .map(|(code, http)| json!({"code": code, "http": http}))
                .collect();
        }
        table.insert(row.reason.to_string(), entry);
    }
    serde_json::Value::Object(table)
}

/// `components.x-busbar-audit-actions` (ADMIN-API-1.6 section 7.2): the closed set of actions an
/// audit row carries. `action=` matches these names, and their nouns (the part before the first dot).
/// Each row says what its `data` holds: an object, with members typed per action.
fn audit_actions_component() -> serde_json::Value {
    let mut table = serde_json::Map::new();
    for action in busbar_kernel::audit::auditlog::AUDIT_ACTIONS {
        table.insert(
            (*action).to_string(),
            json!({"noun": action.split('.').next().unwrap_or_default(),
                   "data_schema": {"type": "object", "additionalProperties": true}}),
        );
    }
    serde_json::Value::Object(table)
}

/// `components.x-busbar-unit-reasons` (ADMIN-API-1.6 §3.4): every code a `UnitRecord.reason`
/// can carry, with its `class` and the `steps` it can end a unit at.
fn unit_reasons_component() -> serde_json::Value {
    let mut table = serde_json::Map::new();
    for (code, (class, steps)) in busbar_core_admin::v1::records::unit_reasons() {
        table.insert(code.to_string(), json!({"class": class, "steps": steps}));
    }
    serde_json::Value::Object(table)
}

/// The two stream operations of the generated document, each `(path, path item)`.
fn live_stream_operations() -> Vec<(String, serde_json::Value)> {
    use busbar_core_admin::v1::contract::{LIST_LIMIT_DEFAULT, LIST_LIMIT_MAX};
    use busbar_core_admin::v1::records::{
        RECORDS_LIMIT_DEFAULT, RECORDS_LIMIT_MAX, RECORDS_WAIT_MAX_SECS,
    };

    let last_event_id = |what: &str| {
        json!({"name": "Last-Event-ID", "in": "header", "required": false,
        "schema": {"type": "string"},
        "description": format!(
            "The `id` of the last event the caller read; the stream resumes with the \
             event after it, so a reconnect misses nothing. {what} A malformed id is 400 \
             `invalid_request`."
        )})
    };
    let text = |name: &str, description: &str| {
        json!({"name": name, "in": "query", "required": false,
               "schema": {"type": "string"}, "description": description})
    };
    let integer = |name: &str, maximum: u64, description: &str| {
        json!({"name": name, "in": "query", "required": false,
               "schema": {"type": "integer", "minimum": 0, "maximum": maximum},
               "description": description})
    };
    let framing = format!(
        "Each event is `id`, `event` and one `data` line of compact JSON. With nothing to send \
         for {RECORDS_WAIT_MAX_SECS} seconds the stream writes a `:` comment line. At most one \
         page is queued ahead of the reader; a reader that takes no event for \
         {RECORDS_WAIT_MAX_SECS} seconds while that page is full is sent a `close` event \
         (`reason` `slow_reader`) and the stream ends. A stream also ends with a `close` event \
         when the node drains (`draining`), when the chain does not answer (`unavailable`) or \
         when its position is no longer retained (`cursor_expired`). Reconnect with \
         `Last-Event-ID` to read on."
    );

    let audit = vec![
        last_event_id(
            "Its chain must be the stream's: an id of another chain is 400 `cursor_mismatch`. \
             An id below what the log retains is 410 `cursor_expired`.",
        ),
        text(
            "chain",
            "The chain to stream: a node id, or `admin` for the single chain a 1.5.5 store \
             carried. Default: this node's own chain.",
        ),
        text(
            "action",
            "Filter by action, a comma-separated list. Each entry is an exact action \
             (`hook.register`) or a bare noun (`hook`), which matches every `hook.*`",
        ),
        text("resource", "Filter by exact resource (e.g. `hook:x`)"),
        text(
            "severity",
            "Filter by severity: `info`, `warning` or `error`",
        ),
        text(
            "kind",
            "Filter by the engine kind of the instance a row is about",
        ),
        text("instance", "Filter by the instance a row is about"),
        integer(
            "limit",
            LIST_LIMIT_MAX as u64,
            &format!("At most this many rows per page (default {LIST_LIMIT_DEFAULT})."),
        ),
    ];

    let mut records = vec![
        last_event_id(
            "An id of another node is 400 `cursor_mismatch` with `details.cursor_node_id`.",
        ),
        text(
            "cursor",
            "Where to start when no `Last-Event-ID` is sent: a `GET /records` `next_cursor` or \
             an event `id` of this node.",
        ),
        integer(
            "limit",
            RECORDS_LIMIT_MAX as u64,
            &format!("At most this many records per page (default {RECORDS_LIMIT_DEFAULT})."),
        ),
        integer(
            "from_ms",
            u64::MAX,
            "A SEEK, not a filter: with no `Last-Event-ID` and no cursor the stream starts at \
             the first record whose `arrived_at_ms` is at least this.",
        ),
        integer(
            "to_ms",
            u64::MAX,
            "Only records whose `arrived_at_ms` is before this.",
        ),
    ];
    for name in [
        "kind", "instance", "key", "group", "provider", "target", "outcome", "reason", "unit",
    ] {
        records.push(text(
            name,
            "An exact filter on the record field of this name.",
        ));
    }

    let op = |summary: &str,
              description: String,
              parameters: Vec<serde_json::Value>,
              schema: &str,
              gone: &str| {
        json!({"get": {
            "summary": summary,
            "description": description,
            "parameters": parameters,
            RESPONSES_KEY: {
                "200": {"description": "The event stream",
                        "content": {"text/event-stream": {"schema": {
                            "$ref": format!("#/components/schemas/{schema}")}}}},
                "400": {"description": "`invalid_request`: an unknown, repeated or malformed \
                                        query parameter, or `wait`; `malformed_cursor`: a \
                                        `Last-Event-ID` that is no position of this stream; \
                                        `cursor_mismatch`: a position of another chain or node"},
                "404": {"description": "`not_found`: this node binds no audit chain to stream"},
                "410": {"description": gone},
            }
        }})
    };
    vec![
        (
            ap(busbar_core_admin::v1::json::live::AUDIT_STREAM),
            op(
                "The admin audit log as a live event stream",
                format!(
                    "Every row `GET /audit` serves, of one chain, in `seq` order, as each is \
                     appended: event `audit`, `data` an `AuditEntry`, `id` the row's position. \
                     With no `Last-Event-ID` the stream starts at the oldest retained row. The \
                     grant that admits `GET /audit` admits it, and no other. {framing}"
                ),
                audit,
                "AuditEventStream",
                "`cursor_expired`: the `Last-Event-ID` position is no longer retained",
            ),
        ),
        (
            ap(busbar_core_admin::v1::json::live::RECORDS_STREAM),
            op(
                "Per-unit records as a live event stream",
                format!(
                    "Every record `GET /records` serves, in chain order, as each unit is sealed: \
                     event `record`, `data` a `UnitRecord` priced as `GET /records` prices it, \
                     `id` the cursor that resumes after it. With no `Last-Event-ID`, no cursor \
                     and no `from_ms` the stream starts at the oldest retained record. The grant \
                     that admits `GET /records` admits it, and no other. {framing}"
                ),
                records,
                "RecordsEventStream",
                "`cursor_expired`: the position is no longer retained; \
                 `details.oldest_available` resumes",
            ),
        ),
    ]
}

/// The stream components: the framing of each stream, and the `close` event's data.
fn live_stream_components(schemas: &mut serde_json::Map<String, serde_json::Value>) {
    let stream = |event: &str, data: &str| {
        let mut events = serde_json::Map::new();
        events.insert(
            event.to_string(),
            json!({"$ref": format!("#/components/schemas/{data}")}),
        );
        events.insert(
            "close".to_string(),
            json!({"$ref": "#/components/schemas/LiveStreamClose"}),
        );
        json!({
            "type": "string",
            "description": format!(
                "`text/event-stream` framing (WHATWG HTML server-sent events). Event `{event}` \
                 carries a `{data}` as its `data`; event `close` carries a `LiveStreamClose` and \
                 is the last event of the stream."
            ),
            "x-busbar-events": events
        })
    };
    schemas.insert(
        "AuditEventStream".to_string(),
        stream("audit", "AuditEntry"),
    );
    schemas.insert(
        "RecordsEventStream".to_string(),
        stream("record", "UnitRecord"),
    );
    let reasons: Vec<&str> = busbar_core_admin::v1::json::live::CLOSE_REASONS
        .iter()
        .map(|(reason, _)| *reason)
        .collect();
    let described: Vec<String> = busbar_core_admin::v1::json::live::CLOSE_REASONS
        .iter()
        .map(|(reason, why)| format!("`{reason}`: {why}"))
        .collect();
    schemas.insert(
        "LiveStreamClose".to_string(),
        json!({
            "type": "object",
            "description": "Why the stream ended. The caller reconnects with `Last-Event-ID` set \
                            to the last event it read.",
            "required": ["reason", "message"],
            "properties": {
                "reason": {"type": "string", "enum": reasons,
                           "description": described.join("; ")},
                "message": {"type": "string",
                            "description": "Core-written English; never parsed."}
            }
        }),
    );
}

fn openapi_operation_id(method: &str, path: &str) -> String {
    const PREFIX: &str = "/api/v1/admin";
    let trimmed = path.strip_prefix(PREFIX).unwrap_or(path);
    let mut id = capitalize(method);
    for seg in trimmed.trim_matches('/').split('/') {
        if seg.is_empty() {
            continue;
        }
        let seg = seg.trim_matches(|c| c == '{' || c == '}');
        for word in seg.split(|c: char| !c.is_ascii_alphanumeric()) {
            if !word.is_empty() {
                id.push_str(&capitalize(word));
            }
        }
    }
    id
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + &chars.as_str().to_lowercase(),
        None => String::new(),
    }
}
